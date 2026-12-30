"""Command line: run modules, then build the workbook and summary report."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import traceback
from datetime import UTC, datetime
from pathlib import Path

from assess import __version__
from assess.azure import AccessError, ReadOnlyAzure
from assess.config import load_config
from assess.estate import Estate
from assess.modules import (
    m01_inventory,
    m02_config,
    m03_ai_policy,
    m04_drift,
    m05_usage,
    m06_security,
    m07_readiness,
    m08_consumers,
    m09_backends,
)
from assess.redact import redact_xml
from assess.rules import load_rules

MODULES = ["01", "02", "03", "04", "05", "06", "07", "08", "09"]


def log(msg: str):
    print(msg, file=sys.stderr, flush=True)


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def write(path: Path, obj: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, default=str))


def run_module(name: str, inst, fn) -> dict:
    env = {
        "module": name,
        "instance": inst.name if inst else "(all)",
        "environment": inst.environment if inst else "",
        "collectedAt": now(),
    }
    try:
        res = fn()
        log(f"  ✓ {name}: {len(res.get('findings', []))} finding(s)")
        return {**env, "status": "ok", "reason": "", **res}
    except (AccessError, m05_usage.Skip) as e:
        log(f"  - {name}: skipped ({e})")
        return {**env, "status": "skipped", "reason": str(e), "data": {}, "findings": []}
    except Exception as e:  # fail soft: one module never stops the run
        log(f"  ✗ {name}: failed ({e})")
        return {
            **env,
            "status": "failed",
            "reason": f"{type(e).__name__}: {e}",
            "trace": traceback.format_exc(limit=3),
            "data": {},
            "findings": [],
        }


def _needs_base(base_ok: bool, fn):
    if base_ok:
        return fn

    def skip():
        raise m05_usage.Skip("needs 01-inventory and 02-config-export")

    return skip


def assess_instance(cfg, inst, out: Path, wanted: set[str], migrate_apim_dir: str) -> tuple[dict, dict, dict, int]:
    """Run per-instance modules. Returns (01 data, 02 data, 05 data, API call count); {} when unavailable."""
    log(f"\n{inst.name} ({inst.environment})")
    az = ReadOnlyAzure(inst.subscription_id)
    d = out / inst.name
    res: dict[str, dict] = {}
    if "01" in wanted:
        res["01"] = run_module("01-inventory", inst, lambda: m01_inventory.run(az, inst))
        write(d / "01-inventory.json", res["01"])
    if "02" in wanted:
        res["02"] = run_module("02-config-export", inst, lambda: m02_config.run(az, inst, cfg.extra.get("modelProviderHosts")))
        write(d / "02-config-export.json", res["02"])
        if migrate_apim_dir:
            migrate_apim(migrate_apim_dir, inst, d)
    inv = (res.get("01") or {}).get("data") or {}
    conf = (res.get("02") or {}).get("data") or {}
    base_ok = (res.get("01") or {}).get("status") == "ok" and (res.get("02") or {}).get("status") == "ok"

    ai_rows: list[dict] = []
    if "03" in wanted:
        r03 = run_module("03-ai-policy-scan", inst, _needs_base(base_ok, lambda: m03_ai_policy.run(inst, inv, conf)))
        ai_rows = (r03.get("data") or {}).get("rows", [])
        write(d / "03-ai-policy-scan.json", r03)
    usage: dict = {}
    if "05" in wanted:
        r05 = run_module("05-usage", inst, lambda: m05_usage.run(az, inst, inv, cfg.usage_window_days))
        usage = r05.get("data") or {}
        write(d / "05-usage.json", r05)
    if "06" in wanted:
        write(d / "06-security.json", run_module("06-security", inst, _needs_base(base_ok, lambda: m06_security.run(inst, inv, conf))))
    if "07" in wanted:
        write(
            d / "07-target-readiness.json",
            run_module("07-target-readiness", inst, _needs_base(base_ok, lambda: m07_readiness.run(az, inst, inv, conf, ai_rows, usage))),
        )
    return inv, conf, usage, az.calls


def cmd_run(args) -> int:
    cfg = load_config(args.config)
    load_rules()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    wanted = set(args.modules.split(",")) if args.modules else set(MODULES)
    run = {"toolVersion": __version__, "startedAt": now(), "instances": [], "apiCalls": 0}
    configs, inventories, usages = {}, {}, {}
    for inst in cfg.instances:
        inv, conf, usage, calls = assess_instance(cfg, inst, out, wanted, args.migrate_apim)
        if conf:
            configs[inst.name] = conf
        if inv:
            inventories[inst.name] = inv
        if usage:
            usages[inst.name] = usage
        run["apiCalls"] += calls
        run["instances"].append({"name": inst.name, "environment": inst.environment})

    if "04" in wanted:
        log("\nAll instances")
        if len(configs) >= 2:
            drift = run_module("04-drift", None, lambda: m04_drift.run(cfg.instances, configs))
        else:
            drift = {
                "module": "04-drift",
                "status": "skipped",
                "reason": "needs config export from at least two instances",
                "data": {},
                "findings": [],
            }
        write(out / "_all" / "04-drift.json", drift)

    if wanted & {"08", "09"}:
        extra = cfg.extra.get("consumerSubscriptions") or []
        az = ReadOnlyAzure(cfg.instances[0].subscription_id)
        estate = Estate()
        try:
            if inventories:
                estate = Estate.collect(az, {i.subscription_id for i in cfg.instances} | set(extra))
        except Exception as e:  # fail soft: names are missing, the rest still works
            estate.notes.append(f"Azure resources around the gateway could not be listed ({type(e).__name__})")
        steps = {
            "08-consumers": lambda: m08_consumers.run(az, cfg.instances, inventories, configs, usages, estate, extra),
            "09-backends": lambda: m09_backends.run(
                cfg.instances, inventories, configs, usages, estate, cfg.extra.get("modelProviderHosts")
            ),
        }
        for name, step in steps.items():
            if name[:2] not in wanted:
                continue
            res = run_module(name, None, step if inventories else _needs_base(False, step))
            write(out / "_all" / f"{name}.json", res)
        run["apiCalls"] += az.calls

    run["finishedAt"] = now()
    write(out / "run.json", run)
    log(f"\nCollection done: {run['apiCalls']} read-only calls.")
    if not args.no_report:
        cmd_report(args)
    missing = [
        i.name for i in cfg.instances if ("01" in wanted and i.name not in inventories) or ("02" in wanted and i.name not in configs)
    ]
    if missing:
        log(
            f"\nWARNING: not assessed: {', '.join(missing)}. Check the name, subscription ID, resource group and your roles (docs/access.md)."
        )
    return 1 if len(missing) == len(cfg.instances) else 0


def migrate_apim(tool_dir: str, inst, d: Path):
    """Optional: run Microsoft's migrate-apim 'collect' (read-only) for a second view of AI workloads."""
    target = d / "migrate-apim-inventory.json"
    cmd = [
        sys.executable,
        "-m",
        "migrate_apim.cli",
        "collect",
        "--apim",
        inst.name,
        "-g",
        inst.resource_group,
        "--subscription",
        inst.subscription_id,
        "-o",
        str(target),
        "--quiet",
    ]
    res = subprocess.run(cmd, env={**os.environ, "PYTHONPATH": tool_dir}, capture_output=True, text=True)
    if target.exists():
        scrub_migrate_apim(target)
    log(f"  {'✓' if res.returncode == 0 else '-'} migrate-apim collect: {'ok' if res.returncode == 0 else res.stderr.strip()[:200]}")


def scrub_migrate_apim(path: Path) -> int:
    """migrate-apim keeps non-secret named-value values verbatim. A plain named value can still hold a
    credential, so drop every named-value value and redact literal keys before the file is kept."""
    data = json.loads(path.read_text())
    count = 0

    def walk(node):
        nonlocal count
        if isinstance(node, dict):
            if str(node.get("id", "")).startswith("namedValue:") and node.get("value") is not None:
                node["value"] = "<redacted>"
                count += 1
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(data)
    text, n = redact_xml(json.dumps(data, indent=2))
    path.write_text(text)
    return count + n


def cmd_report(args) -> int:
    from assess.report import markdown, model, move_options, workbook

    out = Path(args.out)
    m = model.load(out)
    write(out / "findings.json", {"generatedAt": now(), "findings": m["findings"]})
    (out / "report.md").write_text(markdown.build(m))
    xlsx = out / "apim-assessment.xlsx"
    workbook.build(m, str(xlsx))
    log(f"Report: {xlsx} ({len(m['issues'])} issues)")
    if args.move_options:
        move_options.build(m, str(out / "apim-move-options.xlsx"))
        log(f"Move options: {out / 'apim-move-options.xlsx'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="assess", description="Read-only assessment of Azure API Management instances, any tier.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="Collect from Azure (read-only), then build the report")
    r.add_argument("--config", default="config/instances.yaml")
    r.add_argument("--out", default="out")
    r.add_argument("--modules", default="", help="Comma list, e.g. 01,02,03 (default: all)")
    r.add_argument("--migrate-apim", default="", help="Optional path to Microsoft's migrate-apim tool directory")
    r.add_argument("--no-report", action="store_true")
    r.set_defaults(fn=cmd_run)
    b = sub.add_parser("report", help="Rebuild the report from existing out/ JSON (no Azure calls)")
    b.add_argument("--out", default="out")
    b.set_defaults(fn=cmd_report)
    for command in (r, b):
        command.add_argument("--move-options", action="store_true", help="Also write apim-move-options.xlsx (v2 tiers, Azure AI Gateway)")
    args = p.parse_args(argv)
    return args.fn(args)
