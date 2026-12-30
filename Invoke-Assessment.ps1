#Requires -Version 7.0
<#
.SYNOPSIS
  Read-only assessment of Azure API Management instances, any tier.
.DESCRIPTION
  Runs every module for every instance in config/instances.yaml and writes
  out/apim-assessment.xlsx, out/report.md and out/findings.json.
  Nothing is written to Azure. Secret values it recognises are never written to the output.
.EXAMPLE
  ./Invoke-Assessment.ps1
.EXAMPLE
  ./Invoke-Assessment.ps1 -Config config/instances.yaml -Out out -Modules 01,02,03
#>
param(
    [string]$Config = "config/instances.yaml",
    [string]$Out = "out",
    [string[]]$Modules = @(),
    [string]$MigrateApim = "",
    [switch]$ReportOnly
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command az -ErrorAction SilentlyContinue)) { throw "Azure CLI (az) is required." }
$python = (Get-Command python3 -ErrorAction SilentlyContinue) ?? (Get-Command python -ErrorAction SilentlyContinue)
if (-not $python) { throw "Python 3.11+ is required." }

& $python.Source -c "import yaml, openpyxl" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing Python packages (pyyaml, openpyxl) for this user..."
    & $python.Source -m pip install --user --quiet -r requirements.txt
}

if ($ReportOnly) {
    & $python.Source -m assess report --out $Out
} else {
    if (-not (Test-Path $Config)) { throw "Config not found: $Config. Copy config/instances.sample.yaml to $Config and edit it." }
    $argsList = @("-m", "assess", "run", "--config", $Config, "--out", $Out)
    if ($Modules.Count -gt 0) { $argsList += @("--modules", ($Modules -join ",")) }
    if ($MigrateApim) { $argsList += @("--migrate-apim", $MigrateApim) }
    & $python.Source @argsList
}
exit $LASTEXITCODE
