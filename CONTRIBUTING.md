# Contributing

This is a community project. Discuss substantial changes before implementing them, and use
fictional data in examples, tests, issues and pull requests.

## Local development

With Python 3.11 or later, from the repository root:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt pytest ruff
python -m pytest
python -m ruff check assess tests
```

On Windows PowerShell, create the environment with `py -3 -m venv .venv` and activate
it with `.venv\Scripts\Activate.ps1`. The test suite uses synthetic Azure fixtures and
does not require an Azure login. Do not run live assessments or deploy the lab without
the appropriate authorization.

## Before sharing changes

- Never include customer configurations, reports, policy exports, access tokens or secrets.
  Check all changes and untracked files before committing; `.gitignore` is not a security
  boundary and does not remove previously tracked data.
- Keep the assessment's Azure access read-only. Changes to the separate lab require special
  care because its scripts modify resources and can incur costs.
- Add focused tests for behavior changes. Cite current Microsoft documentation for new or
  changed assessment rules, and describe limitations and unverified assumptions.
- Review generated or AI-assisted code and ensure you have permission to contribute it.
- Do not post sensitive details or suspected vulnerabilities in public issues. Contact the
  repository owner privately to arrange a safe disclosure.
