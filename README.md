# Entra Identity Triage Lab

A small cloud identity lab: stand up a least-privilege Entra app with Terraform, pull Microsoft Graph identity signals with Python, and turn them into an analyst-style triage report.

This is **not** a second SIEM homelab. Detection happens in tested Python rules against Graph-shaped data. Microsoft Sentinel is out of scope on purpose.

## Why this exists

On-prem AD detection is one half of identity security. Most orgs also live in **Entra ID**. This lab shows the cloud side:

- an automation identity with only the rights it needs
- Graph queries for sign-in / audit / risk signals
- detection-as-code with fixtures and pytest
- a short incident summary: who, what, when, evidence, next steps

## How it works

```text
Terraform
  resource group + Entra app + Graph permissions + Reader RBAC
                |
                v
Python CLI  --fixtures | --dry-run
  Graph client  (or local fixtures if a license blocks an API)
                |
                v
Detection rules  -->  output/incident_summary.md + .json
                      (includes an IAM posture section)
```

More detail: [docs/architecture.md](docs/architecture.md)

## What you can run in 2 minutes (no Azure)

```bash
python -m venv .venv

# Windows PowerShell
.\.venv\Scripts\Activate.ps1

# macOS / Linux
# source .venv/bin/activate

python -m pip install -r requirements.txt
python -m pytest
python -m src.main --fixtures
```

Reports land in `output/`. Fixtures use fake lab users such as `jordan.lee@contoso.lab` and documentation IP ranges, so the offline demo is safe to screenshot.

## Live Azure path

Full click-by-click steps: [docs/azure-setup.md](docs/azure-setup.md)

1. Sign in with Azure CLI: `az login`
2. Put your **subscription ID** (not tenant ID) in `terraform/terraform.tfvars`
3. `terraform init` / `plan` / `apply` in `terraform/`
4. In Entra, grant admin consent on the app’s Graph permissions
5. Confirm the app has **Reader** on the lab resource group
6. Copy Terraform outputs into `.env` (never commit this file)
7. `python -m src.main --dry-run`

`--dry-run` authenticates and **reads** Graph only. It does not disable accounts or reset passwords.

## Detection rules

| Rule | What it looks for | ATT&CK |
|---|---|---|
| `brute_force_failed_signins` | Several failed sign-ins for one user in a short window | T1110 |
| `failed_then_success` | Failures, then a success, especially from a new IP | T1110, T1078 |
| `risky_user_threshold` | Entra risky user at medium or high | T1078 |

False-positive notes: [docs/false-positives.md](docs/false-positives.md)

## Least privilege

Details: [docs/permissions.md](docs/permissions.md)

Graph application permissions requested:

- `AuditLog.Read.All` — sign-in and directory audit logs
- `Directory.Read.All` — basic directory context
- `IdentityRiskyUser.Read.All` — optional at runtime if Identity Protection / P2 is missing

Azure RBAC:

- **Reader** on the lab resource group only

Not granted: Global Administrator, subscription Contributor, or write permissions on users/apps.

## Screenshots

These are from a live student-tenant run. GUIDs on the IAM page are redacted. Report data uses fixture users and TEST-NET IPs.

### Graph permissions after admin consent

![App registration API permissions with admin consent granted](docs/screenshots/01-api-permissions.png)

### Resource group IAM: automation identity is Reader only

![Resource group role assignments showing Reader on the lab service principal](docs/screenshots/02-rg-iam-reader.png)

### Dry-run triage report

![Terminal output of the Graph dry-run writing an incident summary](docs/screenshots/03-dry-run-report.png)

## Honest limitations

- Graph sign-in logs usually need Entra ID P1 or higher
- Full risky-user details need Entra ID Protection / P2
- If a Graph call returns 401/403, the CLI falls back to fixtures for that source and says so in the report
- This MVP is read-only: recommended next steps are written for a human, not auto-remediated
- Sentinel / KQL hunting is not part of this repo

## Repo layout

```text
src/                 CLI, Graph client, detection rules, triage
fixtures/            Offline Graph-shaped sample data
tests/               pytest for rules and reports
terraform/           App registration, resource group, Reader RBAC
docs/                Setup, permissions, architecture, screenshots
.github/workflows/   CI: pytest + terraform validate
```

## Resume bullets

- Provisioned an Entra automation identity with Terraform (app registration, least-privilege Graph permissions, Reader RBAC) for a cloud identity triage lab.
- Built a Python tool that queries Microsoft Graph identity signals, runs unit-tested detection rules, and writes analyst-ready incident summaries, with an offline fixture path for demos.
- Documented permission rationale, dry-run defaults, and detection false positives so the lab can be reviewed without live Azure access.
