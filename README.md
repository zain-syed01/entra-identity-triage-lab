# Entra Identity Triage Lab

Cloud identity lab for Microsoft Entra ID. Terraform creates a least-privilege app registration. Python authenticates to Microsoft Graph, runs detection rules, and writes an analyst-style triage report.

## What this lab does

- Creates an Entra app + service principal with Terraform
- Grants only read permissions needed for identity triage
- Queries Graph for sign-in, audit, and risky-user signals
- Falls back to local fixtures when a license blocks an API
- Writes `output/incident_summary.md` and `.json` with evidence and next steps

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

## Run offline (no Azure)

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

Reports land in `output/`. Fixture users look like `jordan.lee@contoso.lab` and use documentation IP ranges.

## Live Azure path

Full steps: [docs/azure-setup.md](docs/azure-setup.md)

1. `az login`
2. Put your **subscription ID** in `terraform/terraform.tfvars`
3. In `terraform/`: `terraform init`, `terraform plan`, `terraform apply`
4. Grant admin consent on the app’s Graph permissions
5. Confirm the app has **Reader** on the lab resource group
6. Copy Terraform outputs into `.env` (never commit this file)
7. `python -m src.main --dry-run`

`--dry-run` logs in and **reads** Graph. It does not change accounts.

If Graph cannot return live sign-in or risky-user data, the report still generates, and the notes at the bottom say that fixture data was used for that source.

## Detection rules

| Rule | What it looks for | ATT&CK |
|---|---|---|
| `brute_force_failed_signins` | Several failed sign-ins for one user in a short window | T1110 |
| `failed_then_success` | Failures, then a success, especially from a new IP | T1110, T1078 |
| `risky_user_threshold` | Entra risky user at medium or high | T1078 |

False-positive notes: [docs/false-positives.md](docs/false-positives.md)

## Least privilege

Details: [docs/permissions.md](docs/permissions.md)

Graph application permissions:

- `AuditLog.Read.All` — sign-in and directory audit logs
- `Directory.Read.All` — basic directory context
- `IdentityRiskyUser.Read.All` — used when Identity Protection data is available

Azure RBAC:

- **Reader** on the lab resource group only

## Screenshots

From a live student-tenant run. GUIDs on the IAM page are redacted.

### Graph permissions after admin consent

![App registration API permissions with admin consent granted](docs/screenshots/01-api-permissions.png)

### Resource group IAM: automation identity is Reader only

![Resource group role assignments showing Reader on the lab service principal](docs/screenshots/02-rg-iam-reader.png)

### Dry-run triage report

![Terminal output of the Graph dry-run writing an incident summary](docs/screenshots/03-dry-run-report.png)

The sample users and IPs in the report screenshot come from fixtures. That happens when the tenant cannot return live Graph sign-in or risk data. The notes at the bottom of `output/incident_summary.md` record which sources were live vs fixture.

## Limitations

- Graph sign-in logs usually need Entra ID P1 or higher
- Full risky-user details need Entra ID Protection / P2
- If a Graph call returns 401/403, the CLI falls back to fixtures for that source and says so in the report
- This lab is read-only: next steps are written for a human analyst
- Sentinel / KQL hunting is not included

## Repo layout

```text
src/                 CLI, Graph client, detection rules, triage
fixtures/            Offline Graph-shaped sample data
tests/               pytest for rules and reports
terraform/           App registration, resource group, Reader RBAC
docs/                Setup, permissions, architecture, screenshots
.github/workflows/   CI: pytest + terraform validate
```
