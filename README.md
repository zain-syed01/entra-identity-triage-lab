# Entra Identity Triage Lab

Python + Terraform portfolio lab for **Microsoft Entra ID** identity triage and light IAM.

It authenticates as a least-privilege app registration, pulls identity signals from Microsoft Graph (or local fixtures), runs detection-as-code rules, and writes an analyst-style incident summary.

This is intentionally **not** a second SIEM homelab. There is no Microsoft Sentinel dependency in the MVP.

## What it does

- Provisions an Entra app registration / service principal with Terraform and Reader RBAC on a lab resource group
- Queries Graph for sign-ins, directory audits, and risky users (with graceful fallback when licenses block an API)
- Runs three unit-tested detection rules and writes JSON + Markdown triage reports
- Documents least-privilege permissions and false-positive tuning notes

## Architecture

```text
Terraform
  └─ Entra app + SP + Graph perms + RG Reader
           |
           v
Python CLI (--fixtures | --dry-run | --live)
  └─ Graph client (or fixtures/)
           |
           v
Detection rules --> triage report (output/)
                 └─ IAM posture section
```

More detail: [docs/architecture.md](docs/architecture.md)

## Quick start (offline)

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
pytest
python -m src.main --fixtures
```

Reports are written to `output/incident_summary.md` and `output/incident_summary.json`.

## Live Azure setup

Follow the step-by-step runbook: [docs/azure-setup.md](docs/azure-setup.md)

High level:

1. `az login`
2. `cd terraform && terraform init && terraform apply`
3. Grant admin consent on the app’s Graph permissions
4. Copy outputs into `.env`
5. `python -m src.main --dry-run`

## Detection rules

| Rule | Idea | MITRE |
|---|---|---|
| `brute_force_failed_signins` | Many failed sign-ins for one user in a short window | T1110 |
| `failed_then_success` | Failures followed by a success, especially from a new IP | T1110, T1078 |
| `risky_user_threshold` | Risky user at medium/high severity | T1078 |

Tuning notes: [docs/false-positives.md](docs/false-positives.md)

## Permissions (least privilege)

See [docs/permissions.md](docs/permissions.md).

Required Graph application permissions:

- `AuditLog.Read.All`
- `Directory.Read.All`
- `IdentityRiskyUser.Read.All` (optional at runtime if P2 unavailable)

Azure RBAC:

- `Reader` on the lab resource group only

## Limitations (honest)

- Sign-in logs via Graph usually need Entra ID P1+
- Full risky-user details need Entra ID Protection / P2
- On free/student tenants, some Graph calls may return 403; the CLI falls back to fixtures for that source and records why
- This MVP is read-only (no account disable / password reset automation)
- Microsoft Sentinel is out of scope here on purpose (avoid overlapping an on-prem SIEM lab)

## Project layout

```text
src/                Python CLI, Graph client, detections, triage
fixtures/           Offline Graph-shaped sample data
tests/              pytest coverage for rules + triage
terraform/          App registration + RG + Reader RBAC
docs/               Setup runbook, permissions, architecture
.github/workflows/  CI for pytest + terraform validate
```

## Resume bullets (after you run the live path)

- Provisioned an Entra automation identity with Terraform (app registration + least-privilege Graph/Azure RBAC) for a cloud identity triage lab.
- Built a Python tool that queries Microsoft Graph sign-in/identity signals, runs unit-tested detection rules, and writes analyst-ready incident summaries (works offline via fixtures).
- Documented IAM permission rationale and dry-run-safe defaults for a security-engineering portfolio demo.

## Screenshots

Add portal / CLI screenshots under [docs/screenshots/](docs/screenshots/) as you complete the Azure runbook.
