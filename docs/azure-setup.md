# Azure / Entra setup runbook

Follow these steps in order. Screenshot checkpoints are marked **(SCREENSHOT)**. For a public README, skip subscription and `az account show` screenshots. Redact GUIDs, emails, and secrets. Never screenshot `.env` or the client secret.

## 0. Prerequisites on your machine

- Azure for Students subscription active
- [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) installed
- [Terraform](https://developer.hashicorp.com/terraform/install) >= 1.5 installed
- Python 3.11+ installed

## 1. Confirm subscription

1. Open [Azure Portal](https://portal.azure.com)
2. Search for **Subscriptions**
3. Confirm your Azure for Students subscription is active

Subscription screenshots are optional and should stay off a public README.

## 2. Sign in with Azure CLI

```bash
az login
az account show
```

Do not publish an `az account show` screenshot; it includes subscription and tenant IDs.

If you have multiple subscriptions:

```bash
az account list -o table
az account set --subscription "<your-student-subscription-name-or-id>"
```

## 3. Create a Python venv and install deps (can do anytime)

```bash
cd entra-identity-triage-lab
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate
pip install -r requirements.txt
pytest
python -m src.main --fixtures
```

## 4. Terraform apply (creates RG + app registration + RBAC)

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars` and set `subscription_id` to the value from:

```bash
az account show --query id -o tsv
```

Then:

```bash
terraform init
terraform plan -out=tfplan
```

**(SCREENSHOT: terraform plan summary)**

```bash
terraform apply tfplan
```

**(SCREENSHOT: apply complete)**

Save outputs locally (do not commit secrets):

```bash
terraform output
terraform output -raw client_secret
```

## 5. Admin-consent Graph permissions

1. Azure Portal → **Microsoft Entra ID** → **App registrations**
2. Open `entra-identity-triage-lab` (or the name in your tfvars)
3. **API permissions**
4. Click **Grant admin consent for your tenant**
5. Confirm `AuditLog.Read.All`, `Directory.Read.All`, and `IdentityRiskyUser.Read.All` show granted

If consent fails with `Claim is invalid` and a permission GUID, remove that permission in the portal, re-add `IdentityRiskyUser.Read.All` from Microsoft Graph application permissions, then grant consent again. A future Terraform apply after the ID fix should not recreate the bad permission.

**(SCREENSHOT: API permissions page with green granted checkmarks)**

## 6. Confirm resource group IAM

1. Portal → Resource groups → `rg-entra-identity-triage`
2. **Access control (IAM)** → **Role assignments**
3. Confirm the lab service principal has **Reader**

**(SCREENSHOT: IAM blade showing Reader on the app/SP)**

## 7. Create `.env`

From repo root:

```bash
cp .env.example .env
```

Fill in:

- `AZURE_TENANT_ID` ← `terraform output -raw tenant_id`
- `AZURE_CLIENT_ID` ← `terraform output -raw client_id`
- `AZURE_CLIENT_SECRET` ← `terraform output -raw client_secret`
- `AZURE_SUBSCRIPTION_ID` ← from `az account show`
- `AZURE_RESOURCE_GROUP` ← `rg-entra-identity-triage`

## 8. Dry-run against Graph

```bash
python -m src.main --dry-run
```

**(SCREENSHOT: terminal output + generated `output/incident_summary.md`)**

Notes:

- If sign-in or risky-user APIs return 403 (license/permission), the tool falls back to fixtures for that source and explains why in the report.
- This MVP is read-only even in `--live` mode.

## 9. Teardown when finished with live demos

```bash
cd terraform
terraform destroy
```

This removes the resource group role assignment, app secret, app registration, and resource group created by this lab.
