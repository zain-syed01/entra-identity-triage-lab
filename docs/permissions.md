# Least-privilege permissions

This lab intentionally uses a narrow set of permissions for the automation app.

## Microsoft Graph application permissions

| Permission | Required? | Why |
|---|---|---|
| `AuditLog.Read.All` | Yes | Read sign-in and directory audit logs for triage |
| `Directory.Read.All` | Yes | Resolve basic directory context for users in logs |
| `IdentityRiskyUser.Read.All` | Optional | Read risky users when Entra ID Protection / P2 is available |

Admin consent is required for application permissions.

## Azure RBAC

| Role | Scope | Why |
|---|---|---|
| `Reader` | Lab resource group only | Read lab resource metadata without broad subscription rights |

## Deliberately not granted

- Global Administrator
- Privileged Role Administrator
- Subscription Owner / Contributor
- `Application.ReadWrite.All`
- `User.ReadWrite.All`

## Runtime behavior without premium licenses

- Sign-in logs via Graph often need Entra ID P1+.
- Full risky-user details need Entra ID Protection / P2.
- If Graph returns 401/403, the CLI warns and falls back to local fixtures for that data source so demos still work.
