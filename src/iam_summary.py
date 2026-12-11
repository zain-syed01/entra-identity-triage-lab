from __future__ import annotations

from typing import Any

# Least-privilege permissions this lab is designed to use.
EXPECTED_GRAPH_APPLICATION_PERMISSIONS = [
    {
        "permission": "AuditLog.Read.All",
        "why": "Read Entra sign-in and directory audit logs for triage.",
    },
    {
        "permission": "Directory.Read.All",
        "why": "Resolve basic directory context for users referenced in logs.",
    },
    {
        "permission": "IdentityRiskyUser.Read.All",
        "why": "Optional. Read risky users when Entra ID Protection / P2 is available.",
        "optional": True,
    },
]

EXPECTED_AZURE_RBAC = [
    {
        "role": "Reader",
        "scope": "lab resource group",
        "why": "Read lab resource metadata without subscription-wide Contributor.",
    }
]

DELIBERATELY_NOT_GRANTED = [
    "Global Administrator",
    "Privileged Role Administrator",
    "Subscription Owner / Contributor on the whole subscription",
    "Application.ReadWrite.All",
    "User.ReadWrite.All",
]


def build_iam_summary(*, mode: str, live_notes: list[str] | None = None) -> dict[str, Any]:
    """Return a short IAM posture section for incident reports."""
    return {
        "mode": mode,
        "expected_graph_application_permissions": EXPECTED_GRAPH_APPLICATION_PERMISSIONS,
        "expected_azure_rbac": EXPECTED_AZURE_RBAC,
        "deliberately_not_granted": DELIBERATELY_NOT_GRANTED,
        "live_notes": live_notes or [
            "Confirm admin consent was granted only for the permissions listed above.",
            "Rotate the app client secret after demos; do not commit secrets.",
        ],
    }
