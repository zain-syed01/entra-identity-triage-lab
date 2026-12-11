from __future__ import annotations

import os

from azure.identity import ClientSecretCredential


class AuthError(RuntimeError):
    """Raised when Azure / Entra credentials are missing or invalid."""


def get_credential() -> ClientSecretCredential:
    tenant_id = os.getenv("AZURE_TENANT_ID")
    client_id = os.getenv("AZURE_CLIENT_ID")
    client_secret = os.getenv("AZURE_CLIENT_SECRET")

    missing = [
        name
        for name, value in (
            ("AZURE_TENANT_ID", tenant_id),
            ("AZURE_CLIENT_ID", client_id),
            ("AZURE_CLIENT_SECRET", client_secret),
        )
        if not value or value.startswith("00000000") or value.startswith("replace-")
    ]
    if missing:
        raise AuthError(
            "Missing or placeholder credentials: "
            + ", ".join(missing)
            + ". Copy .env.example to .env after Terraform apply."
        )

    return ClientSecretCredential(
        tenant_id=tenant_id,
        client_id=client_id,
        client_secret=client_secret,
    )


def get_graph_token() -> str:
    credential = get_credential()
    token = credential.get_token("https://graph.microsoft.com/.default")
    return token.token
