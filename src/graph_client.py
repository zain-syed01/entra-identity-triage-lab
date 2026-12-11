from __future__ import annotations

from typing import Any

import requests

GRAPH_BASE = "https://graph.microsoft.com/v1.0"


class GraphClientError(RuntimeError):
    """Raised for unexpected Graph failures."""


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "ConsistencyLevel": "eventual"}


def _get_collection(
    token: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    timeout: int = 30,
) -> tuple[list[dict[str, Any]], str | None]:
    """
    GET a Graph collection.

    Returns (items, warning). warning is set on expected license/permission failures.
    """
    url = f"{GRAPH_BASE}{path}"
    response = requests.get(url, headers=_auth_headers(token), params=params or {}, timeout=timeout)

    if response.status_code in {401, 403}:
        detail = _safe_error(response)
        return [], (
            f"Graph {path} returned {response.status_code} (permission/license). "
            f"Falling back for this source. Detail: {detail}"
        )

    if response.status_code >= 400:
        raise GraphClientError(
            f"Graph {path} failed with {response.status_code}: {_safe_error(response)}"
        )

    payload = response.json()
    value = payload.get("value", [])
    if not isinstance(value, list):
        raise GraphClientError(f"Unexpected Graph payload for {path}")
    return value, None


def _safe_error(response: requests.Response) -> str:
    try:
        data = response.json()
        err = data.get("error") or {}
        message = err.get("message") or response.text
        return str(message)[:300]
    except Exception:
        return response.text[:300]


def get_signins(token: str, top: int = 50) -> tuple[list[dict[str, Any]], str | None]:
    """Recent sign-ins. Usually needs Entra ID P1+."""
    params = {
        "$top": str(top),
        "$orderby": "createdDateTime desc",
    }
    return _get_collection(token, "/auditLogs/signIns", params=params)


def get_audit_logs(token: str, top: int = 50) -> tuple[list[dict[str, Any]], str | None]:
    params = {
        "$top": str(top),
        "$orderby": "activityDateTime desc",
    }
    return _get_collection(token, "/auditLogs/directoryAudits", params=params)


def get_risky_users(token: str, top: int = 50) -> tuple[list[dict[str, Any]], str | None]:
    """Risky users. Needs Entra ID Protection / P2 for full data."""
    params = {"$top": str(top)}
    return _get_collection(token, "/identityProtection/riskyUsers", params=params)
