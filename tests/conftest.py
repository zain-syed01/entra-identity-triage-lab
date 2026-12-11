from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"


@pytest.fixture
def signins() -> list[dict]:
    return json.loads((FIXTURES / "signins.json").read_text(encoding="utf-8"))


@pytest.fixture
def risky_users() -> list[dict]:
    return json.loads((FIXTURES / "risky_users.json").read_text(encoding="utf-8"))


@pytest.fixture
def clean_signins() -> list[dict]:
    return [
        {
            "id": "clean-1",
            "createdDateTime": "2026-03-10T12:00:00Z",
            "userPrincipalName": "clean.user@contoso.lab",
            "ipAddress": "203.0.113.8",
            "status": {"errorCode": 0, "failureReason": None},
            "result": "success",
        }
    ]
