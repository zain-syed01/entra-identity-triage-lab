from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Alert:
    rule_name: str
    mitre_id: str
    severity: str
    user: str
    summary: str
    evidence: list[dict[str, Any]] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)
    timestamp: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IncidentSummary:
    title: str
    generated_at: str
    alert_count: int
    alerts: list[Alert]
    iam_summary: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "generated_at": self.generated_at,
            "alert_count": self.alert_count,
            "alerts": [alert.to_dict() for alert in self.alerts],
            "iam_summary": self.iam_summary,
            "notes": self.notes,
        }
