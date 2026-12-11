from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .detections.models import Alert, IncidentSummary
from .detections.rules import run_all_rules, utc_now_iso
from .iam_summary import build_iam_summary


def build_incident_summary(
    signins: list[dict[str, Any]],
    risky_users: list[dict[str, Any]] | None = None,
    *,
    mode: str = "fixtures",
    notes: list[str] | None = None,
    iam_live_notes: list[str] | None = None,
) -> IncidentSummary:
    alerts = run_all_rules(signins, risky_users or [])
    return IncidentSummary(
        title="Entra identity triage summary",
        generated_at=utc_now_iso(),
        alert_count=len(alerts),
        alerts=alerts,
        iam_summary=build_iam_summary(mode=mode, live_notes=iam_live_notes),
        notes=notes or [],
    )


def render_markdown(summary: IncidentSummary) -> str:
    lines = [
        f"# {summary.title}",
        "",
        f"- Generated at: `{summary.generated_at}`",
        f"- Alert count: **{summary.alert_count}**",
        "",
        "## Alerts",
        "",
    ]

    if not summary.alerts:
        lines.append("No alerts fired for the provided dataset.")
        lines.append("")
    else:
        for idx, alert in enumerate(summary.alerts, start=1):
            lines.extend(_render_alert(idx, alert))

    lines.extend(
        [
            "## IAM posture (automation identity)",
            "",
            f"- Mode: `{summary.iam_summary.get('mode', 'unknown')}`",
            "",
            "### Expected Graph application permissions",
            "",
        ]
    )
    for item in summary.iam_summary.get("expected_graph_application_permissions", []):
        optional = " (optional)" if item.get("optional") else ""
        lines.append(f"- `{item['permission']}`{optional}: {item['why']}")

    lines.extend(["", "### Expected Azure RBAC", ""])
    for item in summary.iam_summary.get("expected_azure_rbac", []):
        lines.append(f"- `{item['role']}` on {item['scope']}: {item['why']}")

    lines.extend(["", "### Deliberately not granted", ""])
    for item in summary.iam_summary.get("deliberately_not_granted", []):
        lines.append(f"- {item}")

    live_notes = summary.iam_summary.get("live_notes") or []
    if live_notes:
        lines.extend(["", "### IAM notes", ""])
        for note in live_notes:
            lines.append(f"- {note}")

    if summary.notes:
        lines.extend(["", "## Run notes", ""])
        for note in summary.notes:
            lines.append(f"- {note}")

    lines.append("")
    return "\n".join(lines)


def _render_alert(idx: int, alert: Alert) -> list[str]:
    lines = [
        f"### {idx}. {alert.rule_name} ({alert.severity})",
        "",
        f"- User: `{alert.user}`",
        f"- MITRE: `{alert.mitre_id}`",
        f"- When: `{alert.timestamp or 'n/a'}`",
        f"- Summary: {alert.summary}",
        f"- Evidence events: {len(alert.evidence)}",
        "",
        "Recommended next steps:",
        "",
    ]
    for action in alert.recommended_actions:
        lines.append(f"- {action}")
    lines.append("")
    return lines


def write_reports(summary: IncidentSummary, output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "incident_summary.json"
    md_path = output_dir / "incident_summary.md"

    json_path.write_text(json.dumps(summary.to_dict(), indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(summary), encoding="utf-8")
    return json_path, md_path
