from src.triage import build_incident_summary, render_markdown, write_reports


def test_build_incident_summary(signins, risky_users):
    summary = build_incident_summary(signins, risky_users, mode="fixtures")
    assert summary.alert_count > 0
    assert summary.iam_summary["mode"] == "fixtures"
    assert "AuditLog.Read.All" in [
        item["permission"]
        for item in summary.iam_summary["expected_graph_application_permissions"]
    ]


def test_render_and_write_reports(signins, risky_users, tmp_path):
    summary = build_incident_summary(signins, risky_users, mode="fixtures")
    markdown = render_markdown(summary)
    assert "# Entra identity triage summary" in markdown
    assert "IAM posture" in markdown

    json_path, md_path = write_reports(summary, tmp_path)
    assert json_path.exists()
    assert md_path.exists()
    assert "brute_force_failed_signins" in md_path.read_text(encoding="utf-8")
