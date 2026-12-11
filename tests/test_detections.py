from src.detections.rules import (
    detect_brute_force,
    detect_failed_then_success,
    detect_risky_users,
    run_all_rules,
)


def test_brute_force_detects_jordan(signins):
    alerts = detect_brute_force(signins)
    users = {alert.user for alert in alerts}
    assert "jordan.lee@contoso.lab" in users
    assert "samir.patel@contoso.lab" in users
    assert all(alert.mitre_id.startswith("T1110") for alert in alerts)


def test_brute_force_clean_data(clean_signins):
    assert detect_brute_force(clean_signins) == []


def test_failed_then_success_new_ip(signins):
    alerts = detect_failed_then_success(signins)
    assert len(alerts) >= 1
    jordan = [alert for alert in alerts if alert.user == "jordan.lee@contoso.lab"]
    assert jordan
    assert jordan[0].severity == "high"
    assert "203.0.113.90" in jordan[0].summary


def test_risky_user_threshold(risky_users):
    alerts = detect_risky_users(risky_users)
    users = {alert.user for alert in alerts}
    assert "jordan.lee@contoso.lab" in users
    assert "samir.patel@contoso.lab" in users
    assert "casey.brooks@contoso.lab" in users
    assert "alex.nguyen@contoso.lab" not in users
    assert "riley.chen@contoso.lab" not in users


def test_run_all_rules_combined(signins, risky_users):
    alerts = run_all_rules(signins, risky_users)
    rule_names = {alert.rule_name for alert in alerts}
    assert "brute_force_failed_signins" in rule_names
    assert "failed_then_success" in rule_names
    assert "risky_user_threshold" in rule_names
