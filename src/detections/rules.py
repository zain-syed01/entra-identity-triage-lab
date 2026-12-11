from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from .models import Alert

BRUTE_FORCE_FAILURE_THRESHOLD = 5
BRUTE_FORCE_WINDOW_MINUTES = 30
FAILED_THEN_SUCCESS_WINDOW_MINUTES = 60
RISKY_USER_MIN_LEVELS = {"medium", "high"}


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _user_key(event: dict[str, Any]) -> str:
    return (
        event.get("userPrincipalName")
        or event.get("userDisplayName")
        or event.get("userId")
        or "unknown"
    )


def _ip(event: dict[str, Any]) -> str:
    return event.get("ipAddress") or event.get("ip") or "unknown"


def _is_failure(event: dict[str, Any]) -> bool:
    status = event.get("status") or {}
    if isinstance(status, dict):
        error_code = status.get("errorCode")
        if error_code not in (None, 0, "0"):
            return True
        if status.get("failureReason"):
            return True
    return str(event.get("result") or "").lower() in {"failure", "failed"}


def _is_success(event: dict[str, Any]) -> bool:
    status = event.get("status") or {}
    if isinstance(status, dict):
        error_code = status.get("errorCode")
        if error_code in (0, "0", None) and not status.get("failureReason"):
            # Prefer explicit success markers when present.
            if event.get("result"):
                return str(event.get("result")).lower() == "success"
            return not _is_failure(event)
    return str(event.get("result") or "").lower() == "success"


def detect_brute_force(
    signins: list[dict[str, Any]],
    *,
    threshold: int = BRUTE_FORCE_FAILURE_THRESHOLD,
    window_minutes: int = BRUTE_FORCE_WINDOW_MINUTES,
) -> list[Alert]:
    """Flag repeated failed sign-ins for one user in a short window."""
    failures_by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in signins:
        if _is_failure(event):
            failures_by_user[_user_key(event)].append(event)

    alerts: list[Alert] = []
    window = timedelta(minutes=window_minutes)

    for user, events in failures_by_user.items():
        timed = [(event, _parse_time(event.get("createdDateTime"))) for event in events]
        timed = [(event, ts) for event, ts in timed if ts is not None]
        timed.sort(key=lambda item: item[1])

        if not timed:
            if len(events) >= threshold:
                ips = sorted({_ip(event) for event in events})
                alerts.append(
                    Alert(
                        rule_name="brute_force_failed_signins",
                        mitre_id="T1110",
                        severity="high",
                        user=user,
                        summary=(
                            f"{len(events)} failed sign-ins observed for {user} "
                            f"(timestamps unavailable; threshold={threshold})."
                        ),
                        evidence=events[:20],
                        recommended_actions=[
                            "Confirm whether the failures are a password spray or user typo pattern.",
                            "Force password reset and require MFA if compromise is suspected.",
                            "Block or investigate source IPs if concentrated.",
                        ],
                        timestamp=events[0].get("createdDateTime", ""),
                    )
                )
            continue

        left = 0
        for right in range(len(timed)):
            while timed[right][1] - timed[left][1] > window:
                left += 1
            count = right - left + 1
            if count >= threshold:
                window_events = [item[0] for item in timed[left : right + 1]]
                ips = sorted({_ip(event) for event in window_events})
                alerts.append(
                    Alert(
                        rule_name="brute_force_failed_signins",
                        mitre_id="T1110",
                        severity="high",
                        user=user,
                        summary=(
                            f"{count} failed sign-ins for {user} within {window_minutes} minutes "
                            f"from IP(s): {', '.join(ips)}."
                        ),
                        evidence=window_events,
                        recommended_actions=[
                            "Review source IPs and geo for password spray patterns.",
                            "Lock or reset the account if activity is unexpected.",
                            "Ensure MFA is registered and Conditional Access covers this user.",
                        ],
                        timestamp=window_events[-1].get("createdDateTime", ""),
                    )
                )
                break

    return alerts


def detect_failed_then_success(
    signins: list[dict[str, Any]],
    *,
    window_minutes: int = FAILED_THEN_SUCCESS_WINDOW_MINUTES,
) -> list[Alert]:
    """Flag a success after recent failures, especially from a new IP."""
    by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in signins:
        by_user[_user_key(event)].append(event)

    alerts: list[Alert] = []
    window = timedelta(minutes=window_minutes)

    for user, events in by_user.items():
        timed = []
        for event in events:
            ts = _parse_time(event.get("createdDateTime"))
            if ts is not None:
                timed.append((event, ts))
        timed.sort(key=lambda item: item[1])

        for idx, (event, ts) in enumerate(timed):
            if not _is_success(event):
                continue
            success_ip = _ip(event)
            prior_failures = []
            for prev_event, prev_ts in timed[:idx]:
                if ts - prev_ts > window:
                    continue
                if _is_failure(prev_event):
                    prior_failures.append(prev_event)

            if not prior_failures:
                continue

            failure_ips = {_ip(item) for item in prior_failures}
            new_ip = success_ip not in failure_ips
            severity = "high" if new_ip else "medium"
            ip_note = (
                f"Success IP {success_ip} was not seen in the prior failures."
                if new_ip
                else f"Success IP {success_ip} also appeared in prior failures."
            )
            alerts.append(
                Alert(
                    rule_name="failed_then_success",
                    mitre_id="T1110,T1078",
                    severity=severity,
                    user=user,
                    summary=(
                        f"{user} had {len(prior_failures)} failed sign-in(s) then a success "
                        f"within {window_minutes} minutes. {ip_note}"
                    ),
                    evidence=prior_failures + [event],
                    recommended_actions=[
                        "Validate the successful sign-in with the user (device, location, MFA).",
                        "If unexpected, revoke sessions and reset credentials.",
                        "Check for mailbox rules or app consent changes after the success.",
                    ],
                    timestamp=event.get("createdDateTime", ""),
                )
            )

    return alerts


def detect_risky_users(
    risky_users: list[dict[str, Any]],
    *,
    min_levels: set[str] | None = None,
) -> list[Alert]:
    """Flag Entra risky users at or above a severity threshold."""
    levels = min_levels or RISKY_USER_MIN_LEVELS
    alerts: list[Alert] = []

    for user in risky_users:
        level = str(user.get("riskLevel") or "none").lower()
        if level not in levels:
            continue
        upn = (
            user.get("userPrincipalName")
            or user.get("userDisplayName")
            or user.get("id")
            or "unknown"
        )
        alerts.append(
            Alert(
                rule_name="risky_user_threshold",
                mitre_id="T1078",
                severity="high" if level == "high" else "medium",
                user=upn,
                summary=(
                    f"Entra identity risk for {upn}: level={level}, "
                    f"state={user.get('riskState', 'unknown')}, "
                    f"detail={user.get('riskDetail', 'none')}."
                ),
                evidence=[user],
                recommended_actions=[
                    "Investigate the risk detections tied to this user in Entra ID Protection.",
                    "Confirm recent sign-ins and require password reset / MFA re-registration if needed.",
                    "Dismiss or confirm compromise only after investigation.",
                ],
                timestamp=user.get("riskLastUpdatedDateTime") or user.get("createdDateTime", ""),
            )
        )

    return alerts


def run_all_rules(
    signins: list[dict[str, Any]],
    risky_users: list[dict[str, Any]] | None = None,
) -> list[Alert]:
    alerts: list[Alert] = []
    alerts.extend(detect_brute_force(signins))
    alerts.extend(detect_failed_then_success(signins))
    alerts.extend(detect_risky_users(risky_users or []))

    # Stable ordering for reports/tests.
    severity_rank = {"high": 0, "medium": 1, "low": 2}
    alerts.sort(key=lambda alert: (severity_rank.get(alert.severity, 9), alert.rule_name, alert.user))
    return alerts


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
