from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dotenv import load_dotenv

from .auth import AuthError, get_graph_token
from .graph_client import GraphClientError, get_audit_logs, get_risky_users, get_signins
from .triage import build_incident_summary, write_reports

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
DEFAULT_OUTPUT = ROOT / "output"


def load_json(path: Path) -> list | dict:
    return json.loads(path.read_text(encoding="utf-8"))


def run_fixtures(output_dir: Path) -> int:
    signins = load_json(FIXTURES / "signins.json")
    risky_users = load_json(FIXTURES / "risky_users.json")
    summary = build_incident_summary(
        signins,
        risky_users,
        mode="fixtures",
        notes=[
            "Ran against local fixtures only (no live Azure calls).",
            "Use --dry-run after configuring .env to query Microsoft Graph.",
        ],
    )
    json_path, md_path = write_reports(summary, output_dir)
    print(f"Wrote {json_path}")
    print(f"Wrote {md_path}")
    print(f"Alerts: {summary.alert_count}")
    return 0


def run_live(output_dir: Path, *, dry_run: bool) -> int:
    notes: list[str] = []
    iam_notes: list[str] = []

    try:
        token = get_graph_token()
        notes.append("Authenticated to Microsoft Graph with client credentials.")
    except AuthError as exc:
        print(f"Auth error: {exc}", file=sys.stderr)
        return 1

    try:
        signins, signin_warning = get_signins(token)
        risky_users, risky_warning = get_risky_users(token)
        audit_logs, audit_warning = get_audit_logs(token)
    except GraphClientError as exc:
        print(f"Graph error: {exc}", file=sys.stderr)
        return 1

    # Graceful fallbacks keep the demo usable on free / limited tenants.
    if signin_warning:
        notes.append(signin_warning)
        signins = load_json(FIXTURES / "signins.json")
        notes.append("Using fixture sign-ins because live sign-in logs were unavailable.")
    else:
        notes.append(f"Fetched {len(signins)} live sign-in events.")

    if risky_warning:
        notes.append(risky_warning)
        risky_users = load_json(FIXTURES / "risky_users.json")
        notes.append("Using fixture risky users because live Identity Protection data was unavailable.")
    else:
        notes.append(f"Fetched {len(risky_users)} live risky users.")

    if audit_warning:
        notes.append(audit_warning)
    else:
        notes.append(f"Fetched {len(audit_logs)} directory audit events (informational).")

    if dry_run:
        notes.append("Dry-run mode: read-only Graph queries; no write actions attempted.")
        iam_notes.append("Dry-run confirmed least-privilege read path only.")
    else:
        notes.append("Live mode: still read-only in this MVP (no destructive Graph writes).")
        iam_notes.append("Live mode remains non-destructive in this lab version.")

    summary = build_incident_summary(
        signins,
        risky_users,
        mode="dry-run" if dry_run else "live",
        notes=notes,
        iam_live_notes=iam_notes,
    )
    json_path, md_path = write_reports(summary, output_dir)
    print(f"Wrote {json_path}")
    print(f"Wrote {md_path}")
    print(f"Alerts: {summary.alert_count}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Entra identity triage lab (fixtures by default; Graph dry-run/live optional)."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--fixtures",
        action="store_true",
        help="Run detections against local fixtures (default).",
    )
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Authenticate to Graph and read signals; no write actions.",
    )
    mode.add_argument(
        "--live",
        action="store_true",
        help="Live Graph reads (still non-destructive in this MVP).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Directory for JSON/Markdown reports (default: ./output).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    load_dotenv(ROOT / ".env")
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.dry_run:
        return run_live(args.output_dir, dry_run=True)
    if args.live:
        return run_live(args.output_dir, dry_run=False)
    return run_fixtures(args.output_dir)


if __name__ == "__main__":
    raise SystemExit(main())
