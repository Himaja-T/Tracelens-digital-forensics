"""
TraceLens - Module 4: Suspicious Activity Detector
Evaluates parsed auth.log events and emits prioritized triage findings.
"""

from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
import re
from typing import Optional

# Lower number = higher investigation priority.
SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

# Curated patterns for risky sudo commands (pre-compiled once at import time).
SUSPICIOUS_SUDO_PATTERNS: list[tuple[str, re.Pattern]] = [
    (
        "sensitive_credential_file",
        re.compile(
            r"(/etc/shadow|/etc/gshadow|/etc/sudoers\b|\bvisudo\b|"
            r"\.ssh/authorized_keys|/id_rsa\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "log_tampering",
        re.compile(
            r"(\bhistory\s+-c\b|\bunset\s+HISTFILE\b|"
            r"\b(?:rm|mv|truncate|shred)\b[^;\n]*/var/log/|>\s*/var/log/)",
            re.IGNORECASE,
        ),
    ),
    (
        "download_or_network_tool",
        re.compile(r"\b(?:curl|wget|nc|ncat|netcat|socat)\b", re.IGNORECASE),
    ),
    (
        "script_or_encoded_exec",
        re.compile(
            r"(\bpython3?\s+-c\b|\bperl\s+-e\b|"
            r"\bbase64\s+(?:-d|--decode)\b|\|\s*(?:sh|bash)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "privilege_or_permission_change",
        re.compile(
            r"(\busermod\b[^;\n]*\b(?:sudo|wheel|root)\b|"
            r"\bpasswd\s+root\b|"
            r"\bchmod\s+(?:-R\s+)?(?:[ugoa]*\+s|[2467][0-7]{3}\b|[0-7]{2,3}[2367]\b))",
            re.IGNORECASE,
        ),
    ),
    (
        "security_service_change",
        re.compile(
            r"\bsystemctl\s+(?:stop|disable|mask)\s+"
            r"(?:ssh|sshd|ufw|firewalld|auditd|rsyslog)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "persistence_cron",
        re.compile(r"(\bcrontab\b|/etc/cron)", re.IGNORECASE),
    ),
    (
        "interactive_root_shell",
        re.compile(
            r"(?:^|\s)(?:/(?:usr/)?bin/)?(?:sh|bash|zsh|dash|su(?:\s+-)?(?:\s+root)?)\s*$",
            re.IGNORECASE,
        ),
    ),
]


def _parse_utc(timestamp_utc: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 UTC timestamp string into a timezone-aware datetime."""
    if not timestamp_utc:
        return None
    raw = (
        timestamp_utc[:-1] + "+00:00"
        if timestamp_utc.endswith("Z")
        else timestamp_utc
    )
    try:
        return datetime.fromisoformat(raw).astimezone(timezone.utc)
    except ValueError:
        return None


def _event_key(event: dict) -> tuple:
    """Build a unique key for deduplicating events across overlapping bursts."""
    return (
        event.get("source_file"),
        event.get("line_number"),
        event.get("timestamp_utc"),
    )


def _find_sliding_bursts(
    timed_events: list[tuple[datetime, dict]],
    window: timedelta,
    min_count: int,
    distinct_key: Optional[str] = None,
) -> list[list[dict]]:
    """
    Find time-window bursts and merge overlapping windows into single alerts.
    Expects timed_events to already be sorted ascending by datetime.
    """
    active_window: deque[tuple[datetime, dict]] = deque()
    bursts: list[dict] = []

    for ts, event in timed_events:
        active_window.append((ts, event))

        # Drop events that have fallen outside the sliding window.
        while active_window and (ts - active_window[0][0]) > window:
            active_window.popleft()

        if distinct_key is None:
            qualifies = len(active_window) >= min_count
        else:
            distinct_values = {
                ev.get(distinct_key)
                for _, ev in active_window
                if ev.get(distinct_key) is not None
            }
            qualifies = len(distinct_values) >= min_count

        if qualifies:
            # Merge into the previous burst if windows overlap to avoid alert spam.
            if bursts and active_window[0][0] <= bursts[-1]["end_dt"]:
                bursts[-1]["end_dt"] = max(bursts[-1]["end_dt"], ts)
            else:
                bursts.append({"end_dt": ts, "events_by_key": {}})

            for _, ev in active_window:
                bursts[-1]["events_by_key"][_event_key(ev)] = ev

    return [list(burst["events_by_key"].values()) for burst in bursts]


def _match_sudo_categories(command: Optional[str]) -> list[str]:
    """Return every suspicious pattern label matched by a sudo command."""
    if not command:
        return []
    return [
        label
        for label, pattern in SUSPICIOUS_SUDO_PATTERNS
        if pattern.search(command)
    ]


def _build_finding(
    rule_id: str,
    severity: str,
    title: str,
    summary: str,
    supporting_events: list[dict],
    source_ip: Optional[str] = None,
) -> dict:
    """Create a standardized triage finding dictionary from supporting events."""
    parsed_times: list[tuple[datetime, str]] = []
    for ev in supporting_events:
        raw_ts = ev.get("timestamp_utc")
        dt = _parse_utc(raw_ts)
        if dt is not None and raw_ts is not None:
            parsed_times.append((dt, raw_ts))
    parsed_times.sort(key=lambda item: item[0])

    users = sorted({ev["user"] for ev in supporting_events if ev.get("user")})
    source_files = sorted(
        {ev["source_file"] for ev in supporting_events if ev.get("source_file")}
    )
    line_numbers = sorted(
        {
            ev["line_number"]
            for ev in supporting_events
            if ev.get("line_number") is not None
        }
    )
    timestamp_assumed = any(
        ev.get("timestamp_assumed", False) for ev in supporting_events
    )

    return {
        "finding_id": "",  # Assigned after final severity/time sort.
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "summary": summary,
        "first_seen_utc": parsed_times[0][1] if parsed_times else None,
        "last_seen_utc": parsed_times[-1][1] if parsed_times else None,
        "count": len(supporting_events),
        "source_ip": source_ip,
        "users": users,
        "source_files": source_files,
        "line_numbers": line_numbers,
        "timestamp_assumed": timestamp_assumed,
    }


def _finding_sort_key(finding: dict) -> tuple[int, datetime, str]:
    """Sort findings by severity first, then chronologically, then by rule ID."""
    severity_rank = SEVERITY_ORDER.get(finding["severity"], 99)
    first_dt = _parse_utc(finding["first_seen_utc"]) or datetime.max.replace(
        tzinfo=timezone.utc
    )
    return (severity_rank, first_dt, finding["rule_id"])


def detect_suspicious_activity(
    events: list[dict],
    failed_threshold: int = 5,
    spray_user_threshold: int = 3,
    sudo_fail_threshold: int = 3,
    window_minutes: int = 10,
    business_start_hour: int = 8,
    business_end_hour: int = 18,
) -> list[dict]:
    """Analyze normalized auth.log events and return prioritized triage findings."""
    if failed_threshold < 1 or spray_user_threshold < 1 or sudo_fail_threshold < 1:
        raise ValueError("All detection thresholds must be at least 1.")
    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1.")
    if not (0 <= business_start_hour < business_end_hour <= 24):
        raise ValueError("Business hours must satisfy 0 <= start < end <= 24.")

    window = timedelta(minutes=window_minutes)
    findings: list[dict] = []

    ssh_failed_by_ip: dict[str, list[tuple[datetime, dict]]] = defaultdict(list)
    sudo_failed_by_user: dict[str, list[tuple[datetime, dict]]] = defaultdict(list)
    timed_events: list[tuple[datetime, dict]] = []

    for event in events:
        ts = _parse_utc(event.get("timestamp_utc"))
        if ts is None:
            continue
        timed_events.append((ts, event))

        event_type = event.get("event_type")
        if event_type == "ssh_failed_password" and event.get("source_ip"):
            ssh_failed_by_ip[event["source_ip"]].append((ts, event))
        elif event_type == "sudo_auth_failure" and event.get("user"):
            sudo_failed_by_user[event["user"]].append((ts, event))

    # Sort by timestamp only so Python never attempts to compare dict objects on ties.
    for ip_events in ssh_failed_by_ip.values():
        ip_events.sort(key=lambda item: item[0])
    for user_events in sudo_failed_by_user.values():
        user_events.sort(key=lambda item: item[0])

    # 1. SSH password spraying and brute-force bursts (grouped by source IP).
    for source_ip, ip_failures in ssh_failed_by_ip.items():
        spray_bursts = _find_sliding_bursts(
            ip_failures, window, spray_user_threshold, distinct_key="user"
        )
        for burst in spray_bursts:
            targeted_users = sorted({ev["user"] for ev in burst if ev.get("user")})
            findings.append(
                _build_finding(
                    rule_id="SSH_PASSWORD_SPRAY",
                    severity="high",
                    title="Possible SSH password spraying",
                    summary=(
                        f"{source_ip} failed SSH password logins against "
                        f"{len(targeted_users)} distinct users "
                        f"({', '.join(targeted_users)}) within {window_minutes} minutes "
                        f"({len(burst)} total attempts)."
                    ),
                    supporting_events=burst,
                    source_ip=source_ip,
                )
            )

        brute_bursts = _find_sliding_bursts(ip_failures, window, failed_threshold)
        for burst in brute_bursts:
            user_counts = Counter(ev["user"] for ev in burst if ev.get("user"))
            max_per_user = max(user_counts.values(), default=0)

            # Avoid duplicate alerts when a spray hits many users below brute threshold.
            if (
                len(user_counts) >= spray_user_threshold
                and max_per_user < failed_threshold
            ):
                continue

            targeted = ", ".join(sorted(user_counts)) or "unknown"
            findings.append(
                _build_finding(
                    rule_id="SSH_BRUTE_FORCE",
                    severity="high",
                    title="Repeated failed SSH logins (brute-force burst)",
                    summary=(
                        f"{source_ip} triggered {len(burst)} failed SSH password "
                        f"attempts within {window_minutes} minutes targeting: {targeted}."
                    ),
                    supporting_events=burst,
                    source_ip=source_ip,
                )
            )

    # 2. Single-event checks: compromise suspicion, root login, off-hours, sudo, useradd.
    for ts, event in timed_events:
        event_type = event.get("event_type")
        source_ip = event.get("source_ip")
        user = event.get("user") or "unknown"

        if event_type in ("ssh_accepted_password", "ssh_accepted_publickey"):
            method = event.get("auth_method") or "unknown"

            # Check whether this IP failed repeatedly right before succeeding.
            if source_ip:
                prior_failures = [
                    ev
                    for f_ts, ev in ssh_failed_by_ip.get(source_ip, [])
                    if (ts - window) <= f_ts <= ts
                ]
                if len(prior_failures) >= failed_threshold:
                    findings.append(
                        _build_finding(
                            rule_id="SSH_SUCCESS_AFTER_FAILURES",
                            severity="critical",
                            title="Successful SSH login after repeated failures",
                            summary=(
                                f"{user} logged in via SSH ({method}) from {source_ip} "
                                f"after {len(prior_failures)} failed password attempts "
                                f"within {window_minutes} minutes."
                            ),
                            supporting_events=prior_failures + [event],
                            source_ip=source_ip,
                        )
                    )

            if user == "root":
                root_severity = "critical" if method == "password" else "high"
                findings.append(
                    _build_finding(
                        rule_id="ROOT_SSH_LOGIN",
                        severity=root_severity,
                        title="Direct root SSH login",
                        summary=(
                            f"Direct SSH login as root via {method} from "
                            f"{source_ip or 'unknown IP'}."
                        ),
                        supporting_events=[event],
                        source_ip=source_ip,
                    )
                )

            if not (business_start_hour <= ts.hour < business_end_hour):
                tz_note = (
                    " (timestamp assumed UTC from BSD syslog)"
                    if event.get("timestamp_assumed")
                    else ""
                )
                findings.append(
                    _build_finding(
                        rule_id="OFF_HOURS_SSH_LOGIN",
                        severity="medium",
                        title="Off-hours SSH login",
                        summary=(
                            f"{user} logged in via SSH ({method}) from "
                            f"{source_ip or 'unknown IP'} at {ts.strftime('%H:%M:%S')} UTC, "
                            f"outside {business_start_hour:02d}:00-"
                            f"{business_end_hour:02d}:00 UTC{tz_note}."
                        ),
                        supporting_events=[event],
                        source_ip=source_ip,
                    )
                )

        elif event_type == "sudo_command":
            command = event.get("command") or ""
            categories = _match_sudo_categories(command)
            if categories:
                target_user = event.get("target_user") or "unknown"
                findings.append(
                    _build_finding(
                        rule_id="SUDO_SUSPICIOUS_COMMAND",
                        severity="high",
                        title="Suspicious sudo command executed",
                        summary=(
                            f"{user} ran sudo as {target_user}: {command} "
                            f"(matched: {', '.join(categories)})."
                        ),
                        supporting_events=[event],
                    )
                )

        elif event_type == "sudo_denied":
            command = event.get("command") or "unknown command"
            findings.append(
                _build_finding(
                    rule_id="SUDO_DENIED",
                    severity="medium",
                    title="Unauthorized sudo attempt denied",
                    summary=f"{user} was denied sudo execution of: {command}.",
                    supporting_events=[event],
                )
            )

        elif event_type == "user_created":
            findings.append(
                _build_finding(
                    rule_id="USER_CREATED",
                    severity="high",
                    title="New local user account created",
                    summary=f"New account '{user}' was created on {event.get('hostname') or 'host'}.",
                    supporting_events=[event],
                )
            )

    # 3. Repeated sudo authentication failures per user.
    for user, user_failures in sudo_failed_by_user.items():
        sudo_bursts = _find_sliding_bursts(user_failures, window, sudo_fail_threshold)
        for burst in sudo_bursts:
            findings.append(
                _build_finding(
                    rule_id="SUDO_AUTH_FAILURE_BURST",
                    severity="medium",
                    title="Repeated sudo authentication failures",
                    summary=(
                        f"{user} failed sudo authentication {len(burst)} times "
                        f"within {window_minutes} minutes."
                    ),
                    supporting_events=burst,
                )
            )

    findings.sort(key=_finding_sort_key)
    for index, finding in enumerate(findings, start=1):
        finding["finding_id"] = f"TL-{index:04d}"

    return findings


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path
    from tracelens.auth_parser import parse_auth_log

    parser = argparse.ArgumentParser(
        description="Run TraceLens detection rules on a Linux auth.log file."
    )
    parser.add_argument("auth_log", help="Path to the auth.log file to analyze.")
    parser.add_argument(
        "--failed-threshold",
        type=int,
        default=5,
        help="Failed SSH logins per IP within window to flag (default: 5).",
    )
    parser.add_argument(
        "--spray-user-threshold",
        type=int,
        default=3,
        help="Distinct users targeted per IP within window to flag (default: 3).",
    )
    parser.add_argument(
        "--sudo-fail-threshold",
        type=int,
        default=3,
        help="Failed sudo auth attempts per user within window to flag (default: 3).",
    )
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=10,
        help="Sliding window size in minutes (default: 10).",
    )
    parser.add_argument(
        "--business-start",
        type=int,
        default=8,
        help="Business hours start hour in UTC, 0-23 (default: 8).",
    )
    parser.add_argument(
        "--business-end",
        type=int,
        default=18,
        help="Business hours end hour in UTC, 1-24 (default: 18).",
    )
    args = parser.parse_args()

    parsed = parse_auth_log(Path(args.auth_log).resolve())
    alerts = detect_suspicious_activity(
        events=parsed,
        failed_threshold=args.failed_threshold,
        spray_user_threshold=args.spray_user_threshold,
        sudo_fail_threshold=args.sudo_fail_threshold,
        window_minutes=args.window_minutes,
        business_start_hour=args.business_start,
        business_end_hour=args.business_end,
    )
    print(json.dumps(alerts, indent=2))
