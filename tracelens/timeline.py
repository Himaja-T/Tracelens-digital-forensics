"""
TraceLens - Module 5: Unified UTC Timeline Builder
Merges filesystem metadata timestamps, parsed auth.log events, and detection
findings into a single chronologically sorted UTC timeline.
"""

from collections import Counter
from datetime import datetime, timezone
from typing import Optional

# Tie-breaker when events share the exact same timestamp: raw evidence before derived alerts.
SOURCE_ORDER = {
    "filesystem": 0,
    "auth_log": 1,
    "finding": 2,
}

# Lower number = higher investigation priority.
SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

# Maps Module 2 metadata keys to normalized timeline event types.
METADATA_TIMESTAMP_FIELDS: tuple[tuple[str, str], ...] = (
    ("modified_utc", "file_modified"),
    ("accessed_utc", "file_accessed"),
    ("ctime_utc", "file_ctime"),
    ("created_utc", "file_created"),
)


def _parse_utc(timestamp_utc: Optional[str]) -> Optional[datetime]:
    """Parse a timezone-aware ISO-8601 timestamp into a UTC datetime."""
    if not timestamp_utc:
        return None

    # Python 3.9/3.10 fromisoformat() does not accept a trailing "Z".
    raw = (
        timestamp_utc[:-1] + "+00:00"
        if timestamp_utc.endswith("Z")
        else timestamp_utc
    )
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None

    # Refuse naive timestamps rather than silently assuming the analyst's local timezone.
    if dt.tzinfo is None:
        return None

    return dt.astimezone(timezone.utc)


def _build_entry(
    timestamp_utc: str,
    timestamp_assumed: bool,
    source: str,
    event_type: str,
    severity: str,
    artifact: str,
    summary: str,
    user: Optional[str] = None,
    source_ip: Optional[str] = None,
    reference_id: Optional[str] = None,
) -> dict:
    """Create a uniform flat timeline entry ready for CSV and HTML export."""
    return {
        "timeline_id": "",  # Assigned after final chronological sort.
        "timestamp_utc": timestamp_utc,
        "timestamp_assumed": timestamp_assumed,
        "source": source,
        "event_type": event_type,
        "severity": severity,
        "artifact": artifact,
        "user": user,
        "source_ip": source_ip,
        "reference_id": reference_id,
        "summary": summary,
    }


def _summarize_auth_event(event: dict) -> str:
    """Build a concise one-line description for a parsed auth.log event."""
    event_type = event.get("event_type") or "other"
    host = event.get("hostname") or "host"
    user = event.get("user") or "unknown"
    source_ip = event.get("source_ip") or "unknown IP"
    port = event.get("source_port")
    port_suffix = f":{port}" if port is not None else ""

    if event_type == "ssh_failed_password":
        label = "invalid user " if event.get("is_invalid_user") else ""
        return f"Failed SSH password for {label}{user} from {source_ip}{port_suffix} on {host}."

    if event_type in ("ssh_accepted_password", "ssh_accepted_publickey"):
        method = event.get("auth_method") or "unknown"
        return f"Accepted SSH {method} login for {user} from {source_ip}{port_suffix} on {host}."

    if event_type == "ssh_invalid_user":
        return f"SSH invalid user probe for {user} from {source_ip}{port_suffix} on {host}."

    if event_type == "sudo_auth_failure":
        return f"Failed sudo authentication for {user} on {host}."

    if event_type == "sudo_command":
        target = event.get("target_user") or "unknown"
        command = event.get("command") or "unknown command"
        return f"{user} ran sudo as {target} on {host}: {command}"

    if event_type == "sudo_denied":
        target = event.get("target_user") or "unknown"
        command = event.get("command") or "unknown command"
        return f"{user} was denied sudo as {target} on {host}: {command}"

    if event_type == "user_created":
        return f"New local user account '{user}' created on {host}."

    service = event.get("service") or "auth"
    raw_line = event.get("raw_line") or event_type
    return f"{service} on {host}: {raw_line}"


def _format_finding_artifact(source_files: list[str], line_numbers: list[int]) -> str:
    """Format supporting log files and line numbers without inventing missing ranges."""
    files_label = ", ".join(source_files) if source_files else "unknown"
    if not line_numbers:
        return files_label
    if len(line_numbers) == 1:
        return f"{files_label}:{line_numbers[0]}"

    preview = ", ".join(str(num) for num in line_numbers[:5])
    if len(line_numbers) > 5:
        preview += f", ... (+{len(line_numbers) - 5} more)"
    return f"{files_label} (lines {preview})"


def build_timeline(
    metadata_records: Optional[list[dict]] = None,
    auth_events: Optional[list[dict]] = None,
    findings: Optional[list[dict]] = None,
    include_accessed: bool = True,
    min_severity: str = "info",
) -> list[dict]:
    """Merge metadata, auth events, and findings into a sorted UTC timeline."""
    if min_severity not in SEVERITY_ORDER:
        valid = ", ".join(SEVERITY_ORDER)
        raise ValueError(f"Invalid min_severity '{min_severity}'. Choose from: {valid}.")

    max_rank = SEVERITY_ORDER[min_severity]
    sortable_entries: list[tuple[datetime, int, str, str, str, dict]] = []

    def _add_if_visible(dt: datetime, entry: dict) -> None:
        if SEVERITY_ORDER.get(entry["severity"], 4) > max_rank:
            return
        sort_key = (
            dt,
            SOURCE_ORDER.get(entry["source"], 99),
            entry["event_type"],
            entry["artifact"],
            entry["reference_id"] or "",
        )
        sortable_entries.append((*sort_key, entry))

    # 1. Filesystem MACB timestamps (collected_at_utc is intentionally excluded).
    for record in metadata_records or []:
        if record.get("status") != "ok":
            continue

        rel_path = record.get("relative_path") or "unknown"
        owner = record.get("owner_name")
        if owner is None and record.get("owner_uid") is not None:
            owner = f"uid:{record['owner_uid']}"
        size_bytes = record.get("size_bytes")
        perms = record.get("permissions_octal")

        for field_name, event_type in METADATA_TIMESTAMP_FIELDS:
            if not include_accessed and field_name == "accessed_utc":
                continue

            dt = _parse_utc(record.get(field_name))
            if dt is None:
                continue

            details = []
            if size_bytes is not None:
                details.append(f"{size_bytes} bytes")
            if perms is not None:
                details.append(f"mode {perms}")
            suffix = f" ({', '.join(details)})" if details else ""

            entry = _build_entry(
                timestamp_utc=dt.isoformat(),
                timestamp_assumed=False,
                source="filesystem",
                event_type=event_type,
                severity="info",
                artifact=rel_path,
                summary=f"{event_type.replace('_', ' ').title()}: {rel_path}{suffix}.",
                user=owner,
            )
            _add_if_visible(dt, entry)

    # 2. Parsed auth.log events.
    for event in auth_events or []:
        dt = _parse_utc(event.get("timestamp_utc"))
        if dt is None:
            continue

        source_file = event.get("source_file") or "unknown"
        line_number = event.get("line_number")
        artifact = f"{source_file}:{line_number}" if line_number is not None else source_file
        reference_id = f"L{line_number}" if line_number is not None else None

        entry = _build_entry(
            timestamp_utc=dt.isoformat(),
            timestamp_assumed=bool(event.get("timestamp_assumed", False)),
            source="auth_log",
            event_type=event.get("event_type") or "other",
            severity="info",
            artifact=artifact,
            summary=_summarize_auth_event(event),
            user=event.get("user"),
            source_ip=event.get("source_ip"),
            reference_id=reference_id,
        )
        _add_if_visible(dt, entry)

    # 3. Prioritized triage findings (placed once at first_seen_utc).
    for finding in findings or []:
        first_dt = _parse_utc(finding.get("first_seen_utc"))
        if first_dt is None:
            continue

        last_dt = _parse_utc(finding.get("last_seen_utc"))
        base_summary = finding.get("summary") or finding.get("title") or "Alert"
        count = finding.get("count", 1)
        if last_dt is not None and last_dt != first_dt:
            summary = f"{base_summary} [{count} events through {last_dt.isoformat()}]"
        else:
            summary = base_summary

        users = finding.get("users") or []
        severity = finding.get("severity") or "info"
        artifact = _format_finding_artifact(
            finding.get("source_files") or [],
            finding.get("line_numbers") or [],
        )

        entry = _build_entry(
            timestamp_utc=first_dt.isoformat(),
            timestamp_assumed=bool(finding.get("timestamp_assumed", False)),
            source="finding",
            event_type=finding.get("rule_id") or "FINDING",
            severity=severity,
            artifact=artifact,
            summary=summary,
            user=", ".join(users) if users else None,
            source_ip=finding.get("source_ip"),
            reference_id=finding.get("finding_id") or None,
        )
        _add_if_visible(first_dt, entry)

    # Sort by timestamp, source order, event type, artifact, and reference ID (never dict).
    sortable_entries.sort(key=lambda item: item[:5])

    timeline: list[dict] = []
    for index, item in enumerate(sortable_entries, start=1):
        entry = item[5]
        entry["timeline_id"] = f"EV-{index:04d}"
        timeline.append(entry)

    return timeline


def summarize_timeline(timeline: list[dict]) -> dict:
    """Compute high-level counts and time bounds for analyst triage headers."""
    by_source = Counter(entry["source"] for entry in timeline)
    by_severity = Counter(entry["severity"] for entry in timeline)
    assumed_count = sum(1 for entry in timeline if entry.get("timestamp_assumed"))

    return {
        "total_entries": len(timeline),
        "by_source": dict(by_source),
        "by_severity": dict(by_severity),
        "earliest_utc": timeline[0]["timestamp_utc"] if timeline else None,
        "latest_utc": timeline[-1]["timestamp_utc"] if timeline else None,
        "assumed_timestamp_count": assumed_count,
    }


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path
    from tracelens.auth_parser import parse_auth_log
    from tracelens.detector import detect_suspicious_activity
    from tracelens.metadata import collect_metadata

    parser = argparse.ArgumentParser(
        description="Build a unified UTC timeline from metadata, auth logs, and findings."
    )
    parser.add_argument(
        "evidence_dir",
        help="Directory containing evidence files (metadata collected first).",
    )
    parser.add_argument(
        "--auth-log",
        action="append",
        default=None,
        help="Path to an auth.log file (repeatable). Defaults to *.log files in evidence_dir.",
    )
    parser.add_argument(
        "--min-severity",
        choices=list(SEVERITY_ORDER.keys()),
        default="info",
        help="Lowest severity to include in the timeline (default: info).",
    )
    parser.add_argument(
        "--no-atime",
        action="store_true",
        help="Exclude file_accessed (atime) entries to reduce noise.",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print aggregate timeline statistics instead of every event.",
    )
    args = parser.parse_args()

    evidence_path = Path(args.evidence_dir).resolve()

    # Preservation order: capture filesystem metadata before opening any log files.
    metadata_records = collect_metadata(evidence_path)

    if args.auth_log:
        log_paths = [Path(p).resolve() for p in args.auth_log]
    else:
        log_paths = [
            p
            for p in sorted(evidence_path.rglob("*.log"))
            if not p.is_symlink() and p.is_file()
        ]

    auth_events: list[dict] = []
    for log_path in log_paths:
        auth_events.extend(parse_auth_log(log_path))

    findings = detect_suspicious_activity(auth_events)
    timeline = build_timeline(
        metadata_records=metadata_records,
        auth_events=auth_events,
        findings=findings,
        include_accessed=not args.no_atime,
        min_severity=args.min_severity,
    )

    if args.summary:
        print(json.dumps(summarize_timeline(timeline), indent=2))
    else:
        print(json.dumps(timeline, indent=2))
