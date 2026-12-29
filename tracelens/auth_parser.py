"""
TraceLens - Module 3: Linux auth.log Parser
Parses BSD and ISO-8601 syslog authentication lines into structured UTC records.
"""

from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Optional

# Locale-independent month map so parsing never breaks on non-English systems.
MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Header patterns: ISO-8601 / RFC 5424-style and classic BSD syslog.
ISO_SYSLOG_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<service>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

BSD_SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<service>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

# Message patterns for high-value Linux authentication events.
SSH_FAILED_RE = re.compile(
    r"^Failed password for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
SSH_ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
SSH_INVALID_USER_RE = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port (?P<port>\d+))?"
)
SUDO_AUTH_FAIL_RE = re.compile(
    r"pam_unix\(sudo:auth\): authentication failure;.*?\buser=(?P<user>\S+)"
)
SUDO_COMMAND_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*"
    r"(?:(?P<denied>user NOT in sudoers|command not allowed)\s*;\s*)?"
    r".*?\bUSER=(?P<target_user>[^;\s]+)\s*;\s*COMMAND=(?P<command>.+)$"
)
USERADD_NEW_USER_RE = re.compile(
    r"^new user:\s*name=(?P<user>[^,\s]+)"
)


def _parse_header(
    line: str, default_year: int
) -> Optional[tuple[str, bool, str, str, Optional[int], str]]:
    """Extract timestamp (UTC), host, service, PID, and message from a syslog line."""
    iso_match = ISO_SYSLOG_RE.match(line)
    if iso_match:
        raw_ts = iso_match.group("timestamp")
        # Python 3.9/3.10 fromisoformat() does not accept a trailing "Z".
        if raw_ts.endswith("Z"):
            raw_ts = raw_ts[:-1] + "+00:00"
        try:
            dt_utc = datetime.fromisoformat(raw_ts).astimezone(timezone.utc)
        except ValueError:
            return None
        pid_str = iso_match.group("pid")
        return (
            dt_utc.isoformat(),
            False,
            iso_match.group("host"),
            iso_match.group("service"),
            int(pid_str) if pid_str is not None else None,
            iso_match.group("message"),
        )

    bsd_match = BSD_SYSLOG_RE.match(line)
    if bsd_match:
        month = MONTHS.get(bsd_match.group("month"))
        if month is None:
            return None
        day = int(bsd_match.group("day"))
        hour, minute, second = (int(p) for p in bsd_match.group("time").split(":"))
        try:
            dt_utc = datetime(
                default_year, month, day, hour, minute, second, tzinfo=timezone.utc
            )
        except ValueError:
            return None
        pid_str = bsd_match.group("pid")
        return (
            dt_utc.isoformat(),
            True,  # Year and timezone are missing in BSD syslog, so both were assumed.
            bsd_match.group("host"),
            bsd_match.group("service"),
            int(pid_str) if pid_str is not None else None,
            bsd_match.group("message"),
        )

    return None


def parse_line(
    line: str,
    line_number: int,
    source_file: str,
    default_year: int,
    include_other: bool = False,
) -> Optional[dict]:
    """Parse a single auth.log line into a normalized event dict, or None if skipped."""
    cleaned = line.rstrip("\r\n")
    header = _parse_header(cleaned, default_year)
    if header is None:
        return None

    timestamp_utc, timestamp_assumed, hostname, service, pid, message = header

    record = {
        "source_file": source_file,
        "line_number": line_number,
        "timestamp_utc": timestamp_utc,
        "timestamp_assumed": timestamp_assumed,
        "hostname": hostname,
        "service": service,
        "pid": pid,
        "event_type": "other",
        "user": None,
        "target_user": None,
        "is_invalid_user": False,
        "source_ip": None,
        "source_port": None,
        "auth_method": None,
        "command": None,
        "raw_line": cleaned,
    }

    if service.startswith("sshd"):
        failed = SSH_FAILED_RE.match(message)
        if failed:
            record["event_type"] = "ssh_failed_password"
            record["user"] = failed.group("user")
            record["is_invalid_user"] = failed.group("invalid") is not None
            record["source_ip"] = failed.group("ip")
            record["source_port"] = int(failed.group("port"))
            record["auth_method"] = "password"
            return record

        accepted = SSH_ACCEPTED_RE.match(message)
        if accepted:
            method = accepted.group("method")
            record["event_type"] = f"ssh_accepted_{method}"
            record["user"] = accepted.group("user")
            record["source_ip"] = accepted.group("ip")
            record["source_port"] = int(accepted.group("port"))
            record["auth_method"] = method
            return record

        invalid = SSH_INVALID_USER_RE.match(message)
        if invalid:
            port_str = invalid.group("port")
            record["event_type"] = "ssh_invalid_user"
            record["user"] = invalid.group("user")
            record["is_invalid_user"] = True
            record["source_ip"] = invalid.group("ip")
            record["source_port"] = int(port_str) if port_str is not None else None
            return record

    elif service == "sudo":
        sudo_fail = SUDO_AUTH_FAIL_RE.search(message)
        if sudo_fail:
            record["event_type"] = "sudo_auth_failure"
            record["user"] = sudo_fail.group("user")
            return record

        sudo_cmd = SUDO_COMMAND_RE.match(message)
        if sudo_cmd:
            record["event_type"] = (
                "sudo_denied" if sudo_cmd.group("denied") else "sudo_command"
            )
            record["user"] = sudo_cmd.group("user")
            record["target_user"] = sudo_cmd.group("target_user")
            record["command"] = sudo_cmd.group("command")
            return record

    elif service == "useradd":
        new_user = USERADD_NEW_USER_RE.match(message)
        if new_user:
            record["event_type"] = "user_created"
            record["user"] = new_user.group("user")
            return record

    if include_other:
        return record
    return None


def parse_auth_log(
    log_path: Path,
    default_year: Optional[int] = None,
    include_other: bool = False,
) -> list[dict]:
    """Read and parse an auth.log file into a list of structured UTC event dicts."""
    if not log_path.is_file():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    year = (
        default_year
        if default_year is not None
        else datetime.now(timezone.utc).year
    )
    events: list[dict] = []

    # errors="replace" keeps stray non-UTF-8 bytes from crashing triage.
    with log_path.open("r", encoding="utf-8", errors="replace") as f:
        for line_number, line in enumerate(f, start=1):
            event = parse_line(
                line=line,
                line_number=line_number,
                source_file=log_path.name,
                default_year=year,
                include_other=include_other,
            )
            if event is not None:
                events.append(event)

    return events


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print("Usage: python -m tracelens.auth_parser AUTH_LOG_FILE")
        sys.exit(1)

    target = Path(sys.argv[1]).resolve()
    parsed_events = parse_auth_log(target)
    print(json.dumps(parsed_events, indent=2))
    
