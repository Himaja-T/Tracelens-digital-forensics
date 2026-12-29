"""
TraceLens - Module 2: Filesystem Metadata Collection
Collects file size, permissions, ownership, and UTC timestamps without modifying files.
"""

from datetime import datetime, timezone
import os
from pathlib import Path
import stat
from typing import Optional

# pwd and grp only exist on Unix/POSIX systems (Linux, macOS), not Windows.
try:
    import grp
    import pwd
except ImportError:
    grp = None
    pwd = None


def _format_utc(timestamp: Optional[float]) -> Optional[str]:
    """Convert a Unix epoch timestamp into an ISO-8601 UTC string."""
    if timestamp is None:
        return None
    try:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return None


def _resolve_owner(uid: int) -> Optional[str]:
    """Look up a POSIX username from its numeric UID."""
    if pwd is None:
        return None
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None


def _resolve_group(gid: int) -> Optional[str]:
    """Look up a POSIX group name from its numeric GID."""
    if grp is None:
        return None
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return None


def extract_metadata(file_path: Path, evidence_dir: Path) -> dict:
    """Collect forensic filesystem metadata for a single regular file."""
    record = {
        "relative_path": file_path.relative_to(evidence_dir).as_posix(),
        "size_bytes": None,
        "permissions_octal": None,
        "permissions_rwx": None,
        "owner_uid": None,
        "owner_name": None,
        "group_gid": None,
        "group_name": None,
        "modified_utc": None,
        "accessed_utc": None,
        "ctime_utc": None,
        "created_utc": None,
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "ok",
        "error": None,
    }

    try:
        info = file_path.lstat()
        mode = stat.S_IMODE(info.st_mode)

        record["size_bytes"] = info.st_size
        record["permissions_octal"] = f"{mode:04o}"
        record["permissions_rwx"] = stat.filemode(info.st_mode)

        # On Windows, st_uid/st_gid are always 0 (not real Unix IDs), which looks like "root".
        if os.name == "posix":
            record["owner_uid"] = info.st_uid
            record["owner_name"] = _resolve_owner(info.st_uid)
            record["group_gid"] = info.st_gid
            record["group_name"] = _resolve_group(info.st_gid)

        record["modified_utc"] = _format_utc(info.st_mtime)
        record["accessed_utc"] = _format_utc(info.st_atime)
        record["ctime_utc"] = _format_utc(info.st_ctime)
        record["created_utc"] = _format_utc(getattr(info, "st_birthtime", None))
    except OSError as exc:
        record["status"] = "error"
        record["error"] = str(exc)

    return record


def collect_metadata(evidence_dir: Path) -> list[dict]:
    """Collect metadata for all regular files in evidence_dir in deterministic order."""
    if not evidence_dir.is_dir():
        raise NotADirectoryError(f"Evidence path is not a directory: {evidence_dir}")

    results: list[dict] = []

    for entry in sorted(evidence_dir.rglob("*")):
        # Check is_symlink() first so short-circuiting avoids touching symlink targets.
        if entry.is_symlink() or not entry.is_file():
            continue

        results.append(extract_metadata(entry, evidence_dir))

    return results


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print("Usage: python -m tracelens.metadata EVIDENCE_DIR")
        sys.exit(1)

    target = Path(sys.argv[1]).resolve()
    metadata_records = collect_metadata(target)
    print(json.dumps(metadata_records, indent=2))
