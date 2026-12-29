"""
TraceLens - Module 1: Evidence Integrity Hashing
Calculates SHA-256 hashes for evidence files without altering their contents.
"""

from datetime import datetime, timezone
import hashlib
from pathlib import Path

CHUNK_SIZE = 65536  # 64 KiB per read to keep memory usage flat on large files


def hash_file(file_path: Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Return the lowercase SHA-256 hex digest of a file via chunked reads."""
    hasher = hashlib.sha256()

    with file_path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)

    return hasher.hexdigest()


def collect_hashes(evidence_dir: Path) -> list[dict]:
    """Hash all regular files in evidence_dir in a deterministic order."""
    if not evidence_dir.is_dir():
        raise NotADirectoryError(f"Evidence path is not a directory: {evidence_dir}")

    results: list[dict] = []

    for entry in sorted(evidence_dir.rglob("*")):
        # Check is_symlink() first so short-circuiting prevents touching symlink targets.
        if entry.is_symlink() or not entry.is_file():
            continue

        record = {
            "relative_path": entry.relative_to(evidence_dir).as_posix(),
            "algorithm": "SHA-256",
            "sha256": None,
            "hashed_at_utc": datetime.now(timezone.utc).isoformat(),
            "status": "ok",
            "error": None,
        }

        try:
            record["sha256"] = hash_file(entry)
        except OSError as exc:
            record["status"] = "error"
            record["error"] = str(exc)

        results.append(record)

    return results


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print("Usage: python -m tracelens.hasher EVIDENCE_DIR")
        sys.exit(1)

    target = Path(sys.argv[1]).resolve()
    manifest = collect_hashes(target)
    print(json.dumps(manifest, indent=2))
    
