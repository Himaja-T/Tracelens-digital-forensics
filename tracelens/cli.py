"""
TraceLens - Module 7: Unified Command-Line Interface
Wires Modules 1-6 into one CLI with baseline SHA-256 verification,
output-path safety guards, and structured exit codes.
"""

import argparse
from datetime import datetime, timezone
import hmac
import json
from pathlib import Path
import sys
from typing import Optional

from tracelens.auth_parser import parse_auth_log
from tracelens.detector import detect_suspicious_activity
from tracelens.hasher import collect_hashes
from tracelens.metadata import collect_metadata
from tracelens.reporter import write_csv_reports, write_html_report
from tracelens.timeline import SEVERITY_ORDER, build_timeline, summarize_timeline

# Exit code 2 is intentionally reserved for argparse CLI syntax errors.
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INTEGRITY_FAIL = 3
EXIT_FINDINGS_FLAGGED = 4

MANIFEST_SCHEMA_VERSION = 1


def _ensure_outside_evidence(
    target_path: Path, evidence_dir: Path, label: str
) -> None:
    """Refuse to write reports or manifests inside the evidence directory."""
    resolved_target = target_path.resolve()
    resolved_evidence = evidence_dir.resolve()
    if resolved_target.is_relative_to(resolved_evidence):
        raise ValueError(
            f"{label} ({resolved_target}) must be outside the evidence directory "
            f"({resolved_evidence})."
        )


def _write_json_file(
    output_path: Path, payload: dict, overwrite: bool = False
) -> Path:
    """Write formatted UTF-8 JSON, refusing accidental overwrites by default."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    mode = "w" if overwrite else "x"
    try:
        with output_path.open(mode, encoding="utf-8", newline="\n") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")
    except FileExistsError as exc:
        raise FileExistsError(
            f"Refusing to overwrite existing file: {output_path}. "
            "Pass --overwrite (or --overwrite-baseline) to replace it."
        ) from exc
    return output_path


def _build_manifest_payload(evidence_dir: Path, hashes: list[dict]) -> dict:
    """Wrap Module 1 hash records in a versioned baseline manifest envelope."""
    error_count = sum(1 for record in hashes if record.get("status") != "ok")
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "tool": "TraceLens",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "algorithm": "SHA-256",
        "evidence_dir_name": evidence_dir.name,
        "file_count": len(hashes),
        "error_count": error_count,
        "files": hashes,
    }


def load_baseline_manifest(baseline_path: Path) -> list[dict]:
    """Load hash records from a TraceLens baseline JSON or raw Module 1 JSON array."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline manifest not found: {baseline_path}")

    with baseline_path.open("r", encoding="utf-8") as f:
        payload = json.load(f)

    if isinstance(payload, dict) and isinstance(payload.get("files"), list):
        return payload["files"]
    if isinstance(payload, list):
        return payload

    raise ValueError(
        "Baseline manifest must be a JSON object with a 'files' list "
        "or a JSON array of hash records."
    )


def _index_hash_records(records: list[dict], source_label: str) -> dict[str, dict]:
    """Index hash records by relative_path, rejecting invalid or duplicate entries."""
    indexed: dict[str, dict] = {}
    for record in records:
        if not isinstance(record, dict):
            raise ValueError(f"{source_label} contains a non-object hash record.")
        rel_path = record.get("relative_path")
        if not isinstance(rel_path, str) or not rel_path:
            raise ValueError(
                f"{source_label} contains a record without a valid relative_path."
            )
        algorithm = record.get("algorithm")
        if algorithm is not None and (
            not isinstance(algorithm, str) or algorithm.upper() != "SHA-256"
        ):
            raise ValueError(
                f"{source_label} uses unsupported algorithm '{algorithm}' for "
                f"'{rel_path}' (expected SHA-256)."
            )
        if rel_path in indexed:
            raise ValueError(
                f"{source_label} contains duplicate entry for '{rel_path}'."
            )
        indexed[rel_path] = record
    return indexed


def _is_usable_hash(record: dict) -> bool:
    """Return True only when a record succeeded and carries a non-empty digest."""
    digest = record.get("sha256")
    return (
        record.get("status") == "ok"
        and isinstance(digest, str)
        and bool(digest.strip())
    )


def verify_against_baseline(
    baseline_records: list[dict],
    current_hashes: list[dict],
    baseline_label: str,
) -> dict:
    """Compare current SHA-256 records against a saved baseline manifest."""
    expected_map = _index_hash_records(baseline_records, "Baseline manifest")
    current_map = _index_hash_records(current_hashes, "Current hash scan")

    matched: list[str] = []
    modified: list[dict] = []
    missing: list[dict] = []
    added: list[dict] = []
    errors: list[dict] = []

    all_paths = sorted(set(expected_map) | set(current_map))
    for rel_path in all_paths:
        expected = expected_map.get(rel_path)
        actual = current_map.get(rel_path)

        if expected is not None and actual is None:
            missing.append(
                {
                    "relative_path": rel_path,
                    "baseline_sha256": expected.get("sha256"),
                    "baseline_status": expected.get("status"),
                }
            )
            continue

        if expected is None and actual is not None:
            added.append(
                {
                    "relative_path": rel_path,
                    "current_sha256": actual.get("sha256"),
                    "current_status": actual.get("status"),
                }
            )
            continue

        if not _is_usable_hash(expected) or not _is_usable_hash(actual):
            errors.append(
                {
                    "relative_path": rel_path,
                    "baseline_status": expected.get("status"),
                    "baseline_error": expected.get("error"),
                    "current_status": actual.get("status"),
                    "current_error": actual.get("error"),
                }
            )
            continue

        expected_hex = expected["sha256"].strip().lower()
        actual_hex = actual["sha256"].strip().lower()
        if hmac.compare_digest(expected_hex, actual_hex):
            matched.append(rel_path)
        else:
            modified.append(
                {
                    "relative_path": rel_path,
                    "expected_sha256": expected_hex,
                    "actual_sha256": actual_hex,
                }
            )

    integrity_ok = not (modified or missing or added or errors)
    return {
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "baseline_file": baseline_label,
        "integrity_ok": integrity_ok,
        "counts": {
            "matched": len(matched),
            "modified": len(modified),
            "missing": len(missing),
            "added": len(added),
            "errors": len(errors),
        },
        "matched": matched,
        "modified": modified,
        "missing": missing,
        "added": added,
        "errors": errors,
    }


def _print_verification_summary(result: dict, stream=sys.stdout) -> None:
    """Print a readable baseline verification summary."""
    status = "PASS" if result["integrity_ok"] else "FAIL"
    counts = result["counts"]
    print(f"Integrity verification: {status}", file=stream)
    print(
        f"  Matched: {counts['matched']} | Modified: {counts['modified']} | "
        f"Missing: {counts['missing']} | Added: {counts['added']} | "
        f"Errors: {counts['errors']}",
        file=stream,
    )
    for item in result["modified"]:
        print(
            f"  [MODIFIED] {item['relative_path']} "
            f"(expected {item['expected_sha256'][:12]}..., "
            f"got {item['actual_sha256'][:12]}...)",
            file=stream,
        )
    for item in result["missing"]:
        print(f"  [MISSING]  {item['relative_path']}", file=stream)
    for item in result["added"]:
        print(f"  [ADDED]    {item['relative_path']}", file=stream)
    for item in result["errors"]:
        print(
            f"  [ERROR]    {item['relative_path']} "
            f"(baseline={item['baseline_status']}, current={item['current_status']})",
            file=stream,
        )


def _resolve_log_paths(
    evidence_dir: Path, explicit_logs: Optional[list[str]]
) -> list[Path]:
    """Use explicitly supplied logs or discover non-symlink *.log files."""
    if explicit_logs:
        paths = [Path(p).resolve() for p in explicit_logs]
        for log_path in paths:
            if not log_path.is_file():
                raise FileNotFoundError(f"Auth log file not found: {log_path}")
        return paths

    return [
        entry
        for entry in sorted(evidence_dir.rglob("*.log"))
        if not entry.is_symlink() and entry.is_file()
    ]


def _run_baseline(args: argparse.Namespace) -> int:
    """Subcommand: create a baseline SHA-256 manifest JSON for an evidence folder."""
    evidence_dir = Path(args.evidence_dir).resolve()
    if not evidence_dir.is_dir():
        raise NotADirectoryError(f"Evidence path is not a directory: {evidence_dir}")

    out_path = Path(args.out).resolve()
    _ensure_outside_evidence(out_path, evidence_dir, "Baseline output path")

    hashes = collect_hashes(evidence_dir)
    manifest = _build_manifest_payload(evidence_dir, hashes)
    _write_json_file(out_path, manifest, overwrite=args.overwrite)

    print(
        f"Saved baseline manifest ({manifest['file_count']} file(s), "
        f"{manifest['error_count']} error(s)): {out_path}"
    )
    if manifest["error_count"] > 0:
        print(
            "Warning: One or more files failed hashing; baseline is incomplete.",
            file=sys.stderr,
        )
        return EXIT_ERROR
    return EXIT_OK


def _run_verify(args: argparse.Namespace) -> int:
    """Subcommand: verify an evidence directory against a saved baseline JSON."""
    evidence_dir = Path(args.evidence_dir).resolve()
    if not evidence_dir.is_dir():
        raise NotADirectoryError(f"Evidence path is not a directory: {evidence_dir}")

    baseline_path = Path(args.baseline).resolve()
    baseline_records = load_baseline_manifest(baseline_path)
    current_hashes = collect_hashes(evidence_dir)
    result = verify_against_baseline(
        baseline_records, current_hashes, baseline_path.name
    )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        _print_verification_summary(result)

    return EXIT_OK if result["integrity_ok"] else EXIT_INTEGRITY_FAIL


def _run_triage(args: argparse.Namespace) -> int:
    """Subcommand: execute the full end-to-end TraceLens triage pipeline."""
    evidence_dir = Path(args.evidence_dir).resolve()
    if not evidence_dir.is_dir():
        raise NotADirectoryError(f"Evidence path is not a directory: {evidence_dir}")

    out_dir = Path(args.out_dir).resolve()
    _ensure_outside_evidence(out_dir, evidence_dir, "Output directory")

    save_baseline_path: Optional[Path] = None
    if args.save_baseline:
        save_baseline_path = Path(args.save_baseline).resolve()
        _ensure_outside_evidence(
            save_baseline_path, evidence_dir, "Baseline output path"
        )
        if save_baseline_path.exists() and not args.overwrite_baseline:
            raise FileExistsError(
                f"Refusing to overwrite existing baseline: {save_baseline_path}. "
                "Pass --overwrite-baseline to replace it."
            )

    # Fail fast on bad inputs before reading or hashing evidence.
    baseline_records: Optional[list[dict]] = None
    verify_baseline_path: Optional[Path] = None
    if args.verify_baseline:
        verify_baseline_path = Path(args.verify_baseline).resolve()
        baseline_records = load_baseline_manifest(verify_baseline_path)

    if args.default_year is not None and not (1 <= args.default_year <= 9999):
        raise ValueError("--default-year must be between 1 and 9999.")

    log_paths = _resolve_log_paths(evidence_dir, args.auth_log)
    run_started_utc = datetime.now(timezone.utc).isoformat()

    # Preservation order: capture filesystem metadata before reading file contents.
    metadata_records = collect_metadata(evidence_dir)
    hashes = collect_hashes(evidence_dir)

    verification_result: Optional[dict] = None
    if baseline_records is not None and verify_baseline_path is not None:
        verification_result = verify_against_baseline(
            baseline_records, hashes, verify_baseline_path.name
        )

    auth_events: list[dict] = []
    for log_path in log_paths:
        auth_events.extend(
            parse_auth_log(
                log_path,
                default_year=args.default_year,
                include_other=args.include_other,
            )
        )

    findings = detect_suspicious_activity(
        events=auth_events,
        failed_threshold=args.failed_threshold,
        spray_user_threshold=args.spray_user_threshold,
        sudo_fail_threshold=args.sudo_fail_threshold,
        window_minutes=args.window_minutes,
        business_start_hour=args.business_start,
        business_end_hour=args.business_end,
    )

    timeline = build_timeline(
        metadata_records=metadata_records,
        auth_events=auth_events,
        findings=findings,
        include_accessed=not args.no_atime,
        min_severity=args.min_severity,
    )
    tl_summary = summarize_timeline(timeline)

    written_paths: list[tuple[str, Path]] = []
    if args.format in ("csv", "both"):
        csv_paths = write_csv_reports(out_dir, hashes, findings, timeline)
        for name, path in csv_paths.items():
            written_paths.append((f"{name} CSV", path))

    if args.format in ("html", "both"):
        html_path = write_html_report(
            output_path=out_dir / "tracelens_report.html",
            case_name=args.case_name or evidence_dir.name,
            hashes=hashes,
            findings=findings,
            timeline=timeline,
            metadata_records=metadata_records,
            generated_at_utc=run_started_utc,
        )
        written_paths.append(("HTML report", html_path))

    if verification_result is not None:
        ver_path = _write_json_file(
            out_dir / "integrity_check.json",
            verification_result,
            overwrite=True,
        )
        written_paths.append(("Integrity JSON", ver_path))

    if save_baseline_path is not None:
        manifest = _build_manifest_payload(evidence_dir, hashes)
        _write_json_file(
            save_baseline_path,
            manifest,
            overwrite=args.overwrite_baseline,
        )
        written_paths.append(("Baseline JSON", save_baseline_path))

    hash_errors = sum(1 for r in hashes if r.get("status") != "ok")
    print(f"TraceLens Triage Complete: {args.case_name or evidence_dir.name}")
    print(
        f"  Files hashed: {len(hashes)} ({hash_errors} error(s)) | "
        f"Auth logs parsed: {len(log_paths)} ({len(auth_events)} event(s))"
    )
    print(
        f"  Findings: {len(findings)} | Timeline entries: {tl_summary['total_entries']} "
        f"({tl_summary['assumed_timestamp_count']} assumed UTC)"
    )
    if tl_summary["by_severity"]:
        ordered_sev = [
            f"{sev}={tl_summary['by_severity'][sev]}"
            for sev in SEVERITY_ORDER
            if sev in tl_summary["by_severity"]
        ]
        print(f"  Timeline by severity: {', '.join(ordered_sev)}")

    if verification_result is not None:
        stream = sys.stdout if verification_result["integrity_ok"] else sys.stderr
        _print_verification_summary(verification_result, stream=stream)

    for label, path in written_paths:
        print(f"  Wrote {label}: {path}")

    # Integrity failure outranks finding alerts because tampered evidence is untrusted.
    if verification_result is not None and not verification_result["integrity_ok"]:
        print(
            "Warning: Triage report was generated, but baseline integrity FAILED.",
            file=sys.stderr,
        )
        return EXIT_INTEGRITY_FAIL

    if args.fail_on_severity is not None:
        cutoff = SEVERITY_ORDER[args.fail_on_severity]
        flagged = any(
            SEVERITY_ORDER.get((f.get("severity") or "").lower(), 99) <= cutoff
            for f in findings
        )
        if flagged:
            return EXIT_FINDINGS_FLAGGED

    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level TraceLens argument parser with subcommands."""
    parser = argparse.ArgumentParser(
        prog="python -m tracelens.cli",
        description=(
            "TraceLens: Digital forensics integrity checking, artifact collection, "
            "log triage, timeline correlation, and reporting."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcommand 1: baseline
    baseline_parser = subparsers.add_parser(
        "baseline",
        help="Save a SHA-256 baseline JSON manifest for an evidence directory.",
    )
    baseline_parser.add_argument("evidence_dir", help="Evidence directory to hash.")
    baseline_parser.add_argument(
        "--out",
        default="baseline.json",
        help="Destination path for the baseline JSON (default: baseline.json).",
    )
    baseline_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow replacing an existing baseline JSON file.",
    )
    baseline_parser.set_defaults(func=_run_baseline)

    # Subcommand 2: verify
    verify_parser = subparsers.add_parser(
        "verify",
        help="Verify an evidence directory against a saved baseline JSON manifest.",
    )
    verify_parser.add_argument("evidence_dir", help="Evidence directory to verify.")
    verify_parser.add_argument(
        "--baseline",
        required=True,
        help="Path to the baseline JSON manifest (or raw hasher.py JSON output).",
    )
    verify_parser.add_argument(
        "--json",
        action="store_true",
        help="Print verification details as JSON.",
    )
    verify_parser.set_defaults(func=_run_verify)

    # Subcommand 3: triage
    triage_parser = subparsers.add_parser(
        "triage",
        help="Run the full TraceLens pipeline and emit CSV/HTML reports.",
    )
    triage_parser.add_argument("evidence_dir", help="Evidence directory to triage.")
    triage_parser.add_argument(
        "--auth-log",
        action="append",
        default=None,
        help="Specific auth.log path (repeatable). Defaults to *.log in evidence_dir.",
    )
    triage_parser.add_argument(
        "--out-dir",
        default="reports",
        help="Output directory outside evidence_dir (default: reports).",
    )
    triage_parser.add_argument(
        "--format",
        choices=["both", "html", "csv"],
        default="both",
        help="Report format to generate (default: both).",
    )
    triage_parser.add_argument(
        "--case-name",
        default=None,
        help="Display name for the HTML report header (defaults to folder name).",
    )
    triage_parser.add_argument(
        "--verify-baseline",
        default=None,
        help="Verify current SHA-256 hashes against this baseline JSON manifest.",
    )
    triage_parser.add_argument(
        "--save-baseline",
        default=None,
        help="Also save this run's SHA-256 hashes as a baseline JSON manifest.",
    )
    triage_parser.add_argument(
        "--overwrite-baseline",
        action="store_true",
        help="Allow --save-baseline to replace an existing baseline file.",
    )
    triage_parser.add_argument(
        "--default-year",
        type=int,
        default=None,
        help="Year assumed for classic BSD syslog lines (default: current UTC year).",
    )
    triage_parser.add_argument(
        "--include-other",
        action="store_true",
        help="Keep unmatched auth.log lines (event_type='other') in the timeline.",
    )
    triage_parser.add_argument(
        "--failed-threshold",
        type=int,
        default=5,
        help="Failed SSH logins per IP within window to flag (default: 5).",
    )
    triage_parser.add_argument(
        "--spray-user-threshold",
        type=int,
        default=3,
        help="Distinct users targeted per IP within window to flag (default: 3).",
    )
    triage_parser.add_argument(
        "--sudo-fail-threshold",
        type=int,
        default=3,
        help="Failed sudo auth attempts per user within window to flag (default: 3).",
    )
    triage_parser.add_argument(
        "--window-minutes",
        type=int,
        default=10,
        help="Sliding window size in minutes (default: 10).",
    )
    triage_parser.add_argument(
        "--business-start",
        type=int,
        default=8,
        help="Business hours start hour in UTC, 0-23 (default: 8).",
    )
    triage_parser.add_argument(
        "--business-end",
        type=int,
        default=18,
        help="Business hours end hour in UTC, 1-24 (default: 18).",
    )
    triage_parser.add_argument(
        "--min-severity",
        choices=list(SEVERITY_ORDER.keys()),
        default="info",
        help="Lowest severity included in the timeline (default: info).",
    )
    triage_parser.add_argument(
        "--no-atime",
        action="store_true",
        help="Exclude file_accessed (atime) entries from the timeline.",
    )
    triage_parser.add_argument(
        "--fail-on-severity",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Return exit code 4 if any finding meets or exceeds this severity.",
    )
    triage_parser.set_defaults(func=_run_triage)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    """Parse CLI arguments, dispatch the subcommand, and return an exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())