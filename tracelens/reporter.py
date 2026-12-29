"""
TraceLens - Module 6: CSV & Self-Contained HTML Report Generator
Exports evidence hashes, prioritized findings, and the unified UTC timeline
with CSV formula-injection protection and HTML XSS escaping.
"""

import csv
from datetime import datetime, timezone
import html
from pathlib import Path
from typing import Optional

# Characters that trigger formula evaluation in Excel / LibreOffice / Sheets.
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")

# Strict allowlists for CSS class tokens so untrusted strings never alter markup.
ALLOWED_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
ALLOWED_SOURCES = frozenset({"filesystem", "auth_log", "finding"})

HASH_CSV_FIELDS = [
    "relative_path",
    "algorithm",
    "sha256",
    "hashed_at_utc",
    "status",
    "error",
]

FINDING_CSV_FIELDS = [
    "finding_id",
    "severity",
    "rule_id",
    "title",
    "first_seen_utc",
    "last_seen_utc",
    "count",
    "source_ip",
    "users",
    "source_files",
    "line_numbers",
    "timestamp_assumed",
    "summary",
]

TIMELINE_CSV_FIELDS = [
    "timeline_id",
    "timestamp_utc",
    "timestamp_assumed",
    "source",
    "severity",
    "event_type",
    "artifact",
    "user",
    "source_ip",
    "reference_id",
    "summary",
]

REPORT_CSS = """
:root {
  --bg: #f4f6f9;
  --surface: #ffffff;
  --border: #d9e1ec;
  --text: #1b2430;
  --muted: #5a677a;
  --header-bg: #111827;
  --header-text: #f9fafb;
  --accent: #2563eb;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.45;
}
header {
  background: var(--header-bg);
  color: var(--header-text);
  padding: 1.5rem 2rem;
}
header h1 { margin: 0 0 0.35rem; font-size: 1.5rem; }
header p { margin: 0.15rem 0; color: #cbd5e1; font-size: 0.9rem; }
main { max-width: 1280px; margin: 0 auto; padding: 1.5rem; }
.alert-banner {
  background: #fef3c7;
  border: 1px solid #f59e0b;
  border-left: 5px solid #d97706;
  color: #78350f;
  padding: 0.85rem 1rem;
  border-radius: 6px;
  margin-bottom: 1.25rem;
  font-size: 0.9rem;
}
.cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 1rem;
  margin-bottom: 1.5rem;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1rem 1.2rem;
}
.card .label {
  font-size: 0.78rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}
.card .value {
  font-size: 1.75rem;
  font-weight: 700;
  margin-top: 0.25rem;
}
.card .note { font-size: 0.8rem; color: var(--muted); margin-top: 0.2rem; }
section {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1.25rem;
  margin-bottom: 1.5rem;
}
section h2 {
  margin: 0 0 0.25rem;
  font-size: 1.15rem;
}
.section-sub {
  margin: 0 0 0.9rem;
  color: var(--muted);
  font-size: 0.85rem;
}
.table-wrap { overflow-x: auto; }
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
}
th, td {
  text-align: left;
  padding: 0.55rem 0.65rem;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  background: #f1f5f9;
  font-weight: 600;
  white-space: nowrap;
}
tr:last-child td { border-bottom: none; }
code, .mono {
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 0.8rem;
}
.hash { overflow-wrap: anywhere; max-width: 300px; }
.sub { color: var(--muted); font-size: 0.78rem; margin-top: 0.15rem; }
.badge {
  display: inline-block;
  padding: 0.15rem 0.45rem;
  border-radius: 4px;
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.03em;
  white-space: nowrap;
}
.sev-critical { background: #fee2e2; color: #991b1b; }
.sev-high { background: #ffedd5; color: #9a3412; }
.sev-medium { background: #fef3c7; color: #92400e; }
.sev-low { background: #dbeafe; color: #1e40af; }
.sev-info { background: #e2e8f0; color: #334155; }
.src-filesystem { background: #e0e7ff; color: #3730a3; }
.src-auth_log { background: #f1f5f9; color: #334155; }
.src-finding { background: #fce7f3; color: #9d174d; }
.status-ok { background: #dcfce7; color: #166534; }
.status-error { background: #fee2e2; color: #991b1b; }
.tag-assumed {
  display: inline-block;
  margin-top: 0.2rem;
  padding: 0.1rem 0.35rem;
  border-radius: 3px;
  background: #fef3c7;
  color: #92400e;
  font-size: 0.68rem;
  font-weight: 600;
}
.empty { color: var(--muted); font-style: italic; text-align: center; padding: 1rem; }
footer {
  max-width: 1280px;
  margin: 0 auto 2rem;
  padding: 0 1.5rem;
  color: var(--muted);
  font-size: 0.8rem;
}
@media print {
  body { background: #ffffff; }
  section, .card { break-inside: avoid; }
}
"""


def _sanitize_csv_cell(value: object) -> str:
    """Convert a value to text and neutralize leading spreadsheet formula triggers."""
    if value is None:
        return ""
    if isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, (list, tuple)):
        text = ", ".join(str(item) for item in value if item is not None)
    else:
        text = str(value)

    # Prefix with a single quote if text starts with a formula character,
    # including after leading spaces (e.g., "  =CMD|...").
    stripped = text.lstrip(" ")
    if text.startswith(CSV_FORMULA_PREFIXES) or stripped.startswith(
        CSV_FORMULA_PREFIXES
    ):
        return "'" + text
    return text


def _write_csv(output_path: Path, fieldnames: list[str], rows: list[dict]) -> Path:
    """Write a UTF-8 CSV file with sanitized cells and explicit column ordering."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # newline="" prevents Python on Windows from turning \r\n into \r\r\n blank rows.
    with output_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            safe_row = {
                col: _sanitize_csv_cell(row.get(col)) for col in fieldnames
            }
            writer.writerow(safe_row)

    return output_path


def _esc(value: object) -> str:
    """HTML-escape any untrusted value, including single and double quotes."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _safe_token(value: Optional[str], allowed: frozenset[str], default: str) -> str:
    """Validate a CSS class token strictly against an allowlist."""
    normalized = (value or "").strip().lower()
    return normalized if normalized in allowed else default


def _format_evidence_pointer(source_files: list[str], line_numbers: list[int]) -> str:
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


def write_csv_reports(
    output_dir: Path,
    hashes: list[dict],
    findings: list[dict],
    timeline: list[dict],
) -> dict[str, Path]:
    """Export hashes.csv, findings.csv, and timeline.csv into output_dir."""
    hashes_path = _write_csv(output_dir / "hashes.csv", HASH_CSV_FIELDS, hashes)
    findings_path = _write_csv(
        output_dir / "findings.csv", FINDING_CSV_FIELDS, findings
    )
    timeline_path = _write_csv(
        output_dir / "timeline.csv", TIMELINE_CSV_FIELDS, timeline
    )
    return {
        "hashes": hashes_path,
        "findings": findings_path,
        "timeline": timeline_path,
    }


def _render_findings_rows(findings: list[dict]) -> str:
    """Render escaped HTML table rows for prioritized triage findings."""
    if not findings:
        return '<tr><td class="empty" colspan="8">No suspicious activity flagged with the current rules.</td></tr>'

    rows_html: list[str] = []
    for finding in findings:
        sev_cls = _safe_token(finding.get("severity"), ALLOWED_SEVERITIES, "info")
        sev_label = _esc(finding.get("severity") or "info")
        first_seen = finding.get("first_seen_utc") or "—"
        last_seen = finding.get("last_seen_utc")
        time_html = f'<span class="mono">{_esc(first_seen)}</span>'
        if last_seen and last_seen != first_seen:
            time_html += f'<div class="sub mono">to {_esc(last_seen)}</div>'
        if finding.get("timestamp_assumed"):
            time_html += '<div><span class="tag-assumed">ASSUMED UTC</span></div>'

        users_text = ", ".join(finding.get("users") or []) or "—"
        source_ip_text = finding.get("source_ip") or "—"
        evidence_ref = _format_evidence_pointer(
            finding.get("source_files") or [],
            finding.get("line_numbers") or [],
        )

        rows_html.append(
            "<tr>"
            f'<td class="mono">{_esc(finding.get("finding_id") or "—")}</td>'
            f'<td><span class="badge sev-{sev_cls}">{sev_label}</span></td>'
            f'<td class="mono">{_esc(finding.get("rule_id") or "—")}</td>'
            f'<td><strong>{_esc(finding.get("title") or "Alert")}</strong>'
            f'<div class="sub">{_esc(finding.get("summary") or "")}</div></td>'
            f"<td>{time_html}</td>"
            f'<td>{_esc(finding.get("count", 0))}</td>'
            f'<td>{_esc(users_text)}'
            f'<div class="sub mono">IP: {_esc(source_ip_text)}</div></td>'
            f'<td class="mono">{_esc(evidence_ref)}</td>'
            "</tr>"
        )
    return "\n".join(rows_html)


def _render_hash_rows(
    hashes: list[dict], metadata_by_path: dict[str, dict]
) -> str:
    """Render escaped HTML table rows for SHA-256 hashes and optional metadata."""
    if not hashes:
        return '<tr><td class="empty" colspan="7">No regular files found in the evidence directory.</td></tr>'

    rows_html: list[str] = []
    for record in hashes:
        rel_path = record.get("relative_path") or "unknown"
        meta = metadata_by_path.get(rel_path, {})
        size_bytes = meta.get("size_bytes")
        size_text = str(size_bytes) if size_bytes is not None else "—"
        perms_text = meta.get("permissions_octal") or "—"
        modified_text = meta.get("modified_utc") or "—"

        status_raw = (record.get("status") or "error").strip().lower()
        status_cls = "ok" if status_raw == "ok" else "error"
        status_html = f'<span class="badge status-{status_cls}">{_esc(record.get("status") or "error")}</span>'
        if record.get("error"):
            status_html += f'<div class="sub">{_esc(record.get("error"))}</div>'

        rows_html.append(
            "<tr>"
            f'<td class="mono">{_esc(rel_path)}</td>'
            f'<td class="mono">{_esc(size_text)}</td>'
            f'<td class="mono">{_esc(perms_text)}</td>'
            f'<td class="mono">{_esc(modified_text)}</td>'
            f'<td>{_esc(record.get("algorithm") or "SHA-256")}</td>'
            f'<td class="mono hash">{_esc(record.get("sha256") or "—")}</td>'
            f"<td>{status_html}</td>"
            "</tr>"
        )
    return "\n".join(rows_html)


def _render_timeline_rows(timeline: list[dict]) -> str:
    """Render escaped HTML table rows for the unified UTC timeline."""
    if not timeline:
        return '<tr><td class="empty" colspan="9">No timeline events matched the selected filters.</td></tr>'

    rows_html: list[str] = []
    for entry in timeline:
        src_cls = _safe_token(entry.get("source"), ALLOWED_SOURCES, "auth_log")
        sev_cls = _safe_token(entry.get("severity"), ALLOWED_SEVERITIES, "info")

        ts_html = f'<span class="mono">{_esc(entry.get("timestamp_utc") or "—")}</span>'
        if entry.get("timestamp_assumed"):
            ts_html += '<div><span class="tag-assumed">ASSUMED UTC</span></div>'

        rows_html.append(
            "<tr>"
            f'<td class="mono">{_esc(entry.get("timeline_id") or "—")}</td>'
            f"<td>{ts_html}</td>"
            f'<td><span class="badge src-{src_cls}">{_esc(entry.get("source") or "unknown")}</span></td>'
            f'<td><span class="badge sev-{sev_cls}">{_esc(entry.get("severity") or "info")}</span></td>'
            f'<td class="mono">{_esc(entry.get("event_type") or "—")}</td>'
            f'<td class="mono">{_esc(entry.get("artifact") or "—")}</td>'
            f'<td>{_esc(entry.get("user") or "—")}</td>'
            f'<td class="mono">{_esc(entry.get("source_ip") or "—")}</td>'
            f'<td>{_esc(entry.get("summary") or "")}'
            f'<div class="sub mono">Ref: {_esc(entry.get("reference_id") or "—")}</div></td>'
            "</tr>"
        )
    return "\n".join(rows_html)


def build_html_report(
    case_name: str,
    hashes: list[dict],
    findings: list[dict],
    timeline: list[dict],
    metadata_records: Optional[list[dict]] = None,
    generated_at_utc: Optional[str] = None,
) -> str:
    """Build a self-contained, static, XSS-safe HTML triage report string."""
    generated = generated_at_utc or datetime.now(timezone.utc).isoformat()

    metadata_by_path: dict[str, dict] = {}
    for record in metadata_records or []:
        rel_path = record.get("relative_path")
        if rel_path:
            metadata_by_path[rel_path] = record

    total_files = len(hashes)
    hash_error_count = sum(1 for r in hashes if r.get("status") != "ok")
    total_findings = len(findings)
    critical_count = sum(
        1 for f in findings if (f.get("severity") or "").lower() == "critical"
    )
    high_count = sum(
        1 for f in findings if (f.get("severity") or "").lower() == "high"
    )
    total_timeline = len(timeline)
    assumed_count = sum(1 for e in timeline if e.get("timestamp_assumed"))

    earliest_utc = timeline[0]["timestamp_utc"] if timeline else None
    latest_utc = timeline[-1]["timestamp_utc"] if timeline else None
    if earliest_utc and latest_utc:
        time_bounds = f"{_esc(earliest_utc)} to {_esc(latest_utc)}"
    else:
        time_bounds = "No timeline events"

    warnings: list[str] = []
    if assumed_count:
        warnings.append(
            f"{assumed_count} timeline entr{'y' if assumed_count == 1 else 'ies'} "
            "came from BSD syslog lines without a year or timezone (assumed UTC)."
        )
    if hash_error_count:
        warnings.append(
            f"{hash_error_count} evidence file{'s' if hash_error_count != 1 else ''} "
            "failed SHA-256 hashing; review the status column below."
        )
    warning_banner = (
        f'<div class="alert-banner"><strong>Analyst Caveat:</strong> {_esc(" ".join(warnings))}</div>'
        if warnings
        else ""
    )

    findings_rows = _render_findings_rows(findings)
    hash_rows = _render_hash_rows(hashes, metadata_by_path)
    timeline_rows = _render_timeline_rows(timeline)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">
  <title>TraceLens Report - {_esc(case_name)}</title>
  <style>{REPORT_CSS}</style>
</head>
<body>
  <header>
    <h1>TraceLens Forensic Triage Report</h1>
    <p>Target: <strong>{_esc(case_name)}</strong></p>
    <p>Generated (UTC): <span class="mono">{_esc(generated)}</span></p>
  </header>
  <main>
    {warning_banner}
    <div class="cards">
      <div class="card">
        <div class="label">Evidence Files Hashed</div>
        <div class="value">{total_files}</div>
        <div class="note">{hash_error_count} error(s)</div>
      </div>
      <div class="card">
        <div class="label">Critical Findings</div>
        <div class="value">{critical_count}</div>
        <div class="note">Investigate immediately</div>
      </div>
      <div class="card">
        <div class="label">High Findings</div>
        <div class="value">{high_count}</div>
        <div class="note">{total_findings} total alert(s)</div>
      </div>
      <div class="card">
        <div class="label">Timeline Events</div>
        <div class="value">{total_timeline}</div>
        <div class="note">{assumed_count} assumed UTC</div>
      </div>
    </div>

    <section>
      <h2>1. Prioritized Findings</h2>
      <p class="section-sub">Sorted by severity (critical to low) and first-seen UTC timestamp.</p>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Severity</th>
              <th>Rule</th>
              <th>Finding &amp; Summary</th>
              <th>Window (UTC)</th>
              <th>Count</th>
              <th>Users / IP</th>
              <th>Evidence Pointer</th>
            </tr>
          </thead>
          <tbody>
            {findings_rows}
          </tbody>
        </table>
      </div>
    </section>

    <section>
      <h2>2. Evidence Integrity Manifest (SHA-256)</h2>
      <p class="section-sub">Compare these digests against acquisition-time hashes to verify files have not changed.</p>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Relative Path</th>
              <th>Size (bytes)</th>
              <th>Mode</th>
              <th>Modified (UTC)</th>
              <th>Algorithm</th>
              <th>SHA-256 Digest</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {hash_rows}
          </tbody>
        </table>
      </div>
    </section>

    <section>
      <h2>3. Unified UTC Timeline</h2>
      <p class="section-sub">Range: <span class="mono">{time_bounds}</span></p>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Timestamp (UTC)</th>
              <th>Source</th>
              <th>Severity</th>
              <th>Event Type</th>
              <th>Artifact</th>
              <th>User</th>
              <th>Source IP</th>
              <th>Summary / Ref</th>
            </tr>
          </thead>
          <tbody>
            {timeline_rows}
          </tbody>
        </table>
      </div>
    </section>
  </main>
  <footer>
    <p>Generated by TraceLens (Python standard library, static HTML with scripts disabled via Content-Security-Policy). All timestamps are normalized to ISO-8601 UTC.</p>
  </footer>
</body>
</html>
"""


def write_html_report(
    output_path: Path,
    case_name: str,
    hashes: list[dict],
    findings: list[dict],
    timeline: list[dict],
    metadata_records: Optional[list[dict]] = None,
    generated_at_utc: Optional[str] = None,
) -> Path:
    """Write the self-contained HTML triage report to disk as UTF-8."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    html_content = build_html_report(
        case_name=case_name,
        hashes=hashes,
        findings=findings,
        timeline=timeline,
        metadata_records=metadata_records,
        generated_at_utc=generated_at_utc,
    )
    with output_path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(html_content)
    return output_path


if __name__ == "__main__":
    import argparse
    from tracelens.auth_parser import parse_auth_log
    from tracelens.detector import detect_suspicious_activity
    from tracelens.hasher import collect_hashes
    from tracelens.metadata import collect_metadata
    from tracelens.timeline import build_timeline

    parser = argparse.ArgumentParser(
        description="Generate safe CSV and HTML triage reports for an evidence directory."
    )
    parser.add_argument("evidence_dir", help="Directory containing evidence files.")
    parser.add_argument(
        "--auth-log",
        action="append",
        default=None,
        help="Path to an auth.log file (repeatable). Defaults to *.log in evidence_dir.",
    )
    parser.add_argument(
        "--out-dir",
        default="reports",
        help="Output directory outside evidence_dir (default: reports).",
    )
    parser.add_argument(
        "--format",
        choices=["html", "csv", "both"],
        default="both",
        help="Report format to generate (default: both).",
    )
    parser.add_argument(
        "--min-severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="info",
        help="Lowest severity to include in the timeline (default: info).",
    )
    parser.add_argument(
        "--no-atime",
        action="store_true",
        help="Exclude file_accessed (atime) entries from the timeline.",
    )
    args = parser.parse_args()

    evidence_path = Path(args.evidence_dir).resolve()
    out_dir = Path(args.out_dir).resolve()

    # Preservation order: capture metadata before reading contents for hashing or parsing.
    metadata_records = collect_metadata(evidence_path)
    hashes = collect_hashes(evidence_path)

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

    if args.format in ("csv", "both"):
        csv_paths = write_csv_reports(out_dir, hashes, findings, timeline)
        for name, path in csv_paths.items():
            print(f"Wrote {name} CSV: {path}")

    if args.format in ("html", "both"):
        html_path = write_html_report(
            output_path=out_dir / "tracelens_report.html",
            case_name=evidence_path.name,
            hashes=hashes,
            findings=findings,
            timeline=timeline,
            metadata_records=metadata_records,
        )
        print(f"Wrote HTML report: {html_path}")
