"""Deterministic Markdown reports for release evidence."""
from __future__ import annotations

import html
import unicodedata
from typing import Any


def _cell(value: Any) -> str:
    # Prevent control characters, new rows, HTML and Markdown punctuation
    # from changing report structure. No artifact bytes enter the report.
    clean = "".join(
        f"\\u{ord(c):04x}" if unicodedata.category(c) in {"Cc", "Cf", "Zl", "Zp"} else c
        for c in str(value)
    )
    escaped = html.escape(clean, quote=True)
    punctuation = "\\`*_{}[]()!|~#"
    return "".join("\\" + c if c in punctuation else c for c in escaped)


def render_markdown(report: dict[str, Any]) -> str:
    """Render the v1 verification result as a stable Markdown document.

    The normal report retains all artifact hashes and findings; a Markdown
    render includes them without interpreting evidence as HTML or Markdown.
    The caller can retain or redirect the returned text outside staging.
    """
    artifacts = report["artifacts"]
    findings = report["findings"]
    lines = [
        "# RelicGate release verification",
        "",
        f"- Status: **{_cell(report['status'].upper())}**",
        f"- Checked artifacts: {len(artifacts)}",
        f"- Findings: {len(findings)}",
        "",
        "Consistency check only. No provenance, signature, or complete SBOM validation is performed.",
        "",
        "## Artifact inventory",
        "",
    ]
    if artifacts:
        lines.extend([
            "| Path | Status | Bytes | Expected SHA-256 | Observed SHA-256 |",
            "| --- | --- | ---: | --- | --- |",
        ])
        for artifact in artifacts:
            cells = [artifact["path"], artifact["status"], artifact.get("size_bytes", "—"),
                     artifact["expected_sha256"], artifact.get("actual_sha256", "—")]
            lines.append("| " + " | ".join(_cell(v) for v in cells) + " |")
    else:
        lines.append("No artifacts were checked.")
    lines.extend(["", "## Policy findings", ""])
    if findings:
        lines.extend(["| Code | Path | Description |", "| --- | --- | --- |"])
        for finding in findings:
            lines.append("| " + " | ".join(_cell(finding[k]) for k in ("code", "path", "message")) + " |")
    else:
        lines.append("No findings.")
    lines.extend(["", "## SBOM metadata", ""])
    sbom = report["sbom"]
    if sbom:
        lines.append(f"{_cell(sbom['format'])} {_cell(sbom['version'])}: {sbom['entries']} entries (basic metadata only).")
    else:
        lines.append("Not verified or no SBOM check requested.")
    return "\n".join(lines) + "\n"


def render_jsonl(report: dict[str, Any]) -> str:
    """Deterministic newline-delimited records suitable for local ingestion.

    The summary comes first; artifacts and findings remain distinct records.
    All data is JSON encoded and no raw artifact bytes are included.
    """
    import json

    records = [{
        "record_type": "summary", "schema": "relicgate/report-jsonl/v1",
        "status": report["status"], "artifacts": len(report["artifacts"]),
        "findings": len(report["findings"]), "sbom": report["sbom"],
    }]
    records.extend({"record_type": "artifact", **row} for row in report["artifacts"])
    records.extend({"record_type": "finding", **row} for row in report["findings"])
    return "".join(json.dumps(row, sort_keys=True, ensure_ascii=True) + "\n" for row in records)
