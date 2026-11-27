#!/usr/bin/env python3
"""
Project Drumline II — Automated Incident Report Generator
Transforms JSON triage findings from log_analyzer.py into an audit-ready
NIST SP 800-61 Markdown incident report with cryptographic chain-of-custody metadata.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def render_markdown_report(
    findings: Dict[str, Any],
    incident_id: str,
    analyst: str,
    raw_log_path: Path | None,
) -> str:
    metrics = findings.get("metrics", {})
    sev = metrics.get("severity_breakdown", {})
    detections: List[Dict[str, Any]] = findings.get("detections", [])
    iocs = findings.get("iocs", {})

    custody_hash = (
        compute_sha256(raw_log_path)
        if raw_log_path and raw_log_path.exists()
        else findings.get("evidence_sha256", "UNAVAILABLE")
    )

    lines = [
        f"# Formal Security Incident Report — {incident_id}",
        "",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- **Lead Analyst:** {analyst}",
        f"- **Source Telemetry:** `{findings.get('source_file', 'unknown')}`",
        f"- **Evidence SHA-256:** `{custody_hash}`",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        (
            f"Automated triage processed **{metrics.get('total_events_analyzed', 0)} log records** "
            f"and identified **{metrics.get('total_detections', 0)} security detections** "
            f"({sev.get('critical', 0)} Critical, {sev.get('high', 0)} High, {sev.get('medium', 0)} Medium). "
            "Suspicious indicators span initial web application exploitation, local privilege escalation, "
            "lateral SSH movement, and encrypted data exfiltration."
        ),
        "",
        "## 2. Indicators of Compromise (IOCs)",
        f"- **External IP Addresses:** {', '.join(f'`{ip}`' for ip in iocs.get('external_ips', [])) or 'None'}",
        f"- **Suspicious Domains:** {', '.join(f'`{d}`' for d in iocs.get('suspicious_domains', [])) or 'None'}",
        "",
        "## 3. Correlated Detection Timeline",
        "| Evidence ID | Severity | Phase | MITRE ATT&CK | Detection Rule |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]

    for det in detections:
        lines.append(
            f"| `{det['evidence_id']}` | **{det['severity'].upper()}** | "
            f"{det['phase']} | `{det['mitre_id']}` | {det['rule_name']} |"
        )

    lines.extend(
        [
            "",
            "## 4. Recommended Containment & Remediation Actions",
            "1. **Immediate (0–24h):** Isolate impacted DMZ web host, block external C2 IPs/domains at perimeter firewall and DNS RPZ, and revoke reused service SSH keys.",
            "2. **Short-Term (1–14d):** Patch command injection vulnerability, enforce 0700 permissions on root cron scripts, and block DMZ-to-Database SSH routing.",
            "3. **Long-Term (30–90d):** Transition static service keys to ephemeral SSH certificates and enable automated EDR containment hooks.",
            "",
            "## 5. Raw Evidence Appendix",
        ]
    )

    for det in detections:
        if det["severity"] in {"critical", "high"}:
            lines.append(f"### {det['evidence_id']} — {det['rule_name']} (`{det['mitre_id']}`)")
            lines.append("```text")
            lines.append(det["raw"])
            lines.append("```")
            lines.append("")

    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Drumline II — Automated Incident Report Generator")
    parser.add_argument("--findings", required=True, type=Path, help="JSON output from log_analyzer.py")
    parser.add_argument("--raw-log", required=False, type=Path, help="Original raw log file for SHA-256 verification")
    parser.add_argument("--incident-id", default="INC-2026-0419", help="Formal SOC ticket identifier")
    parser.add_argument("--analyst", default="SOC Tier 2 — Incident Response Unit", help="Assigned analyst or unit")
    parser.add_argument("--output", required=True, type=Path, help="Destination Markdown report path")
    args = parser.parse_args()

    findings = json.loads(args.findings.read_text(encoding="utf-8"))
    report_md = render_markdown_report(findings, args.incident_id, args.analyst, args.raw_log)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(report_md, encoding="utf-8")
    print(f"[Drumline II] Formal report written to {args.output}")


if __name__ == "__main__":
    main()
