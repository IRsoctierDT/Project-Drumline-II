#!/usr/bin/env python3
"""
Project Drumline II — Automated Multi-Source SOC Log Analyzer
Parses Nginx, OpenSSH auth.log, Sysmon Linux JSON, and Zeek DNS logs,
evaluates deterministic MITRE ATT&CK detection signatures + DNS Shannon entropy,
and outputs structured JSON findings for downstream report generation.

Zero third-party dependencies (Python 3.9+ stdlib only) for air-gapped IR jump boxes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    name: str
    severity: str
    mitre_id: str
    phase: str
    pattern: re.Pattern[str]


RULES: List[DetectionRule] = [
    DetectionRule(
        rule_id="DRL-001",
        name="Web Reconnaissance & Sensitive File Probing",
        severity="medium",
        mitre_id="T1595.003",
        phase="Reconnaissance",
        pattern=re.compile(r"(Gobuster|sqlmap|\.env|\.git/config|wp-login)", re.IGNORECASE),
    ),
    DetectionRule(
        rule_id="DRL-002",
        name="OpenSSH Brute-Force / Credential Stuffing Burst",
        severity="high",
        mitre_id="T1110.004",
        phase="Initial Access",
        pattern=re.compile(r"Failed password for (invalid user )?\S+ from (\d+\.\d+\.\d+\.\d+)"),
    ),
    DetectionRule(
        rule_id="DRL-003",
        name="Web Application Command Injection & Webshell Drop",
        severity="critical",
        mitre_id="T1190",
        phase="Initial Access",
        pattern=re.compile(r"(report_id=.*(%3B|;|\|\|).*(curl|wget|bash)|\.cache_sync\.php)", re.IGNORECASE),
    ),
    DetectionRule(
        rule_id="DRL-004",
        name="Web Server Spawning Interactive Shell",
        severity="critical",
        mitre_id="T1059.004",
        phase="Execution",
        pattern=re.compile(r"parent=(php-fpm|nginx|www-data).*(bash|sh -i|find / -perm|uname -a)"),
    ),
    DetectionRule(
        rule_id="DRL-005",
        name="Cron Script Tampering & SUID Privilege Escalation",
        severity="critical",
        mitre_id="T1548.001",
        phase="Privilege Escalation",
        pattern=re.compile(r"(nightly_archive\.sh|chmod\s+4755|/tmp/\.sh)"),
    ),
    DetectionRule(
        rule_id="DRL-006",
        name="Masqueraded Systemd Persistence Service",
        severity="high",
        mitre_id="T1543.002",
        phase="Persistence",
        pattern=re.compile(r"(systemd-journal-sync|authorized_keys|systemctl enable)"),
    ),
    DetectionRule(
        rule_id="DRL-007",
        name="Cross-Zone Service Account SSH Lateral Pivot",
        severity="critical",
        mitre_id="T1021.004",
        phase="Lateral Movement",
        pattern=re.compile(r"(Accepted publickey for svc-backup from 10\.24\.12\.18|pg_dump.*finance_ledger)"),
    ),
    DetectionRule(
        rule_id="DRL-008",
        name="High-Entropy DNS Tunneling & Staging Exfiltration",
        severity="critical",
        mitre_id="T1048.003",
        phase="Exfiltration",
        pattern=re.compile(r"([a-f0-9]{20,}\.cdn-telemetry-update\.net|45\.142\.212\.61|q3_payroll_archive\.tar\.gz\.enc)"),
    ),
]

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
DOMAIN_RE = re.compile(r"\b([a-z0-9-]{16,})\.([a-z0-9-]+\.[a-z]{2,})\b", re.IGNORECASE)


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character for DNS tunneling detection."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def extract_external_ips(line: str) -> List[str]:
    ips = set(IPV4_RE.findall(line))
    return sorted(
        ip for ip in ips
        if not (ip.startswith("10.") or ip.startswith("127.") or ip.startswith("192.168."))
    )


def analyze_log_file(input_path: Path) -> Dict[str, object]:
    detections: List[Dict[str, object]] = []
    severity_counts: Counter[str] = Counter()
    mitre_counts: Counter[str] = Counter()
    ioc_ips: set[str] = set()
    ioc_domains: set[str] = set()
    total_lines = 0

    with input_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            total_lines += 1

            matched_rule: Optional[DetectionRule] = None
            for rule in RULES:
                if rule.pattern.search(line):
                    matched_rule = rule
                    break

            # Secondary heuristic: detect high-entropy DNS labels (> 3.8 bits/char)
            entropy_hit = False
            for sub, root_domain in DOMAIN_RE.findall(line):
                if shannon_entropy(sub) >= 3.8:
                    entropy_hit = True
                    ioc_domains.add(root_domain.lower())

            if matched_rule or entropy_hit:
                ext_ips = extract_external_ips(line)
                ioc_ips.update(ext_ips)

                rule_id = matched_rule.rule_id if matched_rule else "DRL-ENTROPY"
                rule_name = matched_rule.name if matched_rule else "High-Entropy Subdomain Anomaly"
                severity = matched_rule.severity if matched_rule else "high"
                mitre_id = matched_rule.mitre_id if matched_rule else "T1048.003"
                phase = matched_rule.phase if matched_rule else "Exfiltration"

                severity_counts[severity] += 1
                mitre_counts[mitre_id] += 1
                detections.append(
                    {
                        "evidence_id": f"EV-{line_no:03d}",
                        "line_number": line_no,
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "severity": severity,
                        "mitre_id": mitre_id,
                        "phase": phase,
                        "external_ips": ext_ips,
                        "raw": line,
                    }
                )

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_file": str(input_path),
        "evidence_sha256": sha256_file(input_path),
        "metrics": {
            "total_events_analyzed": total_lines,
            "total_detections": len(detections),
            "severity_breakdown": dict(severity_counts),
            "mitre_technique_counts": dict(mitre_counts),
        },
        "iocs": {
            "external_ips": sorted(ioc_ips),
            "suspicious_domains": sorted(ioc_domains),
        },
        "detections": detections,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Drumline II — Automated SOC Log Analyzer")
    parser.add_argument("--input", required=True, type=Path, help="Path to raw multi-source log file")
    parser.add_argument("--output", required=True, type=Path, help="Path to write JSON triage findings")
    args = parser.parse_args()

    result = analyze_log_file(args.input)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")

    metrics = result["metrics"]
    print(
        f"[Drumline II] Analyzed {metrics['total_events_analyzed']} events | "
        f"Detections: {metrics['total_detections']} | SHA-256: {result['evidence_sha256'][:16]}..."
    )


if __name__ == "__main__":
    main()
