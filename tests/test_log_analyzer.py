"""Tests for scripts/log_analyzer.py and scripts/report_generator.py.

The log fixture below is synthetic. It is written to pytest's tmp_path, so the
tests do not depend on data/drumline_ii_sample.log being present.
"""

from __future__ import annotations

import hashlib
import json

import pytest

import log_analyzer
import report_generator

SYNTHETIC_LOG = "\n".join(
    [
        "# synthetic fixture: comments and blank lines are skipped",
        "",
        '203.0.113.50 - - [19/Apr/2026:02:11:07 +0000] "GET /.env HTTP/1.1" 404 153 "-" "Gobuster/3.6"',
        "Apr 19 02:14:31 dmz-web-01 sshd[4121]: Failed password for invalid user admin from 203.0.113.50 port 51122 ssh2",
        "Apr 19 02:20:00 dmz-web-01 CRON[991]: (root) CMD (/usr/local/bin/rotate_logs.sh)",
        "Apr 19 03:02:10 dmz-web-01 named[812]: query: 4f9a1c7e2b8d03a6c5e1f7b9d2a4c6e8.cdn-telemetry-update.net IN TXT",
    ]
) + "\n"


@pytest.fixture()
def log_file(tmp_path):
    path = tmp_path / "sample.log"
    path.write_text(SYNTHETIC_LOG, encoding="utf-8")
    return path


def test_shannon_entropy_bounds():
    assert log_analyzer.shannon_entropy("") == 0.0
    assert log_analyzer.shannon_entropy("aaaaaaaa") == 0.0
    assert log_analyzer.shannon_entropy("abcd") == pytest.approx(2.0)


def test_extract_external_ips_drops_private_and_loopback():
    line = "src=10.24.12.18 dst=203.0.113.50 via 192.168.1.1 lo=127.0.0.1"
    assert log_analyzer.extract_external_ips(line) == ["203.0.113.50"]


def test_rule_ids_are_unique():
    rule_ids = [rule.rule_id for rule in log_analyzer.load_builtin_rules()]
    assert len(rule_ids) == len(set(rule_ids))


def test_analyze_log_file_detects_and_counts(log_file):
    result = log_analyzer.analyze_log_file(log_file)

    assert result["metrics"]["total_events_analyzed"] == 4
    assert [d["rule_id"] for d in result["detections"]] == ["DRL-001", "DRL-002", "DRL-008"]
    assert result["metrics"]["severity_breakdown"] == {"medium": 1, "high": 1, "critical": 1}
    assert result["iocs"]["external_ips"] == ["203.0.113.50"]
    assert result["iocs"]["suspicious_domains"] == ["cdn-telemetry-update.net"]


def test_evidence_hash_matches_file_contents(log_file):
    result = log_analyzer.analyze_log_file(log_file)
    assert result["evidence_sha256"] == hashlib.sha256(log_file.read_bytes()).hexdigest()


def test_benign_line_produces_no_detection(tmp_path):
    path = tmp_path / "benign.log"
    path.write_text("Apr 19 02:20:00 host CRON[991]: (root) CMD (/usr/local/bin/rotate_logs.sh)\n", encoding="utf-8")
    result = log_analyzer.analyze_log_file(path)
    assert result["metrics"]["total_detections"] == 0
    assert result["detections"] == []


def test_report_renders_findings_and_custody_hash(log_file):
    findings = json.loads(json.dumps(log_analyzer.analyze_log_file(log_file)))
    report = report_generator.render_markdown_report(findings, "INC-TEST-0001", "Unit Test", log_file)

    assert report.startswith("# Formal Security Incident Report — INC-TEST-0001")
    assert findings["evidence_sha256"] in report
    assert "| `EV-004` | **HIGH** | Initial Access | `T1110.004` |" in report
    # Only critical and high detections go in the raw evidence appendix.
    assert "### EV-003" not in report
    assert "### EV-006" in report
