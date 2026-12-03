# Project Drumline II — SOC Incident Response & Automated Log Analysis

[![Compliance Ready](https://img.shields.io/badge/Compliance-SOC2%20%7C%20ISO27001%20%7C%20NIST%20800--61-blue)](#audit--compliance-alignment)
[![Framework](https://img.shields.io/badge/Mapping-MITRE%20ATT%26CK%20v15-slate)](#repository-structure)

An end-to-end Security Operations Center (SOC) incident response repository combining multi-source forensic log analysis, standardized compliance templates, automated Python triage and reporting scripts, and a real-time interactive security metrics dashboard.

---

## Dashboard Preview

**Live preview:** https://irsoctierdt.github.io/Project-Drumline-II/

The hosted preview is a static build with no backend. Everything runs in the browser except the live threat-intelligence panel, which needs the local server (`npm run dev`) to reach the CISA KEV and MITRE ATT&CK feeds.

![Security overview](docs/preview/overview.png)

![Log analysis](docs/preview/log-analysis.png)

![Incident report](docs/preview/incident-report.png)

The preview is built and published by [`.github/workflows/pages.yml`](.github/workflows/pages.yml) (`npm run build:preview`).

---

## What did you build?

**Project Drumline II** is a structured incident response toolkit and real-time visualization workbench built around a multi-stage Linux web-to-database intrusion corpus (`INC-2026-0419`). The repository delivers four integrated layers:

1. **Multi-Source Log Analysis Engine (`scripts/log_analyzer.py` + Web Rule Engine):** Parses Nginx access logs, OpenSSH `auth.log`, Sysmon for Linux JSON telemetry, and Zeek DNS logs against deterministic MITRE ATT&CK signatures and Shannon entropy DNS-tunneling heuristics.
2. **Automated Compliance Reporting (`scripts/report_generator.py`):** Ingests structured triage JSON, computes SHA-256 chain-of-custody hashes for raw evidence files, and generates audit-ready Markdown incident reports tailored to both executive stakeholders and Tier 2/3 engineers.
3. **Standardized IR Templates (`templates/`):** Reusable incident report and forensic chain-of-custody templates aligned with **NIST SP 800-61 Rev. 2**, **ISO/IEC 27035**, and **SOC 2 CC7.4** audit requirements.
4. **Real-Time Security Dashboard (`src/`):** A fluid React + TypeScript workbench featuring live intrusion timeline replay, interactive raw-evidence inspection, dual-audience report mode (Executive Brief vs. Technical Deep-Dive), and browser-based custom log ingestion.

---

## What security problem did it solve?

In operational SOC environments, Tier 1 and Tier 2 analysts routinely lose 45–90 minutes per incident stitching raw telemetry across disparate log formats (`nginx`, `sshd`, EDR JSON, DNS) and manually transcribing findings into inconsistent Word documents or ticket comments. This causes three concrete operational failures:

- **Delayed Containment:** Cross-host attack chains (e.g., DMZ command injection leading to internal database lateral movement) remain obscured when logs are reviewed in isolation.
- **Audit & Compliance Drift:** Inconsistent evidence timestamps, missing SHA-256 integrity hashes, and ad-hoc report formats create friction during SOC 2, PCI-DSS, and external regulatory audits.
- **Executive Communication Gaps:** Highly technical raw logs fail to convey business impact, blast radius, and prioritized remediation timelines to leadership and legal counsel.

Drumline II standardizes triage, correlates multi-source artifacts into a single MITRE ATT&CK kill-chain timeline, and enforces deterministic evidence hashing and structured reporting from raw log ingestion to executive handoff.

---

## What tradeoffs did you make?

| Area | Design Choice | Tradeoff Accepted |
| :--- | :--- | :--- |
| **Detection Engine** | Deterministic regex signatures + Shannon entropy heuristics (`log_analyzer.py`) | Zero external ML dependencies and 100% explainable audit trails, at the cost of lower sensitivity to novel obfuscated payloads compared to behavioral UEBA models. |
| **Python Runtime** | Python 3 standard library only (`re`, `json`, `hashlib`, `math`, `argparse`) | Runs immediately in air-gapped or locked-down forensic jump boxes without `pip` installs, sacrificing third-party YAML/Sigma parser convenience. |
| **Telemetry Storage** | File-based NDJSON/log ingestion + client-side browser evaluation | Eliminates SIEM infrastructure overhead for portable IR reviews and audits, trading away multi-terabyte historical indexing speed. |
| **Report Format** | Version-controllable Markdown templates + structured JSON outputs | Enables Git diffing, automated PR reviews, and CI compliance checks, requiring a lightweight export step for stakeholders who prefer PDFs. |

---

## What would you improve?

1. **Native Sigma & YARA Rule Ingestion:** Extend `scripts/log_analyzer.py` to compile open-source Sigma rules directly into evaluation pipelines so detection engineers can reuse community rule packs without manual regex translation.
2. **Threat Intelligence Enrichment:** Add optional asynchronous API enrichment (VirusTotal, AbuseIPDB, GreyNoise, MISP) with local caching to score external IOCs automatically during triage.
3. **SOAR Webhook Integrations:** Wire high-confidence rules (`DRL-003`, `DRL-007`, `DRL-008`) to automated containment webhooks (EDR host isolation, firewall IP blocklists, PagerDuty/Jira ticket creation) with human-in-the-loop approval gates.
4. **Streaming Collector Support:** Introduce an optional Kafka/Vector collector sidecar and persistent OpenSearch/ClickHouse backend for continuous 24/7 production telemetry ingestion beyond forensic snapshots.

---

## Repository Structure

```text
project-drumline-ii/
├── README.md                                  # Architecture, tradeoffs, and audit guide
├── data/
│   └── drumline_ii_sample.log                 # Multi-source raw telemetry corpus (INC-2026-0419)
├── docs/
│   └── ANALYSIS_NOTES.md                      # Analyst forensic scratchpad & methodology
├── scripts/
│   ├── log_analyzer.py                        # Automated CLI log parser & MITRE detector
│   └── report_generator.py                    # Automated Markdown report & SHA-256 hash builder
├── templates/
│   ├── incident_report_template.md            # Formal NIST 800-61 incident report template
│   └── evidence_chain_of_custody.md           # Forensic evidence custody & integrity log
└── src/                                       # Real-time SOC visualization dashboard
```

---

## Quickstart (Python Automation)

```bash
# 1. Run automated log triage and extract MITRE detections + IOCs
python3 scripts/log_analyzer.py \
  --input data/drumline_ii_sample.log \
  --output artifacts/triage_findings.json

# 2. Generate formal audit-ready Markdown incident report with SHA-256 custody hash
python3 scripts/report_generator.py \
  --findings artifacts/triage_findings.json \
  --raw-log data/drumline_ii_sample.log \
  --incident-id INC-2026-0419 \
  --output docs/INCIDENT_REPORT_INC-2026-0419.md
```

---

## Testing

Unit tests use [pytest](https://docs.pytest.org) and live in `tests/`. Settings are in `pytest.ini`.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python3 -m pytest
```

`tests/test_log_analyzer.py` covers the detection rules, entropy heuristic, IOC extraction, evidence hashing and report rendering. It uses a synthetic log written to a temporary directory, so it does not need `data/drumline_ii_sample.log`.

### Run/debug configurations

| IDE | Location | Configurations |
|---|---|---|
| VS Code / Cursor | `.vscode/launch.json` | Dev server, Open dashboard in Chrome, Tests (pytest), Log analyzer, Report generator |
| PyCharm / WebStorm | `.run/*.run.xml` | Dev server, Tests (pytest), Log analyzer, Report generator |

---

## Audit & Compliance Alignment

- **NIST SP 800-61 Rev. 2:** Separates Detection & Analysis, Containment/Eradication/Recovery, and Post-Incident Lessons Learned.
- **SOC 2 Trust Services Criteria (CC7.3 / CC7.4):** Provides verifiable timestamps, deterministic detection logic, evidence SHA-256 hashes, and owner-assigned remediation tracking.
- **MITRE ATT&CK Mapping:** Every high-severity finding maps directly to tactic, technique ID, raw evidence line, and compensating control.
