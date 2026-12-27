# Project Drumline II — SOC Incident Response & Automated Log Analysis

[![Compliance Ready](https://img.shields.io/badge/Compliance-SOC2%20%7C%20ISO27001%20%7C%20NIST%20800--61-blue)](#audit--compliance-alignment)
[![Framework](https://img.shields.io/badge/Mapping-MITRE%20ATT%26CK%20v15-slate)](#repository-structure)

An end-to-end Security Operations Center (SOC) incident response repository combining multi-source forensic log analysis, standardized compliance templates, automated Python triage and reporting scripts, and a real-time interactive security metrics dashboard.

---

## Dashboard Preview

**Live preview:** https://irsoctierdt.github.io/Project-Drumline-II/

The hosted preview is a static build with no backend. The dashboards, log analysis and reports run in the browser. Features that call the project's server need a local run (`npm run dev`): the live threat-intelligence panel, the automation operations view (enrichment, SOAR queue, streaming status) and voice-note transcription.

![Security overview](docs/preview/overview.png)

![Log analysis](docs/preview/log-analysis.png)

![Incident report](docs/preview/incident-report.png)

The preview is built and published by [`.github/workflows/pages.yml`](.github/workflows/pages.yml) (`npm run build:preview`).

---

## What did you build?

**Project Drumline II** is a structured incident response toolkit and real-time visualization workbench built around a multi-stage Linux web-to-database intrusion corpus (`INC-2026-0419`). The repository delivers four integrated layers:

1. **Multi-Source Log Analysis Engine with Native Sigma & YARA Ingestion (`scripts/log_analyzer.py` + `rules/`):** Parses Nginx access logs, OpenSSH `auth.log`, Sysmon for Linux JSON telemetry, and Zeek DNS logs against deterministic MITRE ATT&CK signatures, Shannon entropy DNS-tunneling heuristics, community **Sigma YAML** detection rules (`rules/sigma/`), and **YARA** artifact signatures (`rules/yara/`).
2. **Asynchronous Threat Intelligence Enrichment (`scripts/threat_enrichment.py` + `/api/enrichment/score`):** Concurrently scores public IPv4 and domain IOCs against **VirusTotal**, **AbuseIPDB**, **GreyNoise**, and **MISP** with local TTL caching (SQLite on CLI, in-memory cache on backend) and strict private-network blocking.
3. **Human-in-the-Loop SOAR Containment Webhooks (`scripts/soar_dispatcher.py` + `/api/soar/*`):** Maps high-confidence detections (`DRL-003`, `DRL-007`, `DRL-008`) to automated EDR host isolation, perimeter firewall blocklists, PagerDuty pages, and Jira incident tickets gated behind explicit analyst approval and HMAC-SHA256 webhook signing.
4. **24/7 Streaming Collector & Persistent Analytics (`deploy/` + `scripts/stream_consumer.py`):** Provides an optional **Apache Kafka + Vector** collector sidecar feeding **OpenSearch** (ECS index template) and **ClickHouse** (MergeTree + 1-minute alert velocity materialized view) alongside continuous streaming evaluation.
5. **Automated Compliance Reporting & Real-Time SOC Dashboard (`scripts/report_generator.py`, `templates/`, `src/`):** Generates NIST SP 800-61 / SOC 2 CC7.4 audit reports with SHA-256 chain-of-custody hashes and provides an interactive React + TypeScript dashboard with D3 topology mapping, voice-to-text analyst notes, live Sigma/YARA compiler, and SOAR/Streaming operations controls.

---

## What security problem did it solve?

In operational SOC environments, Tier 1 and Tier 2 analysts routinely lose 45–90 minutes per incident stitching raw telemetry across disparate log formats (`nginx`, `sshd`, EDR JSON, DNS), manually checking external threat feeds, and executing containment handoffs in ad-hoc chat threads. This causes three concrete operational failures:

- **Delayed Containment:** Cross-host attack chains (e.g., DMZ command injection leading to internal database lateral movement) remain obscured when logs are reviewed in isolation, and manual firewall/EDR tickets add critical minutes to MTTR.
- **Audit & Compliance Drift:** Inconsistent evidence timestamps, missing SHA-256 integrity hashes, and unlogged containment actions create friction during SOC 2, PCI-DSS, and external regulatory audits.
- **Executive Communication Gaps:** Highly technical raw logs fail to convey business impact, blast radius, and prioritized remediation timelines to leadership and legal counsel.

Drumline II standardizes triage, compiles community Sigma/YARA packs directly into the evaluation pipeline, enriches external IOCs asynchronously, gates automated containment behind auditable analyst approvals, and delivers structured reporting from raw log ingestion to executive handoff.

---

## What tradeoffs did you make?

| Area | Design Choice | Tradeoff Accepted |
| :--- | :--- | :--- |
| **Sigma & YARA Compiler** | Zero-dependency Python stdlib YAML/Sigma + YARA compiler (with PyYAML fast-path) plus matching TypeScript browser compiler | Runs immediately on air-gapped jump boxes and in the browser with no `eval()` or heavy C-extension build chains, supporting core Sigma modifiers (`contains`, `startswith`, `endswith`, `re`, `all`) and boolean condition ASTs while intentionally excluding niche legacy YARA PE-module extensions. |
| **Threat Enrichment** | Optional server-side provider keys with GreyNoise Community zero-key fallback and local TTL cache | Prevents credential exposure in the browser and avoids rate-limit exhaustion during incident storms; providers without configured keys cleanly report `unconfigured` rather than fabricating scores. |
| **SOAR Containment** | Mandatory human-in-the-loop approval gate with HMAC-SHA256 signing and dry-run audit mode | Prevents false-positive auto-isolation of production hosts and ensures verifiable audit logs, adding a brief analyst click before webhook execution. |
| **Streaming & Storage** | Dual-mode forensic snapshot + optional Dockerized Kafka/Vector -> OpenSearch/ClickHouse stack | Keeps local forensic reviews zero-infra while providing a clean production upgrade path when 24/7 ingestion is enabled. |

---

## What would you improve?

1. **Automated Sigma-to-OpenSearch / ClickHouse Transpilation:** Extend the Sigma compiler to emit native Lucene/KQL and ClickHouse SQL queries for server-side historical hunting across petabyte indices.
2. **Role-Based Approval Policies (Two-Person Rule):** Add RBAC with dual-approver requirements for destructive Tier-0 containment actions (such as domain controller isolation).
3. **mTLS Collector Authentication:** Harden Vector-to-Kafka and Vector-to-Drumline ingestion with mutual TLS client certificates and automated secret rotation.
4. **STIX 2.1 / TAXII Bundle Export:** Export correlated incident timelines, IOCs, and enrichment scores directly as signed STIX 2.1 bundles for ISAC sharing.

---

## Repository Structure

```text
project-drumline-ii/
├── README.md                                  # Architecture, tradeoffs, and audit guide
├── deploy/
│   ├── docker-compose.streaming.yml           # Kafka KRaft, Vector, OpenSearch & ClickHouse stack
│   ├── vector/vector.toml                     # Multi-source VRL collector & sink pipeline
│   ├── clickhouse/schema.sql                  # MergeTree telemetry table & 1m velocity MV
│   └── opensearch/index_template.json         # ECS-aligned OpenSearch index template
├── docs/
│   └── ANALYSIS_NOTES.md                      # Analyst forensic scratchpad & methodology
├── rules/
│   ├── sigma/                                 # Open-source Sigma YAML rule packs (T1190, T1548.001, T1048.003)
│   └── yara/                                  # YARA webshell & staging artifact signatures
├── scripts/
│   ├── log_analyzer.py                        # Multi-source analyzer with native Sigma/YARA compiler
│   ├── threat_enrichment.py                   # Async VT, AbuseIPDB, GreyNoise & MISP IOC enricher
│   ├── soar_dispatcher.py                     # Human-in-the-loop SOAR webhook queue & dispatcher
│   ├── stream_consumer.py                     # 24/7 Kafka/NDJSON consumer -> OpenSearch & ClickHouse
│   └── report_generator.py                    # Automated Markdown report & SHA-256 hash builder
├── templates/
│   ├── incident_report_template.md            # Formal NIST 800-61 incident report template
│   └── evidence_chain_of_custody.md           # Forensic evidence custody & integrity log
├── server/
│   └── opsRoutes.ts                           # Express APIs for enrichment, SOAR gates & streaming
└── src/                                       # Real-time SOC visualization dashboard
```

---

## Quickstart (Python Automation & Streaming)

```bash
# 1. Run automated triage with native Sigma & YARA rules, async IOC enrichment, and SOAR queue generation
python3 scripts/log_analyzer.py \
  --input /path/to/incident.log \
  --output artifacts/triage_findings.json \
  --sigma-dir rules/sigma \
  --yara-dir rules/yara \
  --enrich \
  --soar-queue artifacts/soar_queue.json

# 2. Review and execute an analyst-approved SOAR containment action (HMAC-signed webhook or audit dry-run)
python3 scripts/soar_dispatcher.py \
  --queue artifacts/soar_queue.json \
  --approve SOAR-001 \
  --approver "tier2.analyst@corp.internal"

# 3. Generate formal audit-ready Markdown incident report with SHA-256 custody hash
python3 scripts/report_generator.py \
  --findings artifacts/triage_findings.json \
  --raw-log /path/to/incident.log \
  --incident-id INC-2026-0419 \
  --output docs/INCIDENT_REPORT_INC-2026-0419.md

# 4. Launch optional 24/7 Kafka + Vector + OpenSearch + ClickHouse streaming stack
docker compose -f deploy/docker-compose.streaming.yml up -d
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
