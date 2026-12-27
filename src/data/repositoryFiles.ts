import { RepoFile } from '../types/soc';
import readmeContent from '../../README.md?raw';
import logAnalyzerContent from '../../scripts/log_analyzer.py?raw';
import reportGeneratorContent from '../../scripts/report_generator.py?raw';
import threatEnrichmentContent from '../../scripts/threat_enrichment.py?raw';
import soarDispatcherContent from '../../scripts/soar_dispatcher.py?raw';
import streamConsumerContent from '../../scripts/stream_consumer.py?raw';
import sigmaWebRceContent from '../../rules/sigma/web_command_injection_rce.yml?raw';
import sigmaCronSuidContent from '../../rules/sigma/linux_cron_suid_privesc.yml?raw';
import sigmaExfilContent from '../../rules/sigma/dns_high_entropy_exfil.yml?raw';
import yaraPackContent from '../../rules/yara/drumline_webshell_and_staging.yar?raw';
import dockerStreamingContent from '../../deploy/docker-compose.streaming.yml?raw';
import vectorConfigContent from '../../deploy/vector/vector.toml?raw';
import clickhouseSchemaContent from '../../deploy/clickhouse/schema.sql?raw';
import opensearchTemplateContent from '../../deploy/opensearch/index_template.json?raw';
import incidentTemplateContent from '../../templates/incident_report_template.md?raw';
import custodyTemplateContent from '../../templates/evidence_chain_of_custody.md?raw';
import analysisNotesContent from '../../docs/ANALYSIS_NOTES.md?raw';

export const REPOSITORY_FILES: RepoFile[] = [
  {
    path: 'README.md',
    name: 'README.md',
    folder: 'Root',
    language: 'markdown',
    description: 'Architecture, Sigma/YARA ingestion, IOC enrichment, SOAR gates, streaming sidecar, and audit guide.',
    content: readmeContent,
  },
  {
    path: 'scripts/log_analyzer.py',
    name: 'log_analyzer.py',
    folder: 'scripts/',
    language: 'python',
    description: 'CLI analyzer with native Sigma YAML & YARA compilers, Shannon entropy check, async enrichment, and SOAR queueing.',
    content: logAnalyzerContent,
  },
  {
    path: 'scripts/threat_enrichment.py',
    name: 'threat_enrichment.py',
    folder: 'scripts/',
    language: 'python',
    description: 'Async IOC scoring engine for VirusTotal, AbuseIPDB, GreyNoise, and MISP with SQLite TTL caching.',
    content: threatEnrichmentContent,
  },
  {
    path: 'scripts/soar_dispatcher.py',
    name: 'soar_dispatcher.py',
    folder: 'scripts/',
    language: 'python',
    description: 'SOAR webhook dispatcher for DRL-003/007/008 with human-in-the-loop approval gates and HMAC-SHA256 signing.',
    content: soarDispatcherContent,
  },
  {
    path: 'scripts/stream_consumer.py',
    name: 'stream_consumer.py',
    folder: 'scripts/',
    language: 'python',
    description: '24/7 Kafka & Vector NDJSON consumer evaluating Sigma/YARA rules and pushing detections to OpenSearch & ClickHouse.',
    content: streamConsumerContent,
  },
  {
    path: 'scripts/report_generator.py',
    name: 'report_generator.py',
    folder: 'scripts/',
    language: 'python',
    description: 'Automated NIST SP 800-61 Markdown report builder ingesting structured JSON triage outputs.',
    content: reportGeneratorContent,
  },
  {
    path: 'rules/sigma/web_command_injection_rce.yml',
    name: 'web_command_injection_rce.yml',
    folder: 'rules/sigma/',
    language: 'yaml',
    description: 'Sigma YAML detection for OS command injection and hidden PHP webshell drops (T1190).',
    content: sigmaWebRceContent,
  },
  {
    path: 'rules/sigma/linux_cron_suid_privesc.yml',
    name: 'linux_cron_suid_privesc.yml',
    folder: 'rules/sigma/',
    language: 'yaml',
    description: 'Sigma YAML detection for writable cron tampering and SUID bash privilege escalation (T1548.001).',
    content: sigmaCronSuidContent,
  },
  {
    path: 'rules/sigma/dns_high_entropy_exfil.yml',
    name: 'dns_high_entropy_exfil.yml',
    folder: 'rules/sigma/',
    language: 'yaml',
    description: 'Sigma YAML detection for encrypted staging archives and covert DNS/HTTPS exfiltration (T1048.003).',
    content: sigmaExfilContent,
  },
  {
    path: 'rules/yara/drumline_webshell_and_staging.yar',
    name: 'drumline_webshell_and_staging.yar',
    folder: 'rules/yara/',
    language: 'log',
    description: 'YARA rule pack detecting webshells, /dev/tcp reverse shells, masqueraded systemd units, and ledger dumps.',
    content: yaraPackContent,
  },
  {
    path: 'deploy/docker-compose.streaming.yml',
    name: 'docker-compose.streaming.yml',
    folder: 'deploy/',
    language: 'yaml',
    description: 'Optional 24/7 sidecar stack deploying Apache Kafka (KRaft), Vector collector, OpenSearch, and ClickHouse.',
    content: dockerStreamingContent,
  },
  {
    path: 'deploy/vector/vector.toml',
    name: 'vector.toml',
    folder: 'deploy/vector/',
    language: 'log',
    description: 'Vector collector pipeline normalizing multi-source logs into Kafka, OpenSearch, ClickHouse, and Drumline UI.',
    content: vectorConfigContent,
  },
  {
    path: 'deploy/clickhouse/schema.sql',
    name: 'schema.sql',
    folder: 'deploy/clickhouse/',
    language: 'sql',
    description: 'Partitioned ClickHouse MergeTree security_events table and 1-minute alert velocity materialized view.',
    content: clickhouseSchemaContent,
  },
  {
    path: 'deploy/opensearch/index_template.json',
    name: 'index_template.json',
    folder: 'deploy/opensearch/',
    language: 'json',
    description: 'OpenSearch ECS-aligned index template with IP/keyword mappings for drumline-events-*.',
    content: opensearchTemplateContent,
  },
  {
    path: 'templates/incident_report_template.md',
    name: 'incident_report_template.md',
    folder: 'templates/',
    language: 'markdown',
    description: 'Standardized SOC incident report template aligned with NIST 800-61 Rev. 2 and SOC 2 CC7.4.',
    content: incidentTemplateContent,
  },
  {
    path: 'templates/evidence_chain_of_custody.md',
    name: 'evidence_chain_of_custody.md',
    folder: 'templates/',
    language: 'markdown',
    description: 'Forensic evidence inventory, SHA-256 verification log, and custody transfer tracker.',
    content: custodyTemplateContent,
  },
  {
    path: 'docs/ANALYSIS_NOTES.md',
    name: 'ANALYSIS_NOTES.md',
    folder: 'docs/',
    language: 'markdown',
    description: 'Raw investigative hypotheses, pivot trail, and extracted Indicators of Compromise (IOCs).',
    content: analysisNotesContent,
  },
];
