import { RepoFile } from '../types/soc';
import readmeContent from '../../README.md?raw';
import logAnalyzerContent from '../../scripts/log_analyzer.py?raw';
import reportGeneratorContent from '../../scripts/report_generator.py?raw';
import incidentTemplateContent from '../../templates/incident_report_template.md?raw';
import custodyTemplateContent from '../../templates/evidence_chain_of_custody.md?raw';
import analysisNotesContent from '../../docs/ANALYSIS_NOTES.md?raw';

// Loaded through a glob so the dashboard still builds when the sample corpus
// is absent from a checkout; the repository view then shows a placeholder.
const sampleLogModules = import.meta.glob('../../data/drumline_ii_sample.log', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;
const sampleLogContent =
  Object.values(sampleLogModules)[0] ??
  '[data/drumline_ii_sample.log is not present in this checkout.]';

export const REPOSITORY_FILES: RepoFile[] = [
  {
    path: 'README.md',
    name: 'README.md',
    folder: 'Root',
    language: 'markdown',
    description: 'Project overview, security problem solved, engineering tradeoffs, roadmap, and compliance mapping.',
    content: readmeContent,
  },
  {
    path: 'scripts/log_analyzer.py',
    name: 'log_analyzer.py',
    folder: 'scripts/',
    language: 'python',
    description: 'Zero-dependency Python 3 CLI parser with MITRE ATT&CK regex rules, Shannon entropy DNS check, and SHA-256 hashing.',
    content: logAnalyzerContent,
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
  {
    path: 'data/drumline_ii_sample.log',
    name: 'drumline_ii_sample.log',
    folder: 'data/',
    language: 'log',
    description: 'Raw multi-source intrusion telemetry corpus across Nginx, OpenSSH, Sysmon Linux, and Zeek DNS.',
    content: sampleLogContent,
  },
];
