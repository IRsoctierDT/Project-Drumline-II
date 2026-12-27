import {
  AffectedAccount,
  AffectedSystem,
  DetectionRule,
  FindingItem,
  KillChainPhase,
  LogEvent,
  LogSource,
  MitreTechnique,
  RecommendationItem,
  SeverityLevel,
  TimelineEntry,
} from '../types/soc';
import { INCIDENT_META } from '../data/incidentDataset';

export function evaluateEventAgainstRules(
  event: LogEvent,
  rules: DetectionRule[]
): {
  matchedRule: DetectionRule | null;
  effectiveSeverity: SeverityLevel;
  effectivePhase: KillChainPhase;
  effectiveMitreId?: string;
} {
  for (const rule of rules) {
    if (!rule.enabled) continue;
    if (rule.sourceFilter !== 'all' && rule.sourceFilter !== event.source && event.source !== 'custom_ingest.log') {
      continue;
    }
    if (rule.customMatcher) {
      try {
        if (rule.customMatcher(event.raw, event.summary)) {
          return {
            matchedRule: rule,
            effectiveSeverity: rule.severity,
            effectivePhase: rule.phase,
            effectiveMitreId: rule.mitreId,
          };
        }
      } catch {
        // Ignore rule runtime mismatch safely
      }
      continue;
    }
    try {
      const regex = new RegExp(rule.pattern, 'i');
      if (regex.test(event.raw) || regex.test(event.summary)) {
        return {
          matchedRule: rule,
          effectiveSeverity: rule.severity,
          effectivePhase: rule.phase,
          effectiveMitreId: rule.mitreId,
        };
      }
    } catch {
      // Ignore invalid regex patterns safely
    }
  }

  // If the event had a preset rule that is now disabled, downgrade cleanly to info
  if (event.ruleId) {
    return {
      matchedRule: null,
      effectiveSeverity: 'info',
      effectivePhase: 'Normal Operations',
      effectiveMitreId: undefined,
    };
  }

  return {
    matchedRule: null,
    effectiveSeverity: event.severity,
    effectivePhase: event.phase,
    effectiveMitreId: event.mitreId,
  };
}

export function extractIocsFromRaw(raw: string): string[] {
  const iocs = new Set<string>();
  const ipRegex = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
  const domainRegex = /\b[a-z0-9-]+\.(?:net|xyz|top|ru|cn|io|org)\b/gi;
  const ips = raw.match(ipRegex) ?? [];
  for (const ip of ips) {
    if (!ip.startsWith('10.') && !ip.startsWith('127.') && !ip.startsWith('192.168.')) {
      iocs.add(ip);
    }
  }
  const domains = raw.match(domainRegex) ?? [];
  for (const d of domains) {
    if (!d.includes('ubuntu.com') && !d.includes('corp.local')) {
      iocs.add(d.toLowerCase());
    }
  }
  return Array.from(iocs);
}

export function parseCustomLogLines(
  rawText: string,
  rules: DetectionRule[],
  existingCount: number
): LogEvent[] {
  const lines = rawText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  return lines.map((line, index) => {
    const num = existingCount + index + 1;
    const id = `CUST-${String(num).padStart(3, '0')}`;
    const ipMatch = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    const srcIp = ipMatch ? ipMatch[0] : '0.0.0.0';

    let detectedSource: LogSource = 'custom_ingest.log';
    if (line.startsWith('{') && line.includes('event_id')) {
      detectedSource = 'sysmon_edr.json';
    } else if (line.includes('sshd[')) {
      detectedSource = 'auth.log';
    } else if (line.includes('HTTP/1.')) {
      detectedSource = 'nginx_access.log';
    } else if (line.includes(' udp ') && (line.includes(' TXT ') || line.includes(' A '))) {
      detectedSource = 'zeek_dns.log';
    }

    const baseEvent: LogEvent = {
      id,
      timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      source: detectedSource,
      host: 'ingested-host.corp.local',
      srcIp,
      destIp: '10.24.12.18',
      user: 'unknown',
      severity: 'info',
      phase: 'Normal Operations',
      summary: line.length > 88 ? `${line.slice(0, 88)}...` : line,
      raw: line,
      iocs: extractIocsFromRaw(line),
    };

    const evalResult = evaluateEventAgainstRules(baseEvent, rules);
    return {
      ...baseEvent,
      severity: evalResult.effectiveSeverity,
      phase: evalResult.effectivePhase,
      mitreId: evalResult.effectiveMitreId,
      ruleId: evalResult.matchedRule?.id,
      summary: evalResult.matchedRule
        ? `${evalResult.matchedRule.name} (Custom Ingest)`
        : baseEvent.summary,
    };
  });
}

export function generateFormalMarkdownReport(params: {
  events: LogEvent[];
  timeline: TimelineEntry[];
  findings: FindingItem[];
  systems: AffectedSystem[];
  accounts: AffectedAccount[];
  techniques: MitreTechnique[];
  recommendations: RecommendationItem[];
  analystNotes: Record<string, string>;
}): string {
  const { events, timeline, findings, systems, accounts, techniques, recommendations, analystNotes } = params;
  const criticalCount = events.filter((e) => e.severity === 'critical').length;
  const highCount = events.filter((e) => e.severity === 'high').length;

  const lines: string[] = [
    `# Formal Incident Report — ${INCIDENT_META.id}`,
    `**Project:** ${INCIDENT_META.codename}  `,
    `**Classification:** ${INCIDENT_META.classification} | **Severity:** ${INCIDENT_META.severity} | **Status:** ${INCIDENT_META.status}  `,
    `**Incident Window:** ${INCIDENT_META.incidentWindow} (${INCIDENT_META.durationMinutes} minutes)  `,
    `**Lead Unit:** ${INCIDENT_META.leadAnalyst}  `,
    `**Evidence Bundle SHA-256:** \`${INCIDENT_META.evidenceHashSha256}\``,
    '',
    '---',
    '',
    '## 1. Executive Summary',
    `Between **01:13 UTC and 02:41 UTC on October 14, 2026**, an external threat actor exploited an unvalidated command injection flaw in the public-facing report export endpoint (\`/api/v1/export\`) on \`web-prod-02.corp.local\`. After establishing a reverse shell, the intruder abused a world-writable root cron script to gain full administrative control, installed a masqueraded systemd persistence unit, harvested an unencrypted \`svc-backup\` SSH key, and pivoted laterally into the internal finance database (\`db-fin-01.corp.local\`).`,
    '',
    `Approximately **${INCIDENT_META.exfiltratedVolumeMb} MB** of encrypted payroll ledger data (\`finance_ledger\`) was staged and exfiltrated to external IP \`45.142.212.61\` prior to SIEM correlation and EDR host isolation at **02:48 UTC** (Mean Time to Contain: **${INCIDENT_META.mttcMinutes} minutes** from detection). Across **${events.length} analyzed telemetry records**, **${criticalCount} critical** and **${highCount} high-severity** detections were confirmed.`,
    '',
    '---',
    '',
    '## 2. Timeline of Events (UTC)',
    '| Time (UTC) | Kill-Chain Phase | Host | MITRE ID | Event Summary | Evidence |',
    '| :--- | :--- | :--- | :--- | :--- | :--- |',
    ...timeline.map(
      (t) =>
        `| ${t.timestamp} | ${t.phase} | \`${t.host}\` | ${t.mitreId} | **${t.title}** — ${t.technicalDetail} | ${t.evidenceIds.join(', ')} |`
    ),
    '',
    '---',
    '',
    '## 3. Key Findings',
    ...findings.flatMap((f) => [
      `### ${f.id}: ${f.title} (${f.severity.toUpperCase()})`,
      `- **Business Impact:** ${f.executiveImpact}`,
      `- **Technical Root Cause:** ${f.technicalAnalysis}`,
      `- **Evidence Citations:** ${f.evidenceIds.join(', ')} | **MITRE ATT&CK:** ${f.mitreIds.join(', ')}`,
      '',
    ]),
    '---',
    '',
    '## 4. Affected Systems & Accounts',
    '### Affected Systems',
    '| Hostname | IP Address | Role | Impact | Containment | Vector |',
    '| :--- | :--- | :--- | :--- | :--- | :--- |',
    ...systems.map(
      (s) => `| \`${s.hostname}\` | \`${s.ip}\` | ${s.role} | ${s.impactLevel} | ${s.containmentStatus} | ${s.compromiseVector} |`
    ),
    '',
    '### Affected Accounts',
    '| Account | Privilege | Scope | Observed Abuse | Remediation |',
    '| :--- | :--- | :--- | :--- | :--- |',
    ...accounts.map(
      (a) => `| \`${a.username}\` | ${a.privilegeLevel} | ${a.hostScope} | ${a.abuseObserved} | ${a.remediationAction} |`
    ),
    '',
    '---',
    '',
    '## 5. Attacker Techniques Identified (MITRE ATT&CK)',
    '| Technique ID | Tactic | Technique Name | Observed Behavior | Detection Rule |',
    '| :--- | :--- | :--- | :--- | :--- |',
    ...techniques.map(
      (m) => `| \`${m.id}\` | ${m.tactic} | ${m.name} | ${m.observedBehavior} | \`${m.detectionRuleId}\` |`
    ),
    '',
    '---',
    '',
    '## 6. Prioritized Recommendations',
    ...recommendations.map(
      (r) =>
        `- [${r.completed ? 'x' : ' '}] **${r.priority} · ${r.horizon} — ${r.title}** *(Owner: ${r.owner})*\n  - *Executive Rationale:* ${r.executiveRationale}\n  - *Technical Action:* ${r.technicalImplementation}`
    ),
    '',
    '---',
    '',
    '## 7. Raw Evidence & Analyst Notes Appendix',
    ...events
      .filter((e) => e.severity === 'critical' || e.severity === 'high' || analystNotes[e.id])
      .map((e) => {
        const note = analystNotes[e.id] || e.analystNote || 'Verified via automated detection signature.';
        return `### ${e.id} — ${e.timestamp} (${e.source})\n- **Summary:** ${e.summary}\n- **Analyst Note:** ${note}\n\`\`\`\n${e.raw}\n\`\`\`\n`;
      }),
  ];

  return lines.join('\n');
}

export function downloadTextFile(filename: string, content: string, mimeType = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
