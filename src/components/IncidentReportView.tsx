import React, { useState } from 'react';
import { CheckSquare, Download, Printer, Square } from 'lucide-react';
import {
  AFFECTED_ACCOUNTS,
  AFFECTED_SYSTEMS,
  FORMAL_FINDINGS,
  INCIDENT_META,
  MITRE_TECHNIQUES,
  TIMELINE_EVENTS,
} from '../data/incidentDataset';
import { RecommendationItem, SeverityLevel } from '../types/soc';

interface IncidentReportViewProps {
  recommendations: RecommendationItem[];
  onToggleRecommendation: (id: string) => void;
  onExportMarkdown: () => void;
  onInspectEvent: (eventId: string) => void;
  analyzedEventCount: number;
  criticalCount: number;
  highCount: number;
}

const SEVERITY_STYLE: Record<SeverityLevel, string> = {
  critical: 'text-red-600 dark:text-red-400',
  high: 'text-amber-600 dark:text-amber-400',
  medium: 'text-sky-600 dark:text-sky-400',
  low: 'text-slate-600 dark:text-slate-400',
  info: 'text-emerald-600 dark:text-emerald-400',
};

export const IncidentReportView: React.FC<IncidentReportViewProps> = ({
  recommendations,
  onToggleRecommendation,
  onExportMarkdown,
  onInspectEvent,
  analyzedEventCount,
  criticalCount,
  highCount,
}) => {
  const [audienceMode, setAudienceMode] = useState<'executive' | 'technical'>('technical');

  const completedRecs = recommendations.filter((r) => r.completed).length;

  return (
    <div className="max-w-5xl mx-auto space-y-10 pb-12">
      {/* Report Title Header & Audience Switch */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 pb-6 border-b border-slate-200 dark:border-slate-800/80">
        <div className="space-y-2">
          <div className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
            Formal Incident Report · {INCIDENT_META.id} · {INCIDENT_META.classification} · {INCIDENT_META.severity}
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white text-balance">
            {INCIDENT_META.title}
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Incident Window: {INCIDENT_META.incidentWindow} ({INCIDENT_META.durationMinutes} min) · Lead: {INCIDENT_META.leadAnalyst}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0 no-print">
          {/* Dual Audience Communication Switch */}
          <div
            className="inline-flex items-center p-1 rounded-xl bg-slate-200/75 dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80"
            role="group"
            aria-label="Report audience view"
          >
            <button
              type="button"
              onClick={() => setAudienceMode('executive')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-lg transition-all whitespace-nowrap ${
                audienceMode === 'executive'
                  ? 'bg-white dark:bg-white/[0.11] text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Executive Brief
            </button>
            <button
              type="button"
              onClick={() => setAudienceMode('technical')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-lg transition-all whitespace-nowrap ${
                audienceMode === 'technical'
                  ? 'bg-white dark:bg-white/[0.11] text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Technical Deep-Dive
            </button>
          </div>

          <button
            type="button"
            onClick={() => window.print()}
            className="glass-btn px-3.5 py-2 text-xs"
          >
            <Printer className="w-3.5 h-3.5" />
            <span>Print / PDF</span>
          </button>

          <button
            type="button"
            onClick={onExportMarkdown}
            className="glass-btn-primary px-4 py-2 text-xs"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download .md</span>
          </button>
        </div>
      </div>

      {/* Section 1: Executive Summary */}
      <section className="space-y-4">
        <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
          01. Executive Summary
        </h2>
        <div className="p-6 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 space-y-5">
          {audienceMode === 'executive' ? (
            <div className="space-y-3 text-[15px] leading-relaxed text-slate-700 dark:text-slate-300 max-w-3xl">
              <p>
                On October 14, 2026, an external attacker exploited a software flaw in our public report export feature to gain unauthorized access to a web server (<span className="font-mono text-sm">web-prod-02</span>). Using an overly permissive maintenance script and a reused backup credential, the intruder accessed our internal finance database and transferred <strong className="text-slate-900 dark:text-white">14.8 MB of encrypted payroll records</strong> outside the network.
              </p>
              <p>
                Our security monitoring team correlated the unauthorized database movement and outbound transfer, isolating the affected web server within <strong className="text-slate-900 dark:text-white">4 minutes of alert generation</strong>. Immediate fixes blocking the entry point and external attacker addresses are complete; credential rotation and legal compliance review are underway.
              </p>
            </div>
          ) : (
            <div className="space-y-3 text-[15px] leading-relaxed text-slate-700 dark:text-slate-300 max-w-3xl">
              <p>
                Between <span className="font-mono text-sm">01:13:19 UTC</span> and <span className="font-mono text-sm">02:41:08 UTC</span>, threat infrastructure (<span className="font-mono text-sm">185.220.101.42</span>, <span className="font-mono text-sm">91.214.124.18</span>, <span className="font-mono text-sm">45.142.212.61</span>) executed a 7-stage intrusion against DMZ web server <span className="font-mono text-sm">web-prod-02.corp.local</span> and internal database <span className="font-mono text-sm">db-fin-01.corp.local</span>. Initial access stemmed from OS command injection (<span className="font-mono text-sm">T1190</span>) in <span className="font-mono text-sm">/api/v1/export</span>, followed by SUID escalation (<span className="font-mono text-sm">T1548.001</span>) via world-writable <span className="font-mono text-sm">/opt/scripts/nightly_archive.sh</span>.
              </p>
              <p>
                After establishing systemd persistence (<span className="font-mono text-sm">T1543.002</span>), the operator pivoted via stolen unencrypted <span className="font-mono text-sm">svc-backup</span> RSA keys (<span className="font-mono text-sm">T1021.004</span>), executed <span className="font-mono text-sm">pg_dump</span> on <span className="font-mono text-sm">finance_ledger</span>, signaled over high-entropy DNS TXT queries to <span className="font-mono text-sm">cdn-telemetry-update.net</span>, and posted <span className="font-mono text-sm">15,518,924 bytes</span> over TLS to <span className="font-mono text-sm">45.142.212.61:443</span>.
              </p>
            </div>
          )}

          <dl className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-4 border-t border-slate-200 dark:border-slate-800/80 text-xs">
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Events Correlated</dt>
              <dd className="font-mono text-base font-semibold text-slate-900 dark:text-white mt-1 tabular-nums">
                {analyzedEventCount}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Confirmed Detections</dt>
              <dd className="font-mono text-base font-semibold text-red-600 dark:text-red-400 mt-1 tabular-nums">
                {criticalCount} Crit · {highCount} High
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Data Exfiltrated</dt>
              <dd className="font-mono text-base font-semibold text-amber-600 dark:text-amber-400 mt-1 tabular-nums">
                {INCIDENT_META.exfiltratedVolumeMb} MB (Encrypted)
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Evidence SHA-256</dt>
              <dd className="font-mono text-xs text-slate-700 dark:text-slate-300 mt-1.5 truncate" title={INCIDENT_META.evidenceHashSha256}>
                {INCIDENT_META.evidenceHashSha256.slice(0, 18)}...
              </dd>
            </div>
          </dl>
        </div>
      </section>

      {/* Section 2: Timeline of Events */}
      <section className="space-y-4">
        <div className="flex items-baseline justify-between gap-4">
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
            02. Timeline of Events (UTC)
          </h2>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Click any evidence ID to inspect raw telemetry
          </span>
        </div>

        <div className="rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 divide-y divide-slate-200 dark:divide-slate-800/80">
          {TIMELINE_EVENTS.map((item) => (
            <div key={item.id} className="p-5 grid grid-cols-1 md:grid-cols-12 gap-4 items-start">
              <div className="md:col-span-3 space-y-1">
                <div className="font-mono text-xs font-semibold text-slate-900 dark:text-white tabular-nums">
                  {item.timestamp}
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  {item.phase} ·{' '}
                  <span className={`font-medium capitalize ${SEVERITY_STYLE[item.severity]}`}>
                    {item.severity}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                  {item.host}
                </div>
              </div>

              <div className="md:col-span-9 space-y-2">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                    {item.title}
                  </h3>
                  {item.mitreId !== 'N/A' && (
                    <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                      MITRE {item.mitreId}
                    </span>
                  )}
                </div>
                <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                  {audienceMode === 'executive' ? item.executiveSummary : item.technicalDetail}
                </p>
                <div className="flex flex-wrap items-center gap-3 pt-1 text-xs">
                  <span className="text-slate-500 dark:text-slate-400">Evidence:</span>
                  {item.evidenceIds.map((evId) => (
                    <button
                      key={evId}
                      type="button"
                      onClick={() => onInspectEvent(evId)}
                      className="font-mono text-blue-600 dark:text-blue-400 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
                    >
                      {evId}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Section 3: Key Findings */}
      <section className="space-y-4">
        <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
          03. Root Cause Findings
        </h2>
        <div className="rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 divide-y divide-slate-200 dark:divide-slate-800/80">
          {FORMAL_FINDINGS.map((finding) => (
            <div key={finding.id} className="p-6 space-y-2.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                  {finding.id} ·{' '}
                  <span className={`font-semibold uppercase ${SEVERITY_STYLE[finding.severity]}`}>
                    {finding.severity}
                  </span>{' '}
                  · {finding.mitreIds.join(', ')}
                </div>
                <div className="flex items-center gap-2 text-xs font-mono">
                  {finding.evidenceIds.map((evId) => (
                    <button
                      key={evId}
                      type="button"
                      onClick={() => onInspectEvent(evId)}
                      className="text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      {evId}
                    </button>
                  ))}
                </div>
              </div>

              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                {finding.title}
              </h3>

              <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                {audienceMode === 'executive' ? finding.executiveImpact : finding.technicalAnalysis}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Section 4: Affected Systems & Accounts */}
      <section className="space-y-4">
        <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
          04. Affected Systems & Accounts
        </h2>

        <div className="rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 overflow-hidden">
          <div className="px-6 py-3.5 border-b border-slate-200 dark:border-slate-800/80 text-xs font-semibold text-slate-700 dark:text-slate-200">
            Impacted Infrastructure Assets
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800/80 text-slate-500 dark:text-slate-400">
                  <th className="py-3 pl-6 pr-3">Hostname / IP</th>
                  <th className="py-3 px-3">Role & OS</th>
                  <th className="py-3 px-3">Impact / Status</th>
                  <th className="py-3 pl-3 pr-6">Compromise Vector</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {AFFECTED_SYSTEMS.map((sys) => (
                  <tr key={sys.hostname}>
                    <td className="py-3.5 pl-6 pr-3 font-mono whitespace-nowrap">
                      <div className="font-medium text-slate-900 dark:text-white">{sys.hostname}</div>
                      <div className="text-slate-500 dark:text-slate-400 tabular-nums">{sys.ip}</div>
                    </td>
                    <td className="py-3.5 px-3 text-slate-700 dark:text-slate-300">
                      <div>{sys.role}</div>
                      <div className="text-slate-500 dark:text-slate-400">{sys.os}</div>
                    </td>
                    <td className="py-3.5 px-3 whitespace-nowrap">
                      <div
                        className={`font-semibold ${
                          sys.impactLevel === 'Critical'
                            ? 'text-red-600 dark:text-red-400'
                            : 'text-amber-600 dark:text-amber-400'
                        }`}
                      >
                        {sys.impactLevel}
                      </div>
                      <div className="text-slate-500 dark:text-slate-400">{sys.containmentStatus}</div>
                    </td>
                    <td className="py-3.5 pl-3 pr-6 text-slate-600 dark:text-slate-300">
                      {sys.compromiseVector}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 overflow-hidden">
          <div className="px-6 py-3.5 border-b border-slate-200 dark:border-slate-800/80 text-xs font-semibold text-slate-700 dark:text-slate-200">
            Compromised & Abused Accounts
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800/80 text-slate-500 dark:text-slate-400">
                  <th className="py-3 pl-6 pr-3">Account</th>
                  <th className="py-3 px-3">Privilege / Scope</th>
                  <th className="py-3 px-3">Abuse Observed</th>
                  <th className="py-3 pl-3 pr-6">Remediation Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {AFFECTED_ACCOUNTS.map((acc) => (
                  <tr key={acc.username}>
                    <td className="py-3.5 pl-6 pr-3 font-mono font-medium text-slate-900 dark:text-white whitespace-nowrap">
                      {acc.username}
                    </td>
                    <td className="py-3.5 px-3 text-slate-700 dark:text-slate-300">
                      <div>{acc.privilegeLevel}</div>
                      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {acc.hostScope}
                      </div>
                    </td>
                    <td className="py-3.5 px-3 text-slate-600 dark:text-slate-300">
                      {acc.abuseObserved}
                    </td>
                    <td className="py-3.5 pl-3 pr-6 text-slate-600 dark:text-slate-300">
                      {acc.remediationAction}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* Section 5: Attacker Techniques Identified (MITRE ATT&CK) */}
      <section className="space-y-4">
        <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
          05. Attacker Techniques Identified (MITRE ATT&CK)
        </h2>
        <div className="rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800/80 text-slate-500 dark:text-slate-400">
                  <th className="py-3 pl-6 pr-3">Technique ID</th>
                  <th className="py-3 px-3">Tactic</th>
                  <th className="py-3 px-3">Technique Name</th>
                  <th className="py-3 px-3">Observed Behavior</th>
                  <th className="py-3 pl-3 pr-6 text-right">Rule</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {MITRE_TECHNIQUES.map((tech) => (
                  <tr key={tech.id}>
                    <td className="py-3.5 pl-6 pr-3 font-mono font-semibold text-blue-600 dark:text-blue-400 whitespace-nowrap">
                      {tech.id}
                    </td>
                    <td className="py-3.5 px-3 text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {tech.tactic}
                    </td>
                    <td className="py-3.5 px-3 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                      {tech.name}
                    </td>
                    <td className="py-3.5 px-3 text-slate-600 dark:text-slate-300">
                      {tech.observedBehavior}
                    </td>
                    <td className="py-3.5 pl-3 pr-6 font-mono text-right text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {tech.detectionRuleId}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* Section 6: Prioritized Recommendations Checklist */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
            06. Prioritized Recommendations & Remediation Tracker
          </h2>
          <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {completedRecs} of {recommendations.length} completed
          </span>
        </div>

        <div className="rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 divide-y divide-slate-200 dark:divide-slate-800/80">
          {recommendations.map((rec) => (
            <div key={rec.id} className="p-5 flex items-start gap-4">
              <button
                type="button"
                onClick={() => onToggleRecommendation(rec.id)}
                aria-label={`Toggle remediation status for ${rec.title}`}
                className="mt-0.5 text-slate-400 hover:text-blue-500 transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
              >
                {rec.completed ? (
                  <CheckSquare className="w-5 h-5 text-emerald-500" />
                ) : (
                  <Square className="w-5 h-5" />
                )}
              </button>
              <div className="space-y-1.5 flex-1">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-slate-500 dark:text-slate-400">
                    <span
                      className={
                        rec.priority === 'P0'
                          ? 'font-semibold text-red-600 dark:text-red-400'
                          : rec.priority === 'P1'
                          ? 'font-semibold text-amber-600 dark:text-amber-400'
                          : 'font-semibold text-sky-600 dark:text-sky-400'
                      }
                    >
                      {rec.priority}
                    </span>{' '}
                    · {rec.horizon} · Owner: {rec.owner}
                  </span>
                  <span
                    className={`text-xs font-medium ${
                      rec.completed
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {rec.completed ? 'Completed' : 'Open'}
                  </span>
                </div>

                <h3
                  className={`font-display text-sm font-semibold ${
                    rec.completed
                      ? 'line-through text-slate-400 dark:text-slate-500'
                      : 'text-slate-900 dark:text-white'
                  }`}
                >
                  {rec.title}
                </h3>

                <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                  {audienceMode === 'executive' ? rec.executiveRationale : rec.technicalImplementation}
                </p>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};
