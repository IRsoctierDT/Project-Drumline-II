import React, { useMemo, useState } from 'react';
import { ArrowUpRight, Upload } from 'lucide-react';
import { DetectionRule, KillChainPhase, LogEvent, ScreenId, SeverityLevel } from '../types/soc';
import { INCIDENT_META } from '../data/incidentDataset';
import { ThreatIntelSection } from './ThreatIntelSection';
import { IntrusionDetectionPanels } from './IntrusionDetectionPanels';
import { NetworkTopologyGraph } from './NetworkTopologyGraph';

interface OverviewViewProps {
  events: LogEvent[];
  rules: DetectionRule[];
  totalCorpusCount: number;
  isReplaying: boolean;
  onInspectEvent: (eventId: string) => void;
  onNavigate: (screen: ScreenId) => void;
  onOpenCustomIngest: () => void;
}

const KILL_CHAIN_ORDER: KillChainPhase[] = [
  'Reconnaissance',
  'Initial Access',
  'Execution',
  'Privilege Escalation',
  'Persistence',
  'Lateral Movement',
  'Exfiltration',
];

const SEVERITY_TEXT_COLOR: Record<SeverityLevel, string> = {
  critical: 'text-red-600 dark:text-red-400',
  high: 'text-amber-600 dark:text-amber-400',
  medium: 'text-sky-600 dark:text-sky-400',
  low: 'text-slate-600 dark:text-slate-300',
  info: 'text-emerald-600 dark:text-emerald-400',
};

export const OverviewView: React.FC<OverviewViewProps> = ({
  events,
  rules,
  totalCorpusCount,
  isReplaying,
  onInspectEvent,
  onNavigate,
  onOpenCustomIngest,
}) => {
  const [hoveredBucketIndex, setHoveredBucketIndex] = useState<number | null>(null);

  const stats = useMemo(() => {
    let critical = 0;
    let high = 0;
    let medium = 0;
    let benign = 0;
    const hosts = new Set<string>();
    const ipCounts = new Map<string, { count: number; maxSeverity: SeverityLevel }>();
    const sourceCounts = new Map<string, number>();

    const severityRank: Record<SeverityLevel, number> = {
      critical: 4,
      high: 3,
      medium: 2,
      low: 1,
      info: 0,
    };

    for (const ev of events) {
      if (ev.severity === 'critical') critical++;
      else if (ev.severity === 'high') high++;
      else if (ev.severity === 'medium') medium++;
      else benign++;

      if (ev.severity === 'critical' || ev.severity === 'high') {
        hosts.add(ev.host);
      }

      sourceCounts.set(ev.source, (sourceCounts.get(ev.source) ?? 0) + 1);

      if (ev.severity !== 'info' && ev.severity !== 'low') {
        const existing = ipCounts.get(ev.srcIp);
        if (!existing) {
          ipCounts.set(ev.srcIp, { count: 1, maxSeverity: ev.severity });
        } else {
          existing.count += 1;
          if (severityRank[ev.severity] > severityRank[existing.maxSeverity]) {
            existing.maxSeverity = ev.severity;
          }
        }
      }
    }

    const topIps = Array.from(ipCounts.entries())
      .map(([ip, data]) => ({ ip, ...data }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);

    return {
      critical,
      high,
      medium,
      benign,
      affectedHostCount: hosts.size,
      topIps,
      sourceCounts,
    };
  }, [events]);

  // Group events into 8 chronological buckets across the 01:10 - 02:50 window
  const timelineBuckets = useMemo(() => {
    const labels = [
      '01:10',
      '01:20',
      '01:30',
      '01:40',
      '01:50',
      '02:00',
      '02:20',
      '02:35+',
    ];
    const buckets = labels.map((label) => ({
      label,
      total: 0,
      critical: 0,
      high: 0,
      other: 0,
    }));

    for (const ev of events) {
      const timePart = ev.timestamp.slice(11, 16); // HH:MM
      let idx = 7;
      if (timePart < '01:20') idx = 0;
      else if (timePart < '01:30') idx = 1;
      else if (timePart < '01:40') idx = 2;
      else if (timePart < '01:50') idx = 3;
      else if (timePart < '02:00') idx = 4;
      else if (timePart < '02:20') idx = 5;
      else if (timePart < '02:34') idx = 6;
      else idx = 7;

      buckets[idx].total += 1;
      if (ev.severity === 'critical') buckets[idx].critical += 1;
      else if (ev.severity === 'high') buckets[idx].high += 1;
      else buckets[idx].other += 1;
    }

    return buckets;
  }, [events]);

  const phaseCounts = useMemo(() => {
    const map = new Map<KillChainPhase, number>();
    for (const phase of KILL_CHAIN_ORDER) map.set(phase, 0);
    for (const ev of events) {
      if (map.has(ev.phase)) {
        map.set(ev.phase, (map.get(ev.phase) ?? 0) + 1);
      }
    }
    return KILL_CHAIN_ORDER.map((phase) => ({
      phase,
      count: map.get(phase) ?? 0,
    }));
  }, [events]);

  const highPriorityAlerts = useMemo(
    () =>
      events
        .filter((e) => e.severity === 'critical' || e.severity === 'high')
        .slice(-7)
        .reverse(),
    [events]
  );

  const maxBucketVal = Math.max(4, ...timelineBuckets.map((b) => b.total));
  const chartWidth = 680;
  const chartHeight = 200;
  const padX = 28;
  const padY = 20;
  const innerW = chartWidth - padX * 2;
  const innerH = chartHeight - padY * 2;

  const totalPathPoints = timelineBuckets.map((b, idx) => {
    const x = padX + (idx / (timelineBuckets.length - 1)) * innerW;
    const y = padY + innerH - (b.total / maxBucketVal) * innerH;
    return { x, y, ...b };
  });

  const criticalPathPoints = timelineBuckets.map((b, idx) => {
    const x = padX + (idx / (timelineBuckets.length - 1)) * innerW;
    const y = padY + innerH - (b.critical / maxBucketVal) * innerH;
    return { x, y, ...b };
  });

  const buildSmoothPath = (pts: Array<{ x: number; y: number }>) => {
    if (pts.length === 0) return '';
    let d = `M ${pts[0].x} ${pts[0].y}`;
    for (let i = 0; i < pts.length - 1; i++) {
      const curr = pts[i];
      const next = pts[i + 1];
      const midX = (curr.x + next.x) / 2;
      d += ` C ${midX} ${curr.y}, ${midX} ${next.y}, ${next.x} ${next.y}`;
    }
    return d;
  };

  const totalLineD = buildSmoothPath(totalPathPoints);
  const totalAreaD = `${totalLineD} L ${totalPathPoints[totalPathPoints.length - 1].x} ${padY + innerH} L ${totalPathPoints[0].x} ${padY + innerH} Z`;
  const criticalLineD = buildSmoothPath(criticalPathPoints);

  const activeHover = hoveredBucketIndex !== null ? timelineBuckets[hoveredBucketIndex] : null;

  return (
    <div className="space-y-8">
      {/* Top Incident Brief Strip */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800/80">
        <div className="space-y-2 max-w-2xl">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400 tabular-nums">
            {INCIDENT_META.id} · {INCIDENT_META.incidentWindow} · {INCIDENT_META.classification}
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white text-balance">
            Real-Time Security Telemetry & Intrusion Overview
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
            Multi-source log correlation across Nginx, OpenSSH, Sysmon Linux, and Zeek DNS confirming
            a 96-minute web-to-database intrusion with {INCIDENT_META.exfiltratedVolumeMb} MB staged exfiltration.
          </p>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={onOpenCustomIngest}
            className="glass-btn px-4 py-2 text-xs"
          >
            <Upload className="w-3.5 h-3.5" />
            <span>Ingest Custom Logs</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate('report')}
            className="glass-btn px-4 py-2 text-xs"
          >
            <span>Open Formal Report</span>
            <ArrowUpRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* 4-Column Flat Metric Strip (Single Elevation, Hairline Separated) */}
      <section aria-label="Key security metrics" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="p-5 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 space-y-2">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Telemetry Events Analyzed
          </div>
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-mono text-3xl font-semibold tracking-tight text-slate-900 dark:text-white tabular-nums">
              {events.length}
            </span>
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
              of {totalCorpusCount} captured
            </span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            4 log sources · {isReplaying ? 'Live stream active' : 'Full window loaded'}
          </div>
        </div>

        <div className="p-5 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 space-y-2">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Critical & High Detections
          </div>
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-mono text-3xl font-semibold tracking-tight text-red-600 dark:text-red-400 tabular-nums">
              {stats.critical + stats.high}
            </span>
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
              {stats.critical} Crit · {stats.high} High
            </span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            8 MITRE ATT&CK techniques mapped
          </div>
        </div>

        <div className="p-5 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 space-y-2">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Impacted Production Assets
          </div>
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-mono text-3xl font-semibold tracking-tight text-slate-900 dark:text-white tabular-nums">
              {stats.affectedHostCount}
            </span>
            <span className="text-xs font-mono text-amber-600 dark:text-amber-400 tabular-nums">
              DMZ + Finance DB
            </span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            web-prod-02 isolated · db-fin-01 monitored
          </div>
        </div>

        <div className="p-5 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 space-y-2">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Containment Velocity (MTTC)
          </div>
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-mono text-3xl font-semibold tracking-tight text-emerald-600 dark:text-emerald-400 tabular-nums">
              {INCIDENT_META.mttcMinutes}m
            </span>
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
              MTTD {INCIDENT_META.mttdMinutes}m
            </span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            EDR quarantine policy IR-STRICT-01
          </div>
        </div>
      </section>

      {/* Primary Visualization Row: Event Velocity Chart + Kill-Chain Progression */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        <div className="xl:col-span-8 p-6 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 flex flex-col justify-between">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-5">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Alert Velocity & Event Volume (UTC)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Hover over any time bucket to inspect total telemetry versus critical detections.
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs text-slate-600 dark:text-slate-400">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-0.5 bg-blue-500 inline-block" aria-hidden="true" />
                Total Events
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-0.5 bg-red-500 inline-block" aria-hidden="true" />
                Critical Alerts
              </span>
            </div>
          </div>

          <div className="relative w-full overflow-x-auto">
            <svg
              viewBox={`0 0 ${chartWidth} ${chartHeight + 26}`}
              className="w-full h-auto min-w-[460px] select-none"
              role="img"
              aria-label="Event volume and critical alert velocity over time"
            >
              <defs>
                <linearGradient id="drumlineBlueArea" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#3B82F6" stopOpacity="0.26" />
                  <stop offset="100%" stopColor="#3B82F6" stopOpacity="0.01" />
                </linearGradient>
              </defs>

              {/* Horizontal Grid Lines */}
              {[0, 0.25, 0.5, 0.75, 1].map((ratio, idx) => {
                const y = padY + innerH * (1 - ratio);
                const val = Math.round(maxBucketVal * ratio);
                return (
                  <g key={idx}>
                    <line
                      x1={padX}
                      x2={chartWidth - padX}
                      y1={y}
                      y2={y}
                      className="stroke-slate-200 dark:stroke-slate-800"
                      strokeDasharray={idx === 0 ? undefined : '3 4'}
                      strokeWidth="1"
                    />
                    <text
                      x={4}
                      y={y + 4}
                      className="fill-slate-400 dark:fill-slate-500 text-[10px] font-mono"
                    >
                      {val}
                    </text>
                  </g>
                );
              })}

              {/* Area and Curves */}
              <path d={totalAreaD} fill="url(#drumlineBlueArea)" />
              <path
                d={totalLineD}
                fill="none"
                stroke="#3B82F6"
                strokeWidth="2.25"
                strokeLinecap="round"
              />
              <path
                d={criticalLineD}
                fill="none"
                stroke="#EF4444"
                strokeWidth="2"
                strokeDasharray="5 3"
                strokeLinecap="round"
              />

              {/* Interactive Hover Zones & Data Points */}
              {totalPathPoints.map((pt, idx) => {
                const critPt = criticalPathPoints[idx];
                const isHovered = hoveredBucketIndex === idx;
                return (
                  <g
                    key={pt.label}
                    onMouseEnter={() => setHoveredBucketIndex(idx)}
                    onMouseLeave={() => setHoveredBucketIndex(null)}
                    className="cursor-pointer"
                  >
                    <rect
                      x={pt.x - innerW / (timelineBuckets.length * 2)}
                      y={padY}
                      width={innerW / timelineBuckets.length}
                      height={innerH + 24}
                      fill="transparent"
                    />
                    {isHovered && (
                      <line
                        x1={pt.x}
                        x2={pt.x}
                        y1={padY}
                        y2={padY + innerH}
                        className="stroke-slate-400/50 dark:stroke-slate-600"
                        strokeWidth="1"
                      />
                    )}
                    <circle
                      cx={pt.x}
                      cy={pt.y}
                      r={isHovered ? 5 : 3}
                      fill="#3B82F6"
                      className="transition-all"
                    />
                    <circle
                      cx={critPt.x}
                      cy={critPt.y}
                      r={isHovered ? 4.5 : 2.5}
                      fill="#EF4444"
                      className="transition-all"
                    />
                    <text
                      x={pt.x}
                      y={chartHeight + 12}
                      textAnchor="middle"
                      className={`text-[10px] font-mono ${
                        isHovered
                          ? 'fill-slate-900 dark:fill-white font-semibold'
                          : 'fill-slate-500 dark:fill-slate-400'
                      }`}
                    >
                      {pt.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="mt-4 pt-3 border-t border-slate-100 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {activeHover ? (
              <>
                <span>Window {activeHover.label} UTC</span>
                <span>
                  Total: {activeHover.total} · Critical: {activeHover.critical} · High: {activeHover.high}
                </span>
              </>
            ) : (
              <>
                <span>Peak Activity: 01:20–01:45 UTC & 02:20–02:40 UTC</span>
                <span>Exfiltration Transfer: 14.8 MB (15,518,924 bytes)</span>
              </>
            )}
          </div>
        </div>

        {/* Kill-Chain Phase Progression */}
        <div className="xl:col-span-4 p-6 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 flex flex-col justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              MITRE ATT&CK Kill-Chain Coverage
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 mb-5">
              Observed event concentration by intrusion stage.
            </p>

            <div className="space-y-3.5">
              {phaseCounts.map((item) => {
                const maxPhase = Math.max(1, ...phaseCounts.map((p) => p.count));
                const pct = Math.round((item.count / maxPhase) * 100);
                const isActive = item.count > 0;
                return (
                  <div key={item.phase} className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span
                        className={
                          isActive
                            ? 'font-medium text-slate-800 dark:text-slate-200'
                            : 'text-slate-400 dark:text-slate-500'
                        }
                      >
                        {item.phase}
                      </span>
                      <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        {item.count} {item.count === 1 ? 'event' : 'events'}
                      </span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-slate-100 dark:bg-slate-800/90 overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all duration-300 ${
                          item.phase === 'Exfiltration' || item.phase === 'Privilege Escalation'
                            ? 'bg-red-500'
                            : item.phase === 'Initial Access' || item.phase === 'Lateral Movement'
                            ? 'bg-amber-500'
                            : 'bg-blue-500'
                        }`}
                        style={{ width: `${isActive ? Math.max(pct, 8) : 0}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="mt-5 pt-4 border-t border-slate-100 dark:border-slate-800/80 flex items-center justify-between">
            <span className="text-xs text-slate-500 dark:text-slate-400">
              7 of 7 attack phases observed
            </span>
            <button
              type="button"
              onClick={() => onNavigate('rules')}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
            >
              Inspect Rules
            </button>
          </div>
        </div>
      </section>

      {/* D3.js Interactive Network Topology & Attack Data Flow Graph */}
      <NetworkTopologyGraph events={events} onInspectEvent={onInspectEvent} />

      {/* Real-Time Threat Intelligence Feeds for Identified MITRE ATT&CK Techniques */}
      <ThreatIntelSection events={events} onInspectEvent={onInspectEvent} />

      {/* 3 Intrusion Detection Panels: IDS Sensor Matrix, IOC Watchlist, DNS Entropy & Egress Anomaly */}
      <IntrusionDetectionPanels
        events={events}
        rules={rules}
        onInspectEvent={onInspectEvent}
        onNavigateToRules={() => onNavigate('rules')}
      />

      {/* Bottom Split: High-Priority Alerts Table + Top Malicious Source IPs */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-8 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800/80 flex items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Recent High-Priority Detections
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Click any detection row to jump straight to raw forensic evidence.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('logs')}
              className="glass-btn px-3 py-1.5 text-xs"
            >
              <span>View All Logs</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800/80 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 pl-6 pr-3">Time (UTC)</th>
                  <th className="py-3 px-3">Severity</th>
                  <th className="py-3 px-3">Detection Summary</th>
                  <th className="py-3 px-3">MITRE</th>
                  <th className="py-3 pl-3 pr-6 text-right">Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-sm">
                {highPriorityAlerts.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-10 text-center text-xs text-slate-500 dark:text-slate-400">
                      No high or critical alerts in the current replay window yet.
                    </td>
                  </tr>
                ) : (
                  highPriorityAlerts.map((ev) => (
                    <tr
                      key={ev.id}
                      onClick={() => onInspectEvent(ev.id)}
                      className="hover:bg-slate-50 dark:hover:bg-white/[0.03] cursor-pointer transition-colors"
                    >
                      <td className="py-3 pl-6 pr-3 font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap tabular-nums">
                        {ev.timestamp.slice(11, 19)}
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <span className={`text-xs font-semibold capitalize ${SEVERITY_TEXT_COLOR[ev.severity]}`}>
                          {ev.severity}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-800 dark:text-slate-200 max-w-md truncate">
                        {ev.summary}
                      </td>
                      <td className="py-3 px-3 font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {ev.mitreId ?? '—'}
                      </td>
                      <td className="py-3 pl-3 pr-6 font-mono text-xs text-slate-500 dark:text-slate-400 text-right whitespace-nowrap">
                        {ev.source}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Source IP Attribution & Log Sources */}
        <div className="xl:col-span-4 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 divide-y divide-slate-200 dark:divide-slate-800/80">
          <div className="p-6">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Suspicious Source IPs
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 mb-4">
              Ranked by correlated alert count across log streams.
            </p>

            <div className="space-y-3">
              {stats.topIps.length === 0 ? (
                <div className="text-xs text-slate-500 dark:text-slate-400 py-4">
                  Awaiting suspicious events...
                </div>
              ) : (
                stats.topIps.map((item) => (
                  <div
                    key={item.ip}
                    className="flex items-center justify-between text-xs py-1.5 border-b border-slate-100 dark:border-slate-800/60 last:border-b-0"
                  >
                    <div>
                      <div className="font-mono font-medium text-slate-900 dark:text-slate-100 tabular-nums">
                        {item.ip}
                      </div>
                      <div className={`text-[11px] capitalize ${SEVERITY_TEXT_COLOR[item.maxSeverity]}`}>
                        Peak: {item.maxSeverity}
                      </div>
                    </div>
                    <div className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      {item.count} alerts
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="p-6">
            <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white mb-3">
              Telemetry Coverage by Source
            </h3>
            <div className="space-y-2.5 text-xs">
              {Array.from(stats.sourceCounts.entries()).map(([source, count]) => (
                <div key={source} className="flex items-center justify-between">
                  <span className="font-mono text-slate-600 dark:text-slate-300">{source}</span>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {count} records
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>
    </div>
  );
};
