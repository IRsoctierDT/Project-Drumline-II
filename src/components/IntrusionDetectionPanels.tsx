import React, { useMemo, useState } from 'react';
import { Check, Copy, Radio, ShieldBan, Waves } from 'lucide-react';
import { DetectionRule, LogEvent, LogSource, SeverityLevel } from '../types/soc';

interface IntrusionDetectionPanelsProps {
  events: LogEvent[];
  rules: DetectionRule[];
  onInspectEvent: (eventId: string) => void;
  onNavigateToRules: () => void;
}

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const SEVERITY_COLOR: Record<SeverityLevel, string> = {
  critical: 'text-red-600 dark:text-red-400',
  high: 'text-amber-600 dark:text-amber-400',
  medium: 'text-sky-600 dark:text-sky-400',
  low: 'text-slate-500 dark:text-slate-400',
  info: 'text-emerald-600 dark:text-emerald-400',
};

const SENSOR_META: Array<{
  source: LogSource;
  sensorName: string;
  layer: string;
}> = [
  { source: 'nginx_access.log', sensorName: 'Web / WAF IDS', layer: 'L7 HTTP' },
  { source: 'sysmon_edr.json', sensorName: 'Host EDR / HIDS', layer: 'Kernel & Process' },
  { source: 'auth.log', sensorName: 'SSH / Auth IDS', layer: 'Identity & PAM' },
  { source: 'zeek_dns.log', sensorName: 'Zeek Network NIDS', layer: 'DNS & Flow' },
];

function computeShannonEntropy(input: string): number {
  if (!input) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function classifyIocType(indicator: string): 'External IP' | 'C2 Domain' | 'Artifact Path' | 'Credential' {
  if (/^\d{1,3}(?:\.\d{1,3}){3}/.test(indicator)) return 'External IP';
  if (indicator.startsWith('/') || indicator.includes('.tar.gz') || indicator.includes('.php')) {
    return 'Artifact Path';
  }
  if (indicator.startsWith('ssh-') || indicator === 'svc-backup') return 'Credential';
  return 'C2 Domain';
}

export const IntrusionDetectionPanels: React.FC<IntrusionDetectionPanelsProps> = ({
  events,
  rules,
  onInspectEvent,
  onNavigateToRules,
}) => {
  const [blockedIocs, setBlockedIocs] = useState<Record<string, boolean>>({
    '45.142.212.61': true,
    '91.214.124.18': true,
    '185.220.101.42': true,
    'cdn-telemetry-update.net': true,
  });
  const [copiedIocs, setCopiedIocs] = useState(false);

  // Element 1: IDS Sensor Detection Coverage Matrix
  const sensorSummaries = useMemo(() => {
    return SENSOR_META.map((meta) => {
      const sourceEvents = events.filter((e) => e.source === meta.source);
      const alertEvents = sourceEvents.filter(
        (e) => e.severity === 'critical' || e.severity === 'high' || e.severity === 'medium'
      );
      let peakSeverity: SeverityLevel = 'info';
      for (const ev of sourceEvents) {
        if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[peakSeverity]) {
          peakSeverity = ev.severity;
        }
      }
      const activeRules = rules.filter(
        (r) => r.enabled && (r.sourceFilter === meta.source || r.sourceFilter === 'all')
      ).length;
      const latestAlert = alertEvents[alertEvents.length - 1] ?? sourceEvents[sourceEvents.length - 1];

      return {
        ...meta,
        totalRecords: sourceEvents.length,
        alertCount: alertEvents.length,
        peakSeverity,
        activeRules,
        latestEventId: latestAlert?.id ?? null,
      };
    });
  }, [events, rules]);

  // Element 2: Active IOC & C2 Watchlist extracted dynamically from events
  const iocEntries = useMemo(() => {
    const map = new Map<
      string,
      {
        indicator: string;
        type: ReturnType<typeof classifyIocType>;
        hits: number;
        firstSeen: string;
        lastSeen: string;
        sampleEventId: string;
      }
    >();

    for (const ev of events) {
      if (!ev.iocs || ev.iocs.length === 0) continue;
      for (const rawIoc of ev.iocs) {
        const indicator = rawIoc.trim();
        if (!indicator) continue;
        const existing = map.get(indicator);
        if (!existing) {
          map.set(indicator, {
            indicator,
            type: classifyIocType(indicator),
            hits: 1,
            firstSeen: ev.timestamp.slice(11, 19),
            lastSeen: ev.timestamp.slice(11, 19),
            sampleEventId: ev.id,
          });
        } else {
          existing.hits += 1;
          existing.lastSeen = ev.timestamp.slice(11, 19);
        }
      }
    }

    return Array.from(map.values())
      .sort((a, b) => b.hits - a.hits)
      .slice(0, 7);
  }, [events]);

  // Element 3: DNS Entropy & Outbound Egress Anomaly Monitor
  const anomalyMetrics = useMemo(() => {
    const dnsDomainRe = /\b([a-z0-9-]{4,})\.([a-z0-9-]+\.[a-z]{2,})\b/i;
    const dnsSamples: Array<{
      eventId: string;
      query: string;
      subdomain: string;
      entropy: number;
      anomalous: boolean;
      timestamp: string;
    }> = [];

    let totalBytesOut = 0;
    let peakTransferEvent: LogEvent | null = null;

    for (const ev of events) {
      if (ev.bytesOut && ev.bytesOut > 0) {
        totalBytesOut += ev.bytesOut;
        if (!peakTransferEvent || ev.bytesOut > (peakTransferEvent.bytesOut ?? 0)) {
          peakTransferEvent = ev;
        }
      }
      if (ev.source === 'zeek_dns.log') {
        const match = ev.raw.match(dnsDomainRe);
        if (match) {
          const subdomain = match[1];
          const fullDomain = `${match[1]}.${match[2]}`;
          const entropy = computeShannonEntropy(subdomain);
          dnsSamples.push({
            eventId: ev.id,
            query: fullDomain,
            subdomain,
            entropy,
            anomalous: entropy >= 3.8,
            timestamp: ev.timestamp.slice(11, 19),
          });
        }
      }
    }

    const peakEntropy = dnsSamples.reduce((max, s) => Math.max(max, s.entropy), 0);
    const anomalousDnsCount = dnsSamples.filter((s) => s.anomalous).length;

    return {
      dnsSamples: dnsSamples.slice(-4).reverse(),
      peakEntropy,
      anomalousDnsCount,
      totalBytesOutMb: totalBytesOut / (1024 * 1024),
      peakTransferEvent,
    };
  }, [events]);

  const toggleBlockIoc = (indicator: string) => {
    setBlockedIocs((prev) => ({ ...prev, [indicator]: !prev[indicator] }));
  };

  const handleCopyIocList = async () => {
    if (iocEntries.length === 0) return;
    try {
      const text = iocEntries.map((i) => `${i.indicator} # ${i.type} (${i.hits} hits)`).join('\n');
      await navigator.clipboard.writeText(text);
      setCopiedIocs(true);
      setTimeout(() => setCopiedIocs(false), 1600);
    } catch {
      // Clipboard not permitted
    }
  };

  return (
    <section
      aria-label="Intrusion detection telemetry panels"
      className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch"
    >
      {/* Element 1: IDS Sensor & Layer Detection Matrix */}
      <div className="xl:col-span-4 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 flex flex-col justify-between overflow-hidden">
        <div>
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800/80 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Radio className="w-4 h-4 text-blue-500 shrink-0" />
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                IDS Sensor Matrix
              </h2>
            </div>
            <button
              type="button"
              onClick={onNavigateToRules}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
            >
              Manage Rules
            </button>
          </div>

          <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
            {sensorSummaries.map((sensor) => (
              <button
                key={sensor.source}
                type="button"
                disabled={!sensor.latestEventId}
                onClick={() => sensor.latestEventId && onInspectEvent(sensor.latestEventId)}
                className="w-full text-left px-5 py-3.5 hover:bg-slate-50 dark:hover:bg-white/[0.025] transition-colors disabled:opacity-60 disabled:cursor-default flex items-center justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-900 dark:text-white">
                    {sensor.sensorName}
                  </div>
                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
                    {sensor.layer} · {sensor.activeRules} rules · {sensor.totalRecords} events
                  </div>
                </div>

                <div className="text-right shrink-0 font-mono tabular-nums">
                  <div className={`text-xs font-semibold ${SEVERITY_COLOR[sensor.peakSeverity]}`}>
                    {sensor.alertCount} {sensor.alertCount === 1 ? 'alert' : 'alerts'}
                  </div>
                  <div className="text-[11px] capitalize text-slate-400 dark:text-slate-500">
                    {sensor.peakSeverity === 'info' ? 'Nominal' : `Peak: ${sensor.peakSeverity}`}
                  </div>
                </div>
              </button>
            ))}
          </div>
        </div>

        <div className="px-5 py-3 border-t border-slate-100 dark:border-slate-800/80 text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
          4 telemetry sensors active · Click any sensor to inspect latest event
        </div>
      </div>

      {/* Element 2: Active IOC & Perimeter Block Watchlist */}
      <div className="xl:col-span-4 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 flex flex-col justify-between overflow-hidden">
        <div>
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800/80 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldBan className="w-4 h-4 text-red-500 shrink-0" />
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                Active IOC Watchlist
              </h2>
            </div>
            <button
              type="button"
              onClick={handleCopyIocList}
              disabled={iocEntries.length === 0}
              className="glass-btn px-2.5 py-1 text-[11px] disabled:opacity-45"
            >
              {copiedIocs ? (
                <>
                  <Check className="w-3 h-3 text-emerald-500" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3" />
                  <span>Copy IOCs</span>
                </>
              )}
            </button>
          </div>

          <div className="divide-y divide-slate-100 dark:divide-slate-800/70 max-h-[272px] overflow-y-auto">
            {iocEntries.length === 0 ? (
              <div className="px-5 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
                No Indicators of Compromise extracted in the current window yet.
              </div>
            ) : (
              iocEntries.map((item) => {
                const isBlocked = Boolean(blockedIocs[item.indicator]);
                return (
                  <div
                    key={item.indicator}
                    className="px-5 py-3 flex items-center justify-between gap-3"
                  >
                    <button
                      type="button"
                      onClick={() => onInspectEvent(item.sampleEventId)}
                      className="min-w-0 text-left group"
                    >
                      <div className="font-mono text-xs font-medium text-slate-900 dark:text-slate-100 truncate group-hover:text-blue-600 dark:group-hover:text-blue-400 transition-colors">
                        {item.indicator}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums mt-0.5">
                        {item.type} · {item.hits} {item.hits === 1 ? 'hit' : 'hits'} · {item.lastSeen}Z
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => toggleBlockIoc(item.indicator)}
                      className={`glass-btn px-2.5 py-1 text-[11px] ${
                        isBlocked
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-amber-600 dark:text-amber-400'
                      }`}
                    >
                      {isBlocked ? 'Blocked' : 'Block'}
                    </button>
                  </div>
                );
              })
            )}
          </div>
        </div>

        <div className="px-5 py-3 border-t border-slate-100 dark:border-slate-800/80 text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
          {Object.values(blockedIocs).filter(Boolean).length} indicators enforced at firewall / DNS RPZ
        </div>
      </div>

      {/* Element 3: Behavioral DNS Entropy & Egress Anomaly Monitor */}
      <div className="xl:col-span-4 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 flex flex-col justify-between overflow-hidden">
        <div>
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800/80 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Waves className="w-4 h-4 text-amber-500 shrink-0" />
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                DNS Entropy & Egress Anomaly
              </h2>
            </div>
            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
              Threshold 3.80 b/c
            </span>
          </div>

          <div className="p-5 space-y-4">
            {/* Summary Behavioral Gauges */}
            <div className="grid grid-cols-2 gap-4 pb-3 border-b border-slate-100 dark:border-slate-800/70">
              <div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  Peak DNS Entropy
                </div>
                <div
                  className={`font-mono text-lg font-semibold tabular-nums mt-0.5 ${
                    anomalyMetrics.peakEntropy >= 3.8
                      ? 'text-red-600 dark:text-red-400'
                      : 'text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  {anomalyMetrics.peakEntropy.toFixed(2)} b/c
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                  {anomalyMetrics.anomalousDnsCount} tunneling bursts
                </div>
              </div>

              <div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  Flagged Egress Volume
                </div>
                <div
                  className={`font-mono text-lg font-semibold tabular-nums mt-0.5 ${
                    anomalyMetrics.totalBytesOutMb > 1
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-slate-900 dark:text-white'
                  }`}
                >
                  {anomalyMetrics.totalBytesOutMb.toFixed(1)} MB
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  {anomalyMetrics.peakTransferEvent ? (
                    <button
                      type="button"
                      onClick={() => onInspectEvent(anomalyMetrics.peakTransferEvent!.id)}
                      className="text-blue-600 dark:text-blue-400 hover:underline font-mono"
                    >
                      Inspect {anomalyMetrics.peakTransferEvent.id}
                    </button>
                  ) : (
                    'Within baseline'
                  )}
                </div>
              </div>
            </div>

            {/* Live DNS Query Entropy Bars */}
            <div className="space-y-3">
              {anomalyMetrics.dnsSamples.length === 0 ? (
                <div className="py-4 text-xs text-slate-500 dark:text-slate-400 text-center">
                  No Zeek DNS samples observed in the active window yet.
                </div>
              ) : (
                anomalyMetrics.dnsSamples.map((sample) => {
                  const pct = Math.min(100, Math.round((sample.entropy / 4.6) * 100));
                  return (
                    <button
                      key={sample.eventId}
                      type="button"
                      onClick={() => onInspectEvent(sample.eventId)}
                      className="w-full text-left space-y-1 group"
                    >
                      <div className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums">
                        <span className="truncate text-slate-700 dark:text-slate-300 group-hover:text-blue-600 dark:group-hover:text-blue-400 transition-colors">
                          {sample.query}
                        </span>
                        <span
                          className={`shrink-0 font-semibold ${
                            sample.anomalous
                              ? 'text-red-600 dark:text-red-400'
                              : 'text-emerald-600 dark:text-emerald-400'
                          }`}
                        >
                          {sample.entropy.toFixed(2)}
                        </span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-slate-100 dark:bg-slate-800/90 overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all duration-300 ${
                            sample.anomalous ? 'bg-red-500' : 'bg-emerald-500'
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        </div>

        <div className="px-5 py-3 border-t border-slate-100 dark:border-slate-800/80 text-[11px] font-mono text-slate-500 dark:text-slate-400">
          Shannon entropy &gt; 3.80 flags hex/base32 covert DNS channels
        </div>
      </div>
    </section>
  );
};
