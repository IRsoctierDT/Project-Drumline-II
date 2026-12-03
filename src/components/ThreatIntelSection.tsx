import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  AlertTriangle,
  ArrowUpRight,
  ExternalLink,
  RefreshCw,
  ShieldAlert,
  X,
} from 'lucide-react';
import {
  LogEvent,
  SeverityLevel,
  ThreatIntelResponse,
  ThreatIntelTechniqueFeed,
} from '../types/soc';

const IS_STATIC_PREVIEW = import.meta.env.VITE_STATIC_PREVIEW === 'true';

interface ThreatIntelSectionProps {
  events: LogEvent[];
  onInspectEvent: (eventId: string) => void;
}

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const SEVERITY_TEXT: Record<SeverityLevel, string> = {
  critical: 'text-red-600 dark:text-red-400',
  high: 'text-amber-600 dark:text-amber-400',
  medium: 'text-sky-600 dark:text-sky-400',
  low: 'text-slate-600 dark:text-slate-400',
  info: 'text-emerald-600 dark:text-emerald-400',
};

function isSafeHttpsUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export const ThreatIntelSection: React.FC<ThreatIntelSectionProps> = ({
  events,
  onInspectEvent,
}) => {
  const [feedData, setFeedData] = useState<ThreatIntelResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedTechniqueId, setSelectedTechniqueId] = useState<string | null>(null);

  // Extract unique MITRE ATT&CK techniques currently observed in active events
  const observedMap = useMemo(() => {
    const map = new Map<
      string,
      { count: number; maxSeverity: SeverityLevel; events: LogEvent[] }
    >();
    for (const ev of events) {
      if (!ev.mitreId) continue;
      const existing = map.get(ev.mitreId);
      if (!existing) {
        map.set(ev.mitreId, {
          count: 1,
          maxSeverity: ev.severity,
          events: [ev],
        });
      } else {
        existing.count += 1;
        existing.events.push(ev);
        if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[existing.maxSeverity]) {
          existing.maxSeverity = ev.severity;
        }
      }
    }
    return map;
  }, [events]);

  const techniqueIds = useMemo(
    () =>
      Array.from(observedMap.keys()).sort((a, b) => {
        const aMeta = observedMap.get(a)!;
        const bMeta = observedMap.get(b)!;
        const rankDiff =
          SEVERITY_RANK[bMeta.maxSeverity] - SEVERITY_RANK[aMeta.maxSeverity];
        if (rankDiff !== 0) return rankDiff;
        return bMeta.count - aMeta.count;
      }),
    [observedMap]
  );

  const techniqueQueryKey = techniqueIds.join(',');

  const fetchThreatIntel = useCallback(
    async (idsKey: string, forceRefresh = false) => {
      if (!idsKey) {
        setFeedData(null);
        setError(null);
        return;
      }
      if (forceRefresh) {
        setRefreshing(true);
      } else {
        setLoading((prev) => prev || !feedData);
      }
      setError(null);

      if (IS_STATIC_PREVIEW) {
        // The hosted preview has no server to proxy the CISA KEV / MITRE ATT&CK feeds.
        setError(
          'Live threat-intelligence feeds are not available in the static preview. Clone the repository and run `npm run dev` to load them from CISA KEV and MITRE ATT&CK.'
        );
        setLoading(false);
        setRefreshing(false);
        return;
      }

      try {
        const params = new URLSearchParams({ techniques: idsKey });
        if (forceRefresh) params.set('refresh', '1');
        const res = await fetch(`/api/threat-intel?${params.toString()}`);
        if (!res.ok) {
          const payload = (await res.json().catch(() => null)) as { error?: string } | null;
          throw new Error(payload?.error || `Feed request failed (HTTP ${res.status})`);
        }
        const json = (await res.json()) as ThreatIntelResponse;
        setFeedData(json);
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to load real-time threat intelligence feeds.'
        );
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [feedData]
  );

  useEffect(() => {
    if (!techniqueQueryKey) {
      setFeedData(null);
      return;
    }
    // Avoid re-fetching if we already have every observed technique cached in state
    const existingIds = new Set(feedData?.techniques.map((t) => t.techniqueId) ?? []);
    const allPresent = techniqueIds.every((id) => existingIds.has(id));
    if (allPresent && feedData) return;

    const timer = window.setTimeout(() => {
      void fetchThreatIntel(techniqueQueryKey, false);
    }, 150);
    return () => window.clearTimeout(timer);
  }, [techniqueQueryKey, techniqueIds, feedData, fetchThreatIntel]);

  // Close modal on Escape key
  useEffect(() => {
    if (!selectedTechniqueId) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSelectedTechniqueId(null);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedTechniqueId]);

  const visibleFeeds: ThreatIntelTechniqueFeed[] = useMemo(() => {
    if (!feedData) return [];
    const byId = new Map(feedData.techniques.map((t) => [t.techniqueId, t]));
    return techniqueIds
      .map((id) => byId.get(id))
      .filter((t): t is ThreatIntelTechniqueFeed => Boolean(t));
  }, [feedData, techniqueIds]);

  const activeFeed = useMemo(
    () =>
      selectedTechniqueId
        ? visibleFeeds.find((f) => f.techniqueId === selectedTechniqueId) ?? null
        : null,
    [selectedTechniqueId, visibleFeeds]
  );

  const activeLocalEvents = activeFeed
    ? observedMap.get(activeFeed.techniqueId)?.events ?? []
    : [];

  return (
    <section
      aria-label="Real-time threat intelligence feeds"
      className="space-y-4"
    >
      {/* Section Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div className="space-y-1">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Live Threat Intelligence Feeds — Identified MITRE ATT&CK Techniques
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {feedData ? (
              <>
                CISA KEV v{feedData.sources.cisaKevVersion} ({feedData.sources.cisaKevTotalCount.toLocaleString()} CVEs)
                {' · '}MITRE ATT&CK v{feedData.sources.mitreAttackVersion}
                {' · '}Synced {feedData.fetchedAtUtc.slice(11, 19)} UTC
              </>
            ) : (
              'Real-time enrichment from MITRE ATT&CK Enterprise and CISA Known Exploited Vulnerabilities'
            )}
          </p>
        </div>

        <button
          type="button"
          onClick={() => void fetchThreatIntel(techniqueQueryKey, true)}
          disabled={loading || refreshing || techniqueIds.length === 0}
          className="glass-btn px-3.5 py-2 text-xs self-start sm:self-auto disabled:opacity-45 disabled:cursor-not-allowed"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${refreshing || loading ? 'animate-spin' : ''}`} />
          <span>{refreshing ? 'Syncing Live Feeds...' : 'Refresh Intel'}</span>
        </button>
      </div>

      {/* Error State */}
      {error && (
        <div className="p-5 rounded-xl bg-white dark:bg-[#111726] border border-red-500/30 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-4 h-4 text-red-500 mt-0.5 shrink-0" />
            <div className="space-y-0.5">
              <div className="text-sm font-medium text-slate-900 dark:text-white">
                Threat intelligence feed sync failed
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">{error}</div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void fetchThreatIntel(techniqueQueryKey, true)}
            className="glass-btn px-3.5 py-2 text-xs self-start sm:self-auto"
          >
            Retry Feed Sync
          </button>
        </div>
      )}

      {/* Empty State (e.g., early replay or all rules disabled) */}
      {!error && techniqueIds.length === 0 && (
        <div className="p-8 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 text-center space-y-1.5">
          <div className="text-sm font-medium text-slate-800 dark:text-slate-200">
            No MITRE ATT&CK techniques detected in the active window
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Threat intelligence cards appear automatically as detection rules match MITRE ATT&CK techniques.
          </p>
        </div>
      )}

      {/* Loading Skeletons */}
      {!error && techniqueIds.length > 0 && loading && visibleFeeds.length === 0 && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
          {techniqueIds.slice(0, 8).map((id) => (
            <div
              key={id}
              className="p-5 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 space-y-3 animate-pulse"
            >
              <div className="h-3 w-28 rounded bg-slate-200 dark:bg-slate-800" />
              <div className="h-4 w-44 rounded bg-slate-200 dark:bg-slate-800" />
              <div className="space-y-1.5">
                <div className="h-3 w-full rounded bg-slate-100 dark:bg-slate-800/70" />
                <div className="h-3 w-5/6 rounded bg-slate-100 dark:bg-slate-800/70" />
              </div>
              <div className="pt-3 border-t border-slate-100 dark:border-slate-800/70 h-3 w-36 rounded bg-slate-200 dark:bg-slate-800" />
            </div>
          ))}
        </div>
      )}

      {/* Populated Clickable Threat Intelligence Cards */}
      {visibleFeeds.length > 0 && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
          {visibleFeeds.map((feed) => {
            const localMeta = observedMap.get(feed.techniqueId);
            const localSeverity: SeverityLevel = localMeta?.maxSeverity ?? 'medium';
            const localHits = localMeta?.count ?? 0;
            const latestCve = feed.recentAdvisories[0];

            return (
              <button
                key={feed.techniqueId}
                type="button"
                onClick={() => setSelectedTechniqueId(feed.techniqueId)}
                className="group text-left p-5 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 hover:border-blue-500/45 dark:hover:border-blue-400/45 hover:bg-slate-50/70 dark:hover:bg-[#151D30] transition-all duration-150 flex flex-col justify-between gap-4 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 active:scale-[0.99]"
              >
                <div className="space-y-2.5 w-full">
                  <div className="flex items-center justify-between gap-2 text-xs font-mono tabular-nums">
                    <span className="font-semibold text-blue-600 dark:text-blue-400">
                      {feed.techniqueId}
                      <span className="text-slate-400 dark:text-slate-600 font-normal"> · </span>
                      <span className={`capitalize ${SEVERITY_TEXT[localSeverity]}`}>
                        {localSeverity}
                      </span>
                    </span>
                    <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 group-hover:text-blue-500 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 transition-transform shrink-0" />
                  </div>

                  <div>
                    <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white leading-snug line-clamp-2">
                      {feed.name}
                    </h3>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      {feed.tactic} · {localHits} {localHits === 1 ? 'local hit' : 'local hits'}
                    </div>
                  </div>

                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed line-clamp-3">
                    {feed.liveSummary}
                  </p>
                </div>

                <div className="pt-3 border-t border-slate-100 dark:border-slate-800/80 w-full space-y-1 text-[11px] font-mono tabular-nums">
                  <div className="flex items-center justify-between text-slate-700 dark:text-slate-300">
                    <span>CISA KEV Matches</span>
                    <span className="font-semibold text-slate-900 dark:text-white">
                      {feed.advisoryCount}
                    </span>
                  </div>
                  {latestCve ? (
                    <div className="text-slate-500 dark:text-slate-400 truncate">
                      Latest: {latestCve.cveId} ({latestCve.dateAdded})
                    </div>
                  ) : (
                    <div className="text-slate-500 dark:text-slate-400">
                      Live MITRE guidance available
                    </div>
                  )}
                </div>
              </button>
            );
          })}
        </div>
      )}

      {/* Interactive Threat Intelligence Briefing Drawer / Modal */}
      <AnimatePresence>
        {activeFeed && (
          <div className="fixed inset-0 z-50 flex justify-end no-print">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18 }}
              onClick={() => setSelectedTechniqueId(null)}
              className="fixed inset-0 bg-slate-950/65 backdrop-blur-xs"
              aria-hidden="true"
            />

            <motion.div
              role="dialog"
              aria-modal="true"
              aria-labelledby="intel-drawer-title"
              initial={{ opacity: 0, x: 36 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: 28 }}
              transition={{ duration: 0.24, ease: [0.16, 1, 0.3, 1] }}
              className="relative z-10 w-full max-w-2xl h-full bg-white dark:bg-[#0E1422] border-l border-slate-200 dark:border-slate-800/90 shadow-2xl flex flex-col overflow-hidden"
            >
              {/* Drawer Header */}
              <div className="px-6 py-5 border-b border-slate-200 dark:border-slate-800/80 flex items-start justify-between gap-4">
                <div className="space-y-1">
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                    {activeFeed.techniqueId} · {activeFeed.tactic} · {activeFeed.feedSource}
                  </div>
                  <h3
                    id="intel-drawer-title"
                    className="font-display text-xl font-bold text-slate-900 dark:text-white leading-snug"
                  >
                    {activeFeed.name}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedTechniqueId(null)}
                  aria-label="Close threat intelligence details"
                  className="glass-btn p-2"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              {/* Drawer Scrollable Content */}
              <div className="flex-1 overflow-y-auto px-6 py-6 space-y-7">
                {/* Official MITRE Summary */}
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between gap-3">
                    <h4 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                      MITRE ATT&CK Live Technique Profile
                    </h4>
                    {isSafeHttpsUrl(activeFeed.mitreUrl) && (
                      <a
                        href={activeFeed.mitreUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                      >
                        <span>Open on attack.mitre.org</span>
                        <ExternalLink className="w-3 h-3" />
                      </a>
                    )}
                  </div>
                  <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                    {activeFeed.liveSummary}
                  </p>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    Primary Telemetry Sources: {activeFeed.dataSources.join(' · ')}
                  </div>
                </div>

                {/* Local Drumline II Observed Evidence */}
                <div className="space-y-3 pt-5 border-t border-slate-200 dark:border-slate-800/80">
                  <div className="flex items-baseline justify-between gap-2">
                    <h4 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                      Observed Activity in Drumline II
                    </h4>
                    <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                      {activeLocalEvents.length} matched{' '}
                      {activeLocalEvents.length === 1 ? 'record' : 'records'}
                    </span>
                  </div>

                  <div className="divide-y divide-slate-200 dark:divide-slate-800/80 rounded-xl border border-slate-200 dark:border-slate-800/80 overflow-hidden">
                    {activeLocalEvents.map((ev) => (
                      <button
                        key={ev.id}
                        type="button"
                        onClick={() => {
                          setSelectedTechniqueId(null);
                          onInspectEvent(ev.id);
                        }}
                        className="w-full text-left px-4 py-3 hover:bg-slate-50 dark:hover:bg-white/[0.03] transition-colors flex items-center justify-between gap-4"
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                            <span className="font-semibold text-slate-900 dark:text-white">
                              {ev.id}
                            </span>
                            {' · '}
                            {ev.timestamp.slice(11, 19)} UTC · {ev.host}
                          </div>
                          <div className="text-xs text-slate-700 dark:text-slate-200 truncate">
                            {ev.summary}
                          </div>
                        </div>
                        <span className="text-xs font-medium text-blue-600 dark:text-blue-400 whitespace-nowrap shrink-0">
                          Inspect Log
                        </span>
                      </button>
                    ))}
                  </div>
                </div>

                {/* Live CISA KEV Correlated Advisories */}
                <div className="space-y-3 pt-5 border-t border-slate-200 dark:border-slate-800/80">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <ShieldAlert className="w-4 h-4 text-amber-500" />
                      <h4 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                        Correlated CISA Known Exploited Vulnerabilities
                      </h4>
                    </div>
                    <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                      {activeFeed.advisoryCount} total · {activeFeed.ransomwareLinkedCount} ransomware-linked
                    </span>
                  </div>

                  {activeFeed.recentAdvisories.length === 0 ? (
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      No direct CISA KEV advisories matched this technique’s CWE profile.
                    </p>
                  ) : (
                    <div className="divide-y divide-slate-200 dark:divide-slate-800/80 rounded-xl border border-slate-200 dark:border-slate-800/80">
                      {activeFeed.recentAdvisories.map((adv) => (
                        <div key={adv.cveId} className="p-4 space-y-2">
                          <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs font-mono tabular-nums">
                            <span className="font-semibold text-slate-900 dark:text-white">
                              {adv.cveId}
                              <span className="text-slate-400 dark:text-slate-500 font-normal">
                                {' · '}
                                {adv.vendorProject} {adv.product}
                              </span>
                            </span>
                            {isSafeHttpsUrl(adv.referenceUrl) && (
                              <a
                                href={adv.referenceUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                              >
                                <span>NVD Detail</span>
                                <ExternalLink className="w-3 h-3" />
                              </a>
                            )}
                          </div>

                          <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                            Added {adv.dateAdded} · Due {adv.dueDate} · Ransomware:{' '}
                            <span
                              className={
                                adv.knownRansomwareCampaignUse === 'Known'
                                  ? 'text-red-600 dark:text-red-400 font-semibold'
                                  : 'text-slate-600 dark:text-slate-300'
                              }
                            >
                              {adv.knownRansomwareCampaignUse}
                            </span>
                            {adv.cwes.length > 0 && ` · ${adv.cwes.join(', ')}`}
                          </div>

                          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                            {adv.shortDescription}
                          </p>

                          <div className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                            <span className="font-medium text-slate-700 dark:text-slate-200">
                              Required Action:
                            </span>{' '}
                            {adv.requiredAction}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Defensive Mitigations */}
                <div className="space-y-2.5 pt-5 border-t border-slate-200 dark:border-slate-800/80">
                  <h4 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                    Recommended SOC Mitigations
                  </h4>
                  <ul className="space-y-2 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                    {activeFeed.mitigations.map((item) => (
                      <li key={item} className="flex items-start gap-2.5">
                        <span className="text-blue-500 select-none mt-0.5">•</span>
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              {/* Drawer Footer */}
              <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800/80 flex items-center justify-between gap-4 bg-slate-50/70 dark:bg-[#0B101C]">
                <span className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  Feed updated {activeFeed.lastUpdated.slice(0, 10)}
                </span>
                <button
                  type="button"
                  onClick={() => setSelectedTechniqueId(null)}
                  className="glass-btn px-4 py-2 text-xs"
                >
                  Close Briefing
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </section>
  );
};
