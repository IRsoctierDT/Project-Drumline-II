/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import { AnimatePresence, MotionConfig, motion } from 'motion/react';
import {
  AFFECTED_ACCOUNTS,
  AFFECTED_SYSTEMS,
  FORMAL_FINDINGS,
  INCIDENT_META,
  INITIAL_DETECTION_RULES,
  INITIAL_RECOMMENDATIONS,
  MITRE_TECHNIQUES,
  RAW_LOG_EVENTS,
  TIMELINE_EVENTS,
} from './data/incidentDataset';
import { DetectionRule, LogEvent, RecommendationItem, ScreenId } from './types/soc';
import {
  downloadTextFile,
  evaluateEventAgainstRules,
  generateFormalMarkdownReport,
  parseCustomLogLines,
} from './utils/logEngine';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { OverviewView } from './components/OverviewView';
import { LogAnalysisView } from './components/LogAnalysisView';
import { IncidentReportView } from './components/IncidentReportView';
import { RepositoryView } from './components/RepositoryView';
import { DetectionRulesView } from './components/DetectionRulesView';
import { AutomationOpsView } from './components/AutomationOpsView';

const SCREEN_TRANSITION = {
  initial: { opacity: 0, y: 10 },
  animate: { opacity: 1, y: 0 },
  exit: { opacity: 0, y: -8 },
  transition: { duration: 0.22, ease: [0.16, 1, 0.3, 1] as const },
};

export default function App() {
  const [activeScreen, setActiveScreen] = useState<ScreenId>('overview');
  const [darkMode, setDarkMode] = useState(true);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [rules, setRules] = useState<DetectionRule[]>(INITIAL_DETECTION_RULES);
  const [customEvents, setCustomEvents] = useState<LogEvent[]>([]);
  const [selectedEventId, setSelectedEventId] = useState<string | null>('EV-010');
  const [showIngestPanel, setShowIngestPanel] = useState(false);
  const [analystNotes, setAnalystNotes] = useState<Record<string, string>>({});
  const [recommendations, setRecommendations] = useState<RecommendationItem[]>(
    INITIAL_RECOMMENDATIONS
  );

  // Live attack replay state
  const [isReplaying, setIsReplaying] = useState(false);
  const [replayCount, setReplayCount] = useState<number>(RAW_LOG_EVENTS.length);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const showToast = useCallback((msg: string) => {
    setToastMessage(msg);
  }, []);

  useEffect(() => {
    if (!toastMessage) return;
    const timer = window.setTimeout(() => setToastMessage(null), 3200);
    return () => window.clearTimeout(timer);
  }, [toastMessage]);

  // Keep <html> class synced with darkMode toggle
  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [darkMode]);

  const combinedBaseEvents = useMemo(
    () => [...RAW_LOG_EVENTS, ...customEvents],
    [customEvents]
  );

  // Re-evaluate all events whenever detection rules change
  const evaluatedCorpus = useMemo(() => {
    return combinedBaseEvents.map((ev) => {
      const evaluation = evaluateEventAgainstRules(ev, rules);
      return {
        ...ev,
        severity: evaluation.effectiveSeverity,
        phase: evaluation.effectivePhase,
        mitreId: evaluation.effectiveMitreId,
        ruleId: evaluation.matchedRule?.id,
      };
    });
  }, [combinedBaseEvents, rules]);

  // Replay timer advancing visible telemetry stream smoothly
  useEffect(() => {
    if (!isReplaying) return;
    const interval = window.setInterval(() => {
      setReplayCount((prev) => {
        if (prev >= evaluatedCorpus.length) {
          setIsReplaying(false);
          return evaluatedCorpus.length;
        }
        return prev + 1;
      });
    }, 520);
    return () => window.clearInterval(interval);
  }, [isReplaying, evaluatedCorpus.length]);

  const visibleEvents = useMemo(
    () => evaluatedCorpus.slice(0, Math.min(replayCount, evaluatedCorpus.length)),
    [evaluatedCorpus, replayCount]
  );

  const criticalCount = useMemo(
    () => visibleEvents.filter((e) => e.severity === 'critical').length,
    [visibleEvents]
  );

  const highCount = useMemo(
    () => visibleEvents.filter((e) => e.severity === 'high').length,
    [visibleEvents]
  );

  const handleToggleReplay = () => {
    if (isReplaying) {
      setIsReplaying(false);
      return;
    }
    if (replayCount >= evaluatedCorpus.length) {
      setReplayCount(3);
    }
    setIsReplaying(true);
  };

  const handleResetReplay = () => {
    setIsReplaying(false);
    setReplayCount(evaluatedCorpus.length);
  };

  const handleInspectEvent = (eventId: string) => {
    setSelectedEventId(eventId);
    setActiveScreen('logs');
  };

  const handleOpenCustomIngest = () => {
    setShowIngestPanel(true);
    setActiveScreen('logs');
  };

  const handleIngestRawLogs = (rawText: string): number => {
    const parsed = parseCustomLogLines(rawText, rules, customEvents.length);
    if (parsed.length === 0) return 0;
    setCustomEvents((prev) => [...prev, ...parsed]);
    setReplayCount((prev) => prev + parsed.length);
    setSelectedEventId(parsed[0].id);
    return parsed.length;
  };

  const handleClearCustomLogs = () => {
    setCustomEvents([]);
    setReplayCount(RAW_LOG_EVENTS.length);
    showToast('Cleared custom ingested logs and restored baseline corpus.');
  };

  const handleToggleRule = (ruleId: string) => {
    setRules((prev) =>
      prev.map((r) => (r.id === ruleId ? { ...r, enabled: !r.enabled } : r))
    );
  };

  const handleAddCompiledRules = (newRules: DetectionRule[]) => {
    setRules((prev) => {
      const existingIds = new Set(prev.map((r) => r.id));
      const deduped = newRules.filter((r) => !existingIds.has(r.id));
      const updatedExisting = prev.map((r) => {
        const replacement = newRules.find((nr) => nr.id === r.id);
        return replacement ?? r;
      });
      return [...deduped, ...updatedExisting];
    });
  };

  const handleRemoveRule = (ruleId: string) => {
    setRules((prev) => prev.filter((r) => r.id !== ruleId));
    showToast(`Removed compiled rule ${ruleId}.`);
  };

  const handleToggleRecommendation = (id: string) => {
    setRecommendations((prev) =>
      prev.map((r) => (r.id === id ? { ...r, completed: !r.completed } : r))
    );
  };

  const handleUpdateAnalystNote = (eventId: string, note: string) => {
    setAnalystNotes((prev) => ({ ...prev, [eventId]: note }));
  };

  const handleExportReport = () => {
    const markdown = generateFormalMarkdownReport({
      events: visibleEvents,
      timeline: TIMELINE_EVENTS,
      findings: FORMAL_FINDINGS,
      systems: AFFECTED_SYSTEMS,
      accounts: AFFECTED_ACCOUNTS,
      techniques: MITRE_TECHNIQUES,
      recommendations,
      analystNotes,
    });
    downloadTextFile(
      `INCIDENT_REPORT_${INCIDENT_META.id}.md`,
      markdown,
      'text/markdown;charset=utf-8'
    );
    showToast(`Exported formal incident report INCIDENT_REPORT_${INCIDENT_META.id}.md`);
  };

  return (
    <MotionConfig reducedMotion="user">
      <div className="min-h-screen flex bg-slate-50 text-slate-900 dark:bg-[#090D16] dark:text-slate-100">
        <Sidebar
          activeScreen={activeScreen}
          onSelectScreen={setActiveScreen}
          criticalCount={criticalCount}
          totalEvents={visibleEvents.length}
          darkMode={darkMode}
          onToggleTheme={() => setDarkMode((d) => !d)}
          mobileOpen={mobileMenuOpen}
          onCloseMobile={() => setMobileMenuOpen(false)}
        />

        <div className="flex-1 flex flex-col min-w-0">
          <TopBar
            activeScreen={activeScreen}
            isReplaying={isReplaying}
            replayProgress={visibleEvents.length}
            totalEvents={evaluatedCorpus.length}
            onToggleReplay={handleToggleReplay}
            onResetReplay={handleResetReplay}
            onExportReport={handleExportReport}
            onOpenMobileMenu={() => setMobileMenuOpen(true)}
          />

          <main className="flex-1 px-4 sm:px-6 lg:px-8 py-7 max-w-[1440px] w-full mx-auto">
            <AnimatePresence mode="wait">
              <motion.div
                key={activeScreen}
                initial={SCREEN_TRANSITION.initial}
                animate={SCREEN_TRANSITION.animate}
                exit={SCREEN_TRANSITION.exit}
                transition={SCREEN_TRANSITION.transition}
              >
                {activeScreen === 'overview' && (
                  <OverviewView
                    events={visibleEvents}
                    rules={rules}
                    totalCorpusCount={evaluatedCorpus.length}
                    isReplaying={isReplaying}
                    onInspectEvent={handleInspectEvent}
                    onNavigate={setActiveScreen}
                    onOpenCustomIngest={handleOpenCustomIngest}
                  />
                )}

                {activeScreen === 'logs' && (
                  <LogAnalysisView
                    events={visibleEvents}
                    selectedEventId={selectedEventId}
                    onSelectEvent={setSelectedEventId}
                    analystNotes={analystNotes}
                    onUpdateAnalystNote={handleUpdateAnalystNote}
                    onIngestRawLogs={handleIngestRawLogs}
                    showIngestPanel={showIngestPanel}
                    onToggleIngestPanel={setShowIngestPanel}
                    customLogCount={customEvents.length}
                    onClearCustomLogs={handleClearCustomLogs}
                    onNotify={showToast}
                  />
                )}

                {activeScreen === 'report' && (
                  <IncidentReportView
                    recommendations={recommendations}
                    onToggleRecommendation={handleToggleRecommendation}
                    onExportMarkdown={handleExportReport}
                    onInspectEvent={handleInspectEvent}
                    analyzedEventCount={visibleEvents.length}
                    criticalCount={criticalCount}
                    highCount={highCount}
                  />
                )}

                {activeScreen === 'repository' && (
                  <RepositoryView onNotify={showToast} />
                )}

                {activeScreen === 'rules' && (
                  <DetectionRulesView
                    rules={rules}
                    events={visibleEvents}
                    onToggleRule={handleToggleRule}
                    onAddCompiledRules={handleAddCompiledRules}
                    onRemoveRule={handleRemoveRule}
                    onNotify={showToast}
                  />
                )}

                {activeScreen === 'operations' && (
                  <AutomationOpsView
                    events={visibleEvents}
                    onInspectEvent={handleInspectEvent}
                    onIngestStreamLines={handleIngestRawLogs}
                    onNavigate={setActiveScreen}
                    onNotify={showToast}
                  />
                )}
              </motion.div>
            </AnimatePresence>
          </main>
        </div>

        {/* Non-intrusive Glass Toast Notification */}
        <AnimatePresence>
          {toastMessage && (
            <motion.div
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: 10 }}
              transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
              role="status"
              aria-live="polite"
              className="fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-xl text-xs font-medium bg-slate-900/90 dark:bg-slate-800/90 text-white border border-white/15 glass-surface shadow-lg no-print"
            >
              {toastMessage}
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </MotionConfig>
  );
}
