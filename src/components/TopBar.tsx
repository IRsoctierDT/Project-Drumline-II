import React from 'react';
import { Download, Menu, Pause, Play, RotateCcw } from 'lucide-react';
import { ScreenId } from '../types/soc';

interface TopBarProps {
  activeScreen: ScreenId;
  isReplaying: boolean;
  replayProgress: number;
  totalEvents: number;
  onToggleReplay: () => void;
  onResetReplay: () => void;
  onExportReport: () => void;
  onOpenMobileMenu: () => void;
}

const SCREEN_TITLES: Record<ScreenId, string> = {
  overview: 'Security Overview',
  logs: 'Log Analysis & Raw Evidence',
  report: 'Formal Incident Report',
  repository: 'Repository & Automation Scripts',
  rules: 'Detection Engineering & Rules',
  operations: 'SOAR, Threat Enrichment & Streaming',
};

export const TopBar: React.FC<TopBarProps> = ({
  activeScreen,
  isReplaying,
  replayProgress,
  totalEvents,
  onToggleReplay,
  onResetReplay,
  onExportReport,
  onOpenMobileMenu,
}) => {
  const isPartialReplay = replayProgress < totalEvents;

  return (
    <header className="sticky top-0 z-30 h-16 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800/80 bg-slate-50/85 dark:bg-[#090D16]/80 glass-surface no-print">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="lg:hidden glass-btn p-2"
        >
          <Menu className="w-4 h-4" />
        </button>

        <nav
          aria-label="Breadcrumb"
          className="flex items-center gap-2 text-sm min-w-0 truncate"
        >
          <span className="text-slate-500 dark:text-slate-400 whitespace-nowrap hidden sm:inline">
            Project Drumline II
          </span>
          <span
            aria-hidden="true"
            className="text-slate-400 dark:text-slate-600 hidden sm:inline"
          >
            /
          </span>
          <span className="font-display font-semibold text-slate-900 dark:text-slate-100 truncate">
            {SCREEN_TITLES[activeScreen]}
          </span>
        </nav>
      </div>

      <div className="flex items-center gap-2.5 shrink-0">
        {isPartialReplay && (
          <button
            type="button"
            onClick={onResetReplay}
            className="glass-btn px-3 py-2 text-xs"
            title="Show full incident capture"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">Full Capture</span>
          </button>
        )}

        <button
          type="button"
          onClick={onToggleReplay}
          className="glass-btn px-3.5 py-2 text-xs"
        >
          {isReplaying ? (
            <>
              <span
                className="w-1.5 h-1.5 rounded-full bg-blue-500 animate-pulse"
                aria-hidden="true"
              />
              <Pause className="w-3.5 h-3.5" />
              <span>
                Replaying ({replayProgress}/{totalEvents})
              </span>
            </>
          ) : (
            <>
              <Play className="w-3.5 h-3.5" />
              <span>{isPartialReplay ? 'Resume Replay' : 'Replay Attack'}</span>
            </>
          )}
        </button>

        <button
          type="button"
          onClick={onExportReport}
          className="glass-btn-primary px-4 py-2 text-xs"
        >
          <Download className="w-3.5 h-3.5" />
          <span className="hidden sm:inline">Export Report</span>
          <span className="sm:hidden">Export</span>
        </button>
      </div>
    </header>
  );
};
