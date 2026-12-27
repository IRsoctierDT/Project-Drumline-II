import React from 'react';
import { motion } from 'motion/react';
import {
  Activity,
  FileSearch,
  FileText,
  FolderGit2,
  ShieldCheck,
  Workflow,
  Sun,
  Moon,
  X,
} from 'lucide-react';
import { ScreenId } from '../types/soc';
import { INCIDENT_META } from '../data/incidentDataset';

interface SidebarProps {
  activeScreen: ScreenId;
  onSelectScreen: (screen: ScreenId) => void;
  criticalCount: number;
  totalEvents: number;
  darkMode: boolean;
  onToggleTheme: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: Array<{
  id: ScreenId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'overview', label: 'Security Overview', icon: Activity },
  { id: 'logs', label: 'Log Analysis', icon: FileSearch },
  { id: 'report', label: 'Incident Report', icon: FileText },
  { id: 'rules', label: 'Detection Rules', icon: ShieldCheck },
  { id: 'operations', label: 'SOAR & Streaming', icon: Workflow },
  { id: 'repository', label: 'Repo & Automation', icon: FolderGit2 },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activeScreen,
  onSelectScreen,
  criticalCount,
  totalEvents,
  darkMode,
  onToggleTheme,
  mobileOpen,
  onCloseMobile,
}) => {
  const sidebarBody = (
    <div className="flex h-full flex-col justify-between bg-white dark:bg-[#0D1320] border-r border-slate-200 dark:border-slate-800/80">
      <div>
        <div className="flex items-center justify-between px-6 h-16 border-b border-slate-200 dark:border-slate-800/80">
          <button
            type="button"
            onClick={() => {
              onSelectScreen('overview');
              onCloseMobile();
            }}
            className="text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
          >
            <span className="font-display text-[15px] font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap">
              Drumline II
            </span>
          </button>
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="lg:hidden p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="px-4 py-5">
          <div className="px-2 pb-2 text-xs font-medium text-slate-500 dark:text-slate-400">
            Workspace
          </div>
          <nav className="space-y-1" aria-label="Primary navigation">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeScreen === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onSelectScreen(item.id);
                    onCloseMobile();
                  }}
                  className={`relative w-full flex items-center justify-between px-3 py-2.5 text-sm font-medium rounded-xl transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                    isActive
                      ? 'text-slate-950 dark:text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {isActive && (
                    <motion.span
                      layoutId="activeNavGlass"
                      transition={{ type: 'spring', stiffness: 420, damping: 34 }}
                      className="absolute inset-0 rounded-xl bg-slate-900/[0.06] dark:bg-white/[0.08] border border-slate-900/[0.09] dark:border-white/[0.12] shadow-[inset_0_1px_0_rgba(255,255,255,0.14)] backdrop-blur-md"
                    />
                  )}
                  <span className="relative z-10 flex items-center gap-3">
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </span>
                  {item.id === 'logs' && (
                    <span className="relative z-10 font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                      {totalEvents}
                    </span>
                  )}
                  {item.id === 'report' && criticalCount > 0 && (
                    <span className="relative z-10 font-mono text-xs tabular-nums text-red-600 dark:text-red-400">
                      {criticalCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>
      </div>

      <div className="p-4 border-t border-slate-200 dark:border-slate-800/80 space-y-4">
        <div className="px-2 space-y-1.5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Active Case
          </div>
          <div className="font-mono text-xs font-medium text-slate-900 dark:text-slate-100 tabular-nums">
            {INCIDENT_META.id}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            {INCIDENT_META.classification} · {INCIDENT_META.severity} · Contained
          </div>
        </div>

        <button
          type="button"
          onClick={onToggleTheme}
          className="glass-btn w-full px-3 py-2 text-xs"
        >
          {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
          <span>{darkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode'}</span>
        </button>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-[252px] shrink-0 h-screen sticky top-0 no-print">
        {sidebarBody}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex no-print">
          <div
            className="fixed inset-0 bg-slate-950/60 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-[268px] max-w-[82vw] h-full">
            {sidebarBody}
          </aside>
        </div>
      )}
    </>
  );
};
