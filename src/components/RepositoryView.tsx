import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode2, FileText, Terminal } from 'lucide-react';
import { REPOSITORY_FILES } from '../data/repositoryFiles';
import { RepoFile } from '../types/soc';
import { downloadTextFile } from '../utils/logEngine';

interface RepositoryViewProps {
  onNotify: (msg: string) => void;
}

function renderMarkdownBlocks(markdown: string): React.ReactNode {
  const lines = markdown.split('\n');
  const elements: React.ReactNode[] = [];
  let inCodeBlock = false;
  let codeLines: string[] = [];
  let tableRows: string[][] = [];

  const flushTable = (keyPrefix: number) => {
    if (tableRows.length === 0) return;
    const header = tableRows[0];
    const body = tableRows.slice(2); // skip alignment row
    elements.push(
      <div
        key={`tbl-${keyPrefix}`}
        className="my-4 overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800"
      >
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="bg-slate-50 dark:bg-slate-900/80 border-b border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300">
              {header.map((cell, i) => (
                <th key={i} className="py-2.5 px-3.5 font-semibold">
                  {formatInline(cell)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
            {body.map((row, rIdx) => (
              <tr key={rIdx}>
                {row.map((cell, cIdx) => (
                  <td key={cIdx} className="py-2.5 px-3.5 text-slate-700 dark:text-slate-300 align-top">
                    {formatInline(cell)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
    tableRows = [];
  };

  const formatInline = (text: string): React.ReactNode => {
    // Parse inline bold **...** and code `...` safely without raw HTML injection
    const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
    return tokens.map((tok, i) => {
      if (tok.startsWith('**') && tok.endsWith('**')) {
        return (
          <strong key={i} className="font-semibold text-slate-900 dark:text-white">
            {tok.slice(2, -2)}
          </strong>
        );
      }
      if (tok.startsWith('`') && tok.endsWith('`')) {
        return (
          <code
            key={i}
            className="font-mono text-[12px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800/90 text-blue-700 dark:text-blue-300"
          >
            {tok.slice(1, -1)}
          </code>
        );
      }
      return <React.Fragment key={i}>{tok}</React.Fragment>;
    });
  };

  lines.forEach((line, idx) => {
    if (line.trim().startsWith('```')) {
      flushTable(idx);
      if (inCodeBlock) {
        elements.push(
          <pre
            key={`code-${idx}`}
            className="my-4 p-4 rounded-lg bg-slate-950 text-slate-200 font-mono text-xs leading-relaxed overflow-x-auto border border-slate-800"
          >
            {codeLines.join('\n')}
          </pre>
        );
        codeLines = [];
        inCodeBlock = false;
      } else {
        inCodeBlock = true;
      }
      return;
    }

    if (inCodeBlock) {
      codeLines.push(line);
      return;
    }

    if (line.trim().startsWith('|') && line.trim().endsWith('|')) {
      const cells = line
        .trim()
        .slice(1, -1)
        .split('|')
        .map((c) => c.trim());
      tableRows.push(cells);
      return;
    } else {
      flushTable(idx);
    }

    const trimmed = line.trim();
    if (!trimmed) return;
    if (trimmed.startsWith('[![') || trimmed === '---') {
      if (trimmed === '---') {
        elements.push(<hr key={`hr-${idx}`} className="my-6 border-slate-200 dark:border-slate-800/80" />);
      }
      return;
    }

    if (trimmed.startsWith('# ')) {
      elements.push(
        <h1
          key={idx}
          className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white mb-3"
        >
          {formatInline(trimmed.slice(2))}
        </h1>
      );
    } else if (trimmed.startsWith('## ')) {
      elements.push(
        <h2
          key={idx}
          className="font-display text-lg font-semibold text-slate-900 dark:text-white mt-7 mb-2.5"
        >
          {formatInline(trimmed.slice(3))}
        </h2>
      );
    } else if (trimmed.startsWith('### ')) {
      elements.push(
        <h3
          key={idx}
          className="font-display text-sm font-semibold text-slate-900 dark:text-white mt-5 mb-2"
        >
          {formatInline(trimmed.slice(4))}
        </h3>
      );
    } else if (trimmed.startsWith('> ')) {
      elements.push(
        <div
          key={idx}
          className="my-3 px-4 py-3 rounded-lg bg-slate-50 dark:bg-white/[0.03] border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-300"
        >
          {formatInline(trimmed.slice(2))}
        </div>
      );
    } else if (trimmed.startsWith('- ') || /^\d+\.\s/.test(trimmed)) {
      const content = trimmed.replace(/^(-|\d+\.)\s+/, '');
      elements.push(
        <div key={idx} className="flex items-start gap-2.5 text-sm text-slate-700 dark:text-slate-300 leading-relaxed my-1.5">
          <span className="text-slate-400 select-none mt-0.5">•</span>
          <span>{formatInline(content)}</span>
        </div>
      );
    } else {
      elements.push(
        <p key={idx} className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed my-2.5">
          {formatInline(trimmed)}
        </p>
      );
    }
  });

  flushTable(lines.length + 1);
  return elements;
}

export const RepositoryView: React.FC<RepositoryViewProps> = ({ onNotify }) => {
  const [selectedPath, setSelectedPath] = useState<string>(REPOSITORY_FILES[0].path);
  const [viewMode, setViewMode] = useState<'rendered' | 'raw'>('rendered');
  const [copied, setCopied] = useState(false);

  const activeFile: RepoFile = useMemo(
    () => REPOSITORY_FILES.find((f) => f.path === selectedPath) ?? REPOSITORY_FILES[0],
    [selectedPath]
  );

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
      onNotify(`Copied ${activeFile.path} to clipboard.`);
    } catch {
      onNotify('Clipboard unavailable in this browser context.');
    }
  };

  const handleDownloadFile = () => {
    downloadTextFile(activeFile.name, activeFile.content);
    onNotify(`Downloaded ${activeFile.name}.`);
  };

  const handleDownloadBundle = () => {
    const bundle = REPOSITORY_FILES.map(
      (f) => `================================================================================\nFILE: ${f.path}\n================================================================================\n\n${f.content}\n`
    ).join('\n');
    downloadTextFile('project_drumline_ii_repository_bundle.txt', bundle);
    onNotify('Downloaded complete repository documentation & Python script bundle.');
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-5 border-b border-slate-200 dark:border-slate-800/80">
        <div className="space-y-1.5">
          <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
            Audit-Ready Repository · {REPOSITORY_FILES.length} files · Python 3.9+ stdlib · NIST SP 800-61
          </div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Documentation, Templates & Automated Python Scripts
          </h1>
        </div>

        <button
          type="button"
          onClick={handleDownloadBundle}
          className="glass-btn-primary px-4 py-2 text-xs self-start md:self-auto"
        >
          <Download className="w-3.5 h-3.5" />
          <span>Download All Repo Files</span>
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Repository File Tree */}
        <div className="lg:col-span-4 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800/80 text-xs font-semibold text-slate-700 dark:text-slate-200">
            Repository Files
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800/70 max-h-[700px] overflow-y-auto">
            {REPOSITORY_FILES.map((file) => {
              const isSelected = file.path === activeFile.path;
              const Icon =
                file.language === 'python' ||
                file.language === 'yaml' ||
                file.language === 'sql' ||
                file.language === 'json'
                  ? FileCode2
                  : file.language === 'log'
                  ? Terminal
                  : FileText;
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => {
                    setSelectedPath(file.path);
                    setViewMode(file.language === 'markdown' ? 'rendered' : 'raw');
                  }}
                  className={`w-full text-left px-5 py-3.5 transition-colors flex items-start gap-3 ${
                    isSelected
                      ? 'bg-blue-500/[0.09] dark:bg-blue-500/[0.12]'
                      : 'hover:bg-slate-50 dark:hover:bg-white/[0.025]'
                  }`}
                >
                  <Icon
                    className={`w-4 h-4 mt-0.5 shrink-0 ${
                      isSelected
                        ? 'text-blue-600 dark:text-blue-400'
                        : 'text-slate-400 dark:text-slate-500'
                    }`}
                  />
                  <div className="min-w-0">
                    <div
                      className={`font-mono text-xs truncate ${
                        isSelected
                          ? 'font-semibold text-slate-900 dark:text-white'
                          : 'font-medium text-slate-700 dark:text-slate-200'
                      }`}
                    >
                      {file.path}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 line-clamp-2 leading-relaxed">
                      {file.description}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* File Viewer */}
        <div className="lg:col-span-8 rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="font-mono text-sm font-semibold text-slate-900 dark:text-white truncate">
                {activeFile.path}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums mt-0.5">
                {activeFile.content.split('\n').length} lines ·{' '}
                {(new Blob([activeFile.content]).size / 1024).toFixed(1)} KB
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {activeFile.language === 'markdown' && (
                <div className="inline-flex items-center p-1 rounded-xl bg-slate-200/75 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800">
                  <button
                    type="button"
                    onClick={() => setViewMode('rendered')}
                    className={`px-2.5 py-1 text-xs font-medium rounded-lg transition-all ${
                      viewMode === 'rendered'
                        ? 'bg-white dark:bg-white/[0.11] text-slate-900 dark:text-white shadow-xs'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Preview
                  </button>
                  <button
                    type="button"
                    onClick={() => setViewMode('raw')}
                    className={`px-2.5 py-1 text-xs font-medium rounded-lg transition-all ${
                      viewMode === 'raw'
                        ? 'bg-white dark:bg-white/[0.11] text-slate-900 dark:text-white shadow-xs'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Source
                  </button>
                </div>
              )}

              <button type="button" onClick={handleCopy} className="glass-btn px-3 py-1.5 text-xs">
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </button>

              <button
                type="button"
                onClick={handleDownloadFile}
                className="glass-btn px-3 py-1.5 text-xs"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download</span>
              </button>
            </div>
          </div>

          {activeFile.language === 'markdown' && viewMode === 'rendered' ? (
            <div className="p-6 sm:p-8 max-h-[700px] overflow-y-auto">
              {renderMarkdownBlocks(activeFile.content)}
            </div>
          ) : (
            <div className="bg-[#080C14] text-slate-200 p-5 max-h-[700px] overflow-auto">
              <pre className="font-mono text-xs leading-relaxed">
                {activeFile.content.split('\n').map((line, i) => (
                  <div key={i} className="flex gap-4 hover:bg-white/[0.03] px-1 rounded">
                    <span className="w-8 shrink-0 text-right select-none text-slate-600 tabular-nums">
                      {i + 1}
                    </span>
                    <span className="whitespace-pre text-slate-200">{line || ' '}</span>
                  </div>
                ))}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
