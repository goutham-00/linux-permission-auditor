import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FilePlus2,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
} from 'lucide-react';
import {
  analyzeFileRisk,
  computeHostRiskSummary,
  generateRemediationScript,
} from '../engine/algorithms';
import { FileEntry, HostScenario } from '../types/audit';
import {
  buildTerminalReport,
  classifyFileFinding,
  formatBytes,
  isExact777,
  isSuid,
  isWorldWritable,
  normalizeOctal,
  octalToSymbolic,
} from '../utils/permissions';

interface AuditScannerViewProps {
  scenarios: HostScenario[];
  activeScenarioId: string;
  onSelectScenario: (id: string) => void;
  files: FileEntry[];
  homeDir: string;
  hostname: string;
  scanDate: string;
  visibleChecks: number;
  isScanning: boolean;
  onUpdateFileMode: (id: string, nextMode: string) => void;
  onFixAll777: () => void;
  onResetScenario: () => void;
  onAddCustomFile: (path: string, mode: string, scope: 'home' | 'usr_bin') => void;
}

type CategoryFilter = 'all' | 'perm_777' | 'world_writable' | 'suid' | 'safe';

export const AuditScannerView: React.FC<AuditScannerViewProps> = ({
  scenarios,
  activeScenarioId,
  onSelectScenario,
  files,
  homeDir,
  hostname,
  scanDate,
  visibleChecks,
  isScanning,
  onUpdateFileMode,
  onFixAll777,
  onResetScenario,
  onAddCustomFile,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('all');
  const [selectedFileId, setSelectedFileId] = useState<string | null>(null);
  const [editingFileId, setEditingFileId] = useState<string | null>(null);
  const [customModeInput, setCustomModeInput] = useState('');
  const [copiedTerminal, setCopiedTerminal] = useState(false);
  const [copiedCmdId, setCopiedCmdId] = useState<string | null>(null);

  const [showAddForm, setShowAddForm] = useState(false);
  const [newPath, setNewPath] = useState('');
  const [newMode, setNewMode] = useState('0777');
  const [newScope, setNewScope] = useState<'home' | 'usr_bin'>('home');
  const [addError, setAddError] = useState('');

  const counts = useMemo(() => {
    const count777 = files.filter((f) => f.scope === 'home' && isExact777(f.mode)).length;
    const countWorldWritable = files.filter(
      (f) => f.scope === 'home' && isWorldWritable(f.mode)
    ).length;
    const countSuid = files.filter((f) => f.scope === 'usr_bin' && isSuid(f.mode)).length;
    const countSafe = files.filter((f) => classifyFileFinding(f).category === 'safe').length;
    return { count777, countWorldWritable, countSuid, countSafe };
  }, [files]);

  const filteredFiles = useMemo(() => {
    return files.filter((file) => {
      const classification = classifyFileFinding(file);
      if (categoryFilter !== 'all' && classification.category !== categoryFilter) {
        return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          file.path.toLowerCase().includes(q) ||
          file.owner.toLowerCase().includes(q) ||
          file.mode.includes(q)
        );
      }
      return true;
    });
  }, [files, categoryFilter, searchQuery]);

  const selectedFile = useMemo(
    () => files.find((f) => f.id === selectedFileId) ?? filteredFiles[0] ?? null,
    [files, filteredFiles, selectedFileId]
  );

  const riskSummary = useMemo(() => computeHostRiskSummary(files), [files]);

  const selectedFileAnalysis = useMemo(
    () => (selectedFile ? analyzeFileRisk(selectedFile) : null),
    [selectedFile]
  );

  const terminalOutput = useMemo(
    () => buildTerminalReport(homeDir, files, scanDate, visibleChecks),
    [homeDir, files, scanDate, visibleChecks]
  );

  const handleDownloadRemediation = () => {
    const script = generateRemediationScript(files, hostname);
    const blob = new Blob([script + '\n'], { type: 'text/x-shellscript' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `remediate-${hostname}.sh`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleCopyTerminal = async () => {
    try {
      await navigator.clipboard.writeText(terminalOutput);
      setCopiedTerminal(true);
      setTimeout(() => setCopiedTerminal(false), 1800);
    } catch {
      // Clipboard blocked in restricted contexts
    }
  };

  const handleCopyChmod = async (file: FileEntry) => {
    const targetMode = file.recommendedMode.replace(/^0/, '');
    const cmd = `chmod ${targetMode} ${file.path}`;
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCmdId(file.id);
      setTimeout(() => setCopiedCmdId(null), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleCreateCustomFile = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedPath = newPath.trim();
    const cleanedMode = newMode.trim();
    if (!trimmedPath.startsWith('/')) {
      setAddError('Path must start with "/" (for example, /home/alex/run.sh).');
      return;
    }
    if (!/^[0-7]{3,4}$/.test(cleanedMode)) {
      setAddError('Octal mode must be 3 or 4 octal digits (e.g. 777, 0644, 4755).');
      return;
    }
    setAddError('');
    onAddCustomFile(trimmedPath, normalizeOctal(cleanedMode), newScope);
    setNewPath('');
    setNewMode('0777');
    setShowAddForm(false);
  };

  const handleSaveInlineMode = (id: string) => {
    if (!/^[0-7]{3,4}$/.test(customModeInput.trim())) return;
    onUpdateFileMode(id, normalizeOctal(customModeInput.trim()));
    setEditingFileId(null);
    setCustomModeInput('');
  };

  return (
    <div className="space-y-6">
      {/* Scenario Selector Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 bg-white border border-slate-200 rounded-lg p-4">
        <div className="space-y-1">
          <div className="text-xs font-medium text-slate-500">Target Environment</div>
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-md w-fit">
            {scenarios.map((scenario) => {
              const active = scenario.id === activeScenarioId;
              return (
                <button
                  key={scenario.id}
                  type="button"
                  onClick={() => {
                    onSelectScenario(scenario.id);
                    setSelectedFileId(null);
                    setEditingFileId(null);
                  }}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {scenario.name}
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowAddForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FilePlus2 className="w-3.5 h-3.5 text-slate-500" />
            Add Test File
          </button>
          {counts.count777 > 0 && (
            <button
              type="button"
              onClick={onFixAll777}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Wrench className="w-3.5 h-3.5" />
              Remediate All 777 ({counts.count777})
            </button>
          )}
          {riskSummary.remediationCount > 0 && (
            <button
              type="button"
              onClick={handleDownloadRemediation}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-slate-500" />
              Export Fix Script
            </button>
          )}
          <button
            type="button"
            onClick={onResetScenario}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-600 bg-white border border-slate-200 rounded-md hover:text-slate-900 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset
          </button>
        </div>
      </div>

      {/* Add Test File Inline Drawer */}
      {showAddForm && (
        <form
          onSubmit={handleCreateCustomFile}
          className="bg-white border border-slate-200 rounded-lg p-4 space-y-3"
        >
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">
              Add Simulated File to Audit Scope
            </h3>
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="text-xs text-slate-500 hover:text-slate-900 cursor-pointer"
            >
              Cancel
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
            <div className="md:col-span-6">
              <label className="block text-xs font-medium text-slate-600 mb-1">
                Absolute File Path
              </label>
              <input
                type="text"
                value={newPath}
                onChange={(e) => setNewPath(e.target.value)}
                placeholder={`${homeDir}/scripts/test.sh`}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900/15 focus:border-slate-400"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-slate-600 mb-1">
                Octal Mode
              </label>
              <input
                type="text"
                value={newMode}
                onChange={(e) => setNewMode(e.target.value)}
                placeholder="0777"
                maxLength={4}
                className="w-full px-3 py-2 text-xs font-mono tabular-nums bg-slate-50 border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900/15 focus:border-slate-400"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-slate-600 mb-1">
                Scan Scope
              </label>
              <select
                value={newScope}
                onChange={(e) => setNewScope(e.target.value as 'home' | 'usr_bin')}
                className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900/15 focus:border-slate-400"
              >
                <option value="home">$HOME</option>
                <option value="usr_bin">/usr/bin</option>
              </select>
            </div>
            <div className="md:col-span-2 flex items-end">
              <button
                type="submit"
                className="w-full px-3 py-2 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 transition-colors cursor-pointer"
              >
                Add File
              </button>
            </div>
          </div>
          {addError && <p className="text-xs text-red-600">{addError}</p>}
        </form>
      )}

      {/* 4-Column KPI Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 bg-white border border-slate-200 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
        <div className="p-4 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">
              Check 1 · Exact 777 Files
            </span>
            {counts.count777 > 0 ? (
              <ShieldAlert className="w-4 h-4 text-red-600" />
            ) : (
              <ShieldCheck className="w-4 h-4 text-emerald-600" />
            )}
          </div>
          <div className="flex items-baseline gap-2">
            <span
              className={`text-2xl font-semibold font-mono tabular-nums ${
                counts.count777 > 0 ? 'text-red-600' : 'text-slate-900'
              }`}
            >
              {counts.count777}
            </span>
            <span className="text-xs text-slate-500 font-mono">find $HOME -perm 777</span>
          </div>
        </div>

        <div className="p-4 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">
              Check 2 · World-Writable
            </span>
            <AlertTriangle
              className={`w-4 h-4 ${
                counts.countWorldWritable > 0 ? 'text-amber-600' : 'text-slate-400'
              }`}
            />
          </div>
          <div className="flex items-baseline gap-2">
            <span
              className={`text-2xl font-semibold font-mono tabular-nums ${
                counts.countWorldWritable > 0 ? 'text-amber-700' : 'text-slate-900'
              }`}
            >
              {counts.countWorldWritable}
            </span>
            <span className="text-xs text-slate-500 font-mono">-perm -o+w</span>
          </div>
        </div>

        <div className="p-4 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">
              Check 3 · SUID Binaries
            </span>
            <Terminal className="w-4 h-4 text-slate-500" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {counts.countSuid}
            </span>
            <span className="text-xs text-slate-500 font-mono">/usr/bin -perm -4000</span>
          </div>
        </div>

        <div className="p-4 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">
              Final Report Verdict
            </span>
            {counts.count777 > 0 ? (
              <AlertTriangle className="w-4 h-4 text-red-600" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-emerald-600" />
            )}
          </div>
          <div className="flex items-center gap-2">
            <span
              className={`text-sm font-semibold ${
                counts.count777 > 0 ? 'text-red-700' : 'text-emerald-700'
              }`}
            >
              {counts.count777 > 0
                ? `[!] WARNING: ${counts.count777} file${counts.count777 === 1 ? '' : 's'} at 777`
                : '[+] GOOD: No 777 files found'}
            </span>
          </div>
        </div>
      </div>

      {/* Main Split: Findings Grid (Left) + Live Terminal Output (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left 7 Cols: Filterable Findings Table + Selected Inspector */}
        <div className="xl:col-span-7 space-y-4">
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            {/* Table Toolbar */}
            <div className="p-3 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-md">
                {(
                  [
                    { id: 'all', label: `All (${files.length})` },
                    { id: 'perm_777', label: `777 (${counts.count777})` },
                    {
                      id: 'world_writable',
                      label: `World-Writable (${
                        files.filter((f) => classifyFileFinding(f).category === 'world_writable')
                          .length
                      })`,
                    },
                    { id: 'suid', label: `SUID (${counts.countSuid})` },
                    { id: 'safe', label: `Safe (${counts.countSafe})` },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setCategoryFilter(tab.id)}
                    className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      categoryFilter === tab.id
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="relative min-w-[200px]">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter path, owner, mode..."
                  className="w-full pl-8 pr-3 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900/15 focus:border-slate-400"
                />
              </div>
            </div>

            {/* Data Grid */}
            {filteredFiles.length === 0 ? (
              <div className="p-8 text-center space-y-2">
                <p className="text-sm font-medium text-slate-900">No matching files</p>
                <p className="text-xs text-slate-500">
                  Adjust the search filter or add a simulated file to test detection.
                </p>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                      <th className="py-2.5 px-3">File Path</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">Mode</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">Classification · Risk</th>
                      <th className="py-2.5 px-3 text-right whitespace-nowrap">Remediation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 text-xs">
                    {filteredFiles.map((file) => {
                      const finding = classifyFileFinding(file);
                      const analysis = analyzeFileRisk(file);
                      const isSelected = selectedFile?.id === file.id;
                      const isEditing = editingFileId === file.id;
                      const needsFix = file.mode !== file.recommendedMode;

                      return (
                        <tr
                          key={file.id}
                          onClick={() => setSelectedFileId(file.id)}
                          className={`transition-colors cursor-pointer ${
                            isSelected ? 'bg-slate-50' : 'hover:bg-slate-50/60'
                          }`}
                        >
                          <td className="py-2.5 px-3 max-w-[260px]">
                            <div className="font-mono text-slate-900 truncate" title={file.path}>
                              {file.path}
                            </div>
                            <div className="text-[11px] text-slate-500 font-mono tabular-nums mt-0.5">
                              {file.owner}:{file.group} · {formatBytes(file.sizeBytes)} ·{' '}
                              {analysis.sensitivityClass}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap font-mono tabular-nums">
                            <div className="text-slate-900 font-medium">{file.mode}</div>
                            <div className="text-[11px] text-slate-500">
                              {octalToSymbolic(file.mode)}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            {finding.severity === 'critical' && (
                              <span className="inline-flex items-center gap-1.5 font-medium text-red-700">
                                <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                                {finding.label} ·{' '}
                                <span className="font-mono tabular-nums">{analysis.score}</span>
                              </span>
                            )}
                            {finding.severity === 'warning' && (
                              <span className="inline-flex items-center gap-1.5 font-medium text-amber-700">
                                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                                {finding.label} ·{' '}
                                <span className="font-mono tabular-nums">{analysis.score}</span>
                              </span>
                            )}
                            {finding.severity === 'elevated' && (
                              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700">
                                <Terminal className="w-3.5 h-3.5 shrink-0" />
                                {finding.label} ·{' '}
                                <span className="font-mono tabular-nums">{analysis.score}</span>
                              </span>
                            )}
                            {finding.severity === 'safe' && (
                              <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700">
                                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                                {finding.label} ·{' '}
                                <span className="font-mono tabular-nums">{analysis.score}</span>
                              </span>
                            )}
                          </td>
                          <td
                            className="py-2.5 px-3 text-right whitespace-nowrap"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {isEditing ? (
                              <div className="inline-flex items-center gap-1">
                                <input
                                  type="text"
                                  value={customModeInput}
                                  onChange={(e) => setCustomModeInput(e.target.value)}
                                  maxLength={4}
                                  placeholder={file.recommendedMode}
                                  className="w-14 px-1.5 py-1 text-xs font-mono tabular-nums border border-slate-300 rounded bg-white"
                                />
                                <button
                                  type="button"
                                  onClick={() => handleSaveInlineMode(file.id)}
                                  className="px-2 py-1 text-xs font-medium text-white bg-slate-900 rounded hover:bg-slate-800 cursor-pointer"
                                >
                                  Set
                                </button>
                              </div>
                            ) : (
                              <div className="inline-flex items-center gap-1.5">
                                {needsFix && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      onUpdateFileMode(file.id, file.recommendedMode)
                                    }
                                    className="px-2.5 py-1 text-xs font-medium text-white bg-slate-900 rounded hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                                  >
                                    chmod {file.recommendedMode.replace(/^0/, '')}
                                  </button>
                                )}
                                <button
                                  type="button"
                                  onClick={() => {
                                    setEditingFileId(file.id);
                                    setCustomModeInput(file.mode);
                                  }}
                                  className="px-2 py-1 text-xs font-medium text-slate-600 border border-slate-200 rounded hover:text-slate-900 hover:bg-slate-100 transition-colors cursor-pointer"
                                >
                                  Edit
                                </button>
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Selected File Security Detail */}
          {selectedFile && (
            <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-200">
                <div className="min-w-0">
                  <div className="text-xs font-medium text-slate-500">Selected File Analysis</div>
                  <div className="font-mono text-sm font-semibold text-slate-900 truncate">
                    {selectedFile.path}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleCopyChmod(selectedFile)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copiedCmdId === selectedFile.id ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600" />
                      Copied chmod command
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5 text-slate-500" />
                      chmod {selectedFile.recommendedMode.replace(/^0/, '')} {selectedFile.path}
                    </>
                  )}
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
                <div className="space-y-1.5">
                  <div className="font-medium text-slate-700">
                    Security Exposure · Risk {selectedFileAnalysis?.score ?? 0}/100 (
                    {selectedFileAnalysis?.tier})
                  </div>
                  <p className="text-slate-600 leading-relaxed">{selectedFile.riskSummary}</p>
                  {selectedFileAnalysis?.gtfobinsMatch && (
                    <p className="text-amber-800 bg-amber-50 border border-amber-200 rounded p-2 font-mono text-[11px]">
                      {selectedFileAnalysis.gtfobinsMatch}
                    </p>
                  )}
                </div>
                <div>
                  <div className="font-medium text-slate-700 mb-1">
                    Recommended Hardening · {selectedFileAnalysis?.sensitivityClass}
                  </div>
                  <p className="text-slate-600 leading-relaxed">{selectedFile.remediationNote}</p>
                  <div className="mt-2 text-[11px] font-mono text-slate-500 tabular-nums">
                    Current: {selectedFile.mode} ({octalToSymbolic(selectedFile.mode)}) · Target:{' '}
                    {selectedFile.recommendedMode} ({octalToSymbolic(selectedFile.recommendedMode)})
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Right 5 Cols: Live Script Output Console */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-lg overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-slate-800 bg-slate-900">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-200">
              <Terminal className="w-4 h-4 text-slate-400" />
              <span>audit-permissions.sh output</span>
              {isScanning && (
                <span className="text-[11px] font-mono text-amber-400">
                  Scanning check {Math.min(visibleChecks + 1, 3)} of 3...
                </span>
              )}
            </div>
            <button
              type="button"
              onClick={handleCopyTerminal}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copiedTerminal ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  Copy Report
                </>
              )}
            </button>
          </div>
          <pre className="p-4 text-xs font-mono leading-relaxed text-slate-200 overflow-x-auto max-h-[580px] overflow-y-auto whitespace-pre">
            {terminalOutput.split('\n').map((line, idx) => {
              let lineClass = 'text-slate-300';
              if (line.startsWith('[!] WARNING')) lineClass = 'text-red-400 font-semibold';
              else if (line.startsWith('[+] GOOD')) lineClass = 'text-emerald-400 font-semibold';
              else if (line.startsWith('[1]') || line.startsWith('[2]') || line.startsWith('[3]'))
                lineClass = 'text-amber-300 font-medium';
              else if (line.startsWith('  LINUX PERMISSION') || line.startsWith('  FINAL REPORT'))
                lineClass = 'text-white font-semibold';
              else if (line.startsWith('Total Found:')) lineClass = 'text-sky-300';
              return (
                <div key={idx} className={lineClass}>
                  {line || ' '}
                </div>
              );
            })}
          </pre>
        </div>
      </div>
    </div>
  );
};
