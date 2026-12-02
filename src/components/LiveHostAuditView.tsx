import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FilePlus2,
  FolderSearch,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Terminal,
  Wrench,
} from 'lucide-react';
import { analyzeFileRisk, computeHostRiskSummary } from '../engine/algorithms';
import { FileEntry } from '../types/audit';
import {
  buildTerminalReport,
  classifyFileFinding,
  formatBytes,
  isExact777,
  isSuid,
  isWorldWritable,
  octalToSymbolic,
} from '../utils/permissions';

interface LiveScanResponse {
  target: 'sandbox' | 'workspace';
  homeDir: string;
  hostname: string;
  osLabel: string;
  scannedCount: number;
  durationMs: number;
  files: FileEntry[];
}

export const LiveHostAuditView: React.FC = () => {
  const [target, setTarget] = useState<'sandbox' | 'workspace'>('sandbox');
  const [scanData, setScanData] = useState<LiveScanResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [mutatingId, setMutatingId] = useState<string | null>(null);
  const [copiedReport, setCopiedReport] = useState<boolean>(false);

  const [showCreate, setShowCreate] = useState<boolean>(false);
  const [relPath, setRelPath] = useState('scripts/custom-hook.sh');
  const [newMode, setNewMode] = useState('0777');
  const [createError, setCreateError] = useState<string | null>(null);

  const runLiveScan = useCallback(async (selectedTarget: 'sandbox' | 'workspace') => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/audit/live?target=${encodeURIComponent(selectedTarget)}`);
      const json = await res.json();
      if (!res.ok) {
        throw new Error(json.error || 'Failed to run live filesystem audit');
      }
      setScanData(json);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach backend audit service');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    runLiveScan(target);
  }, [target, runLiveScan]);

  const handleRealChmod = async (file: FileEntry, nextMode: string) => {
    setMutatingId(file.id);
    setError(null);
    try {
      const res = await fetch('/api/sandbox/chmod', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: file.path, mode: nextMode }),
      });
      const json = await res.json();
      if (!res.ok) {
        throw new Error(json.error || 'chmod failed');
      }
      await runLiveScan(target);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to apply chmod');
    } finally {
      setMutatingId(null);
    }
  };

  const handleFixAllSandbox777 = async () => {
    if (!scanData || target !== 'sandbox') return;
    const targets = scanData.files.filter((f) => f.scope === 'home' && isExact777(f.mode));
    for (const file of targets) {
      const analysis = analyzeFileRisk(file);
      await fetch('/api/sandbox/chmod', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: file.path, mode: analysis.recommendedMode }),
      });
    }
    await runLiveScan('sandbox');
  };

  const handleReseedSandbox = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/sandbox/seed', { method: 'POST' });
      if (!res.ok) {
        throw new Error('Failed to reset sandbox files');
      }
      await runLiveScan('sandbox');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reset failed');
      setLoading(false);
    }
  };

  const handleCreateSandboxFile = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateError(null);
    try {
      const res = await fetch('/api/sandbox/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ relativePath: relPath, mode: newMode }),
      });
      const json = await res.json();
      if (!res.ok) {
        throw new Error(json.error || 'Failed to create file');
      }
      setShowCreate(false);
      await runLiveScan('sandbox');
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : 'Creation failed');
    }
  };

  const files = scanData?.files ?? [];
  const counts = useMemo(() => {
    const count777 = files.filter((f) => f.scope === 'home' && isExact777(f.mode)).length;
    const countWorld = files.filter((f) => f.scope === 'home' && isWorldWritable(f.mode)).length;
    const countSuid = files.filter((f) => f.scope === 'usr_bin' && isSuid(f.mode)).length;
    return { count777, countWorld, countSuid };
  }, [files]);

  const riskSummary = useMemo(() => computeHostRiskSummary(files), [files]);

  const liveTerminalReport = useMemo(() => {
    if (!scanData) return '';
    return buildTerminalReport(
      scanData.homeDir,
      scanData.files,
      new Date().toUTCString().replace('GMT', 'UTC'),
      4
    );
  }, [scanData]);

  const handleCopyReport = async () => {
    if (!liveTerminalReport) return;
    try {
      await navigator.clipboard.writeText(liveTerminalReport);
      setCopiedReport(true);
      setTimeout(() => setCopiedReport(false), 1800);
    } catch {
      // Ignore clipboard error
    }
  };

  return (
    <div className="space-y-6">
      {/* Control Header */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="text-xs font-medium text-slate-500">
            Server-Side lstat Directory Traversal Target
          </div>
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-md w-fit">
            <button
              type="button"
              onClick={() => setTarget('sandbox')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                target === 'sandbox'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Writable Sandbox (/tmp/lpa-sandbox)
            </button>
            <button
              type="button"
              onClick={() => setTarget('workspace')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                target === 'workspace'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Project Workspace (Read-Only)
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {target === 'sandbox' && (
            <>
              <button
                type="button"
                onClick={() => setShowCreate((prev) => !prev)}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <FilePlus2 className="w-3.5 h-3.5 text-slate-500" />
                Create Real File
              </button>
              {counts.count777 > 0 && (
                <button
                  type="button"
                  onClick={handleFixAllSandbox777}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Wrench className="w-3.5 h-3.5" />
                  Apply Real chmod Fixes ({counts.count777})
                </button>
              )}
              <button
                type="button"
                onClick={handleReseedSandbox}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-600 bg-white border border-slate-200 rounded-md hover:text-slate-900 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Re-seed Vulnerable Files
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => runLiveScan(target)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Rescan Disk
          </button>
        </div>
      </div>

      {showCreate && target === 'sandbox' && (
        <form
          onSubmit={handleCreateSandboxFile}
          className="bg-white border border-slate-200 rounded-lg p-4 space-y-3"
        >
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">
              Create Real File on Disk in /tmp/lpa-sandbox
            </h3>
            <button
              type="button"
              onClick={() => setShowCreate(false)}
              className="text-xs text-slate-500 hover:text-slate-900 cursor-pointer"
            >
              Cancel
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
            <div className="md:col-span-7">
              <label className="block text-xs font-medium text-slate-600 mb-1">
                Relative Path Inside Sandbox
              </label>
              <input
                type="text"
                value={relPath}
                onChange={(e) => setRelPath(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900/15"
              />
            </div>
            <div className="md:col-span-3">
              <label className="block text-xs font-medium text-slate-600 mb-1">
                Initial Octal Mode
              </label>
              <input
                type="text"
                value={newMode}
                onChange={(e) => setNewMode(e.target.value)}
                maxLength={4}
                className="w-full px-3 py-2 text-xs font-mono tabular-nums bg-slate-50 border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900/15"
              />
            </div>
            <div className="md:col-span-2 flex items-end">
              <button
                type="submit"
                className="w-full px-3 py-2 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 cursor-pointer"
              >
                Write File
              </button>
            </div>
          </div>
          {createError && <p className="text-xs text-red-600">{createError}</p>}
        </form>
      )}

      {error && (
        <div className="bg-red-50 border border-red-200 text-red-800 rounded-lg p-3 text-xs">
          {error}
        </div>
      )}

      {/* Live Scan Telemetry Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 bg-white border border-slate-200 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
        <div className="p-4 space-y-1">
          <div className="text-xs font-medium text-slate-500">Inodes Traversed</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900">
            {scanData ? scanData.scannedCount : '—'}
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            {scanData ? `${scanData.durationMs} ms · ${scanData.osLabel}` : 'Scanning...'}
          </div>
        </div>
        <div className="p-4 space-y-1">
          <div className="text-xs font-medium text-slate-500">Live 777 Files</div>
          <div
            className={`text-2xl font-semibold font-mono tabular-nums ${
              counts.count777 > 0 ? 'text-red-600' : 'text-emerald-700'
            }`}
          >
            {counts.count777}
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            World-writable: {counts.countWorld}
          </div>
        </div>
        <div className="p-4 space-y-1">
          <div className="text-xs font-medium text-slate-500">Host /usr/bin SUID</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900">
            {counts.countSuid}
          </div>
          <div className="text-[11px] font-mono text-slate-500">Detected via lstat -4000</div>
        </div>
        <div className="p-4 space-y-1">
          <div className="text-xs font-medium text-slate-500">Computed Posture</div>
          <div
            className={`text-sm font-semibold ${
              riskSummary.postureLabel === 'Critical Exposure'
                ? 'text-red-700'
                : riskSummary.postureLabel === 'Hardened'
                ? 'text-emerald-700'
                : 'text-amber-700'
            }`}
          >
            {riskSummary.postureLabel}
          </div>
          <div className="text-[11px] font-mono tabular-nums text-slate-500">
            Max Risk: {riskSummary.maxRisk}/100 · Pending fixes: {riskSummary.remediationCount}
          </div>
        </div>
      </div>

      {/* Live Findings + Live Terminal Report */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <FolderSearch className="w-4 h-4 text-slate-500" />
              <span>Real Disk Files ({files.length})</span>
            </div>
            <span className="text-xs font-mono text-slate-500 truncate max-w-[260px]">
              {scanData?.homeDir}
            </span>
          </div>

          {loading ? (
            <div className="p-6 space-y-3">
              {[1, 2, 3, 4].map((row) => (
                <div key={row} className="h-9 bg-slate-100 rounded animate-pulse" />
              ))}
            </div>
          ) : (
            <div className="overflow-x-auto max-h-[540px] overflow-y-auto">
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-slate-50 border-b border-slate-200 text-xs font-medium text-slate-500">
                  <tr>
                    <th className="py-2.5 px-3">Path</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Disk Mode</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Risk</th>
                    <th className="py-2.5 px-3 text-right whitespace-nowrap">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs">
                  {files.map((file) => {
                    const finding = classifyFileFinding(file);
                    const analysis = analyzeFileRisk(file);
                    const canChmod = target === 'sandbox' && file.scope === 'home';
                    const needsFix = file.mode !== analysis.recommendedMode;

                    return (
                      <tr key={file.id} className="hover:bg-slate-50/60">
                        <td className="py-2.5 px-3 max-w-[260px]">
                          <div className="font-mono text-slate-900 truncate" title={file.path}>
                            {file.path}
                          </div>
                          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
                            {file.owner} · {formatBytes(file.sizeBytes)} ·{' '}
                            {analysis.sensitivityClass}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap font-mono tabular-nums">
                          <div className="font-medium text-slate-900">{file.mode}</div>
                          <div className="text-[11px] text-slate-500">
                            {octalToSymbolic(file.mode)}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            {finding.severity === 'critical' && (
                              <ShieldAlert className="w-3.5 h-3.5 text-red-600 shrink-0" />
                            )}
                            {finding.severity === 'warning' && (
                              <AlertTriangle className="w-3.5 h-3.5 text-amber-600 shrink-0" />
                            )}
                            {finding.severity === 'elevated' && (
                              <Terminal className="w-3.5 h-3.5 text-slate-600 shrink-0" />
                            )}
                            {finding.severity === 'safe' && (
                              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                            )}
                            <span className="font-mono tabular-nums font-medium text-slate-800">
                              {analysis.score}/100
                            </span>
                          </div>
                        </td>
                        <td className="py-2.5 px-3 text-right whitespace-nowrap">
                          {canChmod && needsFix ? (
                            <button
                              type="button"
                              disabled={mutatingId === file.id}
                              onClick={() => handleRealChmod(file, analysis.recommendedMode)}
                              className="px-2.5 py-1 text-xs font-medium text-white bg-slate-900 rounded hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
                            >
                              {mutatingId === file.id
                                ? 'Applying...'
                                : `chmod ${analysis.recommendedMode.replace(/^0/, '')}`}
                            </button>
                          ) : (
                            <span className="text-[11px] font-mono text-slate-400">
                              {canChmod ? 'Compliant' : 'Read-only'}
                            </span>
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

        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 bg-slate-900 flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-200">
              <Terminal className="w-4 h-4 text-slate-400" />
              <span>Live OS Audit Output</span>
            </div>
            <button
              type="button"
              onClick={handleCopyReport}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 rounded transition-colors cursor-pointer"
            >
              {copiedReport ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  Copy
                </>
              )}
            </button>
          </div>
          <pre className="p-4 text-xs font-mono leading-relaxed text-slate-200 overflow-x-auto max-h-[540px] overflow-y-auto whitespace-pre">
            {liveTerminalReport || 'Running live lstat traversal...'}
          </pre>
        </div>
      </div>
    </div>
  );
};
