import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Download,
  FileCode2,
  FolderGit2,
  HardDrive,
  Play,
  Shield,
  SlidersHorizontal,
  Terminal,
} from 'lucide-react';
import { AuditScannerView } from './components/AuditScannerView';
import { LiveHostAuditView } from './components/LiveHostAuditView';
import { PermissionLabView } from './components/PermissionLabView';
import { RepoExportView } from './components/RepoExportView';
import { ScriptWorkbenchView } from './components/ScriptWorkbenchView';
import { HOST_SCENARIOS, ORIGINAL_BASH_SCRIPT } from './data/presets';
import { ActiveTab, FileEntry, HostScenario } from './types/audit';

function formatUnixDate(date: Date): string {
  return date.toUTCString().replace('GMT', 'UTC');
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('scanner');
  const [scenarios, setScenarios] = useState<HostScenario[]>(HOST_SCENARIOS);
  const [activeScenarioId, setActiveScenarioId] = useState<string>(HOST_SCENARIOS[0].id);

  const [filesByScenario, setFilesByScenario] = useState<Record<string, FileEntry[]>>(() => {
    const map: Record<string, FileEntry[]> = {};
    for (const s of HOST_SCENARIOS) {
      map[s.id] = s.files.map((f) => ({ ...f }));
    }
    return map;
  });

  const [scanDate, setScanDate] = useState<string>(() => formatUnixDate(new Date()));
  const [visibleChecks, setVisibleChecks] = useState<number>(4);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const scanTimersRef = useRef<number[]>([]);

  useEffect(() => {
    return () => {
      scanTimersRef.current.forEach((id) => window.clearTimeout(id));
    };
  }, []);

  const activeScenario = useMemo(
    () => scenarios.find((s) => s.id === activeScenarioId) ?? scenarios[0],
    [scenarios, activeScenarioId]
  );

  const activeFiles = filesByScenario[activeScenario.id] ?? [];

  const handleRunAudit = () => {
    scanTimersRef.current.forEach((id) => window.clearTimeout(id));
    scanTimersRef.current = [];

    setActiveTab('scanner');
    setScanDate(formatUnixDate(new Date()));
    setIsScanning(true);
    setVisibleChecks(0);

    const t1 = window.setTimeout(() => setVisibleChecks(1), 160);
    const t2 = window.setTimeout(() => setVisibleChecks(2), 340);
    const t3 = window.setTimeout(() => setVisibleChecks(3), 520);
    const t4 = window.setTimeout(() => {
      setVisibleChecks(4);
      setIsScanning(false);
    }, 700);

    scanTimersRef.current = [t1, t2, t3, t4];
  };

  const handleDownloadOriginalScript = () => {
    const blob = new Blob([ORIGINAL_BASH_SCRIPT + '\n'], { type: 'text/x-shellscript' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'linux-permission-audit.sh';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleUpdateFileMode = (fileId: string, nextMode: string) => {
    setFilesByScenario((prev) => ({
      ...prev,
      [activeScenario.id]: (prev[activeScenario.id] ?? []).map((file) =>
        file.id === fileId ? { ...file, mode: nextMode } : file
      ),
    }));
  };

  const handleFixAll777 = () => {
    setFilesByScenario((prev) => ({
      ...prev,
      [activeScenario.id]: (prev[activeScenario.id] ?? []).map((file) =>
        file.scope === 'home' && file.mode === '0777'
          ? { ...file, mode: file.recommendedMode }
          : file
      ),
    }));
  };

  const handleResetScenario = () => {
    const source = scenarios.find((s) => s.id === activeScenario.id);
    if (!source) return;
    setFilesByScenario((prev) => ({
      ...prev,
      [activeScenario.id]: source.files.map((f) => ({ ...f })),
    }));
    setVisibleChecks(4);
    setIsScanning(false);
  };

  const handleAddCustomFile = (path: string, mode: string, scope: 'home' | 'usr_bin') => {
    const recommendedMode =
      scope === 'usr_bin'
        ? '0755'
        : mode === '0777'
        ? '0755'
        : mode === '0666'
        ? '0644'
        : '0644';
    const newEntry: FileEntry = {
      id: `custom-${Date.now()}`,
      path,
      scope,
      owner: scope === 'usr_bin' ? 'root' : 'user',
      group: scope === 'usr_bin' ? 'root' : 'user',
      mode,
      recommendedMode,
      sizeBytes: 2048,
      modifiedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
      riskSummary:
        'Custom test entry added to verify how the audit script classifies octal permissions.',
      remediationNote: `Recommended baseline mode: chmod ${recommendedMode.replace(/^0/, '')}.`,
    };

    setFilesByScenario((prev) => ({
      ...prev,
      [activeScenario.id]: [newEntry, ...(prev[activeScenario.id] ?? [])],
    }));
  };

  const handleImportParsedOutput = (
    homeDir: string,
    items: Array<{ section: 'perm_777' | 'world_writable' | 'suid'; path: string }>
  ) => {
    const byPath = new Map<string, FileEntry>();

    items.forEach((item, idx) => {
      const existing = byPath.get(item.path);
      if (item.section === 'perm_777') {
        byPath.set(item.path, {
          id: `imp-${idx}`,
          path: item.path,
          scope: 'home',
          owner: 'user',
          group: 'user',
          mode: '0777',
          recommendedMode: '0755',
          sizeBytes: 4096,
          modifiedAt: 'Imported',
          riskSummary: 'Detected by Check [1] as exact 777 permission in pasted audit output.',
          remediationNote: 'Apply chmod 755 (or chmod 600 if this file is a key or config).',
        });
      } else if (item.section === 'world_writable') {
        if (!existing) {
          byPath.set(item.path, {
            id: `imp-${idx}`,
            path: item.path,
            scope: 'home',
            owner: 'user',
            group: 'user',
            mode: '0666',
            recommendedMode: '0644',
            sizeBytes: 4096,
            modifiedAt: 'Imported',
            riskSummary: 'Detected by Check [2] as world-writable (-o+w) in pasted audit output.',
            remediationNote: 'Strip world write access with chmod o-w or chmod 644.',
          });
        }
      } else if (item.section === 'suid') {
        byPath.set(item.path, {
          id: `imp-${idx}`,
          path: item.path,
          scope: 'usr_bin',
          owner: 'root',
          group: 'root',
          mode: '4755',
          recommendedMode: '4755',
          sizeBytes: 65536,
          modifiedAt: 'Imported',
          riskSummary: 'Detected by Check [3] as an SUID binary in /usr/bin.',
          remediationNote:
            'Verify whether this binary requires SUID; remove unexpected SUID bits with chmod u-s.',
        });
      }
    });

    const importedFiles = Array.from(byPath.values());
    const importedScenario: HostScenario = {
      id: 'imported',
      name: 'Imported Audit Output',
      hostname: 'imported-host',
      homeDir,
      osLabel: 'Linux Host (Parsed)',
      description: 'Findings reconstructed from pasted audit script output.',
      files: importedFiles,
    };

    setScenarios((prev) => {
      const withoutImported = prev.filter((s) => s.id !== 'imported');
      return [...withoutImported, importedScenario];
    });
    setFilesByScenario((prev) => ({
      ...prev,
      imported: importedFiles.map((f) => ({ ...f })),
    }));
    setActiveScenarioId('imported');
    setActiveTab('scanner');
    setVisibleChecks(4);
  };

  const tabMeta: Record<ActiveTab, { label: string; subtitle: string }> = {
    scanner: {
      label: 'Audit Scanner',
      subtitle:
        'Simulate the three find checks, evaluate deterministic risk scores, and export remediation scripts.',
    },
    live: {
      label: 'Live OS Sandbox',
      subtitle:
        'Run cycle-safe fs.lstat directory traversal on disk and test real chmod remediation inside /tmp/lpa-sandbox.',
    },
    script: {
      label: 'Bash Script & Parser',
      subtitle: 'Inspect the Bash script line-by-line, download .sh, or parse real host stdout.',
    },
    lab: {
      label: 'Permission Bit Lab',
      subtitle: 'Calculate octal and symbolic UNIX modes and test SUID/world-writable risks.',
    },
    repo: {
      label: 'GitHub Repo Kit',
      subtitle:
        'Browse and export README.md, GitHub Actions CI permission checks, and standalone Bash scripts.',
    },
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col lg:flex-row">
      {/* Sidebar Navigation (240px on desktop) */}
      <aside className="w-full lg:w-60 lg:shrink-0 bg-white border-b lg:border-b-0 lg:border-r border-slate-200 flex flex-col justify-between">
        <div>
          <div className="h-14 px-5 flex items-center gap-2.5 border-b border-slate-200">
            <Shield className="w-4 h-4 text-slate-900 shrink-0" />
            <span className="text-sm font-bold tracking-tight text-slate-900 whitespace-nowrap">
              Permission Auditor
            </span>
          </div>

          <nav className="p-3 flex lg:flex-col gap-1 overflow-x-auto">
            <button
              type="button"
              onClick={() => setActiveTab('scanner')}
              className={`flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'scanner'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
              }`}
            >
              <Terminal className="w-4 h-4 shrink-0" />
              Audit Scanner
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('live')}
              className={`flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'live'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
              }`}
            >
              <HardDrive className="w-4 h-4 shrink-0" />
              Live OS Sandbox
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('script')}
              className={`flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'script'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
              }`}
            >
              <FileCode2 className="w-4 h-4 shrink-0" />
              Bash Script &amp; Parser
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('lab')}
              className={`flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'lab'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
              }`}
            >
              <SlidersHorizontal className="w-4 h-4 shrink-0" />
              Permission Bit Lab
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('repo')}
              className={`flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'repo'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
              }`}
            >
              <FolderGit2 className="w-4 h-4 shrink-0" />
              GitHub Repo Kit
            </button>
          </nav>
        </div>

        {/* Active Host Metadata (Desktop) */}
        <div className="hidden lg:block p-4 border-t border-slate-200 space-y-2 text-xs">
          <div className="font-medium text-slate-900">{activeScenario.name}</div>
          <div className="space-y-1 text-slate-500 font-mono text-[11px]">
            <div>Host: {activeScenario.hostname}</div>
            <div>$HOME: {activeScenario.homeDir}</div>
            <div>OS: {activeScenario.osLabel}</div>
          </div>
          <p className="text-[11px] text-slate-500 leading-relaxed pt-1">
            {activeScenario.description}
          </p>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb on left, max 2 actions on right */}
        <header className="h-14 px-6 bg-white border-b border-slate-200 flex items-center justify-between gap-6">
          <div className="flex items-center gap-2 text-xs min-w-0">
            <span className="text-slate-500 whitespace-nowrap hidden sm:inline">
              Linux Security
            </span>
            <span className="text-slate-300 hidden sm:inline" aria-hidden="true">
              /
            </span>
            <span className="text-slate-500 whitespace-nowrap hidden md:inline">
              Permission Auditor
            </span>
            <span className="text-slate-300 hidden md:inline" aria-hidden="true">
              /
            </span>
            <span className="font-semibold text-slate-900 truncate">
              {tabMeta[activeTab].label}
            </span>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleDownloadOriginalScript}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-slate-500" />
              Download .sh
            </button>
            <button
              type="button"
              onClick={handleRunAudit}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              Run Audit
            </button>
          </div>
        </header>

        {/* Page Viewport */}
        <main className="flex-1 p-6 max-w-[1400px] w-full mx-auto space-y-6">
          <div>
            <h1 className="text-xl font-semibold text-slate-900 tracking-tight">
              {tabMeta[activeTab].label}
            </h1>
            <p className="text-sm text-slate-600 mt-0.5">{tabMeta[activeTab].subtitle}</p>
          </div>

          {activeTab === 'scanner' && (
            <AuditScannerView
              scenarios={scenarios}
              activeScenarioId={activeScenario.id}
              onSelectScenario={(id) => {
                setActiveScenarioId(id);
                setVisibleChecks(4);
                setIsScanning(false);
              }}
              files={activeFiles}
              homeDir={activeScenario.homeDir}
              hostname={activeScenario.hostname}
              scanDate={scanDate}
              visibleChecks={visibleChecks}
              isScanning={isScanning}
              onUpdateFileMode={handleUpdateFileMode}
              onFixAll777={handleFixAll777}
              onResetScenario={handleResetScenario}
              onAddCustomFile={handleAddCustomFile}
            />
          )}

          {activeTab === 'live' && <LiveHostAuditView />}

          {activeTab === 'script' && (
            <ScriptWorkbenchView onImportParsedOutput={handleImportParsedOutput} />
          )}

          {activeTab === 'lab' && <PermissionLabView />}

          {activeTab === 'repo' && <RepoExportView />}
        </main>
      </div>
    </div>
  );
}
