import React, { useState } from 'react';
import { Check, Copy, Download, FileCode2, Upload } from 'lucide-react';
import {
  HARDENED_BASH_SCRIPT,
  ORIGINAL_BASH_SCRIPT,
  SCRIPT_ANNOTATIONS,
} from '../data/presets';
import { parseScriptOutput } from '../utils/permissions';

interface ScriptWorkbenchViewProps {
  onImportParsedOutput: (
    homeDir: string,
    items: Array<{ section: 'perm_777' | 'world_writable' | 'suid'; path: string }>
  ) => void;
}

const SAMPLE_REAL_OUTPUT = `======================================
  LINUX PERMISSION SECURITY AUDIT
======================================
Date: Tue Dec  2 10:15:42 UTC 2026
Scanning Folder: /home/ubuntu
--------------------------------------

[1] DANGEROUS FILES - Permission 777
    (Anyone can read, write, execute)
--------------------------------------
/home/ubuntu/scripts/restart-nginx.sh
/home/ubuntu/.aws/credentials.bak
Total Found: 2

[2] WORLD-WRITABLE FILES
    (Anyone can change these files)
--------------------------------------
/home/ubuntu/scripts/restart-nginx.sh
/home/ubuntu/.aws/credentials.bak
/home/ubuntu/app/tmp-cache.json

[3] SUID FILES - Run as Root
    (Hackers love these to get root access)
--------------------------------------
/usr/bin/sudo
/usr/bin/passwd
/usr/bin/newgrp

--------------------------------------
  FINAL REPORT
--------------------------------------
[!] WARNING: 2 files have 777 permission!
    Fix it with: chmod 755 <filename>

Audit Finished.`;

export const ScriptWorkbenchView: React.FC<ScriptWorkbenchViewProps> = ({
  onImportParsedOutput,
}) => {
  const [edition, setEdition] = useState<'original' | 'hardened'>('original');
  const [selectedAnnotationLine, setSelectedAnnotationLine] = useState<number>(17);
  const [copiedScript, setCopiedScript] = useState(false);
  const [rawPaste, setRawPaste] = useState('');
  const [parseFeedback, setParseFeedback] = useState<string | null>(null);

  const activeScript = edition === 'original' ? ORIGINAL_BASH_SCRIPT : HARDENED_BASH_SCRIPT;
  const scriptLines = activeScript.split('\n');

  const handleCopyScript = async () => {
    try {
      await navigator.clipboard.writeText(activeScript);
      setCopiedScript(true);
      setTimeout(() => setCopiedScript(false), 1800);
    } catch {
      // Ignore clipboard failures
    }
  };

  const handleDownloadScript = () => {
    const blob = new Blob([activeScript + '\n'], { type: 'text/x-shellscript' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download =
      edition === 'original' ? 'linux-permission-audit.sh' : 'linux-permission-audit-hardened.sh';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleParseAndLoad = () => {
    if (!rawPaste.trim()) {
      setParseFeedback('Paste terminal output from running the script first.');
      return;
    }
    const parsed = parseScriptOutput(rawPaste);
    if (parsed.findings.length === 0) {
      setParseFeedback(
        'No file paths detected under [1], [2], or [3]. Make sure paths start with "/".'
      );
      return;
    }
    onImportParsedOutput(parsed.homeDir || '/home/user', parsed.findings);
    setParseFeedback(
      `Imported ${parsed.findings.length} finding entries into the Audit Scanner.`
    );
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Script Viewer (7 cols) */}
        <div className="xl:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <FileCode2 className="w-4 h-4 text-slate-500" />
                <span>Bash Audit Script</span>
              </div>
              <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
                <button
                  type="button"
                  onClick={() => setEdition('original')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    edition === 'original'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Original Script
                </button>
                <button
                  type="button"
                  onClick={() => setEdition('hardened')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    edition === 'hardened'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Hardened Edition
                </button>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleCopyScript}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copiedScript ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-600" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5 text-slate-500" />
                    Copy
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={handleDownloadScript}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Download .sh
              </button>
            </div>
          </div>

          <div className="bg-slate-950 p-4 overflow-x-auto">
            <table className="w-full font-mono text-xs leading-relaxed border-collapse">
              <tbody>
                {scriptLines.map((line, index) => {
                  const lineNo = index + 1;
                  const isHighlighted =
                    edition === 'original' && lineNo === selectedAnnotationLine;
                  return (
                    <tr
                      key={lineNo}
                      className={isHighlighted ? 'bg-slate-800/80' : undefined}
                    >
                      <td className="pr-4 select-none text-right text-slate-500 tabular-nums w-8 align-top">
                        {lineNo}
                      </td>
                      <td
                        className={`whitespace-pre ${
                          line.trim().startsWith('#')
                            ? 'text-slate-400'
                            : line.includes('find ')
                            ? 'text-sky-300'
                            : line.includes('WARNING')
                            ? 'text-red-300'
                            : line.includes('GOOD')
                            ? 'text-emerald-300'
                            : 'text-slate-100'
                        }`}
                      >
                        {line || ' '}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="px-4 py-3 bg-slate-50 border-t border-slate-200 text-xs text-slate-600 flex flex-wrap items-center justify-between gap-2">
            <span>
              Run locally with:{' '}
              <code className="font-mono text-slate-900 bg-slate-200/70 px-1.5 py-0.5 rounded">
                chmod +x linux-permission-audit.sh && ./linux-permission-audit.sh
              </code>
            </span>
            <span className="text-slate-500 font-mono tabular-nums">
              {scriptLines.length} lines
            </span>
          </div>
        </div>

        {/* Right 5 Cols: Command Breakdown + Real Output Parser */}
        <div className="xl:col-span-5 space-y-6">
          {/* Interactive Command Breakdown */}
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200">
              <h3 className="text-sm font-semibold text-slate-900">
                Line-by-Line Command Breakdown
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Select an audit command to highlight its position in the original script.
              </p>
            </div>
            <div className="divide-y divide-slate-200">
              {SCRIPT_ANNOTATIONS.map((item) => {
                const active = edition === 'original' && selectedAnnotationLine === item.lineNumber;
                return (
                  <button
                    key={item.lineNumber}
                    type="button"
                    onClick={() => {
                      setEdition('original');
                      setSelectedAnnotationLine(item.lineNumber);
                    }}
                    className={`w-full text-left p-3.5 transition-colors cursor-pointer ${
                      active ? 'bg-slate-50' : 'hover:bg-slate-50/70'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-900">{item.title}</span>
                      <span className="text-[11px] font-mono tabular-nums text-slate-500">
                        Line {item.lineNumber}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-slate-700 bg-slate-100 px-2 py-1 rounded truncate">
                      {item.code}
                    </div>
                    <p className="mt-1.5 text-xs text-slate-600 leading-relaxed">
                      {item.explanation}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Paste Real Output Parser */}
          <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  Import Real Audit Output
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Paste stdout from running the script on your Linux host to inspect findings.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setRawPaste(SAMPLE_REAL_OUTPUT);
                  setParseFeedback(null);
                }}
                className="text-xs font-medium text-slate-700 hover:text-slate-900 underline underline-offset-2 whitespace-nowrap shrink-0 cursor-pointer"
              >
                Load Sample
              </button>
            </div>

            <textarea
              value={rawPaste}
              onChange={(e) => setRawPaste(e.target.value)}
              rows={7}
              placeholder="Paste output starting with ===== LINUX PERMISSION SECURITY AUDIT ====="
              className="w-full p-3 text-xs font-mono bg-slate-50 border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900/15 focus:border-slate-400"
            />

            <div className="flex items-center justify-between gap-3">
              <div className="text-xs text-slate-600">
                {parseFeedback && <span>{parseFeedback}</span>}
              </div>
              <button
                type="button"
                onClick={handleParseAndLoad}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Upload className="w-3.5 h-3.5" />
                Parse &amp; Open in Scanner
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
