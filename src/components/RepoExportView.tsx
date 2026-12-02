import React, { useState } from 'react';
import { Check, Copy, Download, FolderGit2, GitBranch } from 'lucide-react';
import { HARDENED_BASH_SCRIPT, ORIGINAL_BASH_SCRIPT } from '../data/presets';

const CI_WORKFLOW_YAML = `name: Permission Security Audit

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  audit-permissions:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Check for 777 or world-writable files in repository
        run: |
          echo "Scanning repository workspace for risky permissions..."
          BAD_777=$(find . -path ./.git -prune -o -type f -perm 0777 -print)
          BAD_WW=$(find . -path ./.git -prune -o -type f -perm -0002 -print)
          if [ -n "$BAD_777" ] || [ -n "$BAD_WW" ]; then
            echo "Risky file permissions detected:"
            echo "$BAD_777"
            echo "$BAD_WW"
            exit 1
          fi
          echo "All repository files pass 777 and world-writable checks."`;

const README_TEXT = `# Linux Permission Auditor

A full-stack Linux filesystem permission security auditor, interactive \`chmod\` remediation console, and Bash audit workbench.

## Features

- **Real Filesystem Audit Engine (\`server.ts\`)**: Cycle-safe \`lstat\` traversal over local workspaces and an isolated \`/tmp/lpa-sandbox\` directory with live \`chmod\` fixes.
- **Deterministic Risk & Least-Privilege Algorithms (\`src/engine/algorithms.ts\`)**: Computes \`0–100\` risk exposure scores, detects GTFOBins SUID privilege-escalation vectors, and generates idempotent remediation scripts.
- **Bash Script Workbench & Output Parser**: Run \`scripts/linux-permission-audit.sh\` locally or paste real stdout into the UI to inspect and remediate findings.

## Run Locally

\`\`\`bash
npm install
npm run dev
\`\`\`

## Standalone Bash Usage

\`\`\`bash
chmod +x scripts/linux-permission-audit.sh
./scripts/linux-permission-audit.sh
\`\`\``;

type DocFileKey = 'readme' | 'ci' | 'script' | 'hardened';

export const RepoExportView: React.FC = () => {
  const [selectedFile, setSelectedFile] = useState<DocFileKey>('readme');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const fileMap: Record<
    DocFileKey,
    { filename: string; path: string; description: string; content: string }
  > = {
    readme: {
      filename: 'README.md',
      path: 'README.md',
      description: 'Project documentation, architecture overview, and usage commands for GitHub.',
      content: README_TEXT,
    },
    ci: {
      filename: 'permission-audit.yml',
      path: '.github/workflows/permission-audit.yml',
      description:
        'GitHub Actions workflow that automatically blocks PRs containing 0777 or world-writable files.',
      content: CI_WORKFLOW_YAML,
    },
    script: {
      filename: 'linux-permission-audit.sh',
      path: 'scripts/linux-permission-audit.sh',
      description: 'Your original Linux Permission Auditor Bash script ready for CLI execution.',
      content: ORIGINAL_BASH_SCRIPT,
    },
    hardened: {
      filename: 'linux-permission-audit-hardened.sh',
      path: 'scripts/linux-permission-audit-hardened.sh',
      description:
        'Hardened edition with safe "$SCAN_DIR" quoting, -xdev filesystem bounds, and full check counts.',
      content: HARDENED_BASH_SCRIPT,
    },
  };

  const active = fileMap[selectedFile];

  const handleCopy = async (content: string, key: string) => {
    try {
      await navigator.clipboard.writeText(content);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Ignore clipboard errors
    }
  };

  const handleDownload = (filename: string, content: string) => {
    const blob = new Blob([content + '\n'], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Architecture Summary */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
            <FolderGit2 className="w-4 h-4 text-slate-500" />
            <span>Repository Layout Included</span>
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            <span className="font-mono text-slate-800">README.md</span>,{' '}
            <span className="font-mono text-slate-800">scripts/*.sh</span>,{' '}
            <span className="font-mono text-slate-800">.github/workflows/permission-audit.yml</span>,
            and <span className="font-mono text-slate-800">server.ts</span> are already committed in
            this workspace.
          </p>
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
            <GitBranch className="w-4 h-4 text-slate-500" />
            <span>Implemented Algorithms</span>
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Inode-cycle-safe iterative <span className="font-mono">lstat</span> traversal,
            deterministic <span className="font-mono">0–100</span> risk scoring, GTFOBins SUID
            matching, and least-privilege <span className="font-mono">chmod</span> recommendation.
          </p>
        </div>

        <div className="space-y-1.5">
          <div className="text-xs font-semibold text-slate-900">Git Publish Commands</div>
          <div className="p-2.5 bg-slate-950 text-slate-200 rounded font-mono text-[11px] leading-relaxed">
            <div>git init &amp;&amp; git add .</div>
            <div>git commit -m &quot;Initial Linux Permission Auditor&quot;</div>
            <div>git push -u origin main</div>
          </div>
        </div>
      </div>

      {/* File Browser & Preview */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-4 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 text-xs font-semibold text-slate-900">
            GitHub Project Artifacts
          </div>
          <div className="divide-y divide-slate-200">
            {(Object.keys(fileMap) as DocFileKey[]).map((key) => {
              const item = fileMap[key];
              const isSelected = selectedFile === key;
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => setSelectedFile(key)}
                  className={`w-full text-left p-3.5 transition-colors cursor-pointer ${
                    isSelected ? 'bg-slate-50' : 'hover:bg-slate-50/70'
                  }`}
                >
                  <div className="font-mono text-xs font-semibold text-slate-900">{item.path}</div>
                  <p className="text-xs text-slate-500 mt-1 leading-relaxed">{item.description}</p>
                </button>
              );
            })}
          </div>
        </div>

        <div className="xl:col-span-8 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between gap-3">
            <div className="font-mono text-xs font-semibold text-slate-900">{active.path}</div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleCopy(active.content, selectedFile)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors cursor-pointer"
              >
                {copiedKey === selectedFile ? (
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
                onClick={() => handleDownload(active.filename, active.content)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 transition-colors cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Download
              </button>
            </div>
          </div>
          <pre className="p-4 bg-slate-950 text-slate-200 font-mono text-xs leading-relaxed overflow-x-auto max-h-[520px] overflow-y-auto whitespace-pre">
            {active.content}
          </pre>
        </div>
      </div>
    </div>
  );
};
