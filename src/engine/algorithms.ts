import { FileEntry } from '../types/audit';
import {
  isExact777,
  isSuid,
  isWorldWritable,
  normalizeOctal,
  parseOctalToBitmask,
} from '../utils/permissions';

export interface FileRiskAnalysis {
  fileId: string;
  score: number; // 0-100 deterministic local risk score
  tier: 'Critical' | 'High' | 'Medium' | 'Low';
  sensitivityClass: 'Credential / Secret' | 'Executable / Script' | 'System Binary' | 'Data / Document';
  attackVectors: string[];
  recommendedMode: string;
  chmodCommand: string;
  gtfobinsMatch: string | null;
}

export interface HostRiskSummary {
  averageRisk: number;
  maxRisk: number;
  postureLabel: 'Critical Exposure' | 'High Exposure' | 'Moderate Exposure' | 'Hardened';
  criticalCount: number;
  highCount: number;
  remediationCount: number;
}

const GTFOBINS_SUID_NOTES: Record<string, string> = {
  find: 'GTFOBins SUID vector: `find . -exec /bin/sh -p \\;` spawns a privileged shell.',
  'find-custom-backup':
    'Custom wrapper around `find` with SUID root can allow arbitrary command execution via `-exec`.',
  vim: 'GTFOBins SUID vector: `:!sh` or Python bindings can escalate to root.',
  nmap: 'Older Nmap versions support `--interactive` `!sh` privilege escalation.',
  pkexec: 'Polkit SUID helper; keep patched (CVE-2021-4034 PwnKit) or remove SUID on headless hosts.',
  python: 'SUID Python interpreter grants immediate root shell via `os.setuid(0)`.',
  python3: 'SUID Python interpreter grants immediate root shell via `os.setuid(0)`.',
  bash: 'SUID Bash with `-p` retains effective root UID (`bash -p`).',
  chsh: 'Modifies /etc/passwd login shells; unnecessary on non-interactive application servers.',
  sudo: 'Standard administrative elevation binary; protect `/etc/sudoers` and keep patched.',
  passwd: 'Standard credential update binary; requires SUID to update `/etc/shadow`.',
};

export function inferSensitivityClass(
  filePath: string,
  scope: 'home' | 'usr_bin'
): FileRiskAnalysis['sensitivityClass'] {
  const lower = filePath.toLowerCase();
  if (
    lower.includes('.ssh/') ||
    lower.includes('id_rsa') ||
    lower.includes('id_ed25519') ||
    lower.includes('authorized_keys') ||
    lower.includes('.env') ||
    lower.includes('credentials') ||
    lower.endsWith('.pem') ||
    lower.endsWith('.key')
  ) {
    return 'Credential / Secret';
  }
  if (scope === 'usr_bin') {
    return 'System Binary';
  }
  if (
    lower.endsWith('.sh') ||
    lower.endsWith('.py') ||
    lower.endsWith('.js') ||
    lower.endsWith('.ts') ||
    lower.includes('/bin/') ||
    lower.includes('/hooks/') ||
    lower.includes('/scripts/')
  ) {
    return 'Executable / Script';
  }
  return 'Data / Document';
}

export function recommendLeastPrivilegeMode(
  filePath: string,
  currentMode: string,
  scope: 'home' | 'usr_bin'
): string {
  const sensitivity = inferSensitivityClass(filePath, scope);
  const bits = parseOctalToBitmask(currentMode);

  if (sensitivity === 'Credential / Secret') {
    return '0600';
  }
  if (sensitivity === 'Executable / Script') {
    return bits.group.read || bits.group.exec ? '0750' : '0755';
  }
  if (sensitivity === 'System Binary') {
    const base = filePath.split('/').pop() ?? '';
    if (base === 'sudo' || base === 'passwd') {
      return '4755';
    }
    return '0755';
  }
  return '0644';
}

export function analyzeFileRisk(file: FileEntry): FileRiskAnalysis {
  const mode = normalizeOctal(file.mode);
  const bits = parseOctalToBitmask(mode);
  const sensitivityClass = inferSensitivityClass(file.path, file.scope);
  const baseName = file.path.split('/').pop() ?? '';
  const gtfobinsMatch = GTFOBINS_SUID_NOTES[baseName] ?? null;

  let score = 5;
  const attackVectors: string[] = [];

  if (isExact777(mode)) {
    score += 55;
    attackVectors.push('Exact 0777 mode allows any local user to read, modify, and execute.');
  } else if (isWorldWritable(mode)) {
    score += 40;
    attackVectors.push('World-writable bit (o+w) allows unauthorized tampering by any user.');
  }

  if (bits.other.read && sensitivityClass === 'Credential / Secret') {
    score += 30;
    attackVectors.push('Secret/key material is world-readable (o+r), exposing credentials.');
  }

  if (bits.group.write && (sensitivityClass === 'Executable / Script' || sensitivityClass === 'Credential / Secret')) {
    score += 12;
    attackVectors.push('Group-writable permission widens lateral movement blast radius.');
  }

  if (isSuid(mode)) {
    const isExpectedBaseline = baseName === 'sudo' || baseName === 'passwd';
    score += isExpectedBaseline ? 22 : 52;
    attackVectors.push(
      isExpectedBaseline
        ? 'SUID root bit active (baseline OS binary; monitor integrity and CVEs).'
        : 'Non-baseline SUID root binary creates direct local privilege escalation risk.'
    );
    if (bits.other.write || bits.group.write) {
      score += 30;
      attackVectors.push('Writable SUID binary allows trivial root compromise.');
    }
  }

  if (sensitivityClass === 'Credential / Secret' && score > 15) {
    score += 15;
  } else if (sensitivityClass === 'Executable / Script' && isWorldWritable(mode)) {
    score += 15;
    attackVectors.push('Writable script can be trojanized prior to cron or user execution.');
  }

  const boundedScore = Math.min(100, Math.max(0, score));
  let tier: FileRiskAnalysis['tier'] = 'Low';
  if (boundedScore >= 75) tier = 'Critical';
  else if (boundedScore >= 50) tier = 'High';
  else if (boundedScore >= 25) tier = 'Medium';

  const recommendedMode = recommendLeastPrivilegeMode(file.path, mode, file.scope);
  const shortRec = recommendedMode.startsWith('0') ? recommendedMode.slice(1) : recommendedMode;

  return {
    fileId: file.id,
    score: boundedScore,
    tier,
    sensitivityClass,
    attackVectors,
    recommendedMode,
    chmodCommand: `chmod ${shortRec} ${file.path}`,
    gtfobinsMatch,
  };
}

export function computeHostRiskSummary(files: FileEntry[]): HostRiskSummary {
  if (files.length === 0) {
    return {
      averageRisk: 0,
      maxRisk: 0,
      postureLabel: 'Hardened',
      criticalCount: 0,
      highCount: 0,
      remediationCount: 0,
    };
  }

  const analyses = files.map(analyzeFileRisk);
  const sum = analyses.reduce((acc, a) => acc + a.score, 0);
  const maxRisk = Math.max(...analyses.map((a) => a.score));
  const criticalCount = analyses.filter((a) => a.tier === 'Critical').length;
  const highCount = analyses.filter((a) => a.tier === 'High').length;
  const remediationCount = files.filter((f, idx) => {
    const rec = analyses[idx].recommendedMode;
    return normalizeOctal(f.mode) !== normalizeOctal(rec);
  }).length;

  let postureLabel: HostRiskSummary['postureLabel'] = 'Hardened';
  if (criticalCount > 0 || maxRisk >= 75) postureLabel = 'Critical Exposure';
  else if (highCount > 0 || maxRisk >= 50) postureLabel = 'High Exposure';
  else if (remediationCount > 0) postureLabel = 'Moderate Exposure';

  return {
    averageRisk: Math.round(sum / analyses.length),
    maxRisk,
    postureLabel,
    criticalCount,
    highCount,
    remediationCount,
  };
}

export function generateRemediationScript(files: FileEntry[], hostname: string): string {
  const lines = [
    '#!/bin/bash',
    `# Auto-generated Least-Privilege Remediation Script for ${hostname}`,
    `# Generated at: ${new Date().toISOString()}`,
    'set -euo pipefail',
    '',
  ];

  let changes = 0;
  for (const file of files) {
    const analysis = analyzeFileRisk(file);
    if (normalizeOctal(file.mode) !== normalizeOctal(analysis.recommendedMode)) {
      changes++;
      const shortMode = analysis.recommendedMode.startsWith('0')
        ? analysis.recommendedMode.slice(1)
        : analysis.recommendedMode;
      lines.push(`# [${analysis.tier}] ${analysis.sensitivityClass} (Current: ${file.mode})`);
      lines.push(`chmod ${shortMode} "${file.path.replace(/"/g, '\\"')}"`);
      lines.push('');
    }
  }

  if (changes === 0) {
    lines.push('echo "All audited files already match least-privilege baselines."');
  } else {
    lines.push(`echo "Applied ${changes} least-privilege permission updates."`);
  }

  return lines.join('\n');
}
