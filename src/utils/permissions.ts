import { AuditCheckCategory, FileEntry, ParsedBitmask, SeverityLevel } from '../types/audit';

export function normalizeOctal(mode: string): string {
  const cleaned = mode.replace(/[^0-7]/g, '');
  if (cleaned.length === 3) {
    return `0${cleaned}`;
  }
  if (cleaned.length >= 4) {
    return cleaned.slice(-4);
  }
  return cleaned.padStart(4, '0');
}

export function parseOctalToBitmask(mode: string): ParsedBitmask {
  const norm = normalizeOctal(mode);
  const special = parseInt(norm[0], 8);
  const owner = parseInt(norm[1], 8);
  const group = parseInt(norm[2], 8);
  const other = parseInt(norm[3], 8);

  return {
    suid: (special & 4) !== 0,
    sgid: (special & 2) !== 0,
    sticky: (special & 1) !== 0,
    owner: {
      read: (owner & 4) !== 0,
      write: (owner & 2) !== 0,
      exec: (owner & 1) !== 0,
    },
    group: {
      read: (group & 4) !== 0,
      write: (group & 2) !== 0,
      exec: (group & 1) !== 0,
    },
    other: {
      read: (other & 4) !== 0,
      write: (other & 2) !== 0,
      exec: (other & 1) !== 0,
    },
  };
}

export function bitmaskToOctal(bits: ParsedBitmask): string {
  const special = (bits.suid ? 4 : 0) + (bits.sgid ? 2 : 0) + (bits.sticky ? 1 : 0);
  const owner =
    (bits.owner.read ? 4 : 0) + (bits.owner.write ? 2 : 0) + (bits.owner.exec ? 1 : 0);
  const group =
    (bits.group.read ? 4 : 0) + (bits.group.write ? 2 : 0) + (bits.group.exec ? 1 : 0);
  const other =
    (bits.other.read ? 4 : 0) + (bits.other.write ? 2 : 0) + (bits.other.exec ? 1 : 0);

  return `${special}${owner}${group}${other}`;
}

export function octalToSymbolic(mode: string): string {
  const bits = parseOctalToBitmask(mode);

  const uExec = bits.suid ? (bits.owner.exec ? 's' : 'S') : bits.owner.exec ? 'x' : '-';
  const gExec = bits.sgid ? (bits.group.exec ? 's' : 'S') : bits.group.exec ? 'x' : '-';
  const oExec = bits.sticky ? (bits.other.exec ? 't' : 'T') : bits.other.exec ? 'x' : '-';

  const u = `${bits.owner.read ? 'r' : '-'}${bits.owner.write ? 'w' : '-'}${uExec}`;
  const g = `${bits.group.read ? 'r' : '-'}${bits.group.write ? 'w' : '-'}${gExec}`;
  const o = `${bits.other.read ? 'r' : '-'}${bits.other.write ? 'w' : '-'}${oExec}`;

  return `-${u}${g}${o}`;
}

export function isExact777(mode: string): boolean {
  return normalizeOctal(mode) === '0777';
}

export function isWorldWritable(mode: string): boolean {
  const bits = parseOctalToBitmask(mode);
  return bits.other.write;
}

export function isSuid(mode: string): boolean {
  const bits = parseOctalToBitmask(mode);
  return bits.suid;
}

export function classifyFileFinding(file: FileEntry): {
  category: AuditCheckCategory;
  severity: SeverityLevel;
  label: string;
} {
  if (file.scope === 'home' && isExact777(file.mode)) {
    return { category: 'perm_777', severity: 'critical', label: 'Critical · 777' };
  }
  if (file.scope === 'home' && isWorldWritable(file.mode)) {
    return { category: 'world_writable', severity: 'warning', label: 'Warning · World-Writable' };
  }
  if (file.scope === 'usr_bin' && isSuid(file.mode)) {
    return { category: 'suid', severity: 'elevated', label: 'Elevated · SUID 4000' };
  }
  return { category: 'safe', severity: 'safe', label: 'Safe · Hardened' };
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function buildTerminalReport(
  homeDir: string,
  files: FileEntry[],
  scanDate: string,
  visibleChecks: number = 4
): string {
  const matches777 = files.filter((f) => f.scope === 'home' && isExact777(f.mode));
  const matchesWorldWritable = files.filter((f) => f.scope === 'home' && isWorldWritable(f.mode));
  const matchesSuid = files.filter((f) => f.scope === 'usr_bin' && isSuid(f.mode));

  const lines: string[] = [
    '======================================',
    '  LINUX PERMISSION SECURITY AUDIT',
    '======================================',
    `Date: ${scanDate}`,
    `Scanning Folder: ${homeDir}`,
    '--------------------------------------',
    '',
  ];

  if (visibleChecks >= 1) {
    lines.push('[1] DANGEROUS FILES - Permission 777');
    lines.push('    (Anyone can read, write, execute)');
    lines.push('--------------------------------------');
    if (matches777.length === 0) {
      lines.push('(none)');
    } else {
      matches777.slice(0, 20).forEach((f) => lines.push(f.path));
    }
    lines.push(`Total Found: ${matches777.length}`);
    lines.push('');
  }

  if (visibleChecks >= 2) {
    lines.push('[2] WORLD-WRITABLE FILES');
    lines.push('    (Anyone can change these files)');
    lines.push('--------------------------------------');
    if (matchesWorldWritable.length === 0) {
      lines.push('(none)');
    } else {
      matchesWorldWritable.slice(0, 20).forEach((f) => lines.push(f.path));
    }
    lines.push('');
  }

  if (visibleChecks >= 3) {
    lines.push('[3] SUID FILES - Run as Root');
    lines.push('    (Hackers love these to get root access)');
    lines.push('--------------------------------------');
    if (matchesSuid.length === 0) {
      lines.push('(none)');
    } else {
      matchesSuid.slice(0, 20).forEach((f) => lines.push(f.path));
    }
    lines.push('');
  }

  if (visibleChecks >= 4) {
    lines.push('--------------------------------------');
    lines.push('  FINAL REPORT');
    lines.push('--------------------------------------');
    if (matches777.length > 0) {
      lines.push(`[!] WARNING: ${matches777.length} files have 777 permission!`);
      lines.push('    Fix it with: chmod 755 <filename>');
    } else {
      lines.push('[+] GOOD: No 777 files found. You are safe!');
    }
    lines.push('');
    lines.push('Audit Finished.');
  }

  return lines.join('\n');
}

export interface ParsedExternalFinding {
  section: 'perm_777' | 'world_writable' | 'suid';
  path: string;
}

export function parseScriptOutput(rawText: string): {
  homeDir: string | null;
  scanDate: string | null;
  findings: ParsedExternalFinding[];
  reported777Count: number | null;
} {
  const lines = rawText.split(/\r?\n/);
  let homeDir: string | null = null;
  let scanDate: string | null = null;
  let reported777Count: number | null = null;
  let currentSection: 'perm_777' | 'world_writable' | 'suid' | null = null;
  const findings: ParsedExternalFinding[] = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    if (line.startsWith('Date:')) {
      scanDate = line.replace('Date:', '').trim();
      continue;
    }
    if (line.startsWith('Scanning Folder:')) {
      homeDir = line.replace('Scanning Folder:', '').trim();
      continue;
    }
    if (line.includes('[1] DANGEROUS FILES')) {
      currentSection = 'perm_777';
      continue;
    }
    if (line.includes('[2] WORLD-WRITABLE FILES')) {
      currentSection = 'world_writable';
      continue;
    }
    if (line.includes('[3] SUID FILES')) {
      currentSection = 'suid';
      continue;
    }
    if (line.includes('FINAL REPORT')) {
      currentSection = null;
      continue;
    }
    if (line.startsWith('Total Found:')) {
      const n = parseInt(line.replace('Total Found:', '').trim(), 10);
      if (!Number.isNaN(n)) reported777Count = n;
      continue;
    }

    if (
      currentSection &&
      line.startsWith('/') &&
      !line.startsWith('---') &&
      !line.startsWith('===')
    ) {
      findings.push({ section: currentSection, path: line });
    }
  }

  return { homeDir, scanDate, findings, reported777Count };
}
