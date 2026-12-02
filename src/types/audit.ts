export type AuditCheckCategory = 'perm_777' | 'world_writable' | 'suid' | 'safe';

export type SeverityLevel = 'critical' | 'warning' | 'elevated' | 'safe';

export interface FileEntry {
  id: string;
  path: string;
  scope: 'home' | 'usr_bin';
  owner: string;
  group: string;
  mode: string; // 4-digit octal e.g. '0777', '4755', '0666', '0644'
  recommendedMode: string;
  sizeBytes: number;
  modifiedAt: string;
  riskSummary: string;
  remediationNote: string;
}

export interface HostScenario {
  id: string;
  name: string;
  hostname: string;
  homeDir: string;
  osLabel: string;
  description: string;
  files: FileEntry[];
}

export interface ParsedBitmask {
  suid: boolean;
  sgid: boolean;
  sticky: boolean;
  owner: { read: boolean; write: boolean; exec: boolean };
  group: { read: boolean; write: boolean; exec: boolean };
  other: { read: boolean; write: boolean; exec: boolean };
}

export interface ScriptAnnotation {
  lineNumber: number;
  code: string;
  title: string;
  explanation: string;
  category: 'header' | 'check_777' | 'check_world' | 'check_suid' | 'report';
}

export type ActiveTab = 'scanner' | 'live' | 'script' | 'lab' | 'repo';
