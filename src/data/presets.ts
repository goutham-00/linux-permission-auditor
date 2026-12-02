import { HostScenario, ScriptAnnotation } from '../types/audit';

export const ORIGINAL_BASH_SCRIPT = `#!/bin/bash
# Linux Permission Auditor
# Finds risky permissions that hackers can misuse
# Built while learning Linux Security

echo "======================================"
echo "  LINUX PERMISSION SECURITY AUDIT"
echo "======================================"
echo "Date: $(date)"
echo "Scanning Folder: $HOME"
echo "--------------------------------------"
echo ""

echo "[1] DANGEROUS FILES - Permission 777"
echo "    (Anyone can read, write, execute)"
echo "--------------------------------------"
find $HOME -type f -perm 777 2>/dev/null | head -20
COUNT777=$(find $HOME -type f -perm 777 2>/dev/null | wc -l)
echo "Total Found: $COUNT777"
echo ""

echo "[2] WORLD-WRITABLE FILES"
echo "    (Anyone can change these files)"
echo "--------------------------------------"
find $HOME -type f -perm -o+w 2>/dev/null | head -20
echo ""

echo "[3] SUID FILES - Run as Root"
echo "    (Hackers love these to get root access)"
echo "--------------------------------------"
find /usr/bin -perm -4000 2>/dev/null | head -20
echo ""

echo "--------------------------------------"
echo "  FINAL REPORT"
echo "--------------------------------------"
if [ "$COUNT777" -gt 0 ]; then
  echo "[!] WARNING: $COUNT777 files have 777 permission!"
  echo "    Fix it with: chmod 755 <filename>"
else
  echo "[+] GOOD: No 777 files found. You are safe!"
fi
echo ""
echo "Audit Finished."`;

export const HARDENED_BASH_SCRIPT = `#!/bin/bash
# Linux Permission Auditor (Hardened Edition)
# Quotes paths safely, counts all checks, and checks SUID/SGID binaries

set -u
SCAN_DIR="\${1:-$HOME}"

echo "======================================"
echo "  LINUX PERMISSION SECURITY AUDIT"
echo "======================================"
echo "Date: $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "Scanning Folder: $SCAN_DIR"
echo "--------------------------------------"
echo ""

echo "[1] DANGEROUS FILES - Permission 777"
echo "    (Anyone can read, write, execute)"
echo "--------------------------------------"
find "$SCAN_DIR" -xdev -type f -perm 0777 2>/dev/null | head -n 20
COUNT777=$(find "$SCAN_DIR" -xdev -type f -perm 0777 2>/dev/null | wc -l | tr -d ' ')
echo "Total Found: $COUNT777"
echo ""

echo "[2] WORLD-WRITABLE FILES"
echo "    (Anyone can change these files)"
echo "--------------------------------------"
find "$SCAN_DIR" -xdev -type f -perm -0002 2>/dev/null | head -n 20
COUNT_WW=$(find "$SCAN_DIR" -xdev -type f -perm -0002 2>/dev/null | wc -l | tr -d ' ')
echo "Total Found: $COUNT_WW"
echo ""

echo "[3] SUID FILES - Run as Root"
echo "    (Hackers love these to get root access)"
echo "--------------------------------------"
find /usr/bin -xdev -type f -perm -4000 2>/dev/null | head -n 20
COUNT_SUID=$(find /usr/bin -xdev -type f -perm -4000 2>/dev/null | wc -l | tr -d ' ')
echo "Total Found: $COUNT_SUID"
echo ""

echo "--------------------------------------"
echo "  FINAL REPORT"
echo "--------------------------------------"
if [ "$COUNT777" -gt 0 ] || [ "$COUNT_WW" -gt 0 ]; then
  echo "[!] WARNING: $COUNT777 files have 777 permission, $COUNT_WW are world-writable!"
  echo "    Fix executables with: chmod 755 <filename>"
  echo "    Fix data/keys with:   chmod 600 <filename>"
else
  echo "[+] GOOD: No 777 or world-writable files found. You are safe!"
fi
echo ""
echo "Audit Finished."`;

export const SCRIPT_ANNOTATIONS: ScriptAnnotation[] = [
  {
    lineNumber: 9,
    code: 'echo "Scanning Folder: $HOME"',
    title: 'Target Directory Scope',
    explanation:
      'Uses the $HOME environment variable to scope the home directory audit. Quoting "$HOME" prevents word-splitting if paths contain spaces.',
    category: 'header',
  },
  {
    lineNumber: 17,
    code: 'find $HOME -type f -perm 777 2>/dev/null | head -20',
    title: 'Exact 777 File Match',
    explanation:
      'Searches regular files (-type f) whose permission bits equal 0777 exactly. Suppresses permission-denied errors with 2>/dev/null and caps output at 20 lines.',
    category: 'check_777',
  },
  {
    lineNumber: 18,
    code: 'COUNT777=$(find $HOME -type f -perm 777 2>/dev/null | wc -l)',
    title: 'Count Total 777 Findings',
    explanation:
      'Runs the same find query and pipes to wc -l so the final summary reports the true total even when more than 20 files exist.',
    category: 'check_777',
  },
  {
    lineNumber: 25,
    code: 'find $HOME -type f -perm -o+w 2>/dev/null | head -20',
    title: 'World-Writable Bitmask Match (-o+w)',
    explanation:
      'The leading dash in -o+w checks whether the other-write bit (0002) is set regardless of other bits. This catches 777, 666, and 646 files.',
    category: 'check_world',
  },
  {
    lineNumber: 31,
    code: 'find /usr/bin -perm -4000 2>/dev/null | head -20',
    title: 'SUID Bit Discovery (-4000)',
    explanation:
      'Finds binaries in /usr/bin with the Set-User-ID bit (4000). When executed, these programs run with the file owner privileges—usually root.',
    category: 'check_suid',
  },
  {
    lineNumber: 37,
    code: 'if [ "$COUNT777" -gt 0 ]; then',
    title: 'Remediation Gate',
    explanation:
      'Evaluates whether any exact 777 files remain and advises remediation via chmod 755 (or chmod 600 for private keys and configs).',
    category: 'report',
  },
];

export const HOST_SCENARIOS: HostScenario[] = [
  {
    id: 'workstation',
    name: 'Developer Workstation',
    hostname: 'dev-ubuntu-01',
    homeDir: '/home/alex',
    osLabel: 'Ubuntu 24.04 LTS',
    description:
      'Typical local engineering machine with overly permissive deployment scripts, an exposed SSH key, and standard SUID binaries.',
    files: [
      {
        id: 'ws-1',
        path: '/home/alex/scripts/deploy_prod.sh',
        scope: 'home',
        owner: 'alex',
        group: 'alex',
        mode: '0777',
        recommendedMode: '0755',
        sizeBytes: 4280,
        modifiedAt: '2026-11-28 14:12',
        riskSummary:
          'Any local user or compromised service account can overwrite this deployment script and execute arbitrary commands as alex.',
        remediationNote: 'Restrict write access to owner only using chmod 755.',
      },
      {
        id: 'ws-2',
        path: '/home/alex/.ssh/id_ed25519_backup',
        scope: 'home',
        owner: 'alex',
        group: 'alex',
        mode: '0777',
        recommendedMode: '0600',
        sizeBytes: 419,
        modifiedAt: '2026-11-19 09:44',
        riskSummary:
          'Private SSH key is readable, writable, and executable by every user on the host. OpenSSH rejects keys this open, and attackers can steal credentials.',
        remediationNote: 'Private keys must be owner read/write only (chmod 600).',
      },
      {
        id: 'ws-3',
        path: '/home/alex/projects/api/.env.local',
        scope: 'home',
        owner: 'alex',
        group: 'alex',
        mode: '0666',
        recommendedMode: '0600',
        sizeBytes: 1180,
        modifiedAt: '2026-12-01 18:05',
        riskSummary:
          'World-writable environment file allows unprivileged users to tamper with API endpoints, database URLs, or runtime flags.',
        remediationNote: 'Remove group and world read/write permissions (chmod 600).',
      },
      {
        id: 'ws-4',
        path: '/home/alex/bin/sync-assets.py',
        scope: 'home',
        owner: 'alex',
        group: 'alex',
        mode: '0777',
        recommendedMode: '0750',
        sizeBytes: 3120,
        modifiedAt: '2026-11-15 11:20',
        riskSummary:
          'World-writable executable in user PATH. Malicious local processes can inject payload lines before cron or interactive execution.',
        remediationNote: 'Set owner rwx and group rx (chmod 750 or 755).',
      },
      {
        id: 'ws-5',
        path: '/home/alex/notes/incident-draft.md',
        scope: 'home',
        owner: 'alex',
        group: 'alex',
        mode: '0646',
        recommendedMode: '0644',
        sizeBytes: 8640,
        modifiedAt: '2026-11-30 16:51',
        riskSummary:
          'Other users can modify this document (o+w bit set) even though execute permission is off.',
        remediationNote: 'Clear world-write bit via chmod 644 or chmod o-w.',
      },
      {
        id: 'ws-6',
        path: '/usr/bin/sudo',
        scope: 'usr_bin',
        owner: 'root',
        group: 'root',
        mode: '4755',
        recommendedMode: '4755',
        sizeBytes: 281624,
        modifiedAt: '2026-09-12 06:00',
        riskSummary:
          'Expected SUID root binary required for privilege delegation. Keep patched against CVE advisories and never allow non-root write access.',
        remediationNote: 'Legitimate system SUID binary; verify package integrity rather than stripping SUID.',
      },
      {
        id: 'ws-7',
        path: '/usr/bin/passwd',
        scope: 'usr_bin',
        owner: 'root',
        group: 'root',
        mode: '4755',
        recommendedMode: '4755',
        sizeBytes: 68248,
        modifiedAt: '2026-08-21 04:18',
        riskSummary:
          'Expected SUID binary so standard users can update /etc/shadow safely.',
        remediationNote: 'Baseline OS binary; monitor checksums for unauthorized replacement.',
      },
      {
        id: 'ws-8',
        path: '/usr/bin/pkexec',
        scope: 'usr_bin',
        owner: 'root',
        group: 'root',
        mode: '4755',
        recommendedMode: '4755',
        sizeBytes: 31032,
        modifiedAt: '2026-10-03 10:15',
        riskSummary:
          'Polkit SUID helper; historically targeted by local privilege escalation exploits (e.g. PwnKit). Strip SUID if unneeded on headless servers.',
        remediationNote: 'Optional on headless hosts: chmod u-s /usr/bin/pkexec if Polkit CLI is unused.',
      },
      {
        id: 'ws-9',
        path: '/usr/bin/find-custom-backup',
        scope: 'usr_bin',
        owner: 'root',
        group: 'root',
        mode: '4755',
        recommendedMode: '0755',
        sizeBytes: 42100,
        modifiedAt: '2026-11-22 21:30',
        riskSummary:
          'Non-standard SUID binary in /usr/bin. Attackers can abuse SUID file utilities (GTFOBins) to read /etc/shadow or spawn a root shell.',
        remediationNote: 'Remove SUID bit immediately with chmod u-s or chmod 0755.',
      },
    ],
  },
  {
    id: 'staging',
    name: 'Staging Web Server',
    hostname: 'web-stg-02',
    homeDir: '/home/deploy',
    osLabel: 'Debian 12 Bookworm',
    description:
      'CI/CD runner host where build artifacts and systemd unit templates were unpacked with permissive 777 masks.',
    files: [
      {
        id: 'st-1',
        path: '/home/deploy/releases/current/server.js',
        scope: 'home',
        owner: 'deploy',
        group: 'www-data',
        mode: '0777',
        recommendedMode: '0750',
        sizeBytes: 149200,
        modifiedAt: '2026-12-01 23:10',
        riskSummary:
          'Production application entrypoint is world-writable. Any local account can backdoor the running Node service.',
        remediationNote: 'Lock down to deploy owner and www-data group read/exec (chmod 750).',
      },
      {
        id: 'st-2',
        path: '/home/deploy/uploads/tmp-export.csv',
        scope: 'home',
        owner: 'deploy',
        group: 'deploy',
        mode: '0666',
        recommendedMode: '0640',
        sizeBytes: 512400,
        modifiedAt: '2026-12-02 00:40',
        riskSummary:
          'World-writable export artifact can be poisoned with formula injection or truncated by other local processes.',
        remediationNote: 'Restrict with chmod 640.',
      },
      {
        id: 'st-3',
        path: '/home/deploy/hooks/post-receive',
        scope: 'home',
        owner: 'deploy',
        group: 'deploy',
        mode: '0777',
        recommendedMode: '0755',
        sizeBytes: 980,
        modifiedAt: '2026-11-27 13:02',
        riskSummary:
          'Git hook executes automatically on push. Permission 777 lets unprivileged users inject shell commands into the deploy pipeline.',
        remediationNote: 'Apply chmod 755 immediately.',
      },
      {
        id: 'st-4',
        path: '/usr/bin/sudo',
        scope: 'usr_bin',
        owner: 'root',
        group: 'root',
        mode: '4755',
        recommendedMode: '4755',
        sizeBytes: 281624,
        modifiedAt: '2026-09-12 06:00',
        riskSummary: 'Baseline SUID binary for administrative elevation.',
        remediationNote: 'Keep standard permissions and audit /etc/sudoers.',
      },
      {
        id: 'st-5',
        path: '/usr/bin/chsh',
        scope: 'usr_bin',
        owner: 'root',
        group: 'root',
        mode: '4755',
        recommendedMode: '0755',
        sizeBytes: 53400,
        modifiedAt: '2026-07-19 02:14',
        riskSummary: 'Allows users to change login shell; often stripped on locked-down application servers.',
        remediationNote: 'Strip SUID on non-interactive servers with chmod 0755.',
      },
    ],
  },
  {
    id: 'bastion',
    name: 'Hardened Bastion',
    hostname: 'sec-bastion-01',
    homeDir: '/home/secops',
    osLabel: 'Alpine / Hardened Linux',
    description:
      'Compliant jump host passing the 777 and world-writable checks with minimal SUID surface area.',
    files: [
      {
        id: 'bs-1',
        path: '/home/secops/.ssh/authorized_keys',
        scope: 'home',
        owner: 'secops',
        group: 'secops',
        mode: '0600',
        recommendedMode: '0600',
        sizeBytes: 1024,
        modifiedAt: '2026-11-10 08:00',
        riskSummary: 'Properly locked to owner read/write only.',
        remediationNote: 'Compliant with SSH strict modes.',
      },
      {
        id: 'bs-2',
        path: '/home/secops/bin/audit-permissions.sh',
        scope: 'home',
        owner: 'secops',
        group: 'secops',
        mode: '0750',
        recommendedMode: '0750',
        sizeBytes: 1290,
        modifiedAt: '2026-12-01 12:00',
        riskSummary: 'Executable by owner and secops group only; no world permissions.',
        remediationNote: 'Compliant executable mode.',
      },
      {
        id: 'bs-3',
        path: '/usr/bin/sudo',
        scope: 'usr_bin',
        owner: 'root',
        group: 'root',
        mode: '4755',
        recommendedMode: '4755',
        sizeBytes: 281624,
        modifiedAt: '2026-09-12 06:00',
        riskSummary: 'Required SUID binary on bastion host.',
        remediationNote: 'Baseline SUID binary.',
      },
    ],
  },
];
