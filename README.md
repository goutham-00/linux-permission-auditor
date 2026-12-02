# Linux Permission Auditor

A full-stack Linux filesystem permission security auditor, interactive `chmod` remediation console, and Bash audit workbench.

Built to detect overly permissive files (`777`), world-writable files (`-o+w`), and privileged SUID binaries (`-4000`), calculate deterministic risk exposure, and generate least-privilege `chmod` remediation scripts.

## Features

- **Real Filesystem Audit Engine (`server.ts`)**: Iterative, cycle-safe `lstat` directory traversal over allowlisted local workspaces and an isolated `/tmp/lpa-sandbox` test directory with real `chmod` remediation on disk.
- **Deterministic Risk & Least-Privilege Algorithms (`src/engine/algorithms.ts`)**:
  - **Bitmask & Exposure Scoring**: Computes a deterministic `0–100` local risk score per file from UNIX mode bits (`r/w/x`, `SUID`, `SGID`, `Sticky`), path sensitivity (`.ssh`, `.env`, `.key`, executables), and known SUID privilege-escalation binaries.
  - **Least-Privilege Recommender**: Suggests minimal safe octal modes (`0600` for secrets/keys, `0750`/`0755` for scripts, `0644` for standard data) and builds an idempotent remediation script.
- **Interactive Simulation & Output Parser**: Run the 3-step audit pipeline against realistic host profiles, add custom test paths, or paste stdout from running `scripts/linux-permission-audit.sh` on any Linux host to inspect and fix findings.
- **Interactive Permission Bit Lab**: Toggle `u/g/o` and special (`SUID/SGID/Sticky`) bits to inspect symbolic modes, octal values, and live audit rule matches.

## Quick Start

```bash
npm install
npm run dev
```

Open `http://localhost:3000` in your browser.

### Production Build & Start

```bash
npm run build
npm start
```

## Standalone Bash Audit Script

Run the included Bash auditor directly on any Linux or macOS machine:

```bash
chmod +x scripts/linux-permission-audit.sh
./scripts/linux-permission-audit.sh
```

Or run the hardened edition with safe path quoting, `-xdev` boundary protection, and full counts:

```bash
chmod +x scripts/linux-permission-audit-hardened.sh
./scripts/linux-permission-audit-hardened.sh /path/to/scan
```

## Project Structure

```text
├── .github/workflows/permission-audit.yml  # CI check for repository file permissions
├── scripts/
│   ├── linux-permission-audit.sh           # Original Linux Permission Auditor script
│   └── linux-permission-audit-hardened.sh  # Hardened multi-check edition
├── server.ts                               # Express server + safe fs.lstat audit API
└── src/
    ├── engine/algorithms.ts                # Risk scoring, GTFOBins matching, remediation generator
    ├── utils/permissions.ts                # UNIX octal/symbolic bitmask & stdout parser
    ├── components/                         # React UI views
    └── App.tsx                             # Main workbench application
```
