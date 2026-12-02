import express from 'express';
import type { Request, Response } from 'express';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';

const PORT = 3000;
const SANDBOX_ROOT = path.resolve(os.tmpdir(), 'lpa-sandbox');
const WORKSPACE_ROOT = path.resolve(process.cwd());
const USR_BIN_ROOT = '/usr/bin';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist']);

interface ScannedFileItem {
  id: string;
  path: string;
  scope: 'home' | 'usr_bin';
  owner: string;
  group: string;
  mode: string;
  recommendedMode: string;
  sizeBytes: number;
  modifiedAt: string;
  riskSummary: string;
  remediationNote: string;
}

function formatModeOctal(rawMode: number): string {
  const permBits = rawMode & 0o7777;
  return permBits.toString(8).padStart(4, '0');
}

function recommendForPath(filePath: string, scope: 'home' | 'usr_bin'): string {
  const lower = filePath.toLowerCase();
  if (
    lower.includes('.ssh/') ||
    lower.includes('.env') ||
    lower.endsWith('.key') ||
    lower.endsWith('.pem') ||
    lower.includes('credentials')
  ) {
    return '0600';
  }
  if (scope === 'usr_bin') {
    const base = path.basename(filePath);
    return base === 'sudo' || base === 'passwd' ? '4755' : '0755';
  }
  if (lower.endsWith('.sh') || lower.endsWith('.py') || lower.includes('/scripts/')) {
    return '0755';
  }
  return '0644';
}

function describeRisk(filePath: string, modeOctal: string, scope: 'home' | 'usr_bin'): {
  riskSummary: string;
  remediationNote: string;
} {
  const perm = parseInt(modeOctal, 8);
  const is777 = (perm & 0o777) === 0o777;
  const isWorldWrite = (perm & 0o002) !== 0;
  const isSuidBit = (perm & 0o4000) !== 0;
  const rec = recommendForPath(filePath, scope);
  const shortRec = rec.startsWith('0') ? rec.slice(1) : rec;

  if (is777) {
    return {
      riskSummary:
        'Live lstat detected exact 0777 permissions. Any local user can read, write, and execute this file.',
      remediationNote: `Restrict permissions with chmod ${shortRec}.`,
    };
  }
  if (isWorldWrite) {
    return {
      riskSummary:
        'Live lstat detected the world-writable bit (o+w). Any local account can modify this file.',
      remediationNote: `Clear world write access with chmod ${shortRec}.`,
    };
  }
  if (isSuidBit) {
    return {
      riskSummary:
        'Live lstat detected the SUID bit (4000). Execution runs with the binary owner privileges.',
      remediationNote:
        rec === '4755'
          ? 'Baseline system SUID binary; keep patched and verify package checksums.'
          : 'Strip unnecessary SUID bit with chmod 0755.',
    };
  }
  return {
    riskSummary: 'No 777, world-writable, or SUID flags detected on disk.',
    remediationNote: 'Permissions conform to least-privilege baseline.',
  };
}

/**
 * Iterative, inode-cycle-safe directory traversal using fs.promises.lstat.
 */
async function scanDirectoryTree(
  rootDir: string,
  scope: 'home' | 'usr_bin',
  options: { maxDepth: number; maxEntries: number; suidOnly?: boolean }
): Promise<{ files: ScannedFileItem[]; scannedCount: number; durationMs: number }> {
  const startedAt = Date.now();
  const files: ScannedFileItem[] = [];
  const visitedInodes = new Set<string>();
  const queue: Array<{ dir: string; depth: number }> = [{ dir: rootDir, depth: 0 }];
  let scannedCount = 0;

  while (queue.length > 0 && files.length < options.maxEntries) {
    const current = queue.shift()!;
    let dirHandle;
    try {
      dirHandle = await fs.opendir(current.dir);
    } catch {
      continue;
    }

    try {
      for await (const dirent of dirHandle) {
        if (files.length >= options.maxEntries) break;
        if (scope === 'home' && dirent.isDirectory() && SKIP_DIRS.has(dirent.name)) {
          continue;
        }

        const fullPath = path.join(current.dir, dirent.name);
        let stat;
        try {
          stat = await fs.lstat(fullPath);
        } catch {
          continue;
        }

        const inodeKey = `${stat.dev}:${stat.ino}`;
        if (visitedInodes.has(inodeKey)) continue;
        visitedInodes.add(inodeKey);

        if (stat.isSymbolicLink()) {
          continue;
        }

        if (stat.isDirectory()) {
          if (current.depth < options.maxDepth) {
            queue.push({ dir: fullPath, depth: current.depth + 1 });
          }
          continue;
        }

        if (!stat.isFile()) continue;

        scannedCount++;
        const modeOctal = formatModeOctal(stat.mode);
        const permInt = stat.mode & 0o7777;
        const isSuidFlag = (permInt & 0o4000) !== 0;

        if (options.suidOnly && !isSuidFlag) {
          continue;
        }

        const { riskSummary, remediationNote } = describeRisk(fullPath, modeOctal, scope);
        files.push({
          id: `live-${Buffer.from(fullPath).toString('base64url').slice(0, 20)}-${scannedCount}`,
          path: fullPath,
          scope,
          owner: `uid:${stat.uid}`,
          group: `gid:${stat.gid}`,
          mode: modeOctal,
          recommendedMode: recommendForPath(fullPath, scope),
          sizeBytes: stat.size,
          modifiedAt: stat.mtime.toISOString().slice(0, 16).replace('T', ' '),
          riskSummary,
          remediationNote,
        });
      }
    } finally {
      await dirHandle.close().catch(() => {});
    }
  }

  return {
    files,
    scannedCount,
    durationMs: Math.max(1, Date.now() - startedAt),
  };
}

async function seedSandboxDirectory(): Promise<void> {
  await fs.mkdir(path.join(SANDBOX_ROOT, 'scripts'), { recursive: true });
  await fs.mkdir(path.join(SANDBOX_ROOT, '.ssh'), { recursive: true });
  await fs.mkdir(path.join(SANDBOX_ROOT, 'config'), { recursive: true });

  const seedSpecs: Array<{ rel: string; content: string; mode: number }> = [
    {
      rel: 'scripts/deploy_release.sh',
      content: '#!/bin/bash\necho "Deploying service..."\n',
      mode: 0o777,
    },
    {
      rel: '.ssh/id_ed25519_demo',
      content: '-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO_SANDBOX_KEY\n-----END OPENSSH PRIVATE KEY-----\n',
      mode: 0o777,
    },
    {
      rel: 'config/app.env',
      content: 'APP_ENV=staging\nLOG_LEVEL=info\n',
      mode: 0o666,
    },
    {
      rel: 'scripts/healthcheck.sh',
      content: '#!/bin/bash\necho "OK"\n',
      mode: 0o755,
    },
    {
      rel: 'README.txt',
      content: 'Sandbox target directory for live Linux Permission Auditor verification.\n',
      mode: 0o644,
    },
  ];

  for (const item of seedSpecs) {
    const targetPath = path.resolve(SANDBOX_ROOT, item.rel);
    if (!targetPath.startsWith(SANDBOX_ROOT + path.sep)) continue;
    await fs.writeFile(targetPath, item.content, 'utf8');
    await fs.chmod(targetPath, item.mode);
  }
}

function resolveConfinedSandboxPath(candidatePath: string): string | null {
  if (typeof candidatePath !== 'string' || !candidatePath.trim()) return null;
  const resolved = path.resolve(candidatePath);
  if (!resolved.startsWith(SANDBOX_ROOT + path.sep)) {
    return null;
  }
  return resolved;
}

async function createApp() {
  const app = express();
  app.use(express.json({ limit: '64kb' }));

  await seedSandboxDirectory();

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ ok: true, sandboxRoot: SANDBOX_ROOT });
  });

  app.get('/api/audit/live', async (req: Request, res: Response) => {
    const target = typeof req.query.target === 'string' ? req.query.target : 'sandbox';

    try {
      if (target === 'sandbox') {
        await fs.mkdir(SANDBOX_ROOT, { recursive: true });
        const homeScan = await scanDirectoryTree(SANDBOX_ROOT, 'home', {
          maxDepth: 5,
          maxEntries: 200,
        });
        const suidScan = await scanDirectoryTree(USR_BIN_ROOT, 'usr_bin', {
          maxDepth: 1,
          maxEntries: 25,
          suidOnly: true,
        });

        return res.json({
          target: 'sandbox',
          homeDir: SANDBOX_ROOT,
          hostname: os.hostname(),
          osLabel: `${os.type()} ${os.release()}`,
          scannedCount: homeScan.scannedCount + suidScan.scannedCount,
          durationMs: homeScan.durationMs + suidScan.durationMs,
          files: [...homeScan.files, ...suidScan.files],
        });
      }

      if (target === 'workspace') {
        const wsScan = await scanDirectoryTree(WORKSPACE_ROOT, 'home', {
          maxDepth: 5,
          maxEntries: 150,
        });
        const suidScan = await scanDirectoryTree(USR_BIN_ROOT, 'usr_bin', {
          maxDepth: 1,
          maxEntries: 25,
          suidOnly: true,
        });

        return res.json({
          target: 'workspace',
          homeDir: WORKSPACE_ROOT,
          hostname: os.hostname(),
          osLabel: `${os.type()} ${os.release()}`,
          scannedCount: wsScan.scannedCount + suidScan.scannedCount,
          durationMs: wsScan.durationMs + suidScan.durationMs,
          files: [...wsScan.files, ...suidScan.files],
        });
      }

      return res.status(400).json({ error: 'Invalid audit target. Use "sandbox" or "workspace".' });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Audit scan failed';
      return res.status(500).json({ error: message });
    }
  });

  app.post('/api/sandbox/seed', async (_req: Request, res: Response) => {
    try {
      await fs.rm(SANDBOX_ROOT, { recursive: true, force: true });
      await seedSandboxDirectory();
      return res.json({ ok: true, sandboxRoot: SANDBOX_ROOT });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to reset sandbox';
      return res.status(500).json({ error: message });
    }
  });

  app.post('/api/sandbox/chmod', async (req: Request, res: Response) => {
    const filePath = req.body?.path;
    const mode = req.body?.mode;

    if (typeof filePath !== 'string' || typeof mode !== 'string') {
      return res.status(400).json({ error: 'Both path and mode are required.' });
    }

    const confined = resolveConfinedSandboxPath(filePath);
    if (!confined) {
      return res.status(403).json({
        error: 'Live chmod mutations are strictly confined to the sandbox directory.',
      });
    }

    const trimmedMode = mode.trim();
    if (!/^0?[0-7]{3}$/.test(trimmedMode)) {
      return res.status(400).json({ error: 'Mode must be a 3-digit or 4-digit octal value (0000-0777).' });
    }

    try {
      const stat = await fs.lstat(confined);
      if (!stat.isFile() || stat.isSymbolicLink()) {
        return res.status(400).json({ error: 'Target must be a regular non-symlink file.' });
      }
      const numericMode = parseInt(trimmedMode, 8) & 0o777;
      await fs.chmod(confined, numericMode);
      const updated = await fs.lstat(confined);
      return res.json({
        ok: true,
        path: confined,
        mode: formatModeOctal(updated.mode),
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'chmod failed';
      return res.status(500).json({ error: message });
    }
  });

  app.post('/api/sandbox/create', async (req: Request, res: Response) => {
    const relPath = req.body?.relativePath;
    const mode = req.body?.mode;

    if (typeof relPath !== 'string' || typeof mode !== 'string') {
      return res.status(400).json({ error: 'relativePath and mode are required.' });
    }

    const cleanRel = relPath.trim().replace(/^\/+/, '');
    if (!cleanRel || cleanRel.includes('..') || !/^[a-zA-Z0-9._\-/]+$/.test(cleanRel)) {
      return res.status(400).json({ error: 'Invalid relative filename.' });
    }

    const trimmedMode = mode.trim();
    if (!/^0?[0-7]{3}$/.test(trimmedMode)) {
      return res.status(400).json({ error: 'Mode must be an octal permission (e.g. 0777, 0644).' });
    }

    const targetPath = path.resolve(SANDBOX_ROOT, cleanRel);
    if (!targetPath.startsWith(SANDBOX_ROOT + path.sep)) {
      return res.status(403).json({ error: 'Path escapes sandbox boundary.' });
    }

    try {
      await fs.mkdir(path.dirname(targetPath), { recursive: true });
      await fs.writeFile(targetPath, `# Sandbox test file (${cleanRel})\n`, 'utf8');
      await fs.chmod(targetPath, parseInt(trimmedMode, 8) & 0o777);
      return res.json({ ok: true, path: targetPath });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to create sandbox file';
      return res.status(500).json({ error: message });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Linux Permission Auditor running on http://0.0.0.0:${PORT}`);
  });
}

createApp();
