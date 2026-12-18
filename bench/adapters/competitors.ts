// Competitor adapters that run in locally built, pinned Docker images (see bench/adapters/<name>/Dockerfile and
// *.lock.json; built by `npm run bench:setup:competitors`). Each scan runs with no network and a read-only case mount.
import { execFileSync } from 'node:child_process';
import type { Log, Result } from 'sarif';
import { CLASSES, classForCwe, type VulnClass } from '../classes.js';
import { runProcess } from './cli.js';
import { isolatedDockerArgs, withCwes } from './isolated.js';
import redteamLock from './redteam/redteam.lock.json' with { type: 'json' };
import valtikLock from './valtik/valtik.lock.json' with { type: 'json' };
import type { Adapter } from './types.js';

interface ImageLock {
  image: string;
  version: string;
  imageId: string | null;
}

/** Throws a setup hint unless the image exists locally with the pinned image ID. */
export function checkImage(lock: ImageLock, name: string): void {
  const hint = `run \`npm run bench:setup:competitors -- ${name}\``;
  if (!lock.imageId) throw new Error(`${name} image not built yet: ${hint}`);
  let id: string;
  try {
    id = execFileSync('docker', ['image', 'inspect', '--format', '{{.Id}}', lock.image], {
      encoding: 'utf8',
    }).trim();
  } catch {
    throw new Error(`${name} image ${lock.image} not found: ${hint}`);
  }
  if (id !== lock.imageId)
    throw new Error(
      `${name} image ${lock.image} is ${id.slice(0, 19)}, lock says ${lock.imageId.slice(0, 19)}: ${hint}`,
    );
}

async function runImage(
  name: string,
  lock: ImageLock,
  serverDir: string,
  command: string[],
  timeoutMs: number,
  env: Record<string, string> = {},
): Promise<Log> {
  checkImage(lock, name);
  const r = await runProcess(
    'docker',
    isolatedDockerArgs(lock.image, serverDir, command, env),
    timeoutMs,
  );
  // Both tools exit 1 when they report findings at/above their default threshold.
  if (r.code === null || r.code > 1) {
    throw new Error(
      `${name} exited with ${r.code ?? 'no code'}: ${(r.stderr.trim() || r.error || '').split('\n').slice(-1)[0]}`,
    );
  }
  try {
    return JSON.parse(r.stdout) as Log;
  } catch {
    throw new Error(`${name} did not print SARIF on stdout`);
  }
}

// ---------------------------------------------------------------- mcp-redteam

/**
 * mcp-redteam's SARIF carries rule IDs (MRT001…) but no CWEs. The map comes from the `metadata.cwe` of its own bundled
 * Semgrep rules (derived by setup from the pinned sdist and stored in the lock), not from our judgement.
 */
export function redteamCwe(
  cweMap: Record<string, string | null>,
  ruleId: string,
): string | undefined {
  return cweMap[ruleId] ?? undefined;
}

/** The classes mcp-redteam can report: those its bundled rules' CWEs map to (from the lock, not our judgement). */
export function redteamClasses(cweMap: Record<string, string | null>): VulnClass[] {
  const found = new Set(Object.values(cweMap).flatMap((cwe) => (cwe ? [classForCwe(cwe)] : [])));
  return CLASSES.filter((c) => found.has(c));
}

export const redteam: Adapter = {
  name: 'mcp-redteam',
  coverage: {
    inputs: ['source'],
    classes: redteamClasses((redteamLock.cweMap ?? {}) as Record<string, string | null>),
    basis: '`metadata.cwe` of its bundled Semgrep rules (pinned sdist)',
  },
  version: () =>
    Promise.resolve(`${redteamLock.version} (semgrep ${redteamLock.semgrepVersion}, --no-llm)`),
  async scan(c, timeoutMs) {
    // Progress output goes to stdout too, so write SARIF to the tmpfs and print only that file.
    const log = await runImage(
      'redteam',
      redteamLock,
      c.serverDir,
      [
        'sh',
        '-c',
        'mcp-redteam scan . --no-llm --format sarif -o /tmp/out.sarif >&2 && cat /tmp/out.sarif',
      ],
      timeoutMs,
    );
    const cweMap = (redteamLock.cweMap ?? {}) as Record<string, string | null>;
    return withCwes(log, (ruleId) => redteamCwe(cweMap, ruleId));
  },
};

// ---------------------------------------------------------------- valtik

/**
 * valtik's rules have no CWE metadata. Mapping from each check's own title/description (src/checks, sarif.js):
 * A2 "Shell or SQL passthrough" → CWE-78 (CWE-89 when the finding is about SQL), A3 "Filesystem scope unbounded" → CWE-22,
 * A4 "Fetch accepts private/metadata IPs" → CWE-918. The rest are other classes, so they're reported as out of scope:
 * A1 "Tool arg validation absent" → CWE-20, A5 "Credentials exposed via tool result" → CWE-200,
 * S1 unpinned dependencies / S2 known-bad packages → CWE-1104, S3 shared state → CWE-362.
 */
export function valtikCwe(ruleId: string, result: Result): string | undefined {
  const check = ruleId.replace(/^MCP-/, '');
  switch (check) {
    case 'A2':
      return /\bsql\b|query|execute\(/i.test(result.message.text ?? '') ? 'CWE-89' : 'CWE-78';
    case 'A3':
      return 'CWE-22';
    case 'A4':
      return 'CWE-918';
    case 'A1':
      return 'CWE-20';
    case 'A5':
      return 'CWE-200';
    case 'S1':
    case 'S2':
      return 'CWE-1104';
    case 'S3':
      return 'CWE-362';
    default:
      return undefined;
  }
}

export const valtik: Adapter = {
  name: 'valtik',
  // From the check map above: A2 (shell or SQL), A3 (filesystem), A4 (fetch). No code-eval or transport checks.
  coverage: {
    inputs: ['source'],
    classes: ['CMDI', 'SQLI', 'PATH', 'SSRF'],
    basis: 'its checks A2-A4 (src/checks), mapped in valtikCwe',
  },
  version: () => Promise.resolve(`${valtikLock.version} (${valtikLock.commit.slice(0, 7)})`),
  async scan(c, timeoutMs) {
    const log = await runImage(
      'valtik',
      valtikLock,
      c.serverDir,
      ['node', '/opt/valtik/src/cli.js', '.', '--sarif'],
      timeoutMs,
    );
    return withCwes(log, valtikCwe);
  },
};
