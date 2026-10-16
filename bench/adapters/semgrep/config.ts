// Pinned Semgrep image and ruleset. Rules are fetched by `npm run bench:setup:semgrep` into a gitignored cache
// (they are under the Semgrep Rules License, so we never commit them); only their SHA-256 is pinned here.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import lock from './semgrep.lock.json' with { type: 'json' };

export interface SemgrepLock {
  image: string;
  version: string;
  ruleset: string;
  rulesUrl: string;
  rulesSha256: string | null;
  rulesFetchedAt: string | null;
}

export const LOCK: SemgrepLock = lock;
export const LOCK_PATH = fileURLToPath(new URL('./semgrep.lock.json', import.meta.url));
export const RULES_PATH = fileURLToPath(new URL('../../.cache/semgrep/rules.yml', import.meta.url));

export function sha256(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/** Throws with a setup hint unless the cached rules exist and match the pinned hash. */
export function checkRules(lockfile: SemgrepLock = LOCK, rulesPath = RULES_PATH): void {
  const hint = 'run `npm run bench:setup:semgrep`';
  if (!lockfile.rulesSha256) throw new Error(`semgrep rules are not pinned yet: ${hint}`);
  if (!existsSync(rulesPath)) throw new Error(`semgrep rules not found at ${rulesPath}: ${hint}`);
  const actual = sha256(readFileSync(rulesPath));
  if (actual !== lockfile.rulesSha256) {
    throw new Error(
      `semgrep rules hash ${actual.slice(0, 12)} does not match the lock (${lockfile.rulesSha256.slice(0, 12)}): ${hint}`,
    );
  }
}

/**
 * docker run arguments for one scan. No network, no image pulls, read-only mounts and root filesystem,
 * no capabilities: the scanner only ever reads the case.
 */
export function dockerArgs(
  serverDir: string,
  lockfile: SemgrepLock = LOCK,
  rulesPath = RULES_PATH,
): string[] {
  return [
    'run',
    '--rm',
    '--network',
    'none',
    '--pull',
    'never',
    '--read-only',
    '--tmpfs',
    '/tmp',
    '--env',
    'HOME=/tmp',
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--memory',
    '2g',
    '--volume',
    `${serverDir}:/src:ro`,
    '--volume',
    `${rulesPath}:/rules/rules.yml:ro`,
    '--workdir',
    '/src',
    lockfile.image,
    'semgrep',
    'scan',
    '--config',
    '/rules/rules.yml',
    '--sarif',
    '--metrics',
    'off',
    '--disable-version-check',
    '--quiet',
    '.',
  ];
}
