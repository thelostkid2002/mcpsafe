import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  checkRules,
  dockerArgs,
  LOCK,
  sha256,
  type SemgrepLock,
} from '../bench/adapters/semgrep/config.js';

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'mcpsafe-semgrep-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function lockWith(rulesSha256: string | null): SemgrepLock {
  return { ...LOCK, rulesSha256 };
}

describe('semgrep lock', () => {
  it('pins the image by digest and the ruleset by hash', () => {
    expect(LOCK.image).toMatch(/^semgrep\/semgrep:[\d.]+-nonroot@sha256:[0-9a-f]{64}$/);
    expect(LOCK.image).toContain(`:${LOCK.version}-`);
    expect(LOCK.rulesSha256).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('checkRules', () => {
  it('passes when the cached rules match the pinned hash', () => {
    const rules = join(dir, 'rules.yml');
    writeFileSync(rules, 'rules: []\n');
    expect(() => checkRules(lockWith(sha256(Buffer.from('rules: []\n'))), rules)).not.toThrow();
  });

  it('fails with a setup hint when rules are missing, unpinned or changed', () => {
    const rules = join(dir, 'rules.yml');
    expect(() => checkRules(lockWith('a'.repeat(64)), rules)).toThrow(
      /not found.*bench:setup:semgrep/,
    );
    writeFileSync(rules, 'rules: []\n');
    expect(() => checkRules(lockWith(null), rules)).toThrow(/not pinned yet/);
    expect(() => checkRules(lockWith('a'.repeat(64)), rules)).toThrow(/does not match the lock/);
  });
});

describe('dockerArgs', () => {
  const serverDir = '/path with spaces/corpus/dev/x/server';
  const args = dockerArgs(serverDir, LOCK, '/cache/rules.yml');
  const flag = (name: string) => args[args.indexOf(name) + 1];

  it('isolates the container: no network, no pulls, read-only, no capabilities', () => {
    expect(flag('--network')).toBe('none');
    expect(flag('--pull')).toBe('never');
    expect(args).toContain('--read-only');
    expect(flag('--cap-drop')).toBe('ALL');
    expect(flag('--security-opt')).toBe('no-new-privileges');
  });

  it('mounts the case and the rules read-only, keeping paths with spaces as one argument', () => {
    expect(args).toContain(`${serverDir}:/src:ro`);
    expect(args).toContain('/cache/rules.yml:/rules/rules.yml:ro');
  });

  it('runs the pinned image offline with SARIF output and metrics off', () => {
    const image = args.indexOf(LOCK.image);
    expect(image).toBeGreaterThan(0);
    expect(args.slice(image + 1)).toEqual([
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
    ]);
  });
});
