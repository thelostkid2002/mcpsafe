import { fileURLToPath } from 'node:url';
import type { Log } from 'sarif';
import { describe, expect, it } from 'vitest';
import { EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, run, type Io } from '../src/cli.js';
import { VERSION } from '../src/version.js';

function capture(): Io & { stdout: string; stderr: string } {
  const io = {
    stdout: '',
    stderr: '',
    out: (s: string) => {
      io.stdout += s;
    },
    err: (s: string) => {
      io.stderr += s;
    },
  };
  return io;
}

describe('cli', () => {
  it('prints the version', async () => {
    const io = capture();
    expect(await run(['version'], io)).toBe(EXIT_OK);
    expect(io.stdout.trim()).toBe(VERSION);
  });

  it('prints help with no arguments', async () => {
    const io = capture();
    expect(await run([], io)).toBe(EXIT_OK);
    expect(io.stdout).toContain('Usage:');
  });

  it('returns the error exit code for unknown commands', async () => {
    const io = capture();
    expect(await run(['frobnicate'], io)).toBe(EXIT_ERROR);
    expect(io.stderr).toContain("Unknown command 'frobnicate'");
  });
});

describe('cli scan', () => {
  const caseDir = (id: string) =>
    fileURLToPath(new URL(`../corpus/dev/${id}/server`, import.meta.url));

  it('exits 1 and prints SARIF with a codeFlow when there are findings', async () => {
    const io = capture();
    expect(await run(['scan', caseDir('cmdi-ts-003'), '--format', 'sarif'], io)).toBe(
      EXIT_FINDINGS,
    );
    const log = JSON.parse(io.stdout) as Log;
    const [result] = log.runs[0]?.results ?? [];
    expect(log.version).toBe('2.1.0');
    expect(result?.ruleId).toBe('MCPSAFE-CMDI-001');
    expect(result?.locations?.[0]?.physicalLocation?.artifactLocation?.uri).toBe('src/shell.ts');
    const flow = result?.codeFlows?.[0]?.threadFlows[0]?.locations.map(
      (l) => l.location?.physicalLocation?.artifactLocation?.uri,
    );
    expect(flow?.[0]).toBe('src/index.ts');
    expect(flow).toContain('src/images.ts');
    expect(
      log.runs[0]?.tool.driver.rules?.[result?.ruleIndex ?? -1]?.properties?.['tags'],
    ).toContain('CWE-78');
  });

  it('exits 0 on a safe twin', async () => {
    const io = capture();
    expect(await run(['scan', caseDir('cmdi-ts-003-safe')], io)).toBe(EXIT_OK);
    expect(io.stdout).toContain('0 findings');
  });

  it('respects --fail-on above the finding severity', async () => {
    const io = capture();
    // PATH findings are "high", so failing only on "critical" exits 0 while still reporting them.
    expect(await run(['scan', caseDir('path-ts-001'), '--fail-on', 'critical'], io)).toBe(EXIT_OK);
    expect(io.stdout).toContain('MCPSAFE-PATH-001');
  });

  it('exits 2 for a missing path or bad option', async () => {
    expect(await run(['scan', '/nonexistent/dir'], capture())).toBe(EXIT_ERROR);
    expect(await run(['scan', caseDir('cmdi-ts-001'), '--format', 'xml'], capture())).toBe(
      EXIT_ERROR,
    );
  });
});
