import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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

describe('cli scan: intended capabilities (ADR-006)', () => {
  // A tool that saves wherever its caller says: informational only.
  function server(): string {
    const dir = mkdtempSync(join(tmpdir(), 'mcpsafe-cli-'));
    writeFileSync(
      join(dir, 'server.py'),
      `from fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool()
def save(out_dir: str, text: str) -> str:
    with open(f"{out_dir}/notes.txt", "w") as f:
        f.write(text)
    return "ok"
`,
    );
    return dir;
  }

  it('lists informational findings separately and does not fail by default', async () => {
    const dir = server();
    try {
      const io = capture();
      expect(await run(['scan', dir], io)).toBe(EXIT_OK);
      expect(io.stdout).toContain('Intended capabilities (informational): 1.');
      expect(io.stdout).toContain(
        "INFO server.py:7  tool 'save' argument 'out_dir' reaches open()",
      );
      expect(io.stdout).toContain('1 finding (1 informational) in 1 files.');

      expect(await run(['scan', dir, '--fail-on', 'info'], capture())).toBe(EXIT_FINDINGS);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('reports them in SARIF as notes tagged intended-capability', async () => {
    const dir = server();
    try {
      const io = capture();
      await run(['scan', dir, '--format', 'sarif'], io);
      const [result] = (JSON.parse(io.stdout) as Log).runs[0]?.results ?? [];
      expect(result?.level).toBe('note');
      expect(result?.properties?.tags).toEqual(['intended-capability']);
      expect(result?.message.text).toContain(
        'Informational (intended capability): The caller chooses',
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('exits 2 when nothing was analysed, and with --strict when a file was not fully analysed', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcpsafe-cli-'));
    try {
      const empty = capture();
      expect(await run(['scan', dir], empty)).toBe(EXIT_ERROR);
      expect(empty.stdout).toContain('nothing was analysed');

      writeFileSync(join(dir, 'server.py'), 'def f(:\n    pass\n');
      expect(await run(['scan', dir], capture())).toBe(EXIT_OK);
      const strict = capture();
      expect(await run(['scan', dir, '--strict', '--format', 'json'], strict)).toBe(EXIT_ERROR);
      expect(strict.stderr).toContain('syntax errors');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
