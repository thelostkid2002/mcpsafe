import { fileURLToPath } from 'node:url';
import type { Log } from 'sarif';
import { describe, expect, it } from 'vitest';
import { cliAdapter } from '../bench/adapters/cli.js';
import { oracle } from '../bench/adapters/oracle.js';
import { FULL_SOURCE_COVERAGE } from '../bench/classes.js';
import type { Adapter } from '../bench/adapters/types.js';
import { loadCorpus } from '../bench/corpus.js';
import { runAdapter, runCase } from '../bench/harness.js';
import { formatScoreboard } from '../bench/report.js';

const corpusDir = fileURLToPath(new URL('../corpus/', import.meta.url));
const cases = loadCorpus(corpusDir).cases.filter((c) => c.split === 'dev');
const [firstCase] = cases;
if (!firstCase) throw new Error('dev corpus is empty');

const EMPTY_SARIF: Log = {
  version: '2.1.0',
  runs: [{ tool: { driver: { name: 'fake' } }, results: [] }],
};

function fake(scan: Adapter['scan'], extra: Partial<Adapter> = {}): Adapter {
  return {
    name: 'fake',
    coverage: FULL_SOURCE_COVERAGE('test'),
    version: () => Promise.resolve('1.0'),
    scan,
    ...extra,
  };
}

// A CLI adapter around `node -e <script>`: our own trusted script, standing in for a scanner binary.
function nodeScript(script: string, successCodes = [0, 1]): Adapter {
  return cliAdapter({
    name: 'node-script',
    coverage: FULL_SOURCE_COVERAGE('test'),
    command: process.execPath,
    args: () => ['-e', script],
    versionArgs: ['-e', 'console.log("9.9.9")'],
    successCodes,
  });
}

describe('runCase', () => {
  it('records SARIF from a successful scan', async () => {
    const run = await runCase(
      fake(() => Promise.resolve(EMPTY_SARIF)),
      firstCase,
      1000,
    );
    expect(run.status).toBe('ok');
  });

  it('records a thrown error instead of failing the run', async () => {
    const run = await runCase(
      fake(() => Promise.reject(new Error('boom'))),
      firstCase,
      1000,
    );
    expect(run).toMatchObject({ status: 'error', error: 'boom' });
  });

  it('rejects output that is not SARIF 2.1.0', async () => {
    const run = await runCase(
      fake(() => Promise.resolve({ version: '1.0', runs: [] } as unknown as Log)),
      firstCase,
      1000,
    );
    expect(run).toMatchObject({ status: 'error', error: 'output is not SARIF 2.1.0' });
  });

  it('times out a scan that never finishes', async () => {
    const run = await runCase(
      fake(() => new Promise<Log>(() => undefined)),
      firstCase,
      50,
    );
    expect(run).toMatchObject({ status: 'error', error: 'timed out after 50 ms' });
  });
});

describe('cliAdapter', () => {
  const print = (log: Log) => `process.stdout.write(${JSON.stringify(JSON.stringify(log))})`;

  it('reads the version', async () => {
    expect(await nodeScript('').version()).toBe('9.9.9');
  });

  it('accepts SARIF on stdout with exit 0, and with exit 1 when that means "findings"', async () => {
    expect(await nodeScript(print(EMPTY_SARIF)).scan(firstCase, 10_000)).toEqual(EMPTY_SARIF);
    const exit1 = `${print(EMPTY_SARIF)}; process.exitCode = 1`;
    expect(await nodeScript(exit1).scan(firstCase, 10_000)).toEqual(EMPTY_SARIF);
  });

  it('fails on an unexpected exit code, quoting stderr', async () => {
    const crash = 'console.error("parser exploded"); process.exit(2)';
    await expect(nodeScript(crash).scan(firstCase, 10_000)).rejects.toThrow(
      'node-script exited with 2: parser exploded',
    );
  });

  it('fails when stdout is not JSON', async () => {
    await expect(nodeScript('console.log("hello")').scan(firstCase, 10_000)).rejects.toThrow(
      'did not print JSON',
    );
  });

  it('kills a scanner that runs past the timeout', async () => {
    await expect(nodeScript('setTimeout(() => {}, 10_000)').scan(firstCase, 200)).rejects.toThrow(
      'timed out after 200 ms',
    );
  });

  it('reports a missing scanner binary', async () => {
    const missing = cliAdapter({
      name: 'missing',
      coverage: FULL_SOURCE_COVERAGE('test'),
      command: '/nonexistent/scanner',
      args: () => [],
      versionArgs: [],
    });
    await expect(missing.scan(firstCase, 1000)).rejects.toThrow('missing exited with no code');
  });
});

describe('runAdapter', () => {
  it('scores errored cases as no findings and counts them', async () => {
    const result = await runAdapter(
      fake(() => Promise.reject(new Error('not implemented'))),
      cases,
      1000,
    );
    const labels = cases.reduce((n, c) => n + c.meta.labels.length, 0);
    expect(result.errors).toBe(cases.length);
    expect(result.summary.overall.strict).toMatchObject({ tp: 0, fp: 0, fn: labels, recall: 0 });
  });

  it('survives an adapter whose version() fails', async () => {
    const result = await runAdapter(
      fake(() => Promise.resolve(EMPTY_SARIF), {
        version: () => Promise.reject(new Error('no binary')),
      }),
      cases,
      1000,
    );
    expect(result.version).toBe('unavailable (no binary)');
  });

  it('gives the oracle a perfect score end to end', async () => {
    const result = await runAdapter(oracle, cases, 1000);
    expect(result.errors).toBe(0);
    expect(result.summary.overall.strict).toMatchObject({ precision: 1, recall: 1, f1: 1 });
  });
});

describe('runAdapter with a declared coverage', () => {
  it('scores labels of uncovered classes as unsupported and shows them in the scoreboard', async () => {
    const noNet = fake(() => Promise.resolve(EMPTY_SARIF), {
      coverage: {
        inputs: ['source'],
        classes: ['CMDI', 'PATH', 'SSRF', 'SQLI', 'CODE'],
        basis: 'test',
      },
    });
    const result = await runAdapter(noNet, cases, 1000);
    const labels = cases.flatMap((c) => c.meta.labels);
    const net = labels.filter((l) => l.class === 'NET').length;
    expect(net).toBeGreaterThan(0);
    expect(result.summary.overall.unsupported).toBe(net);
    expect(result.summary.overall.strict.fn).toBe(labels.length - net);
    expect(result.summary.coverage.find((c) => c.class === 'NET')).toMatchObject({
      outsideCoverage: true,
    });
    const md = formatScoreboard({
      split: 'dev',
      generatedAt: '2026-12-18',
      caseCount: cases.length,
      vulnerableCount: 1,
      results: [result],
    });
    expect(md).toContain('## Coverage by class');
    expect(md).toMatch(/\| fake \|.*not covered \| 0 \/ \d+ \|$/m);
    expect(md).toContain('- `fake`: reads source; classes CMDI, PATH, SSRF, SQLI, CODE (test)');
  });
});

describe('formatScoreboard', () => {
  it('flags dev and sanity-only runs, shows n/a and lists errors', async () => {
    const results = [
      await runAdapter(oracle, cases, 1000),
      await runAdapter(
        fake(() => Promise.reject(new Error('not implemented'))),
        cases,
        1000,
      ),
    ];
    const md = formatScoreboard({
      split: 'dev',
      generatedAt: '2026-10-16',
      caseCount: cases.length,
      vulnerableCount: cases.filter((c) => c.meta.labels.length > 0).length,
      results,
    });
    expect(md).toContain('# MCP-Bench-Sec scoreboard (dev split)');
    expect(md).toContain('Not for publication');
    expect(md).toContain('Sanity-check adapters present (oracle)');
    expect(md).toMatch(/\| oracle \| labels \| 1\.00 \| 1\.00 \| 1\.00 \|/);
    expect(md).toMatch(/\| fake \| 1\.0 \| n\/a \| 0\.00 \| 0\.00 \|/);
    expect(md).toContain(`- \`fake\` on \`${firstCase.meta.id}\`: not implemented`);
  });
});
