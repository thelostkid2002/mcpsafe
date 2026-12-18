// npm run bench -- [--adapter mcpsafe,oracle] [--split dev|test] [--timeout 60000] [--out bench/results]
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { ADAPTERS, DEFAULT_ADAPTERS } from './adapters/index.js';
import { loadCorpus, SPLITS, type Split } from './corpus.js';
import { runAdapter, type AdapterResult } from './harness.js';
import { formatScoreboard } from './report.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      adapter: { type: 'string', default: DEFAULT_ADAPTERS.join(',') },
      split: { type: 'string', default: 'dev' },
      timeout: { type: 'string', default: '60000' },
      out: { type: 'string', default: join(ROOT, 'bench', 'results') },
    },
  });

  const split = values.split as Split;
  if (!SPLITS.includes(split)) {
    console.error(`--split must be one of ${SPLITS.join(', ')}`);
    return 2;
  }
  if (split === 'test') {
    console.warn(
      'Running the held-out test split. Use these numbers for publication only; never tune rules on them.',
    );
  }
  const timeoutMs = Number(values.timeout);
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
    console.error('--timeout must be a positive integer (ms)');
    return 2;
  }
  const names = values.adapter
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const unknown = names.filter((n) => !ADAPTERS[n]);
  if (unknown.length > 0) {
    console.error(
      `Unknown adapter(s): ${unknown.join(', ')}. Available: ${Object.keys(ADAPTERS).join(', ')}`,
    );
    return 2;
  }

  const corpus = loadCorpus(join(ROOT, 'corpus'));
  if (corpus.errors.length > 0) {
    for (const e of corpus.errors) console.error(`corpus error: ${e}`);
    console.error('Fix the corpus first (npm run corpus:check).');
    return 2;
  }
  const cases = corpus.cases.filter((c) => c.split === split);
  if (cases.length === 0) {
    console.error(`No cases in corpus/${split}/.`);
    return 2;
  }

  const outDir = resolve(values.out);
  const results: AdapterResult[] = [];
  for (const name of names) {
    const adapter = ADAPTERS[name];
    if (!adapter) continue;
    console.error(`Running ${name} on ${cases.length} ${split} cases...`);
    const result = await runAdapter(adapter, cases, timeoutMs);
    results.push(result);

    // Raw SARIF is kept (gitignored) so anyone can audit how each case was scored.
    const dir = join(outDir, split, name);
    mkdirSync(dir, { recursive: true });
    for (const run of result.runs) {
      if (run.status === 'ok')
        writeFileSync(join(dir, `${run.case.meta.id}.sarif`), JSON.stringify(run.log, null, 2));
    }
    const perCase = result.scores.map((s, i) => {
      const run = result.runs[i];
      return {
        id: s.id,
        status: run?.status,
        error: run?.status === 'error' ? run.error : undefined,
        ms: run?.ms,
        tpStrict: s.tpStrict,
        tpLoose: s.tpLoose,
        fp: s.fp,
        fn: s.fn,
        outOfScope: s.outOfScope,
        unclassified: s.unclassified,
        unsupported: s.unsupported,
        falsePositives: s.falsePositives,
        missed: s.missed,
        unsupportedLabels: s.unsupportedLabels,
      };
    });
    writeFileSync(
      join(dir, 'scores.json'),
      JSON.stringify(
        {
          adapter: name,
          version: result.version,
          coverage: result.coverage,
          summary: result.summary,
          cases: perCase,
        },
        null,
        2,
      ),
    );
  }

  const markdown = formatScoreboard({
    split,
    generatedAt: new Date().toISOString().slice(0, 10),
    caseCount: cases.length,
    vulnerableCount: cases.filter((c) => c.meta.labels.length > 0).length,
    results,
  });
  mkdirSync(outDir, { recursive: true });
  const scoreboard = join(outDir, `scoreboard-${split}.md`);
  writeFileSync(scoreboard, markdown);
  console.log(markdown);
  console.error(`Wrote ${scoreboard}`);
  return 0;
}

process.exitCode = await main();
