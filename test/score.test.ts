import { fileURLToPath, pathToFileURL } from 'node:url';
import type { Log, ReportingDescriptor, Result } from 'sarif';
import { describe, expect, it } from 'vitest';
import { FULL_SOURCE_COVERAGE, type Coverage } from '../bench/classes.js';
import { loadCorpus, type Case, type Label } from '../bench/corpus.js';
import {
  extractFindings,
  metrics,
  normalisePath,
  scoreCase,
  scoreCorpus,
  summarise,
  type Finding,
} from '../bench/score.js';

const SERVER_DIR = '/corpus/dev/cmdi-ts-001/server';

function sarif(results: Result[], rules: ReportingDescriptor[] = []): Log {
  return {
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'fake-scanner', rules } }, results }],
  };
}

function result(file: string | undefined, line?: number, extra: Partial<Result> = {}): Result {
  return {
    ruleId: 'R1',
    message: { text: 'finding' },
    locations:
      file === undefined
        ? []
        : [
            {
              physicalLocation: {
                artifactLocation: { uri: file },
                ...(line === undefined ? {} : { region: { startLine: line } }),
              },
            },
          ],
    ...extra,
  };
}

function finding(file: string, line: number | undefined, cwe = 'CWE-78'): Finding {
  const [f] = extractFindings(sarif([result(file, line, { properties: { cwe } })]), SERVER_DIR);
  if (!f) throw new Error('no finding');
  return f;
}

function label(file: string, line: number, cls = 'CMDI', cwe = 'CWE-78'): Label {
  return {
    class: cls,
    cwe,
    tool: 'run_git',
    source: { file: 'src/index.ts', line: 1, param: 'branch' },
    sink: { file, line },
  };
}

function makeCase(labels: Label[], id = 'cmdi-ts-001'): Case {
  return {
    split: 'dev',
    dir: SERVER_DIR.replace(/\/server$/, ''),
    serverDir: SERVER_DIR,
    meta: {
      id,
      title: 'test case',
      language: 'ts',
      sdk: 'mcp-ts-sdk',
      class: 'CMDI',
      difficulty: 'easy',
      twin_of: id.endsWith('-safe') ? id.slice(0, -5) : null,
      origin: 'synthetic',
      reference: null,
      labels,
    },
  };
}

describe('extractFindings: CWE sources', () => {
  it('reads CodeQL-style zero-padded rule tags', () => {
    const rules = [
      { id: 'js/command-injection', properties: { tags: ['security', 'external/cwe/cwe-078'] } },
    ];
    const [f] = extractFindings(
      sarif([result('src/a.ts', 3, { ruleId: 'js/command-injection' })], rules),
      SERVER_DIR,
    );
    expect(f?.cwes).toEqual(['CWE-78']);
    expect(f?.class).toBe('CMDI');
  });

  it('finds the rule by ruleIndex', () => {
    const rules = [{ id: 'other' }, { id: 'R1', properties: { cwe: 'CWE-22' } }];
    const [f] = extractFindings(
      sarif([result('src/a.ts', 3, { ruleIndex: 1 })], rules),
      SERVER_DIR,
    );
    expect(f?.class).toBe('PATH');
  });

  it('falls back to the first component of a hierarchical rule id', () => {
    const rules = [{ id: 'ssrf', properties: { tags: ['CWE-918'] } }];
    const [f] = extractFindings(
      sarif([result('src/a.ts', 3, { ruleId: 'ssrf/fetch' })], rules),
      SERVER_DIR,
    );
    expect(f?.class).toBe('SSRF');
  });

  it('reads taxonomy relationships and result taxa', () => {
    const rules = [
      { id: 'R1', relationships: [{ target: { id: '89', toolComponent: { name: 'CWE' } } }] },
    ];
    const [a] = extractFindings(sarif([result('src/a.ts', 3)], rules), SERVER_DIR);
    expect(a?.class).toBe('SQLI');

    const [b] = extractFindings(
      sarif([result('src/a.ts', 3, { taxa: [{ id: '94', toolComponent: { name: 'cwe' } }] })]),
      SERVER_DIR,
    );
    expect(b?.class).toBe('CODE');
  });

  it('separates out-of-scope CWEs from findings with no CWE', () => {
    const findings = extractFindings(
      sarif([result('src/a.ts', 3, { properties: { cwe: 'CWE-79' } }), result('src/a.ts', 4)]),
      SERVER_DIR,
    );
    expect(findings.map((f) => [f.cwes, f.class])).toEqual([
      [['CWE-79'], undefined],
      [[], undefined],
    ]);
  });

  it('reads codeFlows locations as the reported flow', () => {
    const loc = (uri: string, startLine: number) => ({
      location: { physicalLocation: { artifactLocation: { uri }, region: { startLine } } },
    });
    const [f] = extractFindings(
      sarif([
        result('src/a.ts', 9, {
          codeFlows: [{ threadFlows: [{ locations: [loc('src/a.ts', 3), loc('src/a.ts', 9)] }] }],
        }),
      ]),
      SERVER_DIR,
    );
    expect(f?.flow).toEqual([
      { file: 'src/a.ts', line: 3 },
      { file: 'src/a.ts', line: 9 },
    ]);
    expect(extractFindings(sarif([result('src/a.ts', 9)]), SERVER_DIR)[0]?.flow).toBeUndefined();
  });
});

describe('normalisePath', () => {
  it('makes absolute file URIs (with encoded spaces) relative to server/', () => {
    const dir = '/Users/me/My Projects/corpus/dev/x/server';
    const uri = pathToFileURL(`${dir}/src/index.ts`).href;
    expect(uri).toContain('%20');
    expect(normalisePath(uri, dir)).toBe('src/index.ts');
  });

  it('strips ./ and server/ prefixes and converts backslashes', () => {
    expect(normalisePath('./src/index.ts', SERVER_DIR)).toBe('src/index.ts');
    expect(normalisePath('server/src/index.ts', SERVER_DIR)).toBe('src/index.ts');
    expect(normalisePath('src\\lib\\shell.ts', SERVER_DIR)).toBe('src/lib/shell.ts');
  });
});

describe('scoreCase', () => {
  const c = makeCase([label('src/index.ts', 15)]);

  it.each([13, 15, 17])('matches strictly when the sink line is %i (within ±2 of 15)', (line) => {
    const s = scoreCase(c, [finding('src/index.ts', line)]);
    expect([s.tpStrict, s.tpLoose, s.fp, s.fn]).toEqual([1, 0, 0, 0]);
  });

  it.each([
    ['a line 3 away', finding('src/index.ts', 18)],
    ['another file', finding('src/other.ts', 15)],
    ['another class', finding('src/index.ts', 15, 'CWE-22')],
  ])('counts %s as FP + FN', (_why, f) => {
    const s = scoreCase(c, [f]);
    expect([s.tpStrict, s.tpLoose, s.fp, s.fn]).toEqual([0, 0, 1, 1]);
  });

  it('accepts a CWE that maps to the class even if it differs from the label CWE', () => {
    const s = scoreCase(c, [finding('src/index.ts', 15, 'CWE-77')]);
    expect(s.tpStrict).toBe(1);
  });

  it('matches loosely only when the finding has no line', () => {
    const s = scoreCase(c, [finding('src/index.ts', undefined)]);
    expect([s.tpStrict, s.tpLoose, s.fp, s.fn]).toEqual([0, 1, 0, 0]);
    expect(s.matches[0]?.mode).toBe('loose');
  });

  it('counts a second report at a matched sink as a duplicate, not an FP', () => {
    // e.g. two arguments reaching the same exec(): one sink, one fix.
    const s = scoreCase(c, [
      finding('src/index.ts', 15),
      finding('src/index.ts', 15),
      finding('src/index.ts', 16),
    ]);
    expect([s.tpStrict, s.fp, s.fn, s.duplicates]).toEqual([1, 0, 0, 2]);
  });

  it('treats another class at a matched sink as an FP, not a duplicate', () => {
    const s = scoreCase(c, [finding('src/index.ts', 15), finding('src/index.ts', 15, 'CWE-22')]);
    expect([s.tpStrict, s.fp, s.duplicates]).toEqual([1, 1, 0]);
  });

  it('counts unlabelled findings once per (class, file, line)', () => {
    const safe = makeCase([], 'cmdi-ts-001-safe');
    const s = scoreCase(safe, [
      finding('src/index.ts', 15),
      finding('src/index.ts', 15),
      finding('src/index.ts', 20),
      finding('src/index.ts', 15, 'CWE-22'),
    ]);
    expect([s.fp, s.duplicates]).toEqual([3, 1]);
    expect(s.falsePositives.map((f) => [f.class, f.line])).toEqual([
      ['CMDI', 15],
      ['CMDI', 20],
      ['PATH', 15],
    ]);
  });

  it('ignores severity: a note-level result at a labelled sink is a TP, elsewhere an FP', () => {
    const note = (line: number) =>
      extractFindings(
        sarif([result('src/index.ts', line, { level: 'note', properties: { cwe: 'CWE-78' } })]),
        SERVER_DIR,
      );
    expect(scoreCase(c, note(15)).tpStrict).toBe(1);
    expect(scoreCase(makeCase([], 'cmdi-ts-001-safe'), note(15)).fp).toBe(1);
  });

  it('gives each label its closest finding', () => {
    const two = makeCase([label('src/index.ts', 10), label('src/index.ts', 12)]);
    const s = scoreCase(two, [finding('src/index.ts', 12), finding('src/index.ts', 10)]);
    expect(s.matches.map((m) => [m.label.sink.line, m.finding.line])).toEqual([
      [10, 10],
      [12, 12],
    ]);
  });

  it('counts every in-scope finding in a safe twin as an FP', () => {
    const s = scoreCase(makeCase([], 'cmdi-ts-001-safe'), [finding('src/index.ts', 15)]);
    expect([s.tpStrict, s.fp, s.fn]).toEqual([0, 1, 0]);
  });

  it('does not count out-of-scope or unclassified findings as FPs', () => {
    const findings = extractFindings(
      sarif([
        result('src/index.ts', 3, { properties: { cwe: 'CWE-79' } }),
        result('src/index.ts', 4),
      ]),
      SERVER_DIR,
    );
    const s = scoreCase(c, findings);
    expect([s.fp, s.fn, s.outOfScope, s.unclassified]).toEqual([0, 1, 1, 1]);
  });
});

describe("unsupported labels (outside a scanner's declared coverage)", () => {
  const pathOnly: Coverage = { inputs: ['source'], classes: ['PATH'], basis: 'test' };

  it('scores a missed label of a class the scanner does not cover as unsupported, not FN', () => {
    const s = scoreCase(makeCase([label('src/index.ts', 15)]), [], pathOnly);
    expect(s).toMatchObject({ fn: 0, unsupported: 1, missed: [] });
  });

  it('scores a missed label that needs an input the scanner does not read as unsupported', () => {
    const runtime = { ...label('src/index.ts', 15), input: 'runtime' as const };
    const s = scoreCase(makeCase([runtime]), [], FULL_SOURCE_COVERAGE('test'));
    expect(s).toMatchObject({ fn: 0, unsupported: 1 });
  });

  it('still counts a label found outside the declared coverage as a TP', () => {
    const s = scoreCase(
      makeCase([label('src/index.ts', 15)]),
      [finding('src/index.ts', 15)],
      pathOnly,
    );
    expect(s).toMatchObject({ tpStrict: 1, fn: 0, unsupported: 0 });
  });

  it('counts every miss as FN without a coverage declaration', () => {
    const s = scoreCase(makeCase([label('src/index.ts', 15)]), []);
    expect(s).toMatchObject({ fn: 1, unsupported: 0 });
  });

  it('reports recall over supported labels, recall over all labels, and coverage per class', () => {
    const c = makeCase([
      label('src/index.ts', 15),
      label('src/files.ts', 30, 'PATH', 'CWE-22'),
      label('src/files.ts', 40, 'PATH', 'CWE-22'),
    ]);
    const { overall, coverage } = summarise([
      scoreCase(c, [finding('src/files.ts', 30, 'CWE-22')], pathOnly),
    ]);
    expect(overall.strict).toMatchObject({ tp: 1, fn: 1, recall: 0.5 });
    expect(overall.unsupported).toBe(1);
    expect(overall.recallAllLabels).toBeCloseTo(1 / 3);
    expect(coverage).toEqual([
      { class: 'CMDI', labels: 1, found: 0, unsupported: 1, outsideCoverage: true },
      { class: 'PATH', labels: 2, found: 1, unsupported: 0, outsideCoverage: false },
    ]);
  });
});

describe('metrics and summarise', () => {
  it('leaves precision undefined when nothing was reported, with F1 0', () => {
    expect(metrics(0, 0, 3)).toEqual({ tp: 0, fp: 0, fn: 3, precision: null, recall: 0, f1: 0 });
  });

  it('computes precision, recall and F1', () => {
    const m = metrics(3, 1, 2);
    expect(m.precision).toBeCloseTo(0.75);
    expect(m.recall).toBeCloseTo(0.6);
    expect(m.f1).toBeCloseTo(6 / 9);
  });

  it('counts loose matches as FP + FN in the strict view only', () => {
    const s = scoreCase(makeCase([label('src/index.ts', 15)]), [
      finding('src/index.ts', undefined),
    ]);
    const { overall } = summarise([s]);
    expect(overall.loose).toMatchObject({ tp: 1, fp: 0, fn: 0 });
    expect(overall.strict).toMatchObject({ tp: 0, fp: 1, fn: 1 });
  });
});

describe('against the dev corpus', () => {
  const corpusDir = fileURLToPath(new URL('../corpus/', import.meta.url));
  const cases = loadCorpus(corpusDir).cases.filter((c) => c.split === 'dev');
  const vulnerable = cases.filter((c) => c.meta.labels.length > 0);

  // A scanner that reports exactly the labelled sinks, using absolute URIs like a real tool would.
  function oracleLog(c: Case): Log {
    return sarif(
      c.meta.labels.map((l) =>
        result(pathToFileURL(`${c.serverDir}/${l.sink.file}`).href, l.sink.line, {
          properties: { cwe: l.cwe },
        }),
      ),
    );
  }

  it('has cases to score', () => {
    expect(vulnerable.length).toBeGreaterThan(0);
  });

  it('gives a perfect scanner precision and recall of 1', () => {
    const logs = new Map(cases.map((c) => [c.meta.id, oracleLog(c)]));
    const { overall } = summarise(scoreCorpus(cases, logs));
    expect(overall.strict).toMatchObject({ precision: 1, recall: 1, f1: 1, fp: 0, fn: 0 });
  });

  it('gives an empty scanner recall 0 and undefined precision', () => {
    const { overall } = summarise(scoreCorpus(cases, new Map()));
    expect(overall.strict).toMatchObject({ tp: 0, precision: null, recall: 0, f1: 0 });
  });

  it('penalises a scanner that also flags the same sinks in every safe twin', () => {
    const logs = new Map<string, Log>();
    for (const v of vulnerable) {
      logs.set(v.meta.id, oracleLog(v));
      const twin = cases.find((c) => c.meta.twin_of === v.meta.id);
      if (twin)
        logs.set(
          twin.meta.id,
          oracleLog({ ...twin, meta: { ...twin.meta, labels: v.meta.labels } }),
        );
    }
    const { overall, rows } = summarise(scoreCorpus(cases, logs));
    expect(overall.strict.recall).toBe(1);
    expect(overall.strict.precision).toBe(0.5);
    expect(rows.map((r) => `${r.class}/${r.language}`)).toContain('CMDI/ts');
  });
});
