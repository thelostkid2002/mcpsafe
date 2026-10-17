// Markdown scoreboard for a benchmark run.
import type { AdapterResult } from './harness.js';
import type { Metrics, SummaryRow } from './score.js';

export interface ScoreboardInput {
  split: string;
  generatedAt: string;
  caseCount: number;
  vulnerableCount: number;
  results: AdapterResult[];
}

function num(n: number | null): string {
  return n === null ? 'n/a' : n.toFixed(2);
}

function counts(m: Metrics): string {
  return `${m.tp} / ${m.fp} / ${m.fn}`;
}

function table(header: string[], rows: string[][]): string {
  const line = (cells: string[]) => `| ${cells.join(' | ')} |`;
  return [line(header), line(header.map(() => '---')), ...rows.map(line)].join('\n');
}

function rowCells(r: SummaryRow): string[] {
  return [
    num(r.strict.precision),
    num(r.strict.recall),
    num(r.strict.f1),
    counts(r.strict),
    num(r.loose.f1),
    String(r.outOfScope),
    String(r.unclassified),
    String(r.duplicates),
  ];
}

const METRIC_HEADER = [
  'Precision',
  'Recall',
  'F1',
  'TP / FP / FN',
  'F1 (loose)',
  'Out of scope',
  'Unclassified',
  'Duplicates',
];

export function formatScoreboard(input: ScoreboardInput): string {
  const sanity = input.results.filter((r) => r.sanityOnly).map((r) => r.adapter);
  const out: string[] = [
    `# MCP-Bench-Sec scoreboard (${input.split} split)`,
    '',
    `Generated ${input.generatedAt}. ${input.caseCount} cases (${input.vulnerableCount} vulnerable, ` +
      `${input.caseCount - input.vulnerableCount} safe). Strict matching: same class, same file, sink line ±2; ` +
      'locations are scored, not reports (duplicates are neither TP nor FP), and severity is ignored. ' +
      'Rules: `docs/05-benchmark-spec.md`.',
    '',
  ];
  if (input.split !== 'test') {
    out.push(
      `> Development split. Not for publication: published numbers come from the held-out \`test\` split.`,
      '',
    );
  }
  if (sanity.length > 0) {
    out.push(
      `> Sanity-check adapters present (${sanity.join(', ')}). Never publish this file.`,
      '',
    );
  }

  out.push(
    '## Overall',
    '',
    table(
      ['Scanner', 'Version', ...METRIC_HEADER, 'Errors', 'Median ms/case'],
      input.results.map((r) => [
        r.adapter,
        r.version,
        ...rowCells(r.summary.overall),
        `${r.errors}/${r.runs.length}`,
        String(r.medianMs),
      ]),
    ),
    '',
    '## By class and language',
    '',
    table(
      ['Scanner', 'Class', 'Lang', 'Cases', ...METRIC_HEADER],
      input.results.flatMap((r) =>
        r.summary.rows.map((row) => [
          r.adapter,
          row.class,
          row.language,
          String(row.cases),
          ...rowCells(row),
        ]),
      ),
    ),
    '',
  );

  const failures = input.results.flatMap((r) =>
    r.runs.flatMap((run) =>
      run.status === 'error' ? [`- \`${r.adapter}\` on \`${run.case.meta.id}\`: ${run.error}`] : [],
    ),
  );
  if (failures.length > 0) {
    out.push(
      '## Errors',
      '',
      'Errored cases are scored as "no findings" (labels count as FN).',
      '',
      ...failures,
      '',
    );
  }
  return out.join('\n');
}
