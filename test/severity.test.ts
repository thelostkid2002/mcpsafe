// Guard for the intended-capability downgrade (ADR-006): no labelled vulnerability in the dev corpus may be reported
// only at 'info'. Dev split only: the held-out test split is never used for tuning (CLAUDE.md rule 4).
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadCorpus } from '../bench/corpus.js';
import { LINE_TOLERANCE } from '../bench/score.js';
import { scan } from '../src/scan.js';

const CORPUS = fileURLToPath(new URL('../corpus', import.meta.url));

describe('intended capability never hides a labelled vulnerability', () => {
  const dev = loadCorpus(CORPUS).cases.filter((c) => c.split === 'dev' && c.meta.labels.length);

  it('has labelled dev cases', () => {
    expect(dev.length).toBeGreaterThan(10);
  });

  it.each(dev.map((c) => [c.meta.id, c] as const))(
    '%s: every labelled sink has a finding above info',
    async (_id, c) => {
      const { findings } = await scan(c.serverDir);
      for (const label of c.meta.labels) {
        const at = findings.filter(
          (f) =>
            f.cls === label.class &&
            f.sink.file === label.sink.file &&
            Math.abs(f.sink.line - label.sink.line) <= LINE_TOLERANCE,
        );
        expect(at.length, `${label.class} ${label.sink.file}:${label.sink.line}`).toBeGreaterThan(
          0,
        );
        expect(
          at.some((f) => f.severity !== 'info'),
          `${label.class} ${label.sink.file}:${label.sink.line} is only informational`,
        ).toBe(true);
      }
    },
  );
});
