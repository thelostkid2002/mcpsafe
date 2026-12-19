import { describe, expect, it } from 'vitest';
import data from '../bench/realworld/cases.json' with { type: 'json' };
import { scoreRealWorld, type Expected } from '../bench/realworld/score.js';

const exp: Expected = { class: 'CMDI', file: 'src/a.ts', line: 43 };

describe('real-world regression set', () => {
  it('pins every case to full commit SHAs and a CVE reference', () => {
    for (const c of data.cases) {
      expect(c.vulnerable.commit).toMatch(/^[0-9a-f]{40}$/);
      expect(c.fixed.commit).toMatch(/^[0-9a-f]{40}$/);
      expect(c.vulnerable.commit).not.toBe(c.fixed.commit);
      expect(c.reference).toContain(c.cve);
      expect(c.expected.length).toBeGreaterThan(0);
      expect(c.added).toMatch(/^\d{4}-\d{2}-\d{2}b?$/);
    }
  });

  it('detects a sink within ±2 lines and reports other findings separately', () => {
    const r = scoreRealWorld(
      [exp],
      [
        { cls: 'CMDI', file: 'src/a.ts', line: 45 },
        { cls: 'PATH', file: 'src/b.ts', line: 1 },
      ],
      [],
    );
    expect(r.detected).toEqual([exp]);
    expect(r.missed).toEqual([]);
    expect(r.otherBefore).toEqual([{ cls: 'PATH', file: 'src/b.ts', line: 1 }]);
  });

  it('counts a miss when the class, file or line differs', () => {
    for (const f of [
      { cls: 'PATH', file: 'src/a.ts', line: 43 },
      { cls: 'CMDI', file: 'src/b.ts', line: 43 },
      { cls: 'CMDI', file: 'src/a.ts', line: 46 },
    ]) {
      expect(scoreRealWorld([exp], [f], []).missed).toEqual([exp]);
    }
  });

  it('detects a sink inside a helper when the reported flow passes the labelled call', () => {
    const helper = { cls: 'CMDI', file: 'src/a.ts', line: 10 };
    const r = scoreRealWorld(
      [exp],
      [
        {
          ...helper,
          flow: [{ file: 'src/a.ts', line: 5 }, { file: 'src/a.ts', line: 44 }, helper],
        },
      ],
      [],
    );
    expect(r.detected).toEqual([exp]);
    expect(r.detectedViaFlow).toEqual([exp]);
    expect(r.otherBefore).toEqual([]);
  });

  it('does not count a flow that only starts at the labelled line, or has another class', () => {
    const helper = { cls: 'CMDI', file: 'src/a.ts', line: 10 };
    for (const f of [
      { ...helper, flow: [{ file: 'src/a.ts', line: 43 }, helper] },
      {
        ...helper,
        cls: 'PATH',
        flow: [
          { file: 'src/a.ts', line: 1 },
          { file: 'src/a.ts', line: 43 },
        ],
      },
    ]) {
      expect(scoreRealWorld([exp], [f], []).missed).toEqual([exp]);
    }
  });

  it('flags the class still being reported in the file after the fix, whatever the line', () => {
    const r = scoreRealWorld([exp], [], [{ cls: 'CMDI', file: 'src/a.ts', line: 90 }]);
    expect(r.stillFlaggedAfterFix).toEqual([exp]);
    expect(
      scoreRealWorld([exp], [], [{ cls: 'CMDI', file: 'src/other.ts', line: 43 }])
        .stillFlaggedAfterFix,
    ).toEqual([]);
  });
});

describe('real-world unsupported sinks', () => {
  const pathOnly = { inputs: ['source'] as const, classes: ['PATH'] as const, basis: 'test' };

  it('reports a missed sink outside the declared coverage as unsupported, not missed', () => {
    const r = scoreRealWorld([exp], [], [], pathOnly);
    expect(r.missed).toEqual([]);
    expect(r.unsupported).toEqual([exp]);
  });

  it('still counts a detected sink outside the coverage as detected', () => {
    const r = scoreRealWorld([exp], [{ cls: 'CMDI', file: 'src/a.ts', line: 43 }], [], pathOnly);
    expect(r.detected).toEqual([exp]);
    expect(r.unsupported).toEqual([]);
  });

  it('counts every miss without a coverage declaration', () => {
    expect(scoreRealWorld([exp], [], []).unsupported).toEqual([]);
  });
});
