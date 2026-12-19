import type { Log, Result } from 'sarif';
import { describe, expect, it } from 'vitest';
import {
  checkImage,
  redteamClasses,
  redteamCwe,
  valtik,
  valtikCwe,
} from '../bench/adapters/competitors.js';
import { ADAPTERS } from '../bench/adapters/index.js';
import { CLASSES } from '../bench/classes.js';
import { isolatedDockerArgs, withCwes } from '../bench/adapters/isolated.js';
import { extractFindings } from '../bench/score.js';

const result = (ruleId: string, text = 'finding'): Result => ({
  ruleId,
  message: { text },
  locations: [
    { physicalLocation: { artifactLocation: { uri: 'src/index.ts' }, region: { startLine: 3 } } },
  ],
});

describe('isolatedDockerArgs', () => {
  const args = isolatedDockerArgs('img:1', '/cases/x/server', ['scan', '.'], { A: 'b' });
  const flag = (name: string) => args[args.indexOf(name) + 1];

  it('runs without network, pulls, capabilities or a writable root', () => {
    expect(flag('--network')).toBe('none');
    expect(flag('--pull')).toBe('never');
    expect(args).toContain('--read-only');
    expect(flag('--cap-drop')).toBe('ALL');
    expect(flag('--security-opt')).toBe('no-new-privileges');
  });

  it('mounts the case read-only and runs the given command in the given image', () => {
    expect(args).toContain('/cases/x/server:/src:ro');
    expect(args).toContain('A=b');
    expect(args.slice(args.indexOf('img:1'))).toEqual(['img:1', 'scan', '.']);
  });
});

describe('CWE annotation', () => {
  const log: Log = {
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 't' } },
        results: [result('MRT001'), result('MRT024'), result('MRT999')],
      },
    ],
  };
  const map = { MRT001: 'CWE-78', MRT024: 'CWE-400', MRT019: null };

  it('adds CWEs from the map and leaves unknown rules unclassified (never dropped)', () => {
    const annotated = withCwes(log, (id) => redteamCwe(map, id));
    expect(annotated.runs[0]?.results?.map((r) => r.properties?.['cwe'] ?? null)).toEqual([
      'CWE-78',
      'CWE-400',
      null,
    ]);
    const findings = extractFindings(annotated, '/x');
    expect(findings.map((f) => f.class)).toEqual(['CMDI', undefined, undefined]);
    expect(findings).toHaveLength(3);
  });

  it('maps valtik checks, splitting shell from SQL passthrough by message', () => {
    expect(valtikCwe('MCP-A2', result('MCP-A2', 'Tool arg flows into child_process.exec'))).toBe(
      'CWE-78',
    );
    expect(valtikCwe('MCP-A2', result('MCP-A2', 'Raw SQL via db.query(args.id)'))).toBe('CWE-89');
    expect(valtikCwe('MCP-A3', result('MCP-A3'))).toBe('CWE-22');
    expect(valtikCwe('MCP-A4', result('MCP-A4'))).toBe('CWE-918');
    expect(valtikCwe('MCP-S1', result('MCP-S1'))).toBe('CWE-1104');
    expect(valtikCwe('MCP-Z9', result('MCP-Z9'))).toBeUndefined();
  });
});

describe('checkImage', () => {
  it('asks for setup when the image has not been built', () => {
    expect(() => checkImage({ image: 'x:1', version: '1', imageId: null }, 'valtik')).toThrow(
      /not built yet.*bench:setup:competitors -- valtik/,
    );
  });
});

describe('declared coverage', () => {
  it("derives mcp-redteam's classes from its rules' CWEs", () => {
    expect(redteamClasses({ A: 'CWE-78', B: 'CWE-22', C: 'CWE-200', D: null })).toEqual([
      'CMDI',
      'PATH',
    ]);
    expect(ADAPTERS['mcp-redteam']?.coverage.classes).toEqual(['CMDI', 'PATH', 'SSRF', 'CODE']);
  });

  it('gives valtik only the classes its CWE map can produce', () => {
    const mapped = ['A2', 'A3', 'A4'].flatMap((id) => [
      valtikCwe(`MCP-${id}`, { message: { text: 'shell' } } as Result),
      valtikCwe(`MCP-${id}`, { message: { text: 'sql query' } } as Result),
    ]);
    expect(new Set(mapped)).toEqual(new Set(['CWE-78', 'CWE-89', 'CWE-22', 'CWE-918']));
    expect([...valtik.coverage.classes].sort()).toEqual(['CMDI', 'PATH', 'SQLI', 'SSRF']);
  });

  it('has every adapter declare a basis, and mcpsafe cover every class', () => {
    for (const a of Object.values(ADAPTERS)) expect(a.coverage.basis.length).toBeGreaterThan(0);
    expect(ADAPTERS['mcpsafe']?.coverage.classes).toEqual(CLASSES);
  });
});
