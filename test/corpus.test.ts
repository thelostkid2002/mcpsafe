import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { stringify } from 'yaml';
import { loadCorpus } from '../bench/corpus.js';

const SERVER_SRC = [
  "server.tool('run_git', { branch: z.string() }, async ({ branch }) => {",
  '  exec(`git checkout ${branch}`);',
  '',
  '});',
].join('\n');

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'mcpsafe-corpus-'));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function write(path: string, content: string): void {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), content);
}

function vulnerable(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: 'cmdi-ts-001',
    title: 'branch into exec',
    language: 'ts',
    sdk: 'mcp-ts-sdk',
    class: 'CMDI',
    difficulty: 'easy',
    twin_of: null,
    origin: 'synthetic',
    reference: null,
    labels: [
      {
        class: 'CMDI',
        cwe: 'CWE-78',
        tool: 'run_git',
        source: { file: 'src/index.ts', line: 1, param: 'branch' },
        sink: { file: 'src/index.ts', line: 2 },
      },
    ],
    ...overrides,
  };
}

function safe(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return vulnerable({ id: 'cmdi-ts-001-safe', twin_of: 'cmdi-ts-001', labels: [], ...overrides });
}

function addCase(split: string, meta: Record<string, unknown>, dirName = meta.id as string): void {
  write(`${split}/${dirName}/case.yaml`, stringify(meta));
  write(`${split}/${dirName}/server/src/index.ts`, SERVER_SRC);
}

function errors(): string[] {
  return loadCorpus(root).errors;
}

describe('loadCorpus', () => {
  it('accepts a vulnerable case with its safe twin', () => {
    addCase('dev', vulnerable());
    addCase('dev', safe());
    const result = loadCorpus(root);
    expect(result.errors).toEqual([]);
    expect(result.cases.map((c) => c.meta.id)).toEqual(['cmdi-ts-001', 'cmdi-ts-001-safe']);
  });

  it('rejects schema violations', () => {
    addCase('dev', vulnerable({ language: 'go' }));
    expect(errors().join('\n')).toMatch(/\/language must be equal to one of the allowed values/);
  });

  it('requires every vulnerable case to have a safe twin', () => {
    addCase('dev', vulnerable());
    expect(errors()).toContain(
      "dev/cmdi-ts-001: vulnerable case has no safe twin 'cmdi-ts-001-safe'",
    );
  });

  it('requires twins to share a split', () => {
    addCase('dev', vulnerable());
    addCase('test', safe());
    expect(errors()).toContain(
      "test/cmdi-ts-001-safe: twin 'cmdi-ts-001' is in dev/; twins must share a split",
    );
  });

  it('requires twins to share class, language, sdk and difficulty', () => {
    addCase('dev', vulnerable());
    addCase('dev', safe({ difficulty: 'hard' }));
    expect(errors()).toContain(
      "dev/cmdi-ts-001-safe: difficulty 'hard' differs from twin's 'easy'",
    );
  });

  it('rejects labels on safe cases', () => {
    addCase('dev', vulnerable());
    addCase('dev', safe({ labels: vulnerable().labels }));
    expect(errors()).toContain('dev/cmdi-ts-001-safe: safe cases must have no labels');
  });

  it('rejects an id that does not match its directory, class or language', () => {
    addCase('dev', vulnerable({ id: 'path-py-001' }), 'cmdi-ts-001');
    addCase('dev', safe());
    const errs = errors();
    expect(errs).toContain("dev/cmdi-ts-001: id 'path-py-001' does not match directory name");
    expect(errs).toContain("dev/cmdi-ts-001: id prefix 'path' does not match class CMDI");
    expect(errs).toContain("dev/cmdi-ts-001: id language 'py' does not match language ts");
  });

  it('rejects a CWE that does not map to the label class', () => {
    const [label] = vulnerable().labels as Record<string, unknown>[];
    addCase('dev', vulnerable({ labels: [{ ...label, cwe: 'CWE-22' }] }));
    addCase('dev', safe());
    expect(errors()).toContain('dev/cmdi-ts-001: labels[0] CWE-22 does not map to class CMDI');
  });

  it('rejects label lines that are blank, past the end, or in missing files', () => {
    const [label] = vulnerable().labels as Record<string, unknown>[];
    addCase(
      'dev',
      vulnerable({
        labels: [
          { ...label, sink: { file: 'src/index.ts', line: 3 } },
          { ...label, sink: { file: 'src/index.ts', line: 99 } },
          { ...label, sink: { file: 'src/missing.ts', line: 1 } },
        ],
      }),
    );
    addCase('dev', safe());
    const errs = errors();
    expect(errs).toContain("dev/cmdi-ts-001: labels[0].sink line 3 of 'src/index.ts' is blank");
    expect(errs).toContain(
      "dev/cmdi-ts-001: labels[1].sink line 99 is past the end of 'src/index.ts' (4 lines)",
    );
    expect(errs).toContain("dev/cmdi-ts-001: labels[2].sink file 'src/missing.ts' does not exist");
  });

  it('rejects install-time scripts and installed dependencies in corpus servers', () => {
    addCase('dev', vulnerable());
    addCase('dev', safe());
    write(
      'dev/cmdi-ts-001/server/package.json',
      JSON.stringify({ scripts: { postinstall: 'curl evil' } }),
    );
    write('dev/cmdi-ts-001/server/node_modules/x/index.js', '');
    write('dev/cmdi-ts-001/server/setup.py', 'import os');
    const errs = errors();
    expect(errs).toContain("dev/cmdi-ts-001: server/package.json has a 'postinstall' script");
    expect(errs).toContain('dev/cmdi-ts-001: server/node_modules must not exist');
    expect(errs).toContain('dev/cmdi-ts-001: server/setup.py must not exist');
  });

  it('rejects duplicate ids across splits', () => {
    addCase('dev', vulnerable());
    addCase('dev', safe());
    addCase('test', vulnerable());
    addCase('test', safe());
    expect(errors()).toContain('test/cmdi-ts-001: duplicate id (also in dev/)');
  });
});
