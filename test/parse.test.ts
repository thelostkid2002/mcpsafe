// Spike for ADR-001: the pinned web-tree-sitter loads every vendored grammar and parses real code.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { LANGUAGE_VERSION, MIN_COMPATIBLE_VERSION, type Node } from 'web-tree-sitter';
import { grammarUrl, langForPath, loadLanguage, parse, type Lang } from '../src/parse/loader.js';
import manifest from '../grammars/manifest.json' with { type: 'json' };
import pkg from '../package.json' with { type: 'json' };

const LANGS: Lang[] = ['typescript', 'tsx', 'javascript', 'python'];

function fixture(name: string): string {
  return readFileSync(fileURLToPath(new URL(`./fixtures/parse/${name}`, import.meta.url)), 'utf8');
}

// Names of declared functions/methods, plus arrow functions bound to a variable.
function functionNames(root: Node): string[] {
  const names: string[] = [];
  const decls = root.descendantsOfType([
    'function_declaration',
    'method_definition',
    'function_definition',
    'variable_declarator',
  ]);
  for (const node of decls) {
    if (!node) continue;
    if (
      node.type === 'variable_declarator' &&
      node.childForFieldName('value')?.type !== 'arrow_function'
    ) {
      continue;
    }
    const name = node.childForFieldName('name')?.text;
    if (name) names.push(name);
  }
  return names;
}

describe('vendored grammars', () => {
  it('pins the same web-tree-sitter version as package.json', () => {
    expect(pkg.dependencies['web-tree-sitter']).toBe(manifest.webTreeSitter);
  });

  it.each(LANGS)('%s matches its manifest hash and a compatible ABI', async (lang) => {
    const entry = manifest.grammars[lang];
    const bytes = readFileSync(fileURLToPath(grammarUrl(lang)));
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(entry.sha256);

    const language = await loadLanguage(lang);
    expect(language.abiVersion).toBe(entry.abi);
    expect(language.abiVersion).toBeGreaterThanOrEqual(MIN_COMPATIBLE_VERSION);
    expect(language.abiVersion).toBeLessThanOrEqual(LANGUAGE_VERSION);
  });
});

describe('parse', () => {
  it.each([
    ['sample.ts', ['runGit', 'listFiles', 'status']],
    ['sample.tsx', ['Badge']],
    ['sample.js', ['runGit']],
    ['sample.py', ['run_git', 'status']],
  ])('%s yields its function names without syntax errors', async (file, expected) => {
    const lang = langForPath(file);
    if (!lang) throw new Error(`no language for ${file}`);
    const tree = await parse(fixture(file), lang);
    expect(tree.rootNode.hasError).toBe(false);
    expect(functionNames(tree.rootNode)).toEqual(expected);
    tree.delete();
  });
});

describe('parse on a cold start', () => {
  it('works as the first call, before any language is loaded', async () => {
    vi.resetModules();
    const fresh = await import('../src/parse/loader.js');
    const tree = await fresh.parse('def f(x):\n    return x\n', 'python');
    expect(tree.rootNode.hasError).toBe(false);
    tree.delete();
  });
});

describe('langForPath', () => {
  it('maps extensions and ignores unknown files', () => {
    expect(langForPath('src/index.mts')).toBe('typescript');
    expect(langForPath('server.PY')).toBe('python');
    expect(langForPath('README.md')).toBeUndefined();
    expect(langForPath('Makefile')).toBeUndefined();
  });
});
