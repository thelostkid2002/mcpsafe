import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { Language, Parser, type Tree } from 'web-tree-sitter';

export type Lang = 'typescript' | 'tsx' | 'javascript' | 'python';

const GRAMMAR_FILES: Record<Lang, string> = {
  typescript: 'tree-sitter-typescript.wasm',
  tsx: 'tree-sitter-tsx.wasm',
  javascript: 'tree-sitter-javascript.wasm',
  python: 'tree-sitter-python.wasm',
};

const EXTENSIONS: Record<string, Lang> = {
  '.ts': 'typescript',
  '.mts': 'typescript',
  '.cts': 'typescript',
  '.tsx': 'tsx',
  '.js': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.jsx': 'javascript',
  '.py': 'python',
};

export function langForPath(path: string): Lang | undefined {
  const dot = path.lastIndexOf('.');
  return dot === -1 ? undefined : EXTENSIONS[path.slice(dot).toLowerCase()];
}

// Resolves to the repo-root grammars/ from both src/parse/ (dev) and dist/parse/ (built).
export function grammarUrl(lang: Lang): URL {
  return new URL(`../../grammars/${GRAMMAR_FILES[lang]}`, import.meta.url);
}

let initialised: Promise<void> | undefined;
const languages = new Map<Lang, Promise<Language>>();

export function loadLanguage(lang: Lang): Promise<Language> {
  initialised ??= Parser.init();
  let language = languages.get(lang);
  if (!language) {
    language = initialised
      .then(() => readFile(fileURLToPath(grammarUrl(lang))))
      .then((bytes) => Language.load(bytes));
    languages.set(lang, language);
  }
  return language;
}

export async function parse(source: string, lang: Lang): Promise<Tree> {
  // Parser can only be constructed after Parser.init() resolves, which loadLanguage awaits.
  const language = await loadLanguage(lang);
  const parser = new Parser();
  try {
    parser.setLanguage(language);
    const tree = parser.parse(source);
    if (!tree) throw new Error(`tree-sitter returned no tree for ${lang} source`);
    return tree;
  } finally {
    parser.delete();
  }
}
