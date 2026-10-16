// Finds source files to scan. Reads only; never follows symlinks (scan targets are untrusted).
import { lstatSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { langForPath, type Lang } from '../parse/loader.js';

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'out',
  'coverage',
  '.next',
  '.venv',
  'venv',
  '__pycache__',
  '.mypy_cache',
  '.pytest_cache',
  '.tox',
]);
const MAX_FILE_BYTES = 1024 * 1024;

export interface SourceFile {
  path: string;
  /** Posix path relative to the scan root, as reported in findings. */
  rel: string;
  lang: Lang;
}

export function discover(root: string): SourceFile[] {
  const out: SourceFile[] = [];
  const walk = (dir: string) => {
    let entries: string[];
    try {
      entries = readdirSync(dir).sort();
    } catch {
      return;
    }
    for (const name of entries) {
      const path = join(dir, name);
      const stat = lstatSync(path);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        if (!SKIP_DIRS.has(name)) walk(path);
        continue;
      }
      if (!stat.isFile() || stat.size > MAX_FILE_BYTES || name.endsWith('.d.ts')) continue;
      const lang = langForPath(name);
      if (lang) out.push({ path, rel: relative(root, path).split('\\').join('/'), lang });
    }
  };
  walk(root);
  return out;
}
