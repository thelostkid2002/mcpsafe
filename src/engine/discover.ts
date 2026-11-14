// Finds source files to scan. Reads only; never follows symlinks (scan targets are untrusted).
import { lstatSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { langForPath, type Lang } from '../parse/loader.js';

export const SKIP_DIRS = new Set([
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

/** tsconfig*.json files (for `paths` aliases). Same walk rules as discover(): no symlinks, no dependency dirs. */
export function discoverTsconfigs(root: string): { path: string; rel: string }[] {
  const out: { path: string; rel: string }[] = [];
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
      } else if (
        stat.isFile() &&
        /^tsconfig(\..+)?\.json$/.test(name) &&
        stat.size <= MAX_FILE_BYTES
      ) {
        out.push({ path, rel: relative(root, path).split('\\').join('/') });
      }
    }
  };
  walk(root);
  return out;
}

/** `skipped` collects source files left out for their size, so the caller can say they were not analysed. */
export function discover(root: string, skipped: string[] = []): SourceFile[] {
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
      if (!stat.isFile() || name.endsWith('.d.ts')) continue;
      const lang = langForPath(name);
      if (!lang) continue;
      const rel = relative(root, path).split('\\').join('/');
      if (stat.size > MAX_FILE_BYTES) skipped.push(rel);
      else out.push({ path, rel, lang });
    }
  };
  walk(root);
  return out;
}
