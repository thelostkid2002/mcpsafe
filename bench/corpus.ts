// Loads and validates MCP-Bench-Sec cases. Reads files only; never executes or installs anything in corpus/.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { parse as parseYaml } from 'yaml';
import { classForCwe, type InputKind } from './classes.js';
import schema from '../corpus/schema/case.schema.json' with { type: 'json' };

export const SPLITS = ['dev', 'test'] as const;
export type Split = (typeof SPLITS)[number];

export interface Location {
  file: string;
  line: number;
}

export interface Label {
  class: string;
  cwe: string;
  tool: string;
  /** What a scanner must read to find it; absent means source (docs/05). */
  input?: InputKind;
  source: Location & { param: string };
  sink: Location;
}

export function labelInput(label: Label): InputKind {
  return label.input ?? 'source';
}

export interface CaseMeta {
  id: string;
  title: string;
  language: 'ts' | 'js' | 'py';
  sdk: string;
  class: string;
  difficulty: 'easy' | 'medium' | 'hard';
  twin_of: string | null;
  origin: string;
  reference: string | null;
  labels: Label[];
  notes?: string;
}

export interface Case {
  meta: CaseMeta;
  split: Split;
  dir: string;
  serverDir: string;
}

export interface CorpusResult {
  cases: Case[];
  errors: string[];
}

const ajv = new Ajv2020({ allErrors: true });
const validateSchema = ajv.compile<CaseMeta>(schema);

const LIFECYCLE_SCRIPTS = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish'];

export function loadCorpus(corpusDir: string): CorpusResult {
  const cases: Case[] = [];
  const errors: string[] = [];

  for (const split of SPLITS) {
    const splitDir = join(corpusDir, split);
    if (!existsSync(splitDir)) continue;
    for (const name of readdirSync(splitDir).sort()) {
      const dir = join(splitDir, name);
      if (name.startsWith('.') || !statSync(dir).isDirectory()) continue;
      const loaded = loadCase(dir, name, split, errors);
      if (loaded) cases.push(loaded);
    }
  }

  checkTwins(cases, errors);
  return { cases, errors };
}

function loadCase(dir: string, name: string, split: Split, errors: string[]): Case | undefined {
  const where = `${split}/${name}`;
  const metaPath = join(dir, 'case.yaml');
  if (!existsSync(metaPath)) {
    errors.push(`${where}: missing case.yaml`);
    return undefined;
  }

  let raw: unknown;
  try {
    raw = parseYaml(readFileSync(metaPath, 'utf8'));
  } catch (e) {
    errors.push(`${where}: case.yaml is not valid YAML: ${(e as Error).message}`);
    return undefined;
  }
  if (!validateSchema(raw)) {
    for (const err of validateSchema.errors ?? []) {
      errors.push(`${where}: case.yaml ${err.instancePath || '/'} ${err.message ?? 'is invalid'}`);
    }
    return undefined;
  }
  const meta = raw;
  const serverDir = join(dir, 'server');
  const c: Case = { meta, split, dir, serverDir };

  if (meta.id !== name) errors.push(`${where}: id '${meta.id}' does not match directory name`);
  const [prefix, lang] = meta.id.split('-');
  if (prefix?.toUpperCase() !== meta.class) {
    errors.push(`${where}: id prefix '${prefix}' does not match class ${meta.class}`);
  }
  if (lang !== meta.language) {
    errors.push(`${where}: id language '${lang}' does not match language ${meta.language}`);
  }
  if (meta.origin !== 'synthetic' && !meta.reference) {
    errors.push(`${where}: origin '${meta.origin}' needs a reference URL`);
  }

  const isSafe = meta.id.endsWith('-safe');
  if (isSafe || meta.class === 'NONE') {
    if (meta.labels.length > 0) errors.push(`${where}: safe cases must have no labels`);
  } else if (meta.labels.length === 0) {
    errors.push(`${where}: vulnerable case has no labels`);
  }

  if (!existsSync(serverDir) || !statSync(serverDir).isDirectory()) {
    errors.push(`${where}: missing server/ directory`);
    return c;
  }
  checkServerHygiene(serverDir, where, errors);

  meta.labels.forEach((label, i) => {
    const at = `${where}: labels[${i}]`;
    if (label.class !== meta.class) {
      errors.push(`${at} class ${label.class} differs from case class ${meta.class}`);
    }
    if (classForCwe(label.cwe) !== label.class) {
      errors.push(`${at} ${label.cwe} does not map to class ${label.class}`);
    }
    checkLocation(serverDir, label.source, `${at}.source`, errors);
    checkLocation(serverDir, label.sink, `${at}.sink`, errors);
  });

  return c;
}

function checkLocation(serverDir: string, loc: Location, at: string, errors: string[]): void {
  const path = join(serverDir, loc.file);
  if (!existsSync(path)) {
    errors.push(`${at} file '${loc.file}' does not exist`);
    return;
  }
  const lines = readFileSync(path, 'utf8').split('\n');
  const text = lines[loc.line - 1];
  if (text === undefined) {
    errors.push(`${at} line ${loc.line} is past the end of '${loc.file}' (${lines.length} lines)`);
  } else if (text.trim() === '') {
    errors.push(`${at} line ${loc.line} of '${loc.file}' is blank`);
  }
}

// Corpus servers are hostile by design: no installed deps, no install-time scripts.
function checkServerHygiene(serverDir: string, where: string, errors: string[]): void {
  // setup.py runs arbitrary code on `pip install`; Python cases declare deps in pyproject.toml only.
  for (const dep of ['node_modules', '.venv', 'venv', 'setup.py']) {
    if (existsSync(join(serverDir, dep))) errors.push(`${where}: server/${dep} must not exist`);
  }
  const pkgPath = join(serverDir, 'package.json');
  if (!existsSync(pkgPath)) return;
  let pkg: { scripts?: Record<string, string> };
  try {
    pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as typeof pkg;
  } catch {
    errors.push(`${where}: server/package.json is not valid JSON`);
    return;
  }
  for (const script of LIFECYCLE_SCRIPTS) {
    if (pkg.scripts?.[script])
      errors.push(`${where}: server/package.json has a '${script}' script`);
  }
}

function checkTwins(cases: Case[], errors: string[]): void {
  const byId = new Map<string, Case>();
  for (const c of cases) {
    const existing = byId.get(c.meta.id);
    if (existing) {
      errors.push(`${c.split}/${c.meta.id}: duplicate id (also in ${existing.split}/)`);
    }
    byId.set(c.meta.id, c);
  }

  for (const c of cases) {
    const where = `${c.split}/${c.meta.id}`;
    const isSafe = c.meta.id.endsWith('-safe');
    if (isSafe) {
      const expected = c.meta.id.slice(0, -'-safe'.length);
      if (c.meta.twin_of !== expected) {
        errors.push(`${where}: twin_of must be '${expected}'`);
        continue;
      }
      const twin = byId.get(expected);
      if (!twin) {
        errors.push(`${where}: twin '${expected}' not found`);
        continue;
      }
      if (twin.split !== c.split) {
        errors.push(`${where}: twin '${expected}' is in ${twin.split}/; twins must share a split`);
      }
      for (const field of ['class', 'language', 'sdk', 'difficulty'] as const) {
        if (twin.meta[field] !== c.meta[field]) {
          errors.push(
            `${where}: ${field} '${c.meta[field]}' differs from twin's '${twin.meta[field]}'`,
          );
        }
      }
    } else {
      if (c.meta.twin_of !== null) errors.push(`${where}: only -safe cases may set twin_of`);
      if (c.meta.class !== 'NONE' && !byId.has(`${c.meta.id}-safe`)) {
        errors.push(`${where}: vulnerable case has no safe twin '${c.meta.id}-safe'`);
      }
    }
  }
}
