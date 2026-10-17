// Scan orchestration: discover -> parse -> per-language taint analysis -> deduplicated findings.
// Purely static: files are read and parsed, never executed or installed.
import { readFileSync } from 'node:fs';
import type { Tree } from 'web-tree-sitter';
import type { RawFinding, Step, VulnClass } from './engine/core.js';
import { discover, discoverTsconfigs } from './engine/discover.js';
import { PyAnalyzer } from './engine/python.js';
import { TsAnalyzer } from './engine/typescript.js';
import { parse } from './parse/loader.js';
import { ruleFor, type Severity } from './rules.js';

export interface Finding {
  ruleId: string;
  cls: VulnClass;
  severity: Severity;
  cwe: string;
  owaspMcp?: string;
  message: string;
  tool: string;
  source: { file: string; line: number; param: string };
  sink: { file: string; line: number; call: string };
  path: Step[];
  fix: string;
}

export interface ScanResult {
  root: string;
  filesScanned: number;
  findings: Finding[];
  /** Files that could not be read or parsed; the scan continues without them. */
  errors: string[];
}

function toFinding(raw: RawFinding): Finding {
  const rule = ruleFor(raw.cls, raw.rule);
  const t = raw.taint;
  const tool = t.tool === '*' ? 'unknown tool' : `'${t.tool}'`;
  const param = t.param === '*' ? 'arguments' : `'${t.param}'`;
  return {
    ruleId: rule.id,
    cls: raw.cls,
    severity: rule.severity,
    cwe: rule.cwe,
    ...(rule.owaspMcp ? { owaspMcp: rule.owaspMcp } : {}),
    message: `Tool ${tool} argument ${param} reaches ${raw.sinkCall}() without sanitisation (${rule.name.charAt(0).toLowerCase()}${rule.name.slice(1)})`,
    tool: t.tool,
    source: { file: t.source.file, line: t.source.line, param: t.param },
    sink: { file: raw.sink.file, line: raw.sink.line, call: raw.sinkCall },
    path: [t.source, ...t.steps],
    fix: rule.fix,
  };
}

export async function scan(root: string): Promise<ScanResult> {
  const files = discover(root);
  const ts = new TsAnalyzer();
  const py = new PyAnalyzer();
  const trees: Tree[] = [];
  const errors: string[] = [];

  for (const cfg of discoverTsconfigs(root)) {
    try {
      ts.addTsconfig(cfg.rel, readFileSync(cfg.path, 'utf8'));
    } catch (e) {
      errors.push(`${cfg.rel}: ${(e as Error).message}`);
    }
  }
  for (const f of files) {
    try {
      const tree = await parse(readFileSync(f.path, 'utf8'), f.lang);
      trees.push(tree);
      if (f.lang === 'python') py.addFile(f.rel, tree.rootNode);
      else ts.addFile(f.rel, tree.rootNode);
    } catch (e) {
      errors.push(`${f.rel}: ${(e as Error).message}`);
    }
  }

  let raw: RawFinding[];
  try {
    raw = [...ts.analyze(), ...py.analyze()];
  } finally {
    for (const t of trees) t.delete();
  }

  // One finding per (class, sink, source argument).
  const seen = new Set<string>();
  const findings: Finding[] = [];
  for (const r of raw) {
    const key = `${r.cls}|${r.sink.file}:${r.sink.line}|${r.taint.tool}|${r.taint.param}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push(toFinding(r));
  }
  findings.sort((a, b) => a.sink.file.localeCompare(b.sink.file) || a.sink.line - b.sink.line);
  return { root, filesScanned: files.length, findings, errors };
}
