// Scan orchestration: discover -> parse -> per-language taint analysis -> deduplicated findings.
// Purely static: files are read and parsed, never executed or installed.
import { readFileSync } from 'node:fs';
import type { Tree } from 'web-tree-sitter';
import {
  argumentKey,
  PATH_READONLY_WRITE,
  SSRF_REDIRECT,
  type RawFinding,
  type Step,
  type VulnClass,
} from './engine/core.js';
import { discover, discoverTsconfigs, SKIP_DIRS } from './engine/discover.js';
import { PyAnalyzer } from './engine/python.js';
import { TransportAnalyzer, type NetFinding } from './engine/transport.js';
import { TsAnalyzer } from './engine/typescript.js';
import { parse } from './parse/loader.js';
import { RULES, ruleFor, SEVERITIES, type Severity } from './rules.js';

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
  /** Set (with severity 'info') when the flow looks like what the tool is for, not a flaw (ADR-006). */
  intendedCapability?: string;
}

export interface ScanResult {
  root: string;
  filesScanned: number;
  findings: Finding[];
  /**
   * What was not analysed: files that could not be read, were skipped for their size or have syntax errors, and a
   * target with no source files at all. The scan continues, but "no findings" does not cover these.
   */
  errors: string[];
}

/**
 * Why a flow reads as the tool's purpose (ADR-006). PATH and CMDI, plus browser navigation (NAVIGATION, ADR-009): a fetch
 * tool that reaches internal addresses is SSRF (CVE-2025-5276), and evaluating a calculator's input is the bug, not a
 * feature (ADR-005).
 */
const INTENDED: Partial<Record<VulnClass, string>> = {
  PATH: 'The caller chooses the whole location: there is no server-chosen base directory and no check on this argument. That is what a tool that reads or writes wherever its user says does; it is a vulnerability if the server should stay inside a directory.',
  CMDI: 'The caller supplies the whole command line: nothing server-chosen surrounds it and there is no check on this argument. That is what a command-runner tool does; it is a vulnerability if the tool should only run specific commands.',
};

/** Browser navigation to a URL the caller fully chooses (ADR-009): what a browser-automation tool is for. */
const NAVIGATION =
  "The caller chooses the whole URL the browser opens and there is no check on this argument. That is what a browser-automation tool does; it is a vulnerability if the server must not reach internal addresses (cloud metadata, localhost services) on the caller's behalf.";

function toFinding(raw: RawFinding, checked: ReadonlySet<string>): Finding {
  const rule = ruleFor(raw.cls, raw.rule);
  const t = raw.taint;
  const tool = t.tool === '*' ? 'unknown tool' : `'${t.tool}'`;
  const param = t.param === '*' ? 'arguments' : `'${t.param}'`;
  // A tool that declares itself read-only can't have writing as its intended capability (ADR-014).
  const intended =
    rule.id !== PATH_READONLY_WRITE && !t.afterBase && !checked.has(argumentKey(t))
      ? (INTENDED[raw.cls] ?? (raw.navigation ? NAVIGATION : undefined))
      : undefined;
  return {
    ruleId: rule.id,
    cls: raw.cls,
    severity: intended ? 'info' : rule.severity,
    cwe: rule.cwe,
    ...(rule.owaspMcp ? { owaspMcp: rule.owaspMcp } : {}),
    message:
      rule.id === SSRF_REDIRECT
        ? `Tool ${tool} argument ${param} passes a host check, then reaches ${raw.sinkCall}(), which follows redirects past it`
        : rule.id === PATH_READONLY_WRITE
          ? `Tool ${tool} is annotated readOnlyHint: true, but argument ${param} chooses the path that ${raw.sinkCall}() writes`
          : `Tool ${tool} argument ${param} reaches ${raw.sinkCall}() without sanitisation (${rule.name.charAt(0).toLowerCase()}${rule.name.slice(1)})`,
    tool: t.tool,
    source: { file: t.source.file, line: t.source.line, param: t.param },
    sink: { file: raw.sink.file, line: raw.sink.line, call: raw.sinkCall },
    path: [t.source, ...t.steps],
    fix: rule.fix,
    ...(intended ? { intendedCapability: intended } : {}),
  };
}

function netFinding(n: NetFinding): Finding {
  const rule = RULES.find((r) => r.id === n.rule);
  if (!rule) throw new Error(`no rule ${n.rule}`);
  return {
    ruleId: rule.id,
    cls: 'NET',
    severity: n.configurable ? 'medium' : rule.severity,
    cwe: rule.cwe,
    ...(rule.owaspMcp ? { owaspMcp: rule.owaspMcp } : {}),
    message: n.message,
    tool: '*',
    source: { file: n.sink.file, line: n.sink.line, param: 'host' },
    sink: { file: n.sink.file, line: n.sink.line, call: n.call },
    path: [n.sink],
    fix: rule.fix,
  };
}

const langOf = (file: string): 'py' | 'ts' => (file.endsWith('.py') ? 'py' : 'ts');

/**
 * ADR-012: an intended capability is one its user meant to give their own agent. When the same language's HTTP endpoint is
 * open to others, the capability is theirs too, so the finding goes back to the rule's severity.
 */
function escalate(f: Finding, net: readonly Finding[]): Finding {
  if (!f.intendedCapability) return f;
  const by = net.find((n) => n.severity === 'high' && langOf(n.sink.file) === langOf(f.sink.file));
  if (!by) return f;
  const out: Finding = {
    ...f,
    severity: ruleFor(f.cls, f.ruleId).severity,
    message: `${f.message}. Normally the tool's job, but this server is exposed over HTTP (${by.ruleId} at ${by.sink.file}:${by.sink.line}), so other people can use it`,
  };
  delete out.intendedCapability;
  return out;
}

export async function scan(root: string): Promise<ScanResult> {
  const skipped: string[] = [];
  const files = discover(root, skipped);
  const ts = new TsAnalyzer();
  const py = new PyAnalyzer();
  const transport = new TransportAnalyzer();
  const trees: Tree[] = [];
  const errors: string[] = skipped.map((rel) => `${rel}: not analysed (larger than 1 MB)`);
  if (files.length === 0)
    errors.push(
      `no TypeScript, JavaScript or Python source files found: nothing was analysed (${[...SKIP_DIRS].slice(0, 4).join(', ')} and similar directories are skipped; scan the source tree)`,
    );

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
      // tree-sitter recovers from syntax errors by dropping what it can't parse: a tool in that part is never seen.
      if (tree.rootNode.hasError)
        errors.push(`${f.rel}: syntax errors, so parts of this file were not analysed`);
      if (f.lang === 'python') py.addFile(f.rel, tree.rootNode);
      else ts.addFile(f.rel, tree.rootNode);
      transport.addFile(f.rel, f.lang === 'python' ? 'py' : 'ts', tree.rootNode);
    } catch (e) {
      errors.push(`${f.rel}: ${(e as Error).message}`);
    }
  }

  let raw: RawFinding[];
  let net: Finding[];
  try {
    raw = [...ts.analyze(), ...py.analyze()];
    net = transport.analyze().map(netFinding);
  } finally {
    for (const t of trees) t.delete();
  }

  // One finding per (class, sink, source argument); when paths disagree, the higher rank wins.
  const checked = new Set([...ts.checkedArgs, ...py.checkedArgs]);
  const byKey = new Map<string, Finding>();
  for (const r of raw) {
    const key = `${r.cls}|${r.sink.file}:${r.sink.line}|${r.taint.tool}|${r.taint.param}`;
    const f = toFinding(r, checked);
    const prev = byKey.get(key);
    if (!prev || SEVERITIES.indexOf(f.severity) > SEVERITIES.indexOf(prev.severity))
      byKey.set(key, f);
  }
  const findings = [...[...byKey.values()].map((f) => escalate(f, net)), ...net];
  findings.sort((a, b) => a.sink.file.localeCompare(b.sink.file) || a.sink.line - b.sink.line);
  return { root, filesScanned: files.length, findings, errors };
}
