// Scores a scanner's SARIF output against corpus labels. Matching rules: docs/05-benchmark-spec.md.
import { isAbsolute, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Log, ReportingDescriptor, Result, Run } from 'sarif';
import { CLASSES, classForCwe, covers, type Coverage, type VulnClass } from './classes.js';
import { labelInput, type Case, type Label } from './corpus.js';

/** Max distance between a finding's line and the label's sink line for a strict match. */
export const LINE_TOLERANCE = 2;

export interface Finding {
  ruleId: string | undefined;
  cwes: string[];
  /** Benchmark class derived from the CWEs; undefined when no CWE maps to one of ours. */
  class: VulnClass | undefined;
  /** Path relative to the case's server/ directory, posix separators. */
  file: string | undefined;
  line: number | undefined;
  message: string | undefined;
  /** Locations of the reported data flow (SARIF codeFlows), when the scanner gives one. */
  flow?: { file: string; line: number }[];
}

export interface Match {
  label: Label;
  finding: Finding;
  mode: 'strict' | 'loose';
}

export interface CaseScore {
  id: string;
  class: string;
  language: string;
  tpStrict: number;
  tpLoose: number;
  fp: number;
  fn: number;
  /** Findings with a CWE outside our classes (e.g. missing auth). Not counted as FP. */
  outOfScope: number;
  /** Findings with no CWE at all. Not counted as FP, but reported so adapters get fixed. */
  unclassified: number;
  /** Extra reports of a location already counted (a second argument at the same sink). Neither TP nor FP. */
  duplicates: number;
  /** Labels outside the scanner's declared coverage that it didn't find. Neither TP nor FN. */
  unsupported: number;
  matches: Match[];
  falsePositives: Finding[];
  missed: Label[];
  unsupportedLabels: Label[];
}

export interface Metrics {
  tp: number;
  fp: number;
  fn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
}

export interface SummaryRow {
  class: string;
  language: string;
  cases: number;
  /** Line-matched only: loose matches count as both FP and FN. */
  strict: Metrics;
  /** Strict plus file-and-class-only matches. */
  loose: Metrics;
  outOfScope: number;
  unclassified: number;
  duplicates: number;
  unsupported: number;
  /** Strict recall over every label, unsupported ones counted as misses (what the tool finds, whatever its scope). */
  recallAllLabels: number | null;
}

/** Category-level coverage: per class, whether the scanner covers it and whether it found at least one label. */
export interface ClassCoverage {
  class: VulnClass;
  labels: number;
  /** Labels found (strict or loose). */
  found: number;
  unsupported: number;
  /** Declared out of the scanner's coverage for every label of this class. */
  outsideCoverage: boolean;
}

export interface Summary {
  rows: SummaryRow[];
  overall: SummaryRow;
  coverage: ClassCoverage[];
}

// ---------------------------------------------------------------- SARIF -> findings

export function extractFindings(log: Log, serverDir: string): Finding[] {
  return log.runs.flatMap((run) => (run.results ?? []).map((r) => toFinding(r, run, serverDir)));
}

function toFinding(result: Result, run: Run, serverDir: string): Finding {
  const rule = findRule(result, run);
  const cwes = [...new Set(collectCwes(result, rule))];
  const cls = cwes.map(classForCwe).find((c) => c !== undefined);
  // Primary location: by SARIF convention the sink for taint findings.
  const physical = result.locations?.[0]?.physicalLocation;
  const uri = physical?.artifactLocation?.uri;
  const flow = (result.codeFlows ?? []).flatMap((cf) =>
    cf.threadFlows.flatMap((tf) =>
      tf.locations.flatMap((l) => {
        const p = l.location?.physicalLocation;
        const u = p?.artifactLocation?.uri;
        const line = p?.region?.startLine;
        return u === undefined || line === undefined
          ? []
          : [{ file: normalisePath(u, serverDir), line }];
      }),
    ),
  );
  return {
    ruleId: result.ruleId ?? result.rule?.id ?? rule?.id,
    cwes,
    class: cls,
    file: uri === undefined ? undefined : normalisePath(uri, serverDir),
    line: physical?.region?.startLine,
    message: result.message.text,
    ...(flow.length ? { flow } : {}),
  };
}

function findRule(result: Result, run: Run): ReportingDescriptor | undefined {
  const rules = run.tool.driver.rules ?? [];
  const index = result.ruleIndex ?? result.rule?.index;
  if (index !== undefined && rules[index]) return rules[index];
  const id = result.ruleId ?? result.rule?.id;
  if (id === undefined) return undefined;
  // Hierarchical ids ("CMDI/exec") fall back to their first component.
  return rules.find((r) => r.id === id) ?? rules.find((r) => r.id === id.split('/')[0]);
}

const CWE_PATTERN = /cwe[-_/ ]?0*(\d+)/gi;

function cwesIn(value: unknown): string[] {
  if (typeof value === 'string') {
    return [...value.matchAll(CWE_PATTERN)].map((m) => `CWE-${m[1] ?? ''}`);
  }
  if (Array.isArray(value)) return value.flatMap(cwesIn);
  return [];
}

// Scanners put CWEs in different places: CodeQL uses tags like "external/cwe/cwe-078", others a
// "cwe" property, others taxonomy relationships or result.taxa. Check all of them.
function collectCwes(result: Result, rule: ReportingDescriptor | undefined): string[] {
  const out: string[] = [];
  for (const bag of [result.properties, rule?.properties]) {
    if (!bag) continue;
    out.push(...cwesIn(bag.tags), ...cwesIn(bag['cwe']), ...cwesIn(bag['cwes']));
  }
  for (const rel of rule?.relationships ?? []) {
    if (/cwe/i.test(rel.target.toolComponent?.name ?? '') && rel.target.id) {
      out.push(...cwesIn(`CWE-${rel.target.id}`));
    }
  }
  for (const taxon of result.taxa ?? []) {
    if (/cwe/i.test(taxon.toolComponent?.name ?? '') && taxon.id)
      out.push(...cwesIn(`CWE-${taxon.id}`));
  }
  out.push(...cwesIn(result.ruleId));
  return out;
}

/** Makes a SARIF artifact URI comparable with label paths (relative to server/). */
export function normalisePath(uri: string, serverDir: string): string {
  let path = uri.startsWith('file:') ? fileURLToPath(uri) : safeDecode(uri);
  path = path.replaceAll('\\', '/');
  if (isAbsolute(path)) path = relative(serverDir, path).replaceAll('\\', '/');
  path = path.replace(/^(\.\/)+/, '');
  // Adapters that scan the case dir instead of server/ report "server/src/...".
  if (path.startsWith('server/')) path = path.slice('server/'.length);
  return path;
}

function safeDecode(uri: string): string {
  try {
    return decodeURIComponent(uri);
  } catch {
    return uri;
  }
}

// ---------------------------------------------------------------- matching

/**
 * Scores one case. With `coverage`, a label the scanner didn't find is "unsupported" instead of a miss when its class
 * or input is outside what the scanner declares it covers. A found label always counts as a TP.
 */
export function scoreCase(c: Case, findings: Finding[], coverage?: Coverage): CaseScore {
  const inScope = findings.filter((f) => f.class !== undefined);
  const outOfScope = findings.filter((f) => f.class === undefined && f.cwes.length > 0).length;
  const unclassified = findings.filter((f) => f.cwes.length === 0).length;

  const unused = new Set(inScope);
  const matches: Match[] = [];
  const missed: Label[] = [];
  const pending: Label[] = [];

  // Pass 1: strict, picking the closest finding by line for each label.
  for (const label of c.meta.labels) {
    let best: Finding | undefined;
    for (const f of unused) {
      if (f.class !== label.class || f.file !== label.sink.file || f.line === undefined) continue;
      const distance = Math.abs(f.line - label.sink.line);
      if (distance > LINE_TOLERANCE) continue;
      if (!best || distance < Math.abs((best.line ?? 0) - label.sink.line)) best = f;
    }
    if (best) {
      unused.delete(best);
      matches.push({ label, finding: best, mode: 'strict' });
    } else {
      pending.push(label);
    }
  }

  // Pass 2: loose, only for findings that report no line at all.
  for (const label of pending) {
    const loose = [...unused].find(
      (f) => f.class === label.class && f.file === label.sink.file && f.line === undefined,
    );
    if (loose) {
      unused.delete(loose);
      matches.push({ label, finding: loose, mode: 'loose' });
    } else {
      missed.push(label);
    }
  }
  const supported = (l: Label) => !coverage || covers(coverage, l.class, labelInput(l));
  const unsupportedLabels = missed.filter((l) => !supported(l));
  const realMisses = missed.filter(supported);

  // Locations, not reports, are scored: another report of a matched sink (same class and file, within the line
  // tolerance, or no line for a loose match) is a duplicate, and unmatched reports count once per location.
  const duplicateOfMatch = (f: Finding) =>
    matches.some(
      ({ label, mode }) =>
        f.class === label.class &&
        f.file === label.sink.file &&
        (mode === 'loose'
          ? f.line === undefined
          : f.line !== undefined && Math.abs(f.line - label.sink.line) <= LINE_TOLERANCE),
    );
  const falsePositives: Finding[] = [];
  const seen = new Set<string>();
  let duplicates = 0;
  for (const f of unused) {
    const key = `${f.class}\u0000${f.file}\u0000${f.line}`;
    if (duplicateOfMatch(f) || seen.has(key)) {
      duplicates++;
      continue;
    }
    seen.add(key);
    falsePositives.push(f);
  }

  const tpStrict = matches.filter((m) => m.mode === 'strict').length;
  return {
    id: c.meta.id,
    class: c.meta.class,
    language: c.meta.language,
    tpStrict,
    tpLoose: matches.length - tpStrict,
    fp: falsePositives.length,
    fn: realMisses.length,
    outOfScope,
    unclassified,
    duplicates,
    unsupported: unsupportedLabels.length,
    matches,
    falsePositives,
    missed: realMisses,
    unsupportedLabels,
  };
}

// ---------------------------------------------------------------- aggregation

export function metrics(tp: number, fp: number, fn: number): Metrics {
  return {
    tp,
    fp,
    fn,
    precision: tp + fp === 0 ? null : tp / (tp + fp),
    recall: tp + fn === 0 ? null : tp / (tp + fn),
    // 2TP / (2TP + FP + FN): defined (as 0) even when a scanner reports nothing on vulnerable cases.
    f1: 2 * tp + fp + fn === 0 ? null : (2 * tp) / (2 * tp + fp + fn),
  };
}

function row(cls: string, language: string, scores: CaseScore[]): SummaryRow {
  const sum = (pick: (s: CaseScore) => number) => scores.reduce((n, s) => n + pick(s), 0);
  const tpStrict = sum((s) => s.tpStrict);
  const tpLoose = sum((s) => s.tpLoose);
  const fp = sum((s) => s.fp);
  const fn = sum((s) => s.fn);
  const unsupported = sum((s) => s.unsupported);
  const allLabels = tpStrict + tpLoose + fn + unsupported;
  return {
    class: cls,
    language,
    cases: scores.length,
    strict: metrics(tpStrict, fp + tpLoose, fn + tpLoose),
    loose: metrics(tpStrict + tpLoose, fp, fn),
    outOfScope: sum((s) => s.outOfScope),
    unclassified: sum((s) => s.unclassified),
    duplicates: sum((s) => s.duplicates),
    unsupported,
    recallAllLabels: allLabels === 0 ? null : tpStrict / allLabels,
  };
}

/** Per label class (not case class): labels, found, unsupported. Only classes with labels in the run are listed. */
export function classCoverage(scores: CaseScore[]): ClassCoverage[] {
  return CLASSES.flatMap((cls) => {
    const of = (labels: Label[]) => labels.filter((l) => l.class === cls).length;
    const found = scores.reduce((n, s) => n + of(s.matches.map((m) => m.label)), 0);
    const missed = scores.reduce((n, s) => n + of(s.missed), 0);
    const unsupported = scores.reduce((n, s) => n + of(s.unsupportedLabels), 0);
    const labels = found + missed + unsupported;
    if (labels === 0) return [];
    return [{ class: cls, labels, found, unsupported, outsideCoverage: unsupported === labels }];
  });
}

/** Groups by the case's class and language (a safe twin's FPs count against the class it tests). */
export function summarise(scores: CaseScore[]): Summary {
  const order = [...CLASSES, 'NONE'];
  const keys = [...new Set(scores.map((s) => `${s.class}\u0000${s.language}`))].sort((a, b) => {
    const [ca = '', la = ''] = a.split('\u0000');
    const [cb = '', lb = ''] = b.split('\u0000');
    return order.indexOf(ca) - order.indexOf(cb) || la.localeCompare(lb);
  });
  const rows = keys.map((key) => {
    const [cls = '', language = ''] = key.split('\u0000');
    return row(
      cls,
      language,
      scores.filter((s) => s.class === cls && s.language === language),
    );
  });
  return { rows, overall: row('ALL', 'all', scores), coverage: classCoverage(scores) };
}

/** Convenience: score every case given its SARIF log (missing log = scanner reported nothing). */
export function scoreCorpus(
  cases: Case[],
  logs: Map<string, Log>,
  coverage?: Coverage,
): CaseScore[] {
  return cases.map((c) => {
    const log = logs.get(c.meta.id);
    return scoreCase(c, log ? extractFindings(log, c.serverDir) : [], coverage);
  });
}
