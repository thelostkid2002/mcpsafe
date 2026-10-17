// Shared taint model for the language analyzers.
import type { Node } from 'web-tree-sitter';

export type VulnClass = 'CMDI' | 'PATH' | 'SSRF' | 'SQLI' | 'CODE';
export const ALL_CLASSES: readonly VulnClass[] = ['CMDI', 'PATH', 'SSRF', 'SQLI', 'CODE'];
/** Classes that a check on the whole value's shape (an anchored regex) neutralises. SSRF needs a host check. */
export const SHAPE_CLASSES: readonly VulnClass[] = ['CMDI', 'PATH', 'SQLI', 'CODE'];

export interface Step {
  file: string;
  line: number;
  note: string;
}

/** One attacker-controlled value: which tool argument it came from and how it got here. */
export interface Taint {
  tool: string;
  param: string;
  source: Step;
  steps: Step[];
  /** Classes for which a sanitiser has been applied on this path. */
  sanitized: ReadonlySet<VulnClass>;
  /** Placed after a shell's command flag (`bash -c <this>`), so it runs through a shell even without shell: true. */
  viaShell?: boolean;
  /** Only reached a URL after a fixed origin and path separator (`${BASE}/v2/x/${id}`): cannot change the host. */
  urlPathOnly?: boolean;
  /** Came out of a function declared to return a non-string type (e.g. Promise<Buffer>): cannot be a path/command/URL. */
  nonString?: boolean;
  /**
   * Spliced into literal SQL text (`... WHERE name = '${x}'`), not in the slot of a whole statement. SQLI sinks only
   * report these: a tool that takes a complete query (`db.query(sql)`) runs arbitrary SQL by design.
   */
  inSql?: boolean;
}

/**
 * Abstract value of an expression. `taints` empty = clean. `ref` names what the value *is* when it is a
 * module, function or object we model (e.g. "child_process.exec", "user:src/a.ts#run", "inst:src/a.ts#Api").
 */
export interface Value {
  taints: Taint[];
  ref?: string;
  /** Object whose attacker-controlled part sits under `path` (e.g. request -> params.arguments). */
  partial?: { path: string[]; tool: string; source: Step };
  /** Known per-field values (e.g. tool params with a numeric schema are clean). */
  fields?: Map<string, Value>;
  /** `fields` lists every key (an object literal without spread): reading any other key yields undefined. */
  closedFields?: boolean;
  /** Objects spread into this literal (`{ ...opts, prompt }`): a key not in `fields` is read from them. */
  spreads?: Value[];
  /** Variables this value was derived from; a sanitiser applied to it also cleans them. */
  origins?: string[];
  /** An options object whose `shell` field may be truthy (spawn/execFile run through a shell). */
  shellOpt?: boolean;
  /** Known to be a filesystem path object (pathlib.Path), so path-only method names like `replace` touch files. */
  pathLike?: boolean;
}

export interface RawFinding {
  cls: VulnClass;
  sinkCall: string;
  sink: Step;
  taint: Taint;
  /** Rule ID when the sink belongs to a class's non-default rule (e.g. MCPSAFE-CODE-002 for deserialisation). */
  rule?: string;
}

export const CLEAN: Value = { taints: [] };
const MAX_STEPS = 16;

export function makeTaint(tool: string, param: string, file: string, line: number): Taint {
  return {
    tool,
    param,
    source: { file, line, note: `tool '${tool}' argument '${param}'` },
    steps: [],
    sanitized: new Set(),
  };
}

export function renameParam(t: Taint, param: string): Taint {
  if (t.param !== '*') return t;
  return { ...t, param, source: { ...t.source, note: `tool '${t.tool}' argument '${param}'` } };
}

export function join(...values: (Value | undefined)[]): Value {
  const taints: Taint[] = [];
  const seen = new Set<string>();
  for (const v of values) {
    for (const t of v?.taints ?? []) {
      const key = `${t.tool}\u0000${t.param}\u0000${t.source.file}:${t.source.line}\u0000${[...t.sanitized].sort().join()}\u0000${t.viaShell ? 1 : 0}${t.urlPathOnly ? 1 : 0}${t.nonString ? 1 : 0}${t.inSql ? 1 : 0}`;
      if (seen.has(key)) continue;
      seen.add(key);
      taints.push(t);
    }
  }
  const shellOpt = values.some((v) => v?.shellOpt);
  if (shellOpt) return { taints, shellOpt };
  return taints.length ? { taints } : CLEAN;
}

/** Flags that make a shell run its next argument as a command line. */
export const SHELL_COMMAND_FLAGS = new Set([
  '-c',
  '-lc',
  '-ic',
  '/c',
  '/C',
  '/k',
  '/K',
  '-Command',
  '-command',
  '-EncodedCommand',
]);
const SHELLS =
  /^(sh|bash|zsh|dash|ksh|fish|ash|cmd|cmd\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe)$/i;

/** True if a literal program name is a shell (so `-c` means "run this command"). */
export function isShellProgram(name: string): boolean {
  return SHELLS.test(name.split(/[\\/]/).pop() ?? name);
}

/** Marks taints of elements that follow a shell command flag in an argv list. */
export function markViaShell(elements: { literal?: string; value: Value }[]): Value {
  let afterFlag = false;
  const parts: Value[] = [];
  for (const e of elements) {
    if (e.literal !== undefined && SHELL_COMMAND_FLAGS.has(e.literal)) {
      afterFlag = true;
      continue;
    }
    parts.push(
      afterFlag ? { taints: e.value.taints.map((t) => ({ ...t, viaShell: true })) } : e.value,
    );
  }
  return join(...parts);
}

/** Value of a variable after control flow merges: taint from either path, plus any known identity. */
export function mergeValues(a: Value | undefined, b: Value | undefined): Value {
  if (!a) return b ?? CLEAN;
  if (!b || a === b) return a;
  const joined = join(a, b);
  const ref = a.ref ?? b.ref;
  const origins = [...new Set([...(a.origins ?? []), ...(b.origins ?? [])])];
  return {
    ...joined,
    ...(ref ? { ref } : {}),
    ...(origins.length ? { origins } : {}),
    ...(a.shellOpt || b.shellOpt ? { shellOpt: true } : {}),
    ...(a.pathLike && b.pathLike ? { pathLike: true } : {}),
  };
}

/**
 * Runs branches of an if/else from the same starting environment and merges the environments of the branches
 * that fall through (an assignment in one branch must not erase what the other path holds). `includeFallThrough`
 * adds the "no branch taken" path when there is no else.
 */
export function mergeBranches(
  env: Map<string, Value>,
  branches: (() => boolean)[],
  includeFallThrough: boolean,
): boolean[] {
  const start = new Map(env);
  const outcomes: Map<string, Value>[] = includeFallThrough ? [start] : [];
  const exits = branches.map((run) => {
    env.clear();
    for (const [k, v] of start) env.set(k, v);
    const exited = run();
    if (!exited) outcomes.push(new Map(env));
    return exited;
  });
  env.clear();
  if (outcomes.length === 0) {
    for (const [k, v] of start) env.set(k, v);
    return exits;
  }
  const names = new Set(outcomes.flatMap((o) => [...o.keys()]));
  for (const name of names) {
    let merged: Value | undefined;
    for (const o of outcomes) merged = mergeValues(merged, o.get(name));
    if (merged) env.set(name, merged);
  }
  return exits;
}

export function isTainted(v: Value | undefined): boolean {
  return (v?.taints.length ?? 0) > 0;
}

export function withStep(v: Value, step: Step): Value {
  if (!isTainted(v)) return v;
  return {
    ...v,
    taints: v.taints.map((t) =>
      t.steps.length >= MAX_STEPS ? t : { ...t, steps: [...t.steps, step] },
    ),
  };
}

export function sanitizeValue(v: Value, classes: readonly VulnClass[]): Value {
  if (!isTainted(v)) return v;
  return {
    ...v,
    taints: v.taints.map((t) => ({ ...t, sanitized: new Set([...t.sanitized, ...classes]) })),
  };
}

export function line(node: Node): number {
  return node.startPosition.row + 1;
}

export function kids(node: Node | null | undefined): Node[] {
  return (node?.namedChildren ?? []).filter((c) => c.type !== 'comment');
}

/** Strips wrappers that don't change the value: parentheses, TS casts, non-null assertions, await. */
export function unwrap(node: Node): Node {
  let n = node;
  for (;;) {
    if (
      [
        'parenthesized_expression',
        'as_expression',
        'non_null_expression',
        'satisfies_expression',
        'type_assertion',
        'await_expression',
        'await',
      ].includes(n.type)
    ) {
      const inner = kids(n)[0];
      if (!inner) return n;
      n = inner;
    } else {
      return n;
    }
  }
}

/** Reports a finding for each taint on `v` that is not sanitised for `cls`. */
export function checkSink(
  out: RawFinding[],
  cls: VulnClass,
  sinkCall: string,
  v: Value,
  sink: Step,
  rule?: string,
): void {
  // An argument that is also present unspliced is the caller's own statement, edited (sql.replace(re, m => `FROM ${m}`)):
  // a raw-SQL tool, not injection.
  const whole =
    cls === 'SQLI' ? new Set(v.taints.filter((t) => !t.inSql).map(sourceKey)) : undefined;
  for (const t of v.taints) {
    if (t.sanitized.has(cls)) continue;
    if (cls === 'SSRF' && t.urlPathOnly) continue;
    if (whole && (!t.inSql || whole.has(sourceKey(t)))) continue;
    if (t.nonString) continue;
    out.push({
      cls,
      sinkCall,
      sink,
      taint: { ...t, steps: [...t.steps, sink] },
      ...(rule ? { rule } : {}),
    });
  }
}

/** The taint's flags as a short key, for memoising per-call-site analyses (they change what callee sinks report). */
export function flags(t: Taint): string {
  return `${t.viaShell ? 's' : ''}${t.urlPathOnly ? 'u' : ''}${t.nonString ? 'n' : ''}${t.inSql ? 'q' : ''}`;
}

function sourceKey(t: Taint): string {
  return `${t.tool}\u0000${t.param}\u0000${t.source.file}:${t.source.line}`;
}

/** The value with `inSql` cleared: SQL that has been handed to the database (or to a parameterising tag) is reported once. */
export function clearInSql(v: Value): Value {
  if (!v.taints.some((t) => t.inSql)) return v;
  return {
    ...v,
    taints: v.taints.map((t) => {
      const c = { ...t };
      delete c.inSql;
      return c;
    }),
  };
}

/**
 * Literal text that reads as SQL: statement and clause keywords in any case, or upper-case operators. Only decides
 * whether a value spliced into the text is part of a query; the sink must still be a database call.
 */
export function looksLikeSql(text: string): boolean {
  return (
    /\b(select|insert\s+into|update|delete\s+from|replace\s+into|(create|drop|alter)\s+(table|view|index)|truncate|pragma|where|values|order\s+by|group\s+by|having|limit|offset|union|join)\b/i.test(
      text,
    ) || /\b(FROM|AND|OR|SET|LIKE|IN|NOT|IS|AS)\b/.test(text)
  );
}

/** Text before a value that places it where a whole statement goes: nothing, `;`, `EXPLAIN `, `FROM (`, `AS (`. */
const SQL_STATEMENT_SLOT =
  /(^|;)\s*$|\bexplain(\s+analy[sz]e)?(\s+verbose)?\s+$|\b(from|as)\s*\(\s*$/i;

/**
 * True if text already placed before a value fixes the URL's scheme and host, so the value can only land in the path:
 * "<clean>/v2", "https://api.example.com/", "/relative/". Not "https://", "//", or "<clean>" without a slash.
 */
export function fixesUrlOrigin(prefix: string): boolean {
  let rest = prefix.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  const hadScheme = rest.length !== prefix.length;
  if (rest.startsWith('//')) {
    rest = rest.slice(2);
    return /^[^/?#]+[/?#]/.test(rest);
  }
  // Relative path, query or fragment ("/x", "?q=", "#f"), e.g. url += `?${qs}` on an already-built URL.
  if (!hadScheme && /^[/?#]/.test(rest)) return true;
  // "<host>/", "<host>?", "<host>#": the authority is closed.
  return /^[^/?#]+[/?#]/.test(rest);
}

/**
 * Builds the value of a string made from literal text and values (template literal, f-string, '+' chain).
 * Taint in a value that follows an origin-fixing prefix ("<origin>/...") is marked urlPathOnly; taint spliced into
 * SQL text outside a whole-statement slot is marked inSql.
 */
export function concatParts(parts: ({ text: string } | { value: Value })[]): Value {
  const sql = looksLikeSql(parts.map((p) => ('text' in p ? p.text : ' ')).join(''));
  // Position decides: anything after "<origin>/" can only change the path, whoever controls the origin
  // (if the origin itself is tainted, that taint is reported on its own).
  let prefix = '';
  const values: Value[] = [];
  for (const part of parts) {
    if ('text' in part) {
      prefix += part.text;
      continue;
    }
    const v = part.value;
    const pathOnly = fixesUrlOrigin(prefix);
    const inSql = sql && !SQL_STATEMENT_SLOT.test(prefix);
    values.push(
      isTainted(v) && (pathOnly || inSql)
        ? {
            taints: v.taints.map((t) => ({
              ...t,
              ...(pathOnly ? { urlPathOnly: true } : {}),
              ...(inSql ? { inSql: true } : {}),
            })),
          }
        : v,
    );
    prefix += 'X';
  }
  return join(...values);
}

/** True if a regex literal is anchored at both ends (^...$ or \A...\Z), so it constrains the whole input. */
export function isAnchoredRegex(pattern: string): boolean {
  return /^(\^|\\A)/.test(pattern) && /(\$|\\Z|\\z)$/.test(pattern);
}
