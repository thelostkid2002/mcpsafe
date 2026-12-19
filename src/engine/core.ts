// Shared taint model for the language analyzers.
import type { Node } from 'web-tree-sitter';

export type VulnClass = 'CMDI' | 'PATH' | 'SSRF' | 'SQLI' | 'CODE' | 'NET';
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
  /**
   * Placed after server-chosen text or a server-chosen directory (`git log ${x}`, `join(BASE, x)`, `cmd /c ... x`): the
   * server meant to wrap or confine it. Without this, the argument is the whole path or command (ADR-006).
   */
  afterBase?: boolean;
  /**
   * Sanitised for SSRF by a check on the URL's host (an allowlist, an exact hostname, dot-prefixed suffixes), not by a
   * fixed origin. The check sees only the first URL: a client that follows redirects can still be sent elsewhere by an
   * allowed host (ADR-013).
   */
  hostChecked?: boolean;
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
  /** SSRF through browser navigation (`page.goto(url)`): an intended capability when unchecked (ADR-009). */
  navigation?: boolean;
}

/** Rule for a host-checked URL sent with a client that follows redirects (ADR-013). */
export const SSRF_REDIRECT = 'MCPSAFE-SSRF-002';
/** Rule for a tool annotated read-only that writes to a caller-chosen path (ADR-014). */
export const PATH_READONLY_WRITE = 'MCPSAFE-PATH-002';

/** `readOnlyHint: true` (TS) / `readOnlyHint=True`, `"readOnlyHint": True` (Python) in a tool's registration text. */
export function declaresReadOnly(text: string): boolean {
  return /\breadOnlyHint\b['"]?\s*[:=]\s*(true|True)\b/.test(text);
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
      const key = `${t.tool}\u0000${t.param}\u0000${t.source.file}:${t.source.line}\u0000${[...t.sanitized].sort().join()}\u0000${t.viaShell ? 1 : 0}${t.urlPathOnly ? 1 : 0}${t.nonString ? 1 : 0}${t.inSql ? 1 : 0}${t.afterBase ? 1 : 0}${t.hostChecked ? 1 : 0}`;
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

/**
 * Marks taints of elements that follow a shell command flag in an argv list. Only the first item after the flag can be
 * a whole command (`bash -c <cmd>`); later items and spread lists are spliced into it (`cmd /c tool.bat d <x>`).
 */
export function markViaShell(
  elements: { literal?: string; value: Value; spread?: boolean }[],
): Value {
  let afterFlag = false;
  let index = 0;
  const parts: Value[] = [];
  for (const e of elements) {
    if (e.literal !== undefined && SHELL_COMMAND_FLAGS.has(e.literal)) {
      afterFlag = true;
      index = 0;
      continue;
    }
    const spliced = index > 0 || !!e.spread;
    if (afterFlag) index++;
    parts.push(
      afterFlag
        ? {
            taints: e.value.taints.map((t) => ({
              ...t,
              viaShell: true,
              ...(spliced ? { afterBase: true } : {}),
            })),
          }
        : e.value,
    );
  }
  return join(...parts);
}

/** Taints of `v`, marked as placed after a server-chosen base. */
export function markAfterBase(v: Value): Value {
  if (!isTainted(v)) return v;
  return { ...v, taints: v.taints.map((t) => (t.afterBase ? t : { ...t, afterBase: true })) };
}

/**
 * A path built from parts in order (`join(a, b)`, `resolve(a, b)`, `Path(a) / b`): taint in a part that follows a
 * server-chosen part is placed after a base. `isBase` decides what counts as server-chosen.
 */
export function joinPathParts(parts: Value[], isBase: (v: Value) => boolean): Value {
  let base = false;
  const out: Value[] = [];
  for (const v of parts) {
    out.push(base ? markAfterBase(v) : v);
    if (isBase(v)) base = true;
  }
  return join(...out);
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

/**
 * The value with `classes` sanitised. `hostCheck`: the fact came from a check on the URL's host (SSRF only), which
 * leaves redirects open (ADR-013); any other SSRF sanitiser (an exact value, a file:// URL) closes them.
 */
export function sanitizeValue(v: Value, classes: readonly VulnClass[], hostCheck = false): Value {
  if (!isTainted(v)) return v;
  const ssrf = classes.includes('SSRF');
  return {
    ...v,
    taints: v.taints.map((t) => {
      // Already clean for SSRF without a host check: a later host check adds nothing.
      if (hostCheck && t.sanitized.has('SSRF') && !t.hostChecked) return t;
      const out: Taint = { ...t, sanitized: new Set([...t.sanitized, ...classes]) };
      if (ssrf && hostCheck) out.hostChecked = true;
      else if (ssrf) delete out.hostChecked;
      return out;
    }),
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
  navigation?: boolean,
  redirects?: boolean,
  /** Set at a PATH sink that writes: true for tools annotated read-only (ADR-014). */
  readOnlyTool?: (tool: string) => boolean,
): void {
  // An argument that is also present unspliced is the caller's own statement, edited (sql.replace(re, m => `FROM ${m}`)):
  // a raw-SQL tool, not injection.
  const whole =
    cls === 'SQLI' ? new Set(v.taints.filter((t) => !t.inSql).map(sourceKey)) : undefined;
  for (const t of v.taints) {
    // A tool annotated read-only writes where its caller says: reported whether or not the path is confined (ADR-014).
    if (cls === 'PATH' && !t.nonString && readOnlyTool?.(t.tool)) {
      out.push({
        cls,
        sinkCall,
        sink,
        taint: { ...t, steps: [...t.steps, sink] },
        rule: PATH_READONLY_WRITE,
      });
      continue;
    }
    // Host checked, then sent with a client that follows redirects: an allowed host can still redirect (ADR-013).
    const redirected = cls === 'SSRF' && !!redirects && !!t.hostChecked;
    if (t.sanitized.has(cls) && !redirected) continue;
    if (cls === 'SSRF' && t.urlPathOnly) continue;
    if (whole && (!t.inSql || whole.has(sourceKey(t)))) continue;
    if (t.nonString) continue;
    out.push({
      cls,
      sinkCall,
      sink,
      taint: { ...t, steps: [...t.steps, sink] },
      ...(redirected && t.sanitized.has(cls) ? { rule: SSRF_REDIRECT } : rule ? { rule } : {}),
      ...(navigation ? { navigation } : {}),
    });
  }
}

/** The taint's flags as a short key, for memoising per-call-site analyses (they change what callee sinks report). */
export function flags(t: Taint): string {
  return `${t.viaShell ? 's' : ''}${t.urlPathOnly ? 'u' : ''}${t.nonString ? 'n' : ''}${t.inSql ? 'q' : ''}${t.afterBase ? 'b' : ''}${t.hostChecked ? 'h' : ''}`;
}

function sourceKey(t: Taint): string {
  return `${t.tool}\u0000${t.param}\u0000${t.source.file}:${t.source.line}`;
}

/**
 * The tool argument a taint came from, without the tool name (a handler's tool can be named after the check ran).
 * Keys the set of arguments that some check was applied to (ADR-006).
 */
export function argumentKey(t: Taint): string {
  return `${t.param}\u0000${t.source.file}:${t.source.line}`;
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
    ) || /\b(FROM|AND|OR|SET|LIKE|IN|NOT|IS|AS|USE)\b/.test(text)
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
export function concatParts(
  parts: ({ text: string } | { value: Value })[],
  isBase: (v: Value) => boolean = (v) => !isTainted(v),
): Value {
  const sql = looksLikeSql(parts.map((p) => ('text' in p ? p.text : ' ')).join(''));
  // Position decides: anything after "<origin>/" can only change the path, whoever controls the origin
  // (if the origin itself is tainted, that taint is reported on its own).
  let prefix = '';
  // Server-chosen text or value seen so far ("git ", "./exports/", ${BASE}); bare separators and spaces don't count.
  let base = false;
  const values: Value[] = [];
  for (const part of parts) {
    if ('text' in part) {
      prefix += part.text;
      if (/[^\s/\\]/.test(part.text)) base = true;
      continue;
    }
    const v = part.value;
    const pathOnly = fixesUrlOrigin(prefix);
    const inSql = sql && !SQL_STATEMENT_SLOT.test(prefix);
    values.push(
      isTainted(v) && (pathOnly || inSql || base)
        ? {
            taints: v.taints.map((t) => ({
              ...t,
              ...(pathOnly ? { urlPathOnly: true } : {}),
              ...(inSql ? { inSql: true } : {}),
              ...(base ? { afterBase: true } : {}),
            })),
          }
        : v,
    );
    if (isBase(v)) base = true;
    prefix += 'X';
  }
  return join(...values);
}

/** What a regex lets through: `any` when some part matches every character (`.`, `\S`, a negated class). */
interface Permitted {
  any: boolean;
  chars: Set<string>;
  /** A whole range of letters (`a-z`, `\w`), enough to spell any identifier; single listed letters are in `chars`. */
  letters: boolean;
  /** Whitespace including newlines (`\s`, `\n`); a literal space is in `chars`. */
  ws: boolean;
  /** A negative lookahead rules out `..` (`(?!.*\.\.)`). */
  noDotDot: boolean;
  /** Two dots can be adjacent: a repeated atom that lets `.` through (`[\w.]+`), or two such atoms in a row. */
  dotDot: boolean;
  /** The first character can be a path separator. */
  sepFirst: boolean;
  /** `|` outside every group: each alternative is anchored on one side only. */
  topAlternation: boolean;
}

const isSep = (c: string) => c === '/' || c === '\\';

/** Index of the `)` closing the group opened at `open`, or the end of the text. */
function groupEnd(s: string, open: number): number {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    if (s[i] === '\\') i++;
    else if (s[i] === '[') {
      for (i++; i < s.length && s[i] !== ']'; i++) if (s[i] === '\\') i++;
    } else if (s[i] === '(') depth++;
    else if (s[i] === ')' && --depth === 0) return i;
  }
  return s.length;
}

function permitted(body: string): Permitted {
  const p: Permitted = {
    any: false,
    chars: new Set(),
    letters: false,
    ws: false,
    noDotDot: false,
    dotDot: false,
    sepFirst: false,
    topAlternation: false,
  };
  let depth = 0;
  // Until a character that must be present has been read, the next atom can still be the first character.
  let atStart = true;
  // Whether the character just before this point can be a dot, through groups and alternatives.
  let prevDot = false;
  const frames = [{ open: false, ends: false, dot: false }];
  const optional = (next: number) =>
    body[next] === '?' || body[next] === '*' || body.startsWith('{0', next);
  const repeats = (next: number) => {
    if (body[next] === '+' || body[next] === '*') return true;
    const m = /^\{(\d*)(,(\d*))?\}/.exec(body.slice(next));
    if (!m) return false;
    return (m[2] ? (m[3] ? Number(m[3]) : Infinity) : Number(m[1])) > 1;
  };
  /** Adds one atom; `sep` = it can be a path separator, `dot` = it can be a dot. */
  const atom = (sep: boolean, dot: boolean, next: number) => {
    if (atStart && sep) p.sepFirst = true;
    if (!optional(next)) atStart = false;
    if (dot) {
      if (prevDot || repeats(next)) p.dotDot = true;
      for (const f of frames) f.dot = true;
      prevDot = true;
    } else if (!optional(next)) prevDot = false;
  };
  const escape = (c: string, inClass: boolean): boolean => {
    if (c === 'w') p.letters = true;
    else if (c === 's' || 'nrtfv'.includes(c)) p.ws = true;
    else if ('SWDPxuc'.includes(c)) p.any = true;
    else if (c === 'p') p.letters = true;
    else if (c === 'b' && inClass) return false;
    else if (/[dbBAZz0-9k]/.test(c)) return false;
    else p.chars.add(c);
    return isSep(c) || 'SWDPxuc'.includes(c);
  };
  for (let i = 0; i < body.length; i++) {
    const c = body[i] ?? '';
    if (c === '\\') {
      const e = body[++i] ?? '';
      const sep = escape(e, false);
      if (e === 'p' || e === 'P') i = body.indexOf('}', i) === -1 ? i : body.indexOf('}', i);
      if (!/[bBAZz]/.test(e)) atom(sep, e === '.' || 'SWDPxuc'.includes(e), i + 1);
    } else if (c === '[') {
      let j = i + 1;
      const negated = body[j] === '^';
      if (negated) j++;
      let sep = negated;
      let dot = negated;
      if (negated) p.any = true;
      for (let first = true; j < body.length && (first || body[j] !== ']'); j++, first = false) {
        let ch = body[j] ?? '';
        if (ch === '\\') {
          ch = body[++j] ?? '';
          if (escape(ch, true)) sep = true;
          if (ch === '.' || 'SWDPxuc'.includes(ch)) dot = true;
          continue;
        }
        if (body[j + 1] === '-' && body[j + 2] !== undefined && body[j + 2] !== ']') {
          const hi = body[j + 2] ?? '';
          if (/[a-z]/i.test(ch) && /[a-z]/i.test(hi)) p.letters = true;
          else if (!(/\d/.test(ch) && /\d/.test(hi))) {
            // A range over punctuation (`!-~`, `+-9`) holds characters we don't enumerate.
            p.any = true;
            sep = true;
            dot = true;
          }
          j += 2;
          continue;
        }
        p.chars.add(ch);
        if (isSep(ch)) sep = true;
        if (ch === '.') dot = true;
      }
      i = j;
      atom(sep, dot, i + 1);
    } else if (c === '.') {
      p.any = true;
      atom(true, true, i + 1);
    } else if (c === '(') {
      const look = /^\(\?(<?[=!])/.exec(body.slice(i));
      if (look) {
        // A lookaround consumes nothing: what it requires is ignored, what it forbids only matters for `..`.
        const end = groupEnd(body, i);
        if (look[1]?.endsWith('!') && /\\\.\\\.|\\\.\{2/.test(body.slice(i, end)))
          p.noDotDot = true;
        i = end;
        continue;
      }
      const prefix = /^\(\?(:|P?<[^>]*>|[a-zA-Z]+\))/.exec(body.slice(i));
      if (prefix) i += prefix[0].length - 1;
      // `(?i)` is a flag, not a group.
      if (prefix?.[0].endsWith(')')) continue;
      depth++;
      frames.push({ open: prevDot, ends: false, dot: false });
    } else if (c === ')') {
      depth--;
      const f = frames.length > 1 ? frames.pop() : undefined;
      if (f) {
        prevDot ||= f.ends;
        // A repeated group that holds a dot may put two of them side by side: `(\.)+`, `(a?\.)*`.
        if (f.dot && repeats(i + 1)) p.dotDot = true;
        if (optional(i + 1)) prevDot ||= f.open;
      }
    } else if (c === '|') {
      if (depth === 0) p.topAlternation = true;
      // Any alternative can supply the first character, and each starts after what preceded the group.
      atStart = true;
      const f = frames[frames.length - 1];
      if (f) {
        f.ends ||= prevDot;
        prevDot = f.open;
      }
    } else if (c === '{' && /^\{\d*(,\d*)?\}/.test(body.slice(i))) {
      i = body.indexOf('}', i);
    } else if ('*+?^$'.includes(c)) {
      continue;
    } else {
      if (/\s/.test(c) && c !== ' ') p.ws = true;
      else p.chars.add(c);
      atom(isSep(c), false, i + 1);
    }
  }
  return p;
}

/**
 * The classes that matching the whole value against a regex neutralises. Anchors alone prove nothing: `^.*$` matches
 * every string and `^[\w./-]+$` matches `../../etc/passwd`, so the pattern's own characters decide.
 * - not anchored at both ends, a multiline flag, or `^a|b$` (each alternative anchored on one side): nothing
 * - CMDI: no shell metacharacter and no newline
 * - SQLI: no quote, `;`, parenthesis, `=`, whitespace or comment (`/` with `*`)
 * - CODE: nothing that calls (`(` or a backtick), or no range of letters to name something and no `[`
 * - PATH: no path separator; or two dots can never be adjacent and the value cannot start with a separator
 * `implicit` marks anchors the matching function supplies itself (Python `re.fullmatch`, the start of `re.match`).
 */
export function regexCleans(
  pattern: string,
  flags = '',
  implicit: { start?: boolean; end?: boolean } = {},
): VulnClass[] {
  let body = pattern;
  const inline = /^\(\?([a-zA-Z]+)\)/.exec(body);
  if (inline) {
    flags += inline[1];
    body = body.slice(inline[0].length);
  }
  const start = /^(\^|\\A)/.exec(body);
  // `\$` is a literal dollar: the closing anchor must follow an even number of backslashes.
  const end = /(?<!\\)(?:\\\\)*(\$|\\Z|\\z)$/.exec(body);
  if ((!start && !implicit.start) || (!end && !implicit.end)) return [];
  if (start) body = body.slice(start[0].length);
  if (end?.[1]) body = body.slice(0, body.length - end[1].length);
  // With the multiline flag `^` and `$` match at any line, so only an implicit whole-value match still holds.
  if (/m/i.test(flags) && (start || end)) return [];
  const p = permitted(body);
  if (p.topAlternation && (start || end)) return [];
  if (p.any) return [];
  const has = (set: string) => [...set].some((c) => p.chars.has(c));
  const out: VulnClass[] = [];
  if (!p.ws && !has(';|&$`<>()\'"\\')) out.push('CMDI');
  const sep = has('/\\');
  const dotDotOut = p.noDotDot || !p.dotDot;
  if (!sep || (dotDotOut && !p.sepFirst)) out.push('PATH');
  if (!p.ws && !has('\'"`;\\()= ') && !(p.chars.has('/') && p.chars.has('*'))) out.push('SQLI');
  if (!has('(`') || (!p.letters && !p.chars.has('['))) out.push('CODE');
  return out;
}
