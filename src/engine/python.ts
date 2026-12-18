// Taint analysis for Python MCP servers (official SDK FastMCP, standalone fastmcp, low-level Server).
// Sinks: shell commands, filesystem paths, outbound request URLs, SQL text, code evaluation and unsafe deserialisation.
import { posix } from 'node:path';
import type { Node } from 'web-tree-sitter';
import {
  ALL_CLASSES,
  argumentKey,
  CLEAN,
  checkSink,
  declaresReadOnly,
  clearInSql,
  concatParts,
  flags,
  mergeBranches,
  isShellProgram,
  markViaShell,
  regexCleans,
  isTainted,
  join,
  joinPathParts,
  kids,
  line,
  makeTaint,
  renameParam,
  sanitizeValue,
  SHAPE_CLASSES,
  unwrap,
  withStep,
  type RawFinding,
  type Step,
  type Value,
  type VulnClass,
} from './core.js';

const MAX_DEPTH = 12;

interface Sink {
  cls: VulnClass;
  args: number[];
  /** Keyword name for each entry of `args` (same order), e.g. Repo.init(path=...). */
  kw?: (string | undefined)[];
  needsShell?: boolean;
  /** Non-default rule of the class (see RawFinding.rule). */
  rule?: string;
}

const CODE_DESERIALIZE = 'MCPSAFE-CODE-002';

const SINKS: Record<string, Sink> = {};
for (const f of ['run', 'call', 'check_call', 'check_output', 'Popen']) {
  SINKS[`subprocess.${f}`] = { cls: 'CMDI', args: [0], needsShell: true };
}
for (const f of [
  'subprocess.getoutput',
  'subprocess.getstatusoutput',
  'os.system',
  'os.popen',
  'asyncio.create_subprocess_shell',
]) {
  SINKS[f] = { cls: 'CMDI', args: [0] };
}
for (const f of [
  'open',
  'io.open',
  'os.open',
  'os.remove',
  'os.unlink',
  'os.rmdir',
  'os.mkdir',
  'os.makedirs',
  'os.listdir',
  'os.scandir',
  'shutil.rmtree',
  'aiofiles.open',
]) {
  SINKS[f] = { cls: 'PATH', args: [0] };
}
for (const f of ['copy', 'copy2', 'copyfile', 'copytree', 'move'])
  SINKS[`shutil.${f}`] = { cls: 'PATH', args: [0, 1] };
for (const f of ['os.rename', 'os.replace']) SINKS[f] = { cls: 'PATH', args: [0, 1] };
for (const lib of [
  'requests',
  'httpx',
  'httpx.client',
  'httpx.client_follow',
  'requests.session',
  'aiohttp.session',
]) {
  for (const m of ['get', 'post', 'put', 'patch', 'delete', 'head', 'options']) {
    SINKS[`${lib}.${m}`] = { cls: 'SSRF', args: [0], kw: ['url'] };
  }
  SINKS[`${lib}.request`] = { cls: 'SSRF', args: [1], kw: ['url'] };
  SINKS[`${lib}.stream`] = { cls: 'SSRF', args: [1], kw: ['url'] };
}
SINKS['urllib.request.urlopen'] = { cls: 'SSRF', args: [0], kw: ['url'] };
// GitPython: creating or cloning a repository writes to a caller-chosen path. (Opening an existing repo with
// git.Repo(path) is deliberately not a sink: servers like mcp-server-git open caller-chosen repos by design.)
for (const repo of ['git.Repo', 'git.repo.Repo', 'git.repo.base.Repo']) {
  SINKS[`${repo}.init`] = { cls: 'PATH', args: [0], kw: ['path'] };
  SINKS[`${repo}.clone_from`] = { cls: 'PATH', args: [1], kw: ['to_path'] };
}
SINKS['git.Git.clone'] = { cls: 'PATH', args: [1], kw: ['to_path'] };
/** GitPython `repo.index.add(paths)` / `remove`: stages (or deletes) caller-named files, `../` outside the work tree. */
const GIT_INDEX_METHODS = new Set(['add', 'remove']);
for (const f of ['eval', 'exec']) SINKS[f] = { cls: 'CODE', args: [0] };
// sympify / parse_expr evaluate their string input with eval().
for (const f of ['sympy.sympify', 'sympy.core.sympify.sympify'])
  SINKS[f] = { cls: 'CODE', args: [0], kw: ['a'] };
for (const f of ['sympy.parse_expr', 'sympy.parsing.sympy_parser.parse_expr'])
  SINKS[f] = { cls: 'CODE', args: [0], kw: ['s'] };
for (const f of [
  'pickle.loads',
  '_pickle.loads',
  'cPickle.loads',
  'dill.loads',
  'cloudpickle.loads',
  'marshal.loads',
  'jsonpickle.decode',
  'yaml.unsafe_load',
  'yaml.unsafe_load_all',
]) {
  SINKS[f] = { cls: 'CODE', args: [0], rule: CODE_DESERIALIZE };
}
for (const f of ['sqlalchemy.text', 'sqlalchemy.sql.text', 'sqlalchemy.sql.expression.text'])
  SINKS[f] = { cls: 'SQLI', args: [0], kw: ['text'] };
/** yaml.load(s, Loader=...) with a loader that builds arbitrary Python objects (not SafeLoader/FullLoader/BaseLoader). */
const UNSAFE_YAML_LOADER = /(^|\.)(Loader|UnsafeLoader|CLoader|CUnsafeLoader)$/;
/**
 * Methods that run their first argument as SQL (DB-API cursors and connections, asyncpg, aiosqlite, duckdb,
 * SQLAlchemy, pandas, Django). Matched by name, because connections come from `with` blocks, pools and attributes;
 * only taint spliced into SQL text is reported.
 */
const SQL_METHODS = new Set([
  'execute',
  'executemany',
  'executescript',
  'exec_driver_sql',
  'fetch',
  'fetchrow',
  'fetchval',
  'read_sql',
  'read_sql_query',
  'sql',
  'query',
  'raw',
]);
const SQL_KWARGS = ['sql', 'query', 'statement', 'operation'];
/** Project-level helpers that execute the SQL they are given (`conn_mgr.execute_query(session, sql, None)`). */
const SQL_HELPERS = new Set([
  'execute_query',
  'execute_sql',
  'execute_sql_query',
  'exec_query',
  'exec_sql',
  'run_query',
  'run_sql',
]);
/** Driver helpers that quote a value or identifier for SQL. psycopg's sql.Identifier/sql.Literal are matched by ref. */
const SQL_ESCAPERS = new Set([
  'escape_string',
  'escape_literal',
  'escape_identifier',
  'quote_identifier',
  'quote_ident',
  'quote_literal',
]);
/** Builtins we model; anything else unresolved is clean. */
const BUILTIN_REFS = new Set(['open', 'eval', 'exec']);
/**
 * Ref of a client the framework hands the tool (a decorator-injected parameter). What its methods return is the
 * service's data, not an echo of the arguments: a URL taken from an API response is not the caller's (TS: `ext:`).
 */
const EXTERNAL_CLIENT = 'ext:injected';
/** The pattern of `re.compile(P, flags)`, with a multiline flag kept as an inline `(?m)` (it changes what `$` means). */
function compiledPattern(call: Node, pattern: Node): string {
  const multiline = /\b(M|MULTILINE)\b/.test(
    kids(call.childForFieldName('arguments'))
      .slice(1)
      .map((a) => a.text)
      .join(' '),
  );
  return `${multiline ? '(?m)' : ''}${strValue(pattern)}`;
}

/** printf-style placeholders (`%%` is literal text). */
const PERCENT_PLACEHOLDER = /%%|%(\([^)]*\))?[-#0 +]*(\*|\d+)?(\.(\*|\d+))?[diouxXeEfFgGcrsa]/g;
/** str.format fields (`{{` and `}}` are literal braces). */
const FORMAT_FIELD = /\{\{|\}\}|\{[^{}]*\}/g;
// Explicit shell as the program: asyncio.create_subprocess_exec("sh", "-c", cmd), os.execvp("bash", [...]).
const EXEC_VARARGS = new Set(['asyncio.create_subprocess_exec']);
const EXEC_ARGV = new Set(['os.execv', 'os.execvp', 'os.execve', 'os.spawnv', 'os.spawnvp']);

/** Constructors whose instances make HTTP requests. */
const CLIENTS: Record<string, string> = {
  'httpx.Client': 'httpx.client',
  'httpx.AsyncClient': 'httpx.client',
  'requests.Session': 'requests.session',
  'requests.session': 'requests.session',
  'aiohttp.ClientSession': 'aiohttp.session',
};
/**
 * Whether a library's requests follow redirects when the call doesn't say (ADR-013): requests and aiohttp do (except
 * `head`), httpx doesn't unless the client was built with `follow_redirects=True` (`httpx.client_follow`).
 */
const FOLLOWS_BY_DEFAULT: Record<string, boolean> = {
  requests: true,
  'requests.session': true,
  'aiohttp.session': true,
  httpx: false,
  'httpx.client': false,
  'httpx.client_follow': true,
  'urllib.request': true,
};
/** The per-request keyword that turns redirects on or off. */
const REDIRECT_KW: Record<string, string> = {
  requests: 'allow_redirects',
  'requests.session': 'allow_redirects',
  'aiohttp.session': 'allow_redirects',
  httpx: 'follow_redirects',
  'httpx.client': 'follow_redirects',
  'httpx.client_follow': 'follow_redirects',
};

/** Keyword arguments of a call by name. */
function callKwargs(call: Node): Map<string, Node> {
  const out = new Map<string, Node>();
  for (const a of kids(call.childForFieldName('arguments'))) {
    if (a.type !== 'keyword_argument') continue;
    const k = a.childForFieldName('name')?.text;
    const v = a.childForFieldName('value');
    if (k && v) out.set(k, v);
  }
  return out;
}

/**
 * The client ref an HTTP client constructor yields. `httpx.Client(follow_redirects=True)` follows redirects unless an
 * `event_hooks={"request": [...]}` hook sees (and can refuse) every request, redirects included (ADR-013).
 */
function clientRef(libRef: string, call: Node): string | undefined {
  const client = CLIENTS[libRef];
  if (client !== 'httpx.client') return client;
  const kw = callKwargs(call);
  const hooks = kw.get('event_hooks');
  const checksEachRequest = !!hooks && /['"]request['"]|\brequest\s*=/.test(hooks.text);
  return kw.get('follow_redirects')?.text === 'True' && !checksEachRequest
    ? 'httpx.client_follow'
    : client;
}

/**
 * True if an SSRF sink call follows redirects (ADR-013). Only literal settings count: `allow_redirects=flag` is
 * unknown and treated as not following. requests' `hooks={"response": ...}` runs on every hop, so it can check them.
 */
function followsRedirects(ref: string, kw: Map<string, Node>): boolean {
  const dot = ref.lastIndexOf('.');
  const lib = ref.slice(0, dot);
  const method = ref.slice(dot + 1);
  const byDefault = FOLLOWS_BY_DEFAULT[lib];
  if (byDefault === undefined) return false;
  if (kw.get('hooks') && /['"]response['"]|\bresponse\s*=/.test(kw.get('hooks')?.text ?? ''))
    return false;
  const setting = REDIRECT_KW[lib] ? kw.get(REDIRECT_KW[lib]) : undefined;
  if (setting) return setting.text === 'True';
  // requests and aiohttp don't follow redirects for HEAD unless asked; httpx uses the client's setting for every method.
  return byDefault && !(method === 'head' && REDIRECT_KW[lib] === 'allow_redirects');
}

/**
 * True if the response of an SSRF call is looked at for where it ended up: `r = client.get(url)` (or `async with
 * client.stream(...) as r`) and the enclosing function reads `r.url` or `r.history`. That is a re-check of the final
 * host after the redirects (ADR-013); reading it for any other reason is rare enough to accept.
 */
function responseRechecked(call: Node): boolean {
  let n: Node = call;
  while (n.parent && ['await', 'parenthesized_expression'].includes(n.parent.type)) n = n.parent;
  const p = n.parent;
  let name: string | undefined;
  if (p?.type === 'assignment' && p.childForFieldName('right')?.id === n.id)
    name =
      p.childForFieldName('left')?.type === 'identifier'
        ? p.childForFieldName('left')?.text
        : undefined;
  else if (p?.type === 'as_pattern') {
    const target =
      p.childForFieldName('alias') ?? kids(p).find((k) => k.type === 'as_pattern_target');
    name = target?.text;
  }
  if (!name) return false;
  let fn: Node | null = p;
  while (fn && fn.type !== 'function_definition') fn = fn.parent;
  const body = fn?.childForFieldName('body')?.text ?? '';
  return new RegExp(`\\b${name}\\.(url|history)\\b`).test(body);
}

/** pathlib.Path methods that touch the filesystem at the receiver's path. */
const PATH_METHODS = new Set([
  'read_text',
  'read_bytes',
  'write_text',
  'write_bytes',
  'open',
  'unlink',
  'rmdir',
  'iterdir',
  'touch',
  'mkdir',
  'rename',
  'replace',
]);
/** pathlib.Path methods that create, change or remove the receiver's path (ADR-014); `open` depends on its mode. */
const PATH_WRITE_METHODS = new Set([
  'write_text',
  'write_bytes',
  'touch',
  'mkdir',
  'unlink',
  'rmdir',
  'rename',
  'replace',
]);
/** Module-level path functions that create, change or remove their path (every path argument). */
const WRITE_CALLS = new Set([
  'os.remove',
  'os.unlink',
  'os.rmdir',
  'os.mkdir',
  'os.makedirs',
  'os.rename',
  'os.replace',
  'shutil.rmtree',
  'shutil.move',
  'git.Repo.init',
  'git.repo.Repo.init',
  'git.repo.base.Repo.init',
  'git.Repo.clone_from',
  'git.repo.Repo.clone_from',
  'git.repo.base.Repo.clone_from',
  'git.Git.clone',
]);

/** A mode string that writes: `w`, `a`, `x` or `+` (`open(p, "wb")`). A mode we can't read doesn't count. */
function writeMode(mode: Node | undefined): boolean {
  return mode?.type === 'string' && /[wax+]/.test(strValue(mode));
}

/** Does argument `i` of PATH sink `ref` name something the call creates, changes or removes (ADR-014)? */
function writesPath(ref: string, i: number, positional: Node[], modeKw: Node | undefined): boolean {
  if (WRITE_CALLS.has(ref)) return true;
  // shutil.copy*(src, dst): only the destination is written.
  if (/^shutil\.copy/.test(ref)) return i === 1;
  if (ref === 'open' || ref === 'io.open' || ref === 'aiofiles.open')
    return writeMode(positional[1] ?? modeKw);
  if (ref === 'os.open')
    return /\bO_(WRONLY|RDWR|CREAT|TRUNC|APPEND)\b/.test(positional[1]?.text ?? '');
  return false;
}

/** Method names that are also common on str/datetime/dict/SFTP clients: only a filesystem sink on a Path. */
const AMBIGUOUS_PATH_METHODS = new Set(['rename', 'replace', 'mkdir']);
/** pathlib constructors, and Path methods that return another Path. */
const PATH_TYPES = new Set([
  'pathlib.Path',
  'pathlib.PurePath',
  'pathlib.PosixPath',
  'pathlib.WindowsPath',
]);
const PATH_RETURNING_METHODS = new Set([
  'resolve',
  'absolute',
  'expanduser',
  'joinpath',
  'with_name',
  'with_suffix',
  'with_stem',
  'relative_to',
]);
const BOOLEAN_METHODS = new Set([
  'startswith',
  'endswith',
  'isdigit',
  'isalnum',
  'isalpha',
  'fullmatch',
  'match',
  'search',
  'is_relative_to',
  'exists',
  'is_file',
  'is_dir',
]);
/**
 * Calls that test a value (prefix, containment, pattern, character class): an attempted check. A checked argument is
 * never reported as an intended capability, even when the check is not a sanitiser (ADR-006). Not endswith: an
 * extension test says nothing about where a path points.
 */
const CHECK_CALLS = new Set([
  'startswith',
  'is_relative_to',
  'relative_to',
  'relpath',
  'commonpath',
  'commonprefix',
  'fullmatch',
  'match',
  'search',
  'fnmatch',
  'isalnum',
  'isalpha',
  'isdigit',
  'isdecimal',
  'isnumeric',
  'isidentifier',
  'isascii',
]);
/** os.path.join and friends: later arguments sit under the earlier ones. */
const PATH_JOINERS = new Set(['os.path.join', 'posixpath.join', 'ntpath.join']);
const CLEAN_FUNCTIONS = new Set([
  'len',
  'int',
  'float',
  'bool',
  'isinstance',
  'hasattr',
  'any',
  'all',
  'shlex.quote',
]);
const HOST_ATTRS = new Set(['hostname', 'netloc', 'host']);
const CLEAN_TYPES = /^(int|float|bool|Context|.*\bContext)$/;

function strValue(node: Node): string {
  return kids(node)
    .filter((k) => k.type === 'string_content')
    .map((k) => k.text)
    .join('');
}

/**
 * `fmt % values` / `fmt.format(...)`: the format's literal text with the values at their placeholders, so concatParts
 * can tell where each value lands. `valueAt` maps the i-th placeholder (and its text) to a value.
 */
function formatParts(
  fmt: string,
  placeholder: RegExp,
  valueAt: (i: number, field: string) => Value,
): ({ text: string } | { value: Value })[] {
  const parts: ({ text: string } | { value: Value })[] = [];
  let last = 0;
  let i = 0;
  for (const m of fmt.matchAll(placeholder)) {
    if (m[0] === '%%' || m[0] === '{{' || m[0] === '}}') continue;
    parts.push({ text: fmt.slice(last, m.index) }, { value: valueAt(i++, m[0]) });
    last = m.index + m[0].length;
  }
  parts.push({ text: fmt.slice(last) });
  return parts;
}

function identName(node: Node | null | undefined): string | undefined {
  if (!node) return undefined;
  const n = unwrap(node);
  return n.type === 'identifier' ? n.text : undefined;
}

function operators(node: Node): string[] {
  return node.children.filter((c) => !c.isNamed).map((c) => c.text);
}

interface FnDef {
  id: string;
  mod: Module;
  name: string;
  node: Node;
}

/** Key under which a call's `**dict` arguments travel in its kwargs. */
const SPLAT = '**';

/** `*args` / `**kwargs` parameters (typed or not). */
function splatKind(p: Node): '*' | '**' | undefined {
  const n =
    p.type === 'list_splat_pattern' || p.type === 'dictionary_splat_pattern'
      ? p
      : kids(p).find(
          (k) => k.type === 'list_splat_pattern' || k.type === 'dictionary_splat_pattern',
        );
  return n?.type === 'dictionary_splat_pattern'
    ? '**'
    : n?.type === 'list_splat_pattern'
      ? '*'
      : undefined;
}

interface Module {
  rel: string;
  root: Node;
  imports: Map<string, { module: string; name: string }>;
  functions: Map<string, FnDef>;
  classes: Map<string, Map<string, FnDef>>;
  /** Base classes of each class, as written (`AttachmentsMixin`, `base.Client`). */
  bases: Map<string, Node[]>;
  regexes: Map<string, string>;
  env?: Map<string, Value>;
}

interface Ctx {
  mod: Module;
  env: Map<string, Value>;
  depth: number;
  tool: string;
  returns: Value[];
  /** Initialiser of each local, so `ok = check(x); if not ok: raise` can be reasoned about. */
  defs?: Map<string, Node>;
  /** Summary mode: names derived from the function's (tainted) parameters, instead of a taint env. */
  taintedNames?: Set<string>;
  guardDepth?: number;
  /** The function being summarised and its local derivations (for configuration-switch detection). */
  scope?: { node: Node; deriv: Map<string, Set<string>> };
  /** The function whose body runs in this context (for names captured from enclosing functions). */
  fnNode?: Node;
  /** Parameters the caller passed a string literal for (`self.call_tool("get_db_table_list", args)`). */
  literals?: Map<string, string>;
}

type Summary = Map<number, Set<VulnClass>>;
/**
 * What a validator summary describes: 'pred' = facts when it returns truthy, 'assert' = facts when it returns at all,
 * 'key:<k>' = facts when the dict it returns has a truthy `k` (`{"valid": False, "error": ...}` on the reject path).
 */
type Kind = 'pred' | 'assert' | `key:${string}`;

/** Variable names in an expression; attribute and keyword names are not variables (`path` in os.path.realpath(root)). */
function identifiers(node: Node): string[] {
  const out = node.type === 'identifier' ? [node.text] : [];
  for (const d of node.descendantsOfType('identifier')) {
    const p = d?.parent;
    if (!d || !p) continue;
    if (p.type === 'attribute' && p.childForFieldName('attribute')?.id === d.id) continue;
    if (p.type === 'keyword_argument' && p.childForFieldName('name')?.id === d.id) continue;
    out.push(d.text);
  }
  return out;
}

function isFalsy(node: Node): boolean {
  const n = unwrap(node);
  return ['false', 'none'].includes(n.type) || n.text === '0' || n.text === '""' || n.text === "''";
}

function exceptClausesRaise(tryNode: Node): boolean {
  const handlers = kids(tryNode).filter((k) => k.type === 'except_clause');
  return (
    handlers.length > 0 &&
    handlers.every((h) => {
      const blk = kids(h).find((b) => b.type === 'block');
      const last = blk && kids(blk)[kids(blk).length - 1];
      return last?.type === 'raise_statement';
    })
  );
}

type Facts = Map<string, Set<VulnClass>>;
type Shape = 'noSep' | 'notDotDot' | 'noDotDotPart' | 'notAbs';

const union = (a: Facts, b: Facts): Facts => {
  const out = new Map(a);
  for (const [k, v] of b) out.set(k, new Set([...(out.get(k) ?? []), ...v]));
  return out;
};
const inter = (a: Facts, b: Facts): Facts => {
  const out: Facts = new Map();
  for (const [k, v] of a) {
    const both = [...v].filter((c) => b.get(k)?.has(c));
    if (both.length) out.set(k, new Set(both));
  }
  return out;
};
const fact = (name: string | undefined, classes: readonly VulnClass[]): Facts =>
  name ? new Map([[name, new Set(classes)]]) : new Map();

export class PyAnalyzer {
  private readonly modules = new Map<string, Module>();
  private readonly fns = new Map<string, FnDef>();
  private readonly memo = new Map<string, Value>();
  /** C3 method resolution order of each user class, by id (`file#Cls`). */
  private readonly mros = new Map<string, string[]>();
  /** Instance field types (`file#Cls.key` → `inst:` of a user class), see fieldInstance. */
  private readonly fieldTypes = new Map<string, Value | undefined>();
  /** Some module dispatches the MCP `"tools/call"` method itself (ADR-008); computed on first use. */
  private servesMcp: boolean | undefined;
  private readonly stack: string[] = [];
  private readonly summaries = new Map<string, Summary>();
  private readonly summarizing = new Set<string>();
  readonly findings: RawFinding[] = [];
  /** Tool arguments some check was applied to, by argumentKey (ADR-006). */
  readonly checkedArgs = new Set<string>();
  /** Tools whose decorator sets `readOnlyHint=True` (ADR-014). */
  private readonly readOnlyTools = new Set<string>();

  /** Server-chosen when building a path or command: clean, sanitised for PATH, or a checked argument (ADR-006). */
  private readonly isBase = (v: Value): boolean =>
    v.taints.every((t) => t.sanitized.has('PATH') || this.checkedArgs.has(argumentKey(t)));

  private noteCheck(...values: (Value | undefined)[]): void {
    for (const v of values) for (const t of v?.taints ?? []) this.checkedArgs.add(argumentKey(t));
  }

  addFile(rel: string, root: Node): void {
    const mod: Module = {
      rel,
      root,
      imports: new Map(),
      functions: new Map(),
      classes: new Map(),
      bases: new Map(),
      regexes: new Map(),
    };
    this.modules.set(rel, mod);
    for (const stmt of kids(root)) this.index(mod, stmt);
  }

  analyze(): RawFinding[] {
    // Tool names marked read-only anywhere, before any tool body is analysed (ADR-014).
    for (const mod of this.modules.values())
      for (const call of mod.root.descendantsOfType('call'))
        if (call) this.noteReadOnlyToolCall(call);
    for (const mod of this.modules.values()) {
      for (const dd of mod.root.descendantsOfType('decorated_definition')) {
        if (dd) this.analyzeDecorated(mod, dd);
      }
      for (const call of mod.root.descendantsOfType('call')) {
        if (call) this.analyzeToolCallForm(mod, call);
      }
    }
    return this.findings;
  }

  // ------------------------------------------------------------------ indexing

  private index(mod: Module, stmt: Node): void {
    switch (stmt.type) {
      case 'import_statement':
        for (const k of kids(stmt)) {
          if (k.type === 'dotted_name')
            mod.imports.set(k.text.split('.')[0] ?? k.text, {
              module: k.text.split('.')[0] ?? k.text,
              name: '*',
            });
          if (k.type === 'aliased_import') {
            const name = k.childForFieldName('name')?.text;
            const alias = k.childForFieldName('alias')?.text;
            if (name && alias) mod.imports.set(alias, { module: name, name: '*' });
          }
        }
        return;
      case 'import_from_statement': {
        const moduleNode = stmt.childForFieldName('module_name');
        if (!moduleNode) return;
        for (const k of kids(stmt)) {
          if (k.id === moduleNode.id) continue;
          if (k.type === 'dotted_name')
            mod.imports.set(k.text, { module: moduleNode.text, name: k.text });
          if (k.type === 'aliased_import') {
            const name = k.childForFieldName('name')?.text;
            const alias = k.childForFieldName('alias')?.text;
            if (name && alias) mod.imports.set(alias, { module: moduleNode.text, name });
          }
        }
        return;
      }
      case 'decorated_definition': {
        const def = stmt.childForFieldName('definition');
        if (def) this.index(mod, def);
        return;
      }
      case 'try_statement': {
        // try: from .helpers import f / except ImportError: from helpers import f (package vs script layout).
        // The try body's imports win; a fallback only adds names the body didn't bind.
        for (const s of kids(stmt.childForFieldName('body'))) {
          if (s.type === 'import_statement' || s.type === 'import_from_statement')
            this.index(mod, s);
        }
        for (const clause of kids(stmt).filter((k) => k.type === 'except_clause')) {
          const fallback: Module = { ...mod, imports: new Map() };
          for (const s of kids(kids(clause).find((b) => b.type === 'block'))) {
            if (s.type === 'import_statement' || s.type === 'import_from_statement')
              this.index(fallback, s);
          }
          for (const [name, imp] of fallback.imports)
            if (!mod.imports.has(name)) mod.imports.set(name, imp);
        }
        return;
      }
      case 'function_definition': {
        const name = stmt.childForFieldName('name')?.text;
        if (name) this.registerFn(mod, name, `${mod.rel}#${name}`, stmt);
        return;
      }
      case 'class_definition': {
        const name = stmt.childForFieldName('name')?.text;
        if (!name) return;
        const methods = new Map<string, FnDef>();
        for (let m of kids(stmt.childForFieldName('body'))) {
          // PAT = re.compile(r"...") in the class body, read as cls.PAT / self.PAT / Cls.PAT.
          const a = m.type === 'expression_statement' ? kids(m)[0] : undefined;
          const right = a?.type === 'assignment' ? a.childForFieldName('right') : null;
          const left = a?.childForFieldName('left');
          if (
            left?.type === 'identifier' &&
            right?.type === 'call' &&
            /(^|\.)compile$/.test(right.childForFieldName('function')?.text ?? '')
          ) {
            const pattern = kids(right.childForFieldName('arguments'))[0];
            if (pattern?.type === 'string')
              for (const owner of ['cls', 'self', name])
                mod.regexes.set(`${owner}.${left.text}`, compiledPattern(right, pattern));
          }
          if (m.type === 'decorated_definition') m = m.childForFieldName('definition') ?? m;
          const mname =
            m.type === 'function_definition' ? m.childForFieldName('name')?.text : undefined;
          if (mname) {
            const fn: FnDef = {
              id: `${mod.rel}#${name}.${mname}`,
              mod,
              name: `${name}.${mname}`,
              node: m,
            };
            this.fns.set(fn.id, fn);
            methods.set(mname, fn);
          }
        }
        mod.classes.set(name, methods);
        mod.bases.set(
          name,
          kids(stmt.childForFieldName('superclasses')).filter(
            (b) => b.type === 'identifier' || b.type === 'attribute',
          ),
        );
        return;
      }
      case 'expression_statement': {
        const a = kids(stmt)[0];
        if (a?.type !== 'assignment') return;
        const left = a.childForFieldName('left');
        const right = a.childForFieldName('right');
        // NAME = re.compile(r"...")
        if (
          left?.type === 'identifier' &&
          right?.type === 'call' &&
          /(^|\.)compile$/.test(right.childForFieldName('function')?.text ?? '')
        ) {
          const pattern = kids(right.childForFieldName('arguments'))[0];
          if (pattern?.type === 'string')
            mod.regexes.set(left.text, compiledPattern(right, pattern));
        }
        return;
      }
      default:
        return;
    }
  }

  private registerFn(mod: Module, name: string, id: string, node: Node): FnDef {
    const fn: FnDef = { id, mod, name, node };
    mod.functions.set(name, fn);
    this.fns.set(id, fn);
    return fn;
  }

  private resolveModule(from: Module, spec: string): Module | undefined {
    const dots = /^\.*/.exec(spec)?.[0].length ?? 0;
    const path = spec.slice(dots).split('.').join('/');
    const bases: string[] = [];
    if (dots > 0) {
      let dir = posix.dirname(from.rel);
      for (let i = 1; i < dots; i++) dir = posix.dirname(dir);
      bases.push(dir);
    } else {
      // Absolute import: the package root may be the scan root, src/, or any ancestor of the importing file
      // (src-layout projects: `from pkg.mod import f` with code under src/pkg/).
      bases.push('.', 'src');
      for (let dir = posix.dirname(from.rel); dir !== '.' && dir !== '/'; dir = posix.dirname(dir))
        bases.push(dir);
    }
    for (const base of bases) {
      for (const cand of [`${path}.py`, `${path}/__init__.py`]) {
        const m = this.modules.get(posix.normalize(posix.join(base, cand)));
        if (m) return m;
      }
    }
    return undefined;
  }

  private moduleEnv(mod: Module): Map<string, Value> {
    if (mod.env) return mod.env;
    mod.env = new Map();
    const ctx: Ctx = { mod, env: mod.env, depth: 0, tool: '*', returns: [] };
    for (const stmt of kids(mod.root)) {
      if (stmt.type === 'expression_statement' && kids(stmt)[0]?.type === 'assignment')
        this.exec(stmt, ctx);
    }
    return mod.env;
  }

  private symbol(mod: Module, name: string, seen = new Set<string>()): Value | undefined {
    const fn = mod.functions.get(name);
    if (fn) return { taints: [], ref: `user:${fn.id}` };
    if (mod.classes.has(name)) return { taints: [], ref: `class:${mod.rel}#${name}` };
    const imp = mod.imports.get(name);
    if (!imp) return undefined;
    const target = this.resolveModule(mod, imp.module);
    if (target) {
      if (imp.name === '*') return { taints: [], ref: `usermod:${target.rel}` };
      // Re-exports can form a cycle (a package __init__ and a module importing each other's name).
      const key = `${target.rel}#${imp.name}`;
      if (seen.has(key)) return CLEAN;
      seen.add(key);
      return this.symbol(target, imp.name, seen) ?? this.moduleEnv(target).get(imp.name) ?? CLEAN;
    }
    if (imp.module.startsWith('.')) return CLEAN;
    return { taints: [], ref: imp.name === '*' ? imp.module : `${imp.module}.${imp.name}` };
  }

  private lookup(name: string, ctx: Ctx): Value {
    const local = ctx.env.get(name);
    if (local) return local;
    const menv = this.moduleEnv(ctx.mod);
    if (menv !== ctx.env) {
      const v = menv.get(name);
      if (v) return v;
    }
    const sym = this.symbol(ctx.mod, name);
    if (sym) return sym;
    if (BUILTIN_REFS.has(name)) return { taints: [], ref: name };
    return this.capturedInstance(name, ctx) ?? CLEAN;
  }

  /**
   * `db = Database(path)` in an enclosing function: an instance of a user class that a nested function (e.g. a
   * low-level `@server.call_tool()` handler defined inside `main()`) captures.
   */
  private capturedInstance(name: string, ctx: Ctx): Value | undefined {
    for (let n = ctx.fnNode?.parent ?? null; n; n = n.parent) {
      if (n.type !== 'function_definition') continue;
      // `def _resolve(p): ...` nested in the same enclosing function (PraisonAI's register_cli_tools()).
      for (let d of kids(n.childForFieldName('body'))) {
        if (d.type === 'decorated_definition') d = d.childForFieldName('definition') ?? d;
        if (d.type !== 'function_definition' || d.childForFieldName('name')?.text !== name)
          continue;
        const id = `${ctx.mod.rel}#${n.childForFieldName('name')?.text ?? ''}.<locals>.${name}@${d.startIndex}`;
        if (!this.fns.has(id)) this.fns.set(id, { id, mod: ctx.mod, name, node: d });
        return { taints: [], ref: `user:${id}` };
      }
      // `self` of the method a tool is nested in (`def register(self, mcp): @mcp.tool() def t(...): self.run(...)`).
      const cls = n.parent?.type === 'block' ? n.parent.parent : null;
      const first = this.params(n)[0]?.name;
      const clsName = cls?.type === 'class_definition' ? cls.childForFieldName('name')?.text : '';
      if (clsName && first === name && (name === 'self' || name === 'cls'))
        return {
          taints: [],
          ref: `${name === 'self' ? 'inst' : 'class'}:${ctx.mod.rel}#${clsName}`,
        };
      for (const a of n.descendantsOfType('assignment')) {
        if (a?.childForFieldName('left')?.text !== name) continue;
        const right = a.childForFieldName('right');
        const call = right ? unwrap(right) : undefined;
        const callee = call?.type === 'call' ? call.childForFieldName('function') : null;
        const cls = callee?.type === 'identifier' ? this.symbol(ctx.mod, callee.text) : undefined;
        if (cls?.ref?.startsWith('class:'))
          return { taints: [], ref: `inst:${cls.ref.slice('class:'.length)}` };
      }
    }
    return undefined;
  }

  private member(v: Value, key: string): Value {
    const field = v.fields?.get(key);
    if (field) return field;
    if (isTainted(v)) return { taints: v.taints.map((t) => renameParam(t, key)) };
    if (v.ref?.startsWith('usermod:')) {
      const mod = this.modules.get(v.ref.slice('usermod:'.length));
      return (mod && (this.symbol(mod, key) ?? this.moduleEnv(mod).get(key))) ?? CLEAN;
    }
    if (v.ref?.startsWith('inst:')) {
      const field = this.fieldInstance(v.ref.slice('inst:'.length), key);
      if (field) return field;
    }
    // Cls.method, e.g. a module alias `validate_identifier = SQLSecurityUtils.validate_identifier`.
    if (v.ref?.startsWith('class:')) {
      const method = this.instMethod(`inst:${v.ref.slice('class:'.length)}`, key);
      if (method) return { taints: [], ref: `user:${method.id}` };
    }
    if (v.ref && !v.ref.startsWith('user:')) return { taints: [], ref: `${v.ref}.${key}` };
    return CLEAN;
  }

  /**
   * `self.key` of a user class (`file#Cls`, or a base in its MRO) when every assignment agrees on one user class:
   * `self.key = Cls(...)`, `self.key: Cls`, or `self.key = param` with `param: Cls` in that method.
   */
  private fieldInstance(id: string, key: string): Value | undefined {
    const cacheKey = `${id}.${key}`;
    if (this.fieldTypes.has(cacheKey)) return this.fieldTypes.get(cacheKey);
    this.fieldTypes.set(cacheKey, undefined);
    const found = new Set<string>();
    let untyped = false;
    let pathTyped = false;
    const clients = new Set<string>();
    for (const cid of this.mro(id)) {
      const [file, cls] = cid.split('#');
      const mod = file ? this.modules.get(file) : undefined;
      for (const method of (mod && cls ? mod.classes.get(cls)?.values() : undefined) ?? []) {
        const self = this.params(method.node)[0]?.name;
        if (!self) continue;
        const params = new Map(this.params(method.node).map((p) => [p.name, p.type]));
        for (const a of method.node.descendantsOfType('assignment')) {
          const left = a?.childForFieldName('left');
          if (
            left?.type !== 'attribute' ||
            left.childForFieldName('object')?.text !== self ||
            left.childForFieldName('attribute')?.text !== key
          )
            continue;
          const type = a?.childForFieldName('type');
          const right = a?.childForFieldName('right');
          const call = right ? unwrap(right) : undefined;
          const callee = call?.type === 'call' ? call.childForFieldName('function') : null;
          let ref: string | undefined;
          if (!type && right?.type === 'none') continue;
          // self.base_dir = Path(base_dir): a pathlib value, so `self.base_dir / name` joins under it.
          // self.session = requests.Session(): an HTTP client, so `self.session.request(...)` is a known call.
          const libRef =
            !type && (callee?.type === 'identifier' || callee?.type === 'attribute')
              ? this.dottedRef(method.mod, callee.text)
              : undefined;
          if (libRef && PATH_TYPES.has(libRef)) {
            pathTyped = true;
            continue;
          }
          const client = libRef && call ? clientRef(libRef, call) : undefined;
          if (client) {
            clients.add(client);
            continue;
          }
          if (type) ref = this.typeClass(method.mod, type.text);
          else if (callee?.type === 'identifier' || callee?.type === 'attribute')
            ref = this.typeClass(method.mod, callee.text);
          else if (right?.type === 'identifier' && params.get(right.text))
            ref = this.typeClass(method.mod, params.get(right.text) as string);
          if (ref) found.add(ref);
          else untyped = true;
        }
      }
    }
    const [only] = found;
    const [client] = clients;
    const kinds = found.size + clients.size + (pathTyped ? 1 : 0);
    const out =
      untyped || kinds !== 1
        ? undefined
        : pathTyped
          ? { taints: [], pathLike: true }
          : client && clients.size === 1
            ? { taints: [], ref: client }
            : found.size === 1 && only
              ? { taints: [], ref: `inst:${only}` }
              : undefined;
    this.fieldTypes.set(cacheKey, out);
    return out;
  }

  /** What a dotted name refers to through the module's imports (`requests.Session` -> its library ref). */
  private dottedRef(mod: Module, dotted: string): string | undefined {
    const [head, ...rest] = dotted.split('.');
    let v = head ? this.symbol(mod, head) : undefined;
    for (const part of rest) v = v ? this.member(v, part) : undefined;
    return v?.ref;
  }

  /** The user class an annotation names (`Cls`, `Optional[Cls]`, `"Cls | None"`, `mod.Cls`), as `file#Cls`. */
  private typeClass(mod: Module, type: string): string | undefined {
    const names = (type.match(/[A-Za-z_][\w.]*/g) ?? []).filter(
      (n) => !['Optional', 'Union', 'None', 'typing.Optional', 'typing.Union'].includes(n),
    );
    if (names.length !== 1 || !names[0]) return undefined;
    const [head, ...rest] = names[0].split('.');
    let v = head ? this.symbol(mod, head) : undefined;
    for (const part of rest) v = v ? this.member(v, part) : undefined;
    return v?.ref?.startsWith('class:') ? v.ref.slice('class:'.length) : undefined;
  }

  // ------------------------------------------------------------------ sources

  private analyzeDecorated(mod: Module, dd: Node): void {
    const def = dd.childForFieldName('definition');
    if (def?.type !== 'function_definition') return;
    const params = this.params(def);
    const decorators = kids(dd).filter((k) => k.type === 'decorator');
    for (const [i, dec] of decorators.entries()) {
      const expr = kids(dec)[0];
      if (!expr) continue;
      const target = expr.type === 'call' ? expr.childForFieldName('function') : expr;
      const attr =
        target?.type === 'attribute' ? target.childForFieldName('attribute')?.text : undefined;
      if (attr === 'tool' || this.isRegistryDecorator(target, mod)) {
        this.runFastmcpTool(mod, def, expr, decorators.slice(i + 1));
        return;
      }
      if (attr === 'call_tool') {
        // Low-level server: (name, arguments) -> arguments dict is attacker-controlled.
        const argsParam = params[1];
        if (!argsParam?.name) return;
        const ctx: Ctx = { mod, env: new Map(), depth: 0, tool: '*', returns: [], fnNode: def };
        ctx.env.set(argsParam.name, { taints: [makeTaint('*', '*', mod.rel, line(def))] });
        this.runBody(def, ctx);
        return;
      }
    }
  }

  /**
   * `types.Tool(name="x", annotations=ToolAnnotations(readOnlyHint=True))` in a low-level server's list_tools reply:
   * the named tool is read-only (ADR-014).
   */
  private noteReadOnlyToolCall(call: Node): void {
    const fn = call.childForFieldName('function');
    if (!/(^|\.)Tool$/.test(fn?.text ?? '')) return;
    const kw = (key: string) =>
      kids(call.childForFieldName('arguments'))
        .find((k) => k.type === 'keyword_argument' && k.childForFieldName('name')?.text === key)
        ?.childForFieldName('value');
    const name = kw('name');
    const ann = kw('annotations');
    if (name?.type === 'string' && ann && declaresReadOnly(ann.text))
      this.readOnlyTools.add(strValue(name));
  }

  /**
   * `@register_tool("name")` of a framework that serves MCP itself (ADR-008): the decorator is a function in the scanned
   * code whose name contains `tool`, and some module dispatches the `"tools/call"` method.
   */
  private isRegistryDecorator(target: Node | null | undefined, mod: Module): boolean {
    if (target?.type !== 'identifier' && target?.type !== 'attribute') return false;
    const ref = this.eval(target, { mod, env: new Map(), depth: 0, tool: '*', returns: [] }).ref;
    const fn = ref?.startsWith('user:') ? this.fns.get(ref.slice(5)) : undefined;
    if (!fn || !/tool/i.test(fn.name.split('.').pop() ?? '')) return false;
    this.servesMcp ??= [...this.modules.values()].some((m) =>
      m.root.descendantsOfType('string').some((n) => n && strValue(n) === 'tools/call'),
    );
    return this.servesMcp;
  }

  /**
   * A FastMCP tool function: every parameter is a tool argument. Tool name = function name unless name="..." is given
   * to the registering call (`@mcp.tool(name=...)` or `mcp.tool(name=...)(fn)`).
   */
  private runFastmcpTool(mod: Module, def: Node, registrar: Node, inner: Node[]): void {
    const params = this.params(def);
    let tool = def.childForFieldName('name')?.text ?? '*';
    if (registrar.type === 'call') {
      const kw = kids(registrar.childForFieldName('arguments')).find(
        (k) => k.type === 'keyword_argument' && k.childForFieldName('name')?.text === 'name',
      );
      // FastMCP's first parameter is the name: @mcp.tool("exec_query", description=...).
      const first = kids(registrar.childForFieldName('arguments'))[0];
      const v = kw?.childForFieldName('value') ?? (first?.type === 'string' ? first : undefined);
      if (v?.type === 'string') tool = strValue(v);
    }
    // @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True)) / annotations={"readOnlyHint": True} (ADR-014).
    if (registrar.type === 'call' && declaresReadOnly(registrar.text)) this.readOnlyTools.add(tool);
    const ctx: Ctx = { mod, env: new Map(), depth: 0, tool, returns: [], fnNode: def };
    const injected = this.injectedParams(params, inner, ctx);
    for (const p of params) {
      if (!p.name || p.name === 'self') continue;
      const clean = (p.type !== undefined && CLEAN_TYPES.test(p.type)) || injected.has(p.name);
      const pathLike = p.type !== undefined && /\bPath\b/.test(p.type);
      ctx.env.set(
        p.name,
        // A parameter a decorator injects is the framework's client (`service.files().get(fileId=x).execute()`).
        injected.has(p.name)
          ? { taints: [], ref: EXTERNAL_CLIENT }
          : clean
            ? CLEAN
            : {
                taints: [makeTaint(tool, p.name, mod.rel, line(def))],
                ...(pathLike ? { pathLike: true } : {}),
              },
      );
    }
    this.runBody(def, ctx);
  }

  /**
   * The call form of the tool decorator, `mcp.tool()(fn)` / `mcp.tool(name="x")(fn)` (mcp-kubernetes-server): `fn`
   * is a function nested in the enclosing function, a module function or an imported one.
   */
  private analyzeToolCallForm(mod: Module, call: Node): void {
    const registrar = call.childForFieldName('function');
    const target = registrar?.type === 'call' ? registrar.childForFieldName('function') : null;
    if (target?.type !== 'attribute' || target.childForFieldName('attribute')?.text !== 'tool')
      return;
    const arg = kids(call.childForFieldName('arguments'));
    if (arg.length !== 1 || arg[0]?.type !== 'identifier') return;
    const name = arg[0].text;
    let def: Node | undefined;
    for (let n = call.parent; n && !def; n = n.parent) {
      if (n.type !== 'function_definition') continue;
      for (const d of n.descendantsOfType('function_definition')) {
        if (d?.childForFieldName('name')?.text === name) def = d;
      }
    }
    if (!def) {
      const ref = this.symbol(mod, name)?.ref;
      def = ref?.startsWith('user:') ? this.fns.get(ref.slice(5))?.node : undefined;
    }
    if (def?.type !== 'function_definition' || !registrar) return;
    const fnMod = this.fns.get(this.symbol(mod, name)?.ref?.slice(5) ?? '')?.mod ?? mod;
    const dd = def.parent?.type === 'decorated_definition' ? def.parent : undefined;
    this.runFastmcpTool(
      fnMod,
      def,
      registrar,
      dd ? kids(dd).filter((k) => k.type === 'decorator') : [],
    );
  }

  /**
   * Parameters supplied by a decorator listed below the tool decorator (it wraps the function before FastMCP reads the
   * signature), not by the MCP caller (ADR-007): the leading unannotated parameters of a signature whose other
   * parameters are annotated, e.g. `service` in `@mcp.tool() @require_service(...) async def f(service, id: str)`.
   * When every such decorator is in the scanned code and none passes the function extra arguments, there are none.
   */
  private injectedParams(
    params: { name?: string; type?: string; node: Node }[],
    inner: Node[],
    ctx: Ctx,
  ): Set<string> {
    const out = new Set<string>();
    // `@require_services([{"param_name": "drive_service"}])`: the decorator names the parameter it injects.
    const named = new Set<string>();
    for (const dec of inner) {
      for (const pair of dec.descendantsOfType('pair')) {
        const key = pair?.childForFieldName('key');
        const value = pair?.childForFieldName('value');
        if (key?.type === 'string' && strValue(key) === 'param_name' && value?.type === 'string')
          named.add(strValue(value));
      }
      for (const kw of dec.descendantsOfType('keyword_argument')) {
        const value = kw?.childForFieldName('value');
        if (kw?.childForFieldName('name')?.text === 'param_name' && value?.type === 'string')
          named.add(strValue(value));
      }
    }
    for (const p of params) if (p.name && named.has(p.name)) out.add(p.name);
    const evidence = inner.map((dec) => {
      const expr = kids(dec)[0];
      const target = expr?.type === 'call' ? expr.childForFieldName('function') : expr;
      const named = target?.type === 'identifier' || target?.type === 'attribute';
      const ref = named ? this.eval(target, ctx).ref : undefined;
      const fn = ref?.startsWith('user:') ? this.fns.get(ref.slice(5)) : undefined;
      return fn ? this.passesExtraArgs(fn.node) : undefined;
    });
    if (!evidence.some((e) => e !== false)) return out;
    const args = params.filter((p) => p.name && p.name !== 'self' && p.name !== 'cls');
    if (!args.some((p) => p.type !== undefined)) return out;
    // Leading parameters without a type hint, or hinted `Any` (`service: Any`): an injected client has no useful type.
    for (const p of args) {
      const untyped = p.type === undefined || /^(typing\.)?Any$/.test(p.type.trim());
      if (!untyped || !['identifier', 'default_parameter', 'typed_parameter'].includes(p.node.type))
        break;
      if (p.name) out.add(p.name);
    }
    return out;
  }

  /** Does a decorator call the wrapped function with more than it received (`func(client, *args, **kwargs)`)? */
  private passesExtraArgs(decorator: Node): boolean {
    const kwargs = new Set(
      decorator
        .descendantsOfType('dictionary_splat_pattern')
        .map((p) => p && identName(kids(p)[0]))
        .filter((n): n is string => !!n),
    );
    for (const call of decorator.descendantsOfType('call')) {
      const args = kids(call?.childForFieldName('arguments'));
      const splat = args.findIndex((a) => a.type === 'list_splat' || a.type === 'dictionary_splat');
      if (splat > 0 || (splat === 0 && args.some((a) => a.type === 'keyword_argument')))
        return true;
      // kwargs.update(...) / kwargs.setdefault(...)
      const fn = call?.childForFieldName('function');
      if (fn?.type === 'attribute' && kwargs.has(identName(fn.childForFieldName('object')) ?? ''))
        return true;
    }
    // kwargs["service"] = client
    return decorator.descendantsOfType('assignment').some((a) => {
      const left = a?.childForFieldName('left');
      return (
        left?.type === 'subscript' && kwargs.has(identName(left.childForFieldName('value')) ?? '')
      );
    });
  }

  // ------------------------------------------------------------------ functions

  private params(fn: Node): { name?: string; type?: string; node: Node }[] {
    return kids(fn.childForFieldName('parameters')).map((p) => {
      if (p.type === 'identifier') return { name: p.text, node: p };
      const splat = kids(p).find(
        (k) => k.type === 'list_splat_pattern' || k.type === 'dictionary_splat_pattern',
      );
      const nameNode =
        p.childForFieldName('name') ??
        kids(p).find((k) => k.type === 'identifier') ??
        (splat && kids(splat).find((k) => k.type === 'identifier'));
      const name = nameNode?.text;
      const type = p.childForFieldName('type')?.text;
      return { ...(name ? { name } : {}), ...(type ? { type } : {}), node: p };
    });
  }

  private runBody(fn: Node, ctx: Ctx): void {
    const body = fn.childForFieldName('body');
    if (body) this.exec(body, ctx);
  }

  private callUser(
    fn: FnDef,
    args: Value[],
    kwargs: Map<string, Value>,
    callNode: Node,
    ctx: Ctx,
    self?: Value,
  ): Value {
    // An unbound @classmethod (`validate = Cls.validate; validate(x)`) still receives its class.
    if (!self && this.isClassmethod(fn))
      self = { taints: [], ref: `class:${fn.id.slice(0, fn.id.lastIndexOf('.'))}` };
    if (ctx.depth >= MAX_DEPTH || this.stack.includes(fn.id))
      return join(...args, ...kwargs.values());
    const sig = [...args, ...kwargs.values()]
      .map((v) =>
        v.taints
          .map(
            (t) =>
              `${t.tool}:${t.param}@${t.source.line}/${[...t.sanitized].sort().join('')}/${flags(t)}`,
          )
          .join(','),
      )
      .join('|');
    const literals = this.literalArgs(fn, callNode, !!self);
    const key = `${fn.id}|${ctx.tool}|${sig}|${[...kwargs.keys()].join(',')}|${[...literals].join(',')}`;
    const cached = this.memo.get(key);
    if (cached) return cached;
    const step: Step = { file: ctx.mod.rel, line: line(callNode), note: `passed to ${fn.name}()` };
    const c: Ctx = {
      mod: fn.mod,
      env: new Map(),
      depth: ctx.depth + 1,
      tool: ctx.tool,
      returns: [],
      fnNode: fn.node,
      ...(literals.size ? { literals } : {}),
    };
    const params = this.params(fn.node);
    const splat = kwargs.get(SPLAT);
    const named = new Set(params.map((p) => p.name));
    let i = 0;
    for (const p of params) {
      if (!p.name) continue;
      if (self && i === 0 && (p.name === 'self' || p.name === 'cls')) {
        c.env.set(p.name, self);
        continue;
      }
      const kind = splatKind(p.node);
      let v: Value;
      if (kind === '**') {
        // **kwargs: the keyword arguments no named parameter took, plus whatever was splatted in.
        const rest = new Map(
          [...(splat?.fields ?? []), ...kwargs].filter(([k]) => k !== SPLAT && !named.has(k)),
        );
        v = { ...join(...rest.values(), splat), ...(rest.size ? { fields: rest } : {}) };
      } else if (kind === '*') {
        v = join(...args.slice(i));
      } else {
        v = kwargs.get(p.name) ?? args[i] ?? (splat ? this.member(splat, p.name) : CLEAN);
        i++;
      }
      c.env.set(p.name, withStep(v, step));
    }
    this.stack.push(fn.id);
    this.runBody(fn.node, c);
    this.stack.pop();
    let joined = join(...c.returns);
    // A factory of our own classes keeps the instance, so its (inherited) methods are followed.
    const inst =
      c.returns.find((r) => r.ref?.startsWith('inst:'))?.ref ?? this.returnInstance(fn)?.ref;
    if (inst && !isTainted(joined)) joined = { ...joined, ref: inst };
    const pathLike = c.returns.length > 0 && c.returns.every((r) => r.pathLike);
    const ret = withStep(pathLike ? { ...joined, pathLike } : joined, {
      file: fn.mod.rel,
      line: line(fn.node),
      note: `returned from ${fn.name}()`,
    });
    this.memo.set(key, ret);
    return ret;
  }

  // ------------------------------------------------------------------ statements

  private exec(node: Node, ctx: Ctx): boolean {
    switch (node.type) {
      case 'block':
      case 'module':
        for (const s of kids(node)) if (this.exec(s, ctx)) return true;
        return false;
      case 'expression_statement': {
        const e = kids(node)[0];
        if (e?.type === 'assignment') this.assign(e, ctx);
        else if (e?.type === 'augmented_assignment') {
          const left = e.childForFieldName('left');
          const v = this.eval(e.childForFieldName('right'), ctx);
          if (left?.type === 'identifier')
            ctx.env.set(left.text, join(this.lookup(left.text, ctx), v));
        } else {
          this.eval(e, ctx);
          const call = e && unwrap(e);
          if (call?.type === 'call') this.applyFacts(this.userFactsAt(call, 'assert', ctx), ctx);
        }
        return false;
      }
      case 'return_statement': {
        const e = kids(node)[0];
        if (e) ctx.returns.push(this.eval(e, ctx));
        return true;
      }
      case 'raise_statement':
        return true;
      case 'if_statement': {
        const cond = node.childForFieldName('condition');
        const cons = node.childForFieldName('consequence');
        if (this.literalTest(cond, ctx) !== undefined) return this.execDispatch(node, ctx);
        if (cond) this.eval(cond, ctx);
        const alternatives = kids(node).filter(
          (k) => k.type === 'elif_clause' || k.type === 'else_clause',
        );
        const hasElse = alternatives.some((a) => a.type === 'else_clause');
        // `if x: validate(x)`: on the path that skips the check x is falsy ("" / None), which carries no payload.
        const truthy = cond?.type === 'identifier' && !alternatives.length ? cond.text : undefined;
        let checked: Value | undefined;
        const [consExits = false, ...altExits] = mergeBranches(
          ctx.env,
          [
            () => {
              const exits = cons ? this.exec(cons, ctx) : false;
              if (truthy) checked = ctx.env.get(truthy);
              return exits;
            },
            ...alternatives.map((alt) => () => {
              const c = alt.childForFieldName('condition');
              if (c) this.eval(c, ctx);
              const body = alt.childForFieldName('consequence') ?? alt.childForFieldName('body');
              return body ? this.exec(body, ctx) : false;
            }),
          ],
          !hasElse,
        );
        const allAltExit = hasElse && altExits.every(Boolean);
        if (truthy && checked && !consExits) ctx.env.set(truthy, checked);
        if (cond && consExits && alternatives.length === 0)
          this.applyFacts(this.neg(cond, ctx), ctx, cond);
        return consExits && allAltExit;
      }
      case 'with_statement': {
        for (const item of node.descendantsOfType('with_item')) {
          const value = item?.childForFieldName('value');
          if (!value) continue;
          if (value.type === 'as_pattern') {
            const v = this.eval(kids(value)[0], ctx);
            const target = value.childForFieldName('alias') ?? kids(value)[1];
            const name = target && (identName(target) ?? kids(target)[0]?.text);
            if (name) ctx.env.set(name, v);
          } else {
            this.eval(value, ctx);
          }
        }
        const body = node.childForFieldName('body');
        return body ? this.exec(body, ctx) : false;
      }
      case 'try_statement': {
        const body = node.childForFieldName('body');
        const bodyExits = body ? this.exec(body, ctx) : false;
        let handlersExit = true;
        for (const k of kids(node)) {
          if (
            k.type === 'except_clause' ||
            k.type === 'finally_clause' ||
            k.type === 'else_clause'
          ) {
            const blk = kids(k).find((b) => b.type === 'block');
            const exits = blk ? this.exec(blk, ctx) : false;
            if (k.type === 'except_clause') handlersExit &&= exits;
          }
        }
        if (body && exceptClausesRaise(node)) this.applyFacts(this.relativeToFacts(body, ctx), ctx);
        return bodyExits && handlersExit;
      }
      case 'for_statement': {
        const left = node.childForFieldName('left');
        const right = this.eval(node.childForFieldName('right'), ctx);
        if (left) this.bind(left, { taints: right.taints }, ctx);
        const body = node.childForFieldName('body');
        if (body) this.exec(body, ctx);
        return false;
      }
      case 'while_statement': {
        this.eval(node.childForFieldName('condition'), ctx);
        const body = node.childForFieldName('body');
        if (body) this.exec(body, ctx);
        return false;
      }
      case 'import_statement':
      case 'import_from_statement': {
        // `import os` inside a function (PraisonAI): bind the names in this scope, resolved like module imports.
        const scratch: Module = { ...ctx.mod, imports: new Map() };
        this.index(scratch, node);
        for (const name of scratch.imports.keys())
          ctx.env.set(name, this.symbol(scratch, name) ?? CLEAN);
        return false;
      }
      case 'function_definition':
      case 'class_definition':
      case 'decorated_definition':
      case 'pass_statement':
        return false;
      default:
        this.eval(node, ctx);
        return false;
    }
  }

  private assign(a: Node, ctx: Ctx): void {
    const left = a.childForFieldName('left');
    const right = a.childForFieldName('right');
    if (!left || !right) return;
    let v = this.eval(right, ctx);
    if (left.type === 'identifier') (ctx.defs ??= new Map()).set(left.text, right);
    const r = unwrap(right);
    if (r.type === 'call') this.applyFacts(this.userFactsAt(r, 'assert', ctx), ctx);
    const origins =
      r.type === 'identifier'
        ? [r.text]
        : r.type === 'call'
          ? kids(r.childForFieldName('arguments'))
              .map((x) => identName(x))
              .filter((n): n is string => n !== undefined)
          : [];
    if (origins.length) v = { ...v, origins };
    if (left.type === 'identifier')
      v = withStep(v, { file: ctx.mod.rel, line: line(a), note: `assigned to ${left.text}` });
    this.bind(left, v, ctx);
  }

  private bind(target: Node, v: Value, ctx: Ctx): void {
    if (target.type === 'identifier') ctx.env.set(target.text, v);
    else if (target.type === 'subscript' || target.type === 'attribute') {
      // xs[i] = v / obj.f = v: the container now (also) holds v.
      const base = identName(
        target.childForFieldName(target.type === 'subscript' ? 'value' : 'object'),
      );
      if (base && isTainted(v)) ctx.env.set(base, join(this.lookup(base, ctx), v));
    } else if (
      ['pattern_list', 'tuple_pattern', 'list_pattern', 'tuple', 'list'].includes(target.type)
    ) {
      for (const k of kids(target)) this.bind(k, { taints: v.taints }, ctx);
    }
  }

  // ------------------------------------------------------------------ guards

  private applyFacts(facts: Facts, ctx: Ctx, cond?: Node): void {
    for (const [name, classes] of facts) {
      const v = ctx.env.get(name);
      if (!v) continue;
      // A fact for SSRF alone comes from a check on the URL's host (ADR-013).
      const host = classes.size === 1 && classes.has('SSRF');
      ctx.env.set(name, sanitizeValue(v, [...classes], host));
      for (const o of v.origins ?? []) {
        const ov = ctx.env.get(o);
        if (ov) ctx.env.set(o, sanitizeValue(ov, [...classes], host));
      }
    }
    const m = cond && ctx.tool === '*' ? /\bname\s*!=\s*['"]([\w.-]+)['"]/.exec(cond.text) : null;
    if (m?.[1]) ctx.tool = m[1];
  }

  private definition(e: Node, ctx: Ctx): Node | undefined {
    if (e.type !== 'identifier' || (ctx.guardDepth ?? 0) >= 4) return undefined;
    return ctx.defs?.get(e.text);
  }

  /** The checked value's variables: the identifier itself, or attacker-derived names inside e.g. p.resolve(). */
  private subjectNames(node: Node, ctx: Ctx): string[] {
    const name = identName(node);
    if (name) return [name];
    const names = identifiers(unwrap(node));
    return ctx.taintedNames
      ? names.filter((n) => ctx.taintedNames?.has(n))
      : names.filter((n) => isTainted(ctx.env.get(n)));
  }

  private subjectFacts(node: Node | null, classes: readonly VulnClass[], ctx: Ctx): Facts {
    let out: Facts = new Map();
    if (node) for (const n of this.subjectNames(node, ctx)) out = union(out, fact(n, classes));
    return out;
  }

  /** `try: p.relative_to(root)` -> p is inside root (callers check that every except clause re-raises). */
  private relativeToFacts(tryBody: Node, ctx: Ctx): Facts {
    let out: Facts = new Map();
    for (const call of tryBody.descendantsOfType('call')) {
      const fn = call?.childForFieldName('function');
      if (fn?.type === 'attribute' && fn.childForFieldName('attribute')?.text === 'relative_to') {
        out = union(out, this.subjectFacts(fn.childForFieldName('object'), ['PATH'], ctx));
      }
    }
    return out;
  }

  private isClean(node: Node, ctx: Ctx): boolean {
    if (ctx.taintedNames) {
      const names = ctx.taintedNames;
      return !identifiers(node).some((n) => names.has(n));
    }
    return !isTainted(this.eval(node, ctx));
  }

  private pos(node: Node, ctx: Ctx): Facts {
    const e = unwrap(node);
    const def = this.definition(e, ctx);
    if (def) return this.pos(def, { ...ctx, guardDepth: (ctx.guardDepth ?? 0) + 1 });
    if (e.type === 'not_operator') {
      const arg = e.childForFieldName('argument');
      return arg ? this.neg(arg, ctx) : new Map();
    }
    if (e.type === 'boolean_operator') {
      const l = e.childForFieldName('left');
      const r = e.childForFieldName('right');
      if (!l || !r) return new Map();
      return e.childForFieldName('operator')?.text === 'or'
        ? inter(this.pos(l, ctx), this.pos(r, ctx))
        : union(union(this.pos(l, ctx), this.pos(r, ctx)), this.shapeFacts(e, true));
    }
    if (e.type === 'comparison_operator') {
      const [l, r] = kids(e);
      const op = operators(e).join(' ');
      if (!l || !r) return new Map();
      if (op === 'in') return this.membership(l);
      if (op === '==') return this.equality(l, r, ctx);
      return new Map();
    }
    const result = this.resultFacts(e, ctx);
    if (result) return result;
    if (e.type === 'call') return this.callFacts(e, ctx);
    return new Map();
  }

  private neg(node: Node, ctx: Ctx): Facts {
    const e = unwrap(node);
    const def = this.definition(e, ctx);
    if (def) return this.neg(def, { ...ctx, guardDepth: (ctx.guardDepth ?? 0) + 1 });
    if (e.type === 'not_operator') {
      const arg = e.childForFieldName('argument');
      return arg ? this.pos(arg, ctx) : new Map();
    }
    if (e.type === 'boolean_operator') {
      const l = e.childForFieldName('left');
      const r = e.childForFieldName('right');
      if (!l || !r) return new Map();
      return e.childForFieldName('operator')?.text === 'or'
        ? union(union(this.neg(l, ctx), this.neg(r, ctx)), this.shapeFacts(e, false))
        : inter(this.neg(l, ctx), this.neg(r, ctx));
    }
    if (e.type === 'comparison_operator') {
      const [l, r] = kids(e);
      const op = operators(e).join(' ');
      if (!l || !r) return new Map();
      if (op === 'not in') return this.membership(l);
      if (op === '!=') return this.equality(l, r, ctx);
    }
    return new Map();
  }

  /**
   * Path checks that only add up in combination (an `or` chain of rejections, as in Vibe-Trading's run_dir):
   * - no separator and not '..' (`"/" in name or name == ".."`): a single file name;
   * - not absolute and no '..' part (`p.is_absolute() or ".." in p.parts`): stays under any base it is joined to.
   */
  private shapeFacts(e: Node, truth: boolean): Facts {
    const shapes = new Map<string, Set<Shape>>();
    this.shapes(e, truth, shapes);
    let out: Facts = new Map();
    for (const [name, s] of shapes) {
      if ((s.has('noSep') && s.has('notDotDot')) || (s.has('notAbs') && s.has('noDotDotPart')))
        out = union(out, fact(name, ['PATH']));
    }
    return out;
  }

  /** Records the shapes known for each variable when `node` evaluates to `truth`. */
  private shapes(node: Node, truth: boolean, out: Map<string, Set<Shape>>): void {
    const e = unwrap(node);
    const add = (n: Node | null | undefined, ...s: Shape[]) => {
      const name = identName(n);
      if (name) out.set(name, new Set([...(out.get(name) ?? []), ...s]));
    };
    // `x.parts` stands for x: a fact about its parts is a fact about the path.
    const pathOf = (n: Node | null | undefined): Node | null | undefined => {
      const u = n && unwrap(n);
      return u?.type === 'attribute' && u.childForFieldName('attribute')?.text === 'parts'
        ? u.childForFieldName('object')
        : u;
    };
    if (e.type === 'not_operator') {
      const arg = e.childForFieldName('argument');
      if (arg) this.shapes(arg, !truth, out);
      return;
    }
    if (e.type === 'boolean_operator') {
      const op = e.childForFieldName('operator')?.text;
      const l = e.childForFieldName('left');
      const r = e.childForFieldName('right');
      if (l && r && ((op === 'and' && truth) || (op === 'or' && !truth))) {
        this.shapes(l, truth, out);
        this.shapes(r, truth, out);
      }
      return;
    }
    if (e.type === 'comparison_operator') {
      const [l, r] = kids(e);
      const op = operators(e).join(' ');
      const absent = (op === 'in' && !truth) || (op === 'not in' && truth);
      if (!absent || l?.type !== 'string') return;
      const lit = strValue(l);
      if (lit === '/' || lit === '\\') add(r, 'noSep');
      // ".." in name (a substring) or ".." in p.parts (a whole part): no '..' part either way.
      if (lit === '..') add(pathOf(r), 'noDotDotPart', 'notDotDot');
      return;
    }
    if (e.type !== 'call' || truth) return;
    // The call is false from here on.
    const fn = e.childForFieldName('function');
    const args = kids(e.childForFieldName('arguments'));
    if (fn?.type === 'attribute') {
      const attr = fn.childForFieldName('attribute')?.text;
      const obj = fn.childForFieldName('object');
      const lit = args[0]?.type === 'string' ? strValue(args[0]) : undefined;
      if (attr === 'is_absolute') add(obj, 'notAbs');
      // os.path.isabs(p)
      else if (attr === 'isabs') add(args[0], 'notAbs');
      // A relative path doesn't start with a separator (POSIX).
      else if (attr === 'startswith' && (lit === '/' || lit === '\\')) add(obj, 'notAbs');
      return;
    }
    // any(part in {"", ".", ".."} for part in p.parts) / any(part == ".." for part in p.parts)
    const gen = e.childForFieldName('arguments');
    if (fn?.text !== 'any' || gen?.type !== 'generator_expression') return;
    const body = gen.childForFieldName('body');
    const clause = kids(gen).find((k) => k.type === 'for_in_clause');
    const loopVar = identName(clause?.childForFieldName('left'));
    if (!loopVar || body?.type !== 'comparison_operator') return;
    const [bl, br] = kids(body);
    const bop = operators(body).join(' ');
    const dotDot =
      (bop === 'in' &&
        ['set', 'tuple', 'list'].includes(br?.type ?? '') &&
        kids(br).some((k) => k.type === 'string' && strValue(k) === '..')) ||
      (bop === '==' && br?.type === 'string' && strValue(br) === '..');
    if (identName(bl) === loopVar && dotDot)
      add(pathOf(clause?.childForFieldName('right')), 'noDotDotPart', 'notDotDot');
  }

  /**
   * `check["valid"]` / `check.get("valid")` where `check = validate(x, ...)` (or `validate(x)["valid"]`) is a user
   * validator's result dict: what holds about x when the key is truthy.
   */
  private resultFacts(e: Node, ctx: Ctx): Facts | undefined {
    let obj: Node | null = null;
    let keyNode: Node | null | undefined;
    if (e.type === 'subscript') {
      obj = e.childForFieldName('value');
      keyNode = e.childForFieldName('subscript');
    } else if (e.type === 'call') {
      const fn = e.childForFieldName('function');
      if (fn?.type !== 'attribute' || fn.childForFieldName('attribute')?.text !== 'get')
        return undefined;
      obj = fn.childForFieldName('object');
      keyNode = kids(e.childForFieldName('arguments'))[0];
    }
    const def = obj?.type === 'identifier' ? ctx.defs?.get(obj.text) : obj;
    const call = def && unwrap(def);
    if (call?.type !== 'call' || keyNode?.type !== 'string') return undefined;
    return this.userFactsAt(call, `key:${strValue(keyNode)}`, ctx);
  }

  /**
   * The value a returned dict literal holds under `key` (later entries win): its node, null if the dict has no such
   * key, undefined if unknown (not a dict literal, or a `**splat` may supply it).
   */
  private resultValue(e: Node, key: string): Node | null | undefined {
    const d = unwrap(e);
    if (d.type !== 'dictionary') return undefined;
    let v: Node | null | undefined = null;
    for (const k of kids(d)) {
      const keyNode = k.type === 'pair' ? k.childForFieldName('key') : null;
      if (k.type === 'dictionary_splat') v = undefined;
      else if (keyNode?.type === 'string' && strValue(keyNode) === key)
        v = k.childForFieldName('value');
    }
    return v;
  }

  private membership(item: Node): Facts {
    const a = unwrap(item);
    if (a.type === 'attribute') {
      const attr = a.childForFieldName('attribute')?.text ?? '';
      if (['hostname', 'netloc', 'host'].includes(attr))
        return fact(identName(a.childForFieldName('object')), ['SSRF']);
      return new Map();
    }
    return fact(identName(a), ALL_CLASSES);
  }

  private equality(l: Node, r: Node, ctx: Ctx): Facts {
    for (const [x, y] of [
      [unwrap(l), unwrap(r)],
      [unwrap(r), unwrap(l)],
    ] as const) {
      // os.path.commonpath([full, root]) == root: every path in the list lies under root.
      if (x.type === 'call' && /commonpath$/.test(x.childForFieldName('function')?.text ?? '')) {
        const list = kids(x.childForFieldName('arguments'))[0];
        let out: Facts = new Map();
        for (const item of kids(list)) out = union(out, fact(identName(item), ['PATH']));
        return out;
      }
      // parsed.hostname == "api.example.com": the URL's host is pinned (parsed = urlsplit(url) carries url along).
      if (
        x.type === 'attribute' &&
        HOST_ATTRS.has(x.childForFieldName('attribute')?.text ?? '') &&
        y.type === 'string' &&
        !kids(y).some((k) => k.type === 'interpolation')
      ) {
        return fact(identName(x.childForFieldName('object')), ['SSRF']);
      }
      if (x.type === 'identifier' && this.isClean(y, ctx)) return fact(x.text, ALL_CLASSES);
    }
    return new Map();
  }

  private callFacts(e: Node, ctx: Ctx): Facts {
    const fn = e.childForFieldName('function');
    const args = kids(e.childForFieldName('arguments')).filter(
      (a) => a.type !== 'keyword_argument',
    );
    const user = this.userFactsAt(e, 'pred', ctx);
    if (user.size) return user;
    if (fn?.type === 'identifier' && fn.text === 'bool' && args[0]) return this.pos(args[0], ctx);
    // any(host.endswith(s) for s in ALLOWED_SUFFIXES)
    const gen = e.childForFieldName('arguments');
    if (fn?.type === 'identifier' && fn.text === 'any' && gen?.type === 'generator_expression') {
      const body = gen.childForFieldName('body');
      const clause = kids(gen).find((k) => k.type === 'for_in_clause');
      const loopVar = identName(clause?.childForFieldName('left'));
      const iter = clause?.childForFieldName('right');
      const bodyFn = body?.type === 'call' ? body.childForFieldName('function') : undefined;
      const bodyArg =
        body?.type === 'call' ? kids(body.childForFieldName('arguments'))[0] : undefined;
      if (
        bodyFn?.type === 'attribute' &&
        bodyFn.childForFieldName('attribute')?.text === 'endswith' &&
        loopVar &&
        identName(bodyArg) === loopVar &&
        iter
      ) {
        return this.hostSuffixFacts(bodyFn.childForFieldName('object'), iter, ctx);
      }
      return new Map();
    }
    if (fn?.type !== 'attribute') return new Map();
    const obj = fn.childForFieldName('object');
    const method = fn.childForFieldName('attribute')?.text;
    if (!obj || !method) return new Map();
    // re.fullmatch(P, x) / re.match(P, x)
    if (obj.text === 're' && (method === 'fullmatch' || method === 'match')) {
      const pattern = args[0]?.type === 'string' ? strValue(args[0]) : undefined;
      // A pattern we can't read (a variable) is taken at its word.
      if (pattern === undefined) return fact(identName(args[1]), SHAPE_CLASSES);
      const multiline = args.slice(2).some((a) => /\b(M|MULTILINE)\b/.test(a.text));
      const cleans = regexCleans(pattern, multiline ? 'm' : '', {
        start: true,
        end: method === 'fullmatch',
      });
      return cleans.length ? fact(identName(args[1]), cleans) : new Map();
    }
    switch (method) {
      case 'fullmatch':
      case 'match': {
        const pattern = this.patternOf(obj);
        if (pattern === undefined) return fact(identName(args[0]), SHAPE_CLASSES);
        const cleans = regexCleans(pattern, '', { start: true, end: method === 'fullmatch' });
        return cleans.length ? fact(identName(args[0]), cleans) : new Map();
      }
      case 'is_relative_to':
        return this.subjectFacts(obj, ['PATH'], ctx);
      case 'endswith':
        return args[0] ? this.hostSuffixFacts(obj, args[0], ctx) : new Map();
      case 'startswith':
        if (args[0] && /\bsep\b|\/['"]\s*$/.test(args[0].text))
          return this.subjectFacts(obj, ['PATH'], ctx);
        return new Map();
      default:
        return new Map();
    }
  }

  // ------------------------------------------------------------------ validator summaries

  private userFactsAt(call: Node, kind: Kind, ctx: Ctx): Facts {
    const fnNode = call.childForFieldName('function');
    if (!fnNode) return new Map();
    const scope = { ...ctx, env: ctx.taintedNames ? new Map<string, Value>() : ctx.env };
    let ref: string | undefined;
    if (fnNode.type === 'identifier') ref = this.lookup(fnNode.text, scope).ref;
    else if (fnNode.type === 'attribute') {
      const obj = fnNode.childForFieldName('object');
      const attr = fnNode.childForFieldName('attribute')?.text;
      if (obj?.type === 'identifier' && attr) {
        const base = this.lookup(obj.text, scope);
        if (base.ref?.startsWith('usermod:') || base.ref?.startsWith('class:'))
          ref = this.member(base, attr).ref;
        else if (base.ref?.startsWith('inst:')) {
          const method = this.instMethod(base.ref, attr);
          if (method) ref = `user:${method.id}`;
        }
      }
    }
    const fn = ref?.startsWith('user:') ? this.fns.get(ref.slice(5)) : undefined;
    if (!fn) return new Map();
    const args = kids(call.childForFieldName('arguments')).filter(
      (a) => a.type !== 'keyword_argument',
    );
    const argNames = args.map((a) => {
      const names = identifiers(unwrap(a));
      return ctx.taintedNames
        ? names.filter((n) => ctx.taintedNames?.has(n))
        : names.filter((n) => isTainted(ctx.env.get(n)));
    });
    // A guard on a user validator's verdict is an attempted check, whatever the validator tests (ADR-006).
    if (kind !== 'assert' && !ctx.taintedNames)
      this.noteCheck(...argNames.flat().map((n) => ctx.env.get(n)));
    const summary = this.summary(
      fn,
      kind,
      argNames.map((n) => n.length > 0),
    );
    let out: Facts = new Map();
    for (const [i, classes] of summary) {
      for (const n of argNames[i] ?? []) out = union(out, fact(n, [...classes]));
    }
    return out;
  }

  private summary(fn: FnDef, kind: Kind, tainted: boolean[]): Summary {
    const key = `${fn.id}|${kind}|${tainted.map((t) => (t ? 1 : 0)).join('')}`;
    const cached = this.summaries.get(key);
    if (cached) return cached;
    if (this.summarizing.has(fn.id)) return new Map();

    const params = this.params(fn.node)
      .map((p) => p.name)
      .filter((n, i) => !(i === 0 && fn.name.includes('.') && (n === 'self' || n === 'cls')));
    const deriv = new Map<string, Set<string>>();
    const defs = new Map<string, Node>();
    for (const a of fn.node.descendantsOfType('assignment')) {
      const left = a?.childForFieldName('left');
      const right = a?.childForFieldName('right');
      if (!left || !right) continue;
      for (const n of left.type === 'identifier' ? [left.text] : identifiers(left)) {
        deriv.set(n, new Set([...(deriv.get(n) ?? []), ...identifiers(right)]));
        defs.set(n, right);
      }
    }
    // Only parameters that carry attacker data at this call site; the rest (roots, allowlists) are trusted.
    const taintedNames = new Set(params.filter((p, i): p is string => !!p && !!tainted[i]));
    for (let changed = true; changed;) {
      changed = false;
      for (const [name, from] of deriv) {
        if (!taintedNames.has(name) && [...from].some((f) => taintedNames.has(f))) {
          taintedNames.add(name);
          changed = true;
        }
      }
    }
    const reaches = (name: string): Set<number> => {
      const out = new Set<number>();
      const seen = new Set<string>();
      const visit = (n: string) => {
        if (seen.has(n)) return;
        seen.add(n);
        params.forEach((p, i) => p === n && out.add(i));
        for (const f of deriv.get(n) ?? []) visit(f);
      };
      visit(name);
      return out;
    };

    const ctx: Ctx = {
      mod: fn.mod,
      env: new Map(),
      depth: MAX_DEPTH,
      tool: '*',
      returns: [],
      defs,
      taintedNames,
      scope: { node: fn.node, deriv },
    };
    const exits: Facts[] = [];
    this.summarizing.add(fn.id);
    const body = fn.node.childForFieldName('body');
    if (body) {
      const r = this.walk(body, new Map(), ctx, kind, exits, false);
      if (!r.exits && kind === 'assert') exits.push(r.acc);
    }
    this.summarizing.delete(fn.id);

    let result: Summary | undefined;
    for (const facts of exits) {
      const byParam: Summary = new Map();
      for (const [name, classes] of facts) {
        for (const i of reaches(name))
          byParam.set(i, new Set([...(byParam.get(i) ?? []), ...classes]));
      }
      if (!result) {
        result = byParam;
        continue;
      }
      const next: Summary = new Map();
      for (const [i, classes] of result) {
        const both = [...classes].filter((c) => byParam.get(i)?.has(c));
        if (both.length) next.set(i, new Set(both));
      }
      result = next;
    }
    const summary = result ?? new Map();
    this.summaries.set(key, summary);
    return summary;
  }

  /**
   * Is `cond` a configuration switch of this validator (e.g. `allowedDirs.length === 0`, `root is None`)? It must involve no
   * attacker data, and its variables (or values derived from them) must be used elsewhere in the function together with
   * attacker data, i.e. they are what the input is checked against. An unrelated flag (`process.env.UNSAFE`) is a bypass.
   */
  private isConfigSwitch(cond: Node, ctx: Ctx): boolean {
    if (!this.isClean(cond, ctx)) return false;
    const scope = ctx.scope ?? { node: cond.parent ?? cond, deriv: new Map<string, Set<string>>() };
    const config = new Set(identifiers(cond));
    for (let changed = true; changed;) {
      changed = false;
      for (const [name, from] of scope.deriv) {
        if (!config.has(name) && [...from].some((f) => config.has(f))) {
          config.add(name);
          changed = true;
        }
      }
    }
    const tainted = (n: string) =>
      ctx.taintedNames ? ctx.taintedNames.has(n) : isTainted(ctx.env.get(n));
    for (const use of scope.node.descendantsOfType([
      'call',
      'comparison_operator',
      'binary_operator',
    ])) {
      if (!use || (use.startIndex >= cond.startIndex && use.endIndex <= cond.endIndex)) continue;
      const ids = identifiers(use);
      if (ids.some((n) => config.has(n)) && ids.some(tainted)) return true;
    }
    return false;
  }

  /** See TsAnalyzer.walk: facts at each exit; 'assert' ignores branches on configuration-only conditions. */
  private walk(
    node: Node,
    acc: Facts,
    ctx: Ctx,
    kind: Kind,
    out: Facts[],
    skip: boolean,
  ): { exits: boolean; acc: Facts } {
    switch (node.type) {
      case 'block': {
        let a = acc;
        for (const s of kids(node)) {
          const r = this.walk(s, a, ctx, kind, out, skip);
          if (r.exits) return { exits: true, acc: a };
          a = r.acc;
        }
        return { exits: false, acc: a };
      }
      case 'return_statement': {
        const e = kids(node)[0];
        if (!skip) {
          if (kind === 'assert') out.push(acc);
          else if (kind === 'pred') {
            if (e && !isFalsy(e)) out.push(union(acc, this.pos(e, ctx)));
          } else {
            // A falsy return or a dict without the key fails the caller's check (None["valid"] raises).
            const v = e && !isFalsy(e) ? this.resultValue(e, kind.slice(4)) : null;
            if (v === undefined) out.push(acc);
            else if (v && !isFalsy(v)) out.push(union(acc, this.pos(v, ctx)));
          }
        }
        return { exits: true, acc };
      }
      case 'raise_statement':
        return { exits: true, acc };
      case 'if_statement': {
        const cond = node.childForFieldName('condition');
        const cons = node.childForFieldName('consequence');
        if (!cond) return { exits: false, acc };
        // A branch on configuration only (no attacker data) = validator disabled by config; assume it is configured.
        const configOnly = this.isConfigSwitch(cond, ctx);
        const c = cons
          ? this.walk(cons, union(acc, this.pos(cond, ctx)), ctx, kind, out, skip || configOnly)
          : { exits: false, acc };
        const alts = kids(node).filter((k) => k.type === 'elif_clause' || k.type === 'else_clause');
        let allExit = alts.some((a) => a.type === 'else_clause');
        for (const alt of alts) {
          const body = alt.childForFieldName('consequence') ?? alt.childForFieldName('body');
          const r = body
            ? this.walk(body, union(acc, this.neg(cond, ctx)), ctx, kind, out, skip)
            : { exits: false, acc };
          allExit &&= r.exits;
        }
        if (c.exits && alts.length === 0)
          return { exits: false, acc: union(acc, this.neg(cond, ctx)) };
        return { exits: c.exits && allExit, acc };
      }
      case 'try_statement': {
        const body = node.childForFieldName('body');
        const b = body ? this.walk(body, acc, ctx, kind, out, skip) : { exits: false, acc };
        if (body && exceptClausesRaise(node))
          return { exits: b.exits, acc: union(b.acc, this.relativeToFacts(body, ctx)) };
        return { exits: false, acc };
      }
      case 'expression_statement': {
        const e = kids(node)[0];
        const call = e && unwrap(e);
        if (kind === 'assert' && call?.type === 'call')
          return { exits: false, acc: union(acc, this.userFactsAt(call, 'assert', ctx)) };
        return { exits: false, acc };
      }
      case 'for_statement':
      case 'while_statement':
      case 'with_statement': {
        const body = node.childForFieldName('body');
        if (body) this.walk(body, acc, ctx, kind, out, skip);
        return { exits: false, acc };
      }
      default:
        return { exits: false, acc };
    }
  }

  /**
   * `host.endswith(SUFFIXES)` with a trusted list of domain suffixes: the host is allowlisted (SSRF only). Every suffix
   * we can see must start with '.', since "evil-example.com".endswith("example.com") is true.
   */
  private hostSuffixFacts(subject: Node | null, suffixes: Node, ctx: Ctx): Facts {
    if (!subject || !this.isClean(suffixes, ctx)) return new Map();
    const lits = this.stringElements(suffixes, ctx.mod);
    if (!lits || lits.length === 0 || lits.some((s) => !s.startsWith('.'))) return new Map();
    // host.lower() / host.strip(): same host.
    let s = unwrap(subject);
    while (
      s.type === 'call' &&
      /\.(lower|casefold|strip|rstrip)$/.test(s.childForFieldName('function')?.text ?? '')
    ) {
      const inner = s.childForFieldName('function')?.childForFieldName('object');
      if (!inner) break;
      s = unwrap(inner);
    }
    if (s.type === 'attribute') {
      const attr = s.childForFieldName('attribute')?.text ?? '';
      const obj = s.childForFieldName('object');
      return HOST_ATTRS.has(attr) ? this.subjectFacts(obj, ['SSRF'], ctx) : new Map();
    }
    // A plain name must hold a host (host = urlparse(url).hostname): a whole URL can end with any suffix.
    const def = s.type === 'identifier' ? ctx.defs?.get(s.text) : undefined;
    if (!def || !def.descendantsOfType('identifier').some((d) => d && HOST_ATTRS.has(d.text)))
      return new Map();
    return fact(s.text, ['SSRF']);
  }

  /** String literals of a literal str/tuple/list/set, directly or through a module-level constant. */
  private stringElements(node: Node, mod: Module, depth = 0): string[] | undefined {
    const n = unwrap(node);
    if (n.type === 'string') return [strValue(n)];
    if (['tuple', 'list', 'set'].includes(n.type)) {
      const items = kids(n);
      return items.every((k) => k.type === 'string') ? items.map(strValue) : undefined;
    }
    if (
      n.type === 'call' &&
      ['frozenset', 'set', 'tuple'].includes(n.childForFieldName('function')?.text ?? '')
    ) {
      const arg = kids(n.childForFieldName('arguments'))[0];
      return arg ? this.stringElements(arg, mod, depth + 1) : undefined;
    }
    if (n.type !== 'identifier' || depth > 4) return undefined;
    for (const stmt of kids(mod.root)) {
      const a = stmt.type === 'expression_statement' ? kids(stmt)[0] : undefined;
      if (a?.type === 'assignment' && a.childForFieldName('left')?.text === n.text) {
        const right = a.childForFieldName('right');
        return right ? this.stringElements(right, mod, depth + 1) : undefined;
      }
    }
    const imp = mod.imports.get(n.text);
    const target = imp && imp.name !== '*' ? this.resolveModule(mod, imp.module) : undefined;
    if (!target || !imp) return undefined;
    for (const stmt of kids(target.root)) {
      const a = stmt.type === 'expression_statement' ? kids(stmt)[0] : undefined;
      if (a?.type === 'assignment' && a.childForFieldName('left')?.text === imp.name) {
        const right = a.childForFieldName('right');
        return right ? this.stringElements(right, target, depth + 1) : undefined;
      }
    }
    return undefined;
  }

  private patternOf(obj: Node): string | undefined {
    for (const mod of this.modules.values()) {
      const p = mod.regexes.get(obj.text);
      if (p !== undefined) return p;
    }
    return undefined;
  }

  // ------------------------------------------------------------------ expressions

  private eval(node: Node | null | undefined, ctx: Ctx): Value {
    if (!node) return CLEAN;
    switch (node.type) {
      case 'identifier':
        return this.lookup(node.text, ctx);
      case 'string':
        return concatParts(this.stringParts(node, ctx), this.isBase);
      case 'concatenated_string':
        // "SELECT ... " f"WHERE x = '{x}'": adjacent literals are one string.
        return concatParts(
          kids(node).flatMap((k) =>
            k.type === 'string' ? this.stringParts(k, ctx) : [{ value: this.eval(k, ctx) }],
          ),
          this.isBase,
        );
      case 'integer':
      case 'float':
      case 'true':
      case 'false':
      case 'none':
      case 'comparison_operator':
        // `x in ALLOWED`, `'..' in p`: a membership test is an attempted check (ADR-006).
        if (node.children.some((c) => c.type === 'in' || c.type === 'not in'))
          this.noteCheck(...kids(node).map((k) => this.eval(k, ctx)));
        return CLEAN;
      case 'not_operator':
        // `not p.startswith(root)`: the result is a bool, but the check inside counts (ADR-006).
        this.eval(node.childForFieldName('argument'), ctx);
        return CLEAN;
      case 'unary_operator':
      case 'lambda':
        return CLEAN;
      case 'binary_operator': {
        const op = node.childForFieldName('operator')?.text ?? '';
        const l = this.eval(node.childForFieldName('left'), ctx);
        const r = this.eval(node.childForFieldName('right'), ctx);
        if (op === '+') {
          const operands = this.plusOperands(node);
          if (operands.some((o) => o.type === 'string')) {
            return concatParts(
              operands.map((o) =>
                o.type === 'string' && !kids(o).some((k) => k.type === 'interpolation')
                  ? { text: strValue(o) }
                  : { value: this.eval(o, ctx) },
              ),
              this.isBase,
            );
          }
        }
        // "... WHERE id = %s" % (x,): the values land at the placeholders.
        const leftNode = node.childForFieldName('left');
        const rightNode = node.childForFieldName('right');
        const fmt = op === '%' && leftNode ? this.formatString(leftNode, ctx) : undefined;
        if (fmt !== undefined && rightNode) {
          const items =
            rightNode.type === 'tuple' ? kids(rightNode).map((k) => this.eval(k, ctx)) : [];
          return concatParts(
            formatParts(fmt, PERCENT_PLACEHOLDER, (i) => items[i] ?? r),
            this.isBase,
          );
        }
        // Path / "x": still a Path, and x sits under the left side.
        if (op === '/' && (l.pathLike || r.pathLike))
          return { ...joinPathParts([l, r], this.isBase), pathLike: true };
        return ['+', '%', '/'].includes(op) ? join(l, r) : CLEAN;
      }
      case 'boolean_operator': {
        const l = this.eval(node.childForFieldName('left'), ctx);
        const r = this.eval(node.childForFieldName('right'), ctx);
        const j = join(l, r);
        return isTainted(j) ? j : l.ref ? l : r;
      }
      case 'conditional_expression': {
        // quote(x) if x else None: the value is one of the branches, never the condition.
        const [then, cond, otherwise] = kids(node);
        this.eval(cond, ctx);
        return join(this.eval(then, ctx), this.eval(otherwise, ctx));
      }
      case 'parenthesized_expression':
      case 'await':
        return this.eval(kids(node)[0], ctx);
      case 'attribute': {
        const obj = this.eval(node.childForFieldName('object'), ctx);
        const attr = node.childForFieldName('attribute')?.text ?? '';
        if (obj.pathLike && attr === 'parent') return { taints: obj.taints, pathLike: true };
        return this.member(obj, attr);
      }
      case 'subscript': {
        const v = this.eval(node.childForFieldName('value'), ctx);
        const sub = node.childForFieldName('subscript');
        if (sub?.type === 'string') return this.member(v, strValue(sub));
        return { taints: v.taints };
      }
      case 'call':
        return this.evalCall(node, ctx);
      case 'list':
      case 'tuple':
        return markViaShell(
          kids(node).map((k) => ({
            ...(k.type === 'string' ? { literal: strValue(k) } : {}),
            ...(k.type === 'list_splat' ? { spread: true } : {}),
            value: this.eval(k.type === 'list_splat' ? kids(k)[0] : k, ctx),
          })),
        );
      case 'dictionary': {
        // {"cmd": cmd, "target": t}: per-key values, so d["cmd"] (or **d into cmd=) carries only cmd.
        const fields = new Map<string, Value>();
        const vals = kids(node).map((p) => {
          const v = this.eval(p.type === 'pair' ? p.childForFieldName('value') : p, ctx);
          const key = p.type === 'pair' ? p.childForFieldName('key') : null;
          if (key?.type === 'string') fields.set(strValue(key), v);
          return v;
        });
        const joined = join(...vals);
        return fields.size && fields.size === vals.length ? { ...joined, fields } : joined;
      }
      case 'list_comprehension':
      case 'set_comprehension':
      case 'generator_expression':
      case 'dictionary_comprehension': {
        // [f(p) for p in paths if p]: bind the loop variables first (in the comprehension's own scope), then the body.
        const c: Ctx = { ...ctx, env: new Map(ctx.env) };
        for (const k of kids(node)) {
          if (k.type === 'for_in_clause') {
            const left = k.childForFieldName('left');
            const right = this.eval(k.childForFieldName('right'), c);
            if (left) this.bind(left, { taints: right.taints }, c);
          } else if (k.type === 'if_clause') {
            this.eval(kids(k)[0], c);
          }
        }
        const body = node.childForFieldName('body');
        return body?.type === 'pair'
          ? join(this.eval(body.childForFieldName('value'), c))
          : this.eval(body, c);
      }
      default:
        return join(...kids(node).map((k) => this.eval(k, ctx)));
    }
  }

  /** Literal text and interpolated values of one string literal (f-strings included). */
  private stringParts(node: Node, ctx: Ctx): ({ text: string } | { value: Value })[] {
    return node.children
      .filter((k) => k.type !== 'string_start' && k.type !== 'string_end')
      .map((k) =>
        k.type === 'interpolation' ? { value: this.eval(kids(k)[0], ctx) } : { text: k.text },
      );
  }

  /** A format string: a literal without f-string fields, or a local or module-level name bound to one. */
  private formatString(node: Node, ctx: Ctx, depth = 0): string | undefined {
    const n = unwrap(node);
    if (n.type === 'string')
      return kids(n).some((k) => k.type === 'interpolation') ? undefined : strValue(n);
    if (n.type === 'concatenated_string') {
      const parts = kids(n).map((k) => this.formatString(k, ctx, depth));
      return parts.every((p) => p !== undefined) ? parts.join('') : undefined;
    }
    if (n.type !== 'identifier' || depth > 3) return undefined;
    const local = ctx.defs?.get(n.text);
    if (local) return this.formatString(local, ctx, depth + 1);
    if (ctx.env.has(n.text) && ctx.env !== this.moduleEnv(ctx.mod)) return undefined;
    for (const stmt of kids(ctx.mod.root)) {
      const a = stmt.type === 'expression_statement' ? kids(stmt)[0] : undefined;
      if (a?.type === 'assignment' && a.childForFieldName('left')?.text === n.text) {
        const right = a.childForFieldName('right');
        return right ? this.formatString(right, ctx, depth + 1) : undefined;
      }
    }
    return undefined;
  }

  private plusOperands(node: Node): Node[] {
    const n = unwrap(node);
    if (n.type === 'binary_operator' && n.childForFieldName('operator')?.text === '+') {
      const l = n.childForFieldName('left');
      const r = n.childForFieldName('right');
      return [...(l ? this.plusOperands(l) : []), ...(r ? [r] : [])];
    }
    return [node];
  }

  private evalCall(node: Node, ctx: Ctx): Value {
    const fnNode = node.childForFieldName('function');
    if (!fnNode) return CLEAN;
    const argNodes = kids(node.childForFieldName('arguments'));
    const args: Value[] = [];
    const kwargs = new Map<string, Value>();
    const kwNodes = new Map<string, Node>();
    const positional: Node[] = argNodes.filter((a) => a.type !== 'keyword_argument');
    for (const a of argNodes) {
      if (a.type === 'keyword_argument') {
        const name = a.childForFieldName('name')?.text;
        const value = a.childForFieldName('value');
        if (name && value) {
          kwargs.set(name, this.eval(value, ctx));
          kwNodes.set(name, value);
        }
      } else if (a.type === 'dictionary_splat') {
        // f(**opts): keyword arguments; the callee's **kwargs (or a parameter named like a key) receives them.
        const v = this.eval(kids(a)[0], ctx);
        const prev = kwargs.get(SPLAT);
        kwargs.set(SPLAT, prev ? join(prev, v) : v);
      } else if (a.type === 'list_splat') {
        args.push(this.eval(kids(a)[0], ctx));
      } else {
        args.push(this.eval(a, ctx));
      }
    }

    let recv: Value | undefined;
    let callee: Value;
    let name: string;
    if (fnNode.type === 'attribute') {
      recv = this.eval(fnNode.childForFieldName('object'), ctx);
      name = fnNode.childForFieldName('attribute')?.text ?? '';
      callee = this.member(recv, name);
    } else {
      callee = this.eval(fnNode, ctx);
      name = fnNode.text;
    }
    const ref = callee.ref;
    const step: Step = { file: ctx.mod.rel, line: line(node), note: `reaches ${ref ?? name}()` };
    const plainName = fnNode.type === 'attribute' ? name : (ref ?? '').split('.').pop();
    if (plainName && CHECK_CALLS.has(plainName)) this.noteCheck(recv, ...args, ...kwargs.values());

    // "... WHERE id = {}".format(x): the values land at the fields.
    if (fnNode.type === 'attribute' && name === 'format') {
      const objNode = fnNode.childForFieldName('object');
      const fmt = objNode ? this.formatString(objNode, ctx) : undefined;
      if (fmt !== undefined) {
        const all = join(...args, ...kwargs.values());
        let next = 0;
        return concatParts(
          formatParts(fmt, FORMAT_FIELD, (_, field) => {
            const key = field.slice(1, -1).split(/[.![:]/)[0] ?? '';
            if (key === '') return args[next++] ?? all;
            if (/^\d+$/.test(key)) return args[Number(key)] ?? all;
            return kwargs.get(key) ?? all;
          }),
          this.isBase,
        );
      }
    }

    if (ref) {
      const sink = SINKS[ref];
      const shellKw = kwNodes.get('shell');
      const shellOn = shellKw !== undefined && !['False', 'None', '0'].includes(shellKw.text);
      if (sink && (!sink.needsShell || shellOn)) {
        const redirects =
          sink.cls === 'SSRF' && followsRedirects(ref, kwNodes) && !responseRechecked(node);
        for (const i of sink.args) {
          const j = sink.args.indexOf(i);
          const kwName = sink.kw?.[j] ?? (i === 0 ? 'args' : undefined);
          const v = args[i] ?? (kwName ? kwargs.get(kwName) : undefined);
          if (v) {
            const shown = ref.replace('httpx.client_follow.', 'httpx.client.');
            const at = shown === ref ? step : { ...step, note: `reaches ${shown}()` };
            const writes =
              sink.cls === 'PATH' && writesPath(ref, i, positional, kwNodes.get('mode'));
            this.report(sink.cls, shown, v, at, ctx, sink.rule, undefined, redirects, writes);
          }
          // text(sql) is reported here, not again where the statement is executed.
          if (sink.cls === 'SQLI' && args[i]) args[i] = clearInSql(args[i]);
        }
      } else if (sink?.needsShell) {
        // subprocess.run(["bash", "-c", cmd]) without shell=True still runs cmd through a shell.
        const argv = positional[0];
        const program = argv && ['list', 'tuple'].includes(argv.type) ? kids(argv)[0] : undefined;
        // [sys.executable, "-c", SCRIPT, path]: the Python interpreter, not a shell.
        const fixed =
          (program?.type === 'string' && !isShellProgram(strValue(program))) ||
          program?.text === 'sys.executable';
        if (!fixed) {
          this.reportViaShell(ref, args[0], step, ctx);
        }
      }
      if (EXEC_VARARGS.has(ref) || EXEC_ARGV.has(ref)) {
        const program = positional[0];
        if (!(program?.type === 'string' && !isShellProgram(strValue(program)))) {
          const rest = EXEC_VARARGS.has(ref)
            ? markViaShell(
                positional.slice(1).map((a, i) => ({
                  ...(a.type === 'string' ? { literal: strValue(a) } : {}),
                  ...(a.type === 'list_splat' ? { spread: true } : {}),
                  value: args[i + 1] ?? CLEAN,
                })),
              )
            : args[1];
          this.reportViaShell(ref, rest, step, ctx);
        }
      }
      if (ref === 'yaml.load' || ref === 'yaml.load_all') {
        const loader = kwNodes.get('Loader') ?? positional[1];
        const stream = args[0] ?? kwargs.get('stream');
        if (loader && stream && UNSAFE_YAML_LOADER.test(loader.text))
          this.report('CODE', ref, stream, step, ctx, CODE_DESERIALIZE);
      }
      const client = clientRef(ref, node);
      if (client) return { taints: [], ref: client };
      // requests.post(url, json=body): the response is the caller's data only if the caller picks the origin (as for
      // SSRF); a body, params or a path under a fixed origin make it the service's answer (the TS fetch() rule).
      if (sink?.cls === 'SSRF') {
        const at = sink.args[0];
        const url = (at !== undefined ? args[at] : undefined) ?? kwargs.get('url');
        return { taints: (url?.taints ?? []).filter((t) => !t.urlPathOnly) };
      }
    }
    // db.execute_query(session, sql, None), execute_sql_query(sql=...): the project's own SQL helper. Reported at the
    // call the developer wrote and cleared for the helper's body, like text(sql).
    const helperName = fnNode.type === 'attribute' ? name : fnNode.text;
    // A wrapper of our own named like the driver method (`DorisConnection.execute(sql)`) counts too.
    const wrapper = SQL_METHODS.has(helperName);
    if ((SQL_HELPERS.has(helperName) || wrapper) && !(ref && SINKS[ref])) {
      const at = this.sqlHelperArg(ref, recv, name, positional, kwNodes, wrapper);
      const sql = typeof at === 'string' ? kwargs.get(at) : at !== undefined ? args[at] : undefined;
      if (sql) {
        const call = fnNode.text.replace(/\s+/g, '');
        this.report('SQLI', call, sql, { ...step, note: `reaches ${call}()` }, ctx);
        if (typeof at === 'string') kwargs.set(at, clearInSql(sql));
        else if (at !== undefined) args[at] = clearInSql(sql);
      }
    }
    // cur.execute(sql), conn.fetch(sql), pd.read_sql(sql, conn), ...: unless the method is our own code.
    if (
      fnNode.type === 'attribute' &&
      SQL_METHODS.has(name) &&
      !(ref && (SINKS[ref] || ref.startsWith('user:'))) &&
      !recv?.ref?.startsWith('class:') &&
      !(recv?.ref?.startsWith('inst:') && this.instMethod(recv.ref, name))
    ) {
      const kw = SQL_KWARGS.find((k) => kwargs.has(k));
      const sql = args[0] ?? (kw ? kwargs.get(kw) : undefined);
      if (sql) {
        const call = fnNode.text.replace(/\s+/g, '');
        this.report('SQLI', call, sql, { ...step, note: `reaches ${call}()` }, ctx);
        if (args[0]) args[0] = clearInSql(args[0]);
        else if (kw) kwargs.set(kw, clearInSql(sql));
      }
    }
    // await page.goto(url) of Playwright for Python: the browser fetches the URL (ADR-009).
    if (
      fnNode.type === 'attribute' &&
      name === 'goto' &&
      !ref?.startsWith('user:') &&
      !(recv?.ref?.startsWith('inst:') && this.instMethod(recv.ref, name))
    ) {
      const url = args[0] ?? kwargs.get('url');
      if (url) {
        const call = fnNode.text.replace(/\s+/g, '');
        this.report(
          'SSRF',
          call,
          url,
          { ...step, note: `reaches ${call}()` },
          ctx,
          undefined,
          true,
        );
      }
    }
    // repo.index.add(files) of GitPython, in a module that imports it (`index.add` alone is also FAISS, sets, ...).
    if (
      fnNode.type === 'attribute' &&
      GIT_INDEX_METHODS.has(name) &&
      fnNode.childForFieldName('object')?.type === 'attribute' &&
      fnNode.childForFieldName('object')?.childForFieldName('attribute')?.text === 'index' &&
      !ref?.startsWith('user:') &&
      !(recv?.ref?.startsWith('inst:') && this.instMethod(recv.ref, name)) &&
      [...ctx.mod.imports.values()].some((i) => /^git(\.|$)/.test(i.module))
    ) {
      const items = args[0] ?? kwargs.get('items');
      if (items) {
        const call = fnNode.text.replace(/\s+/g, '');
        this.report('PATH', call, items, { ...step, note: `reaches ${call}()` }, ctx);
      }
    }
    // pathlib: tainted_path.read_text() etc. (`s.replace(a, b)` on a str/datetime is not a file operation).
    if (
      fnNode.type === 'attribute' &&
      recv &&
      isTainted(recv) &&
      PATH_METHODS.has(name) &&
      (recv.pathLike || !AMBIGUOUS_PATH_METHODS.has(name))
    ) {
      const writes =
        PATH_WRITE_METHODS.has(name) ||
        (name === 'open' && writeMode(positional[0] ?? kwNodes.get('mode')));
      this.report('PATH', `Path.${name}`, recv, step, ctx, undefined, undefined, undefined, writes);
    }
    // Path(BASE, name), base.joinpath(name): name sits under the earlier parts.
    if (ref && PATH_TYPES.has(ref)) return { ...joinPathParts(args, this.isBase), pathLike: true };
    if (fnNode.type === 'attribute' && recv?.pathLike && PATH_RETURNING_METHODS.has(name))
      return {
        ...(name === 'joinpath'
          ? joinPathParts([recv, ...args], this.isBase)
          : join(recv, ...args, ...kwargs.values())),
        pathLike: true,
      };

    if (ref?.startsWith('user:')) {
      const fn = this.fns.get(ref.slice(5));
      const cls = recv?.ref?.startsWith('class:') ? recv : undefined;
      if (fn) return this.callUser(fn, args, kwargs, node, ctx, cls);
    }
    // Cls.method(...): static/class method on a user class.
    if (fnNode.type === 'attribute' && recv?.ref?.startsWith('class:')) {
      const [file, cls] = recv.ref.slice('class:'.length).split('#');
      const method = file && cls ? this.modules.get(file)?.classes.get(cls)?.get(name) : undefined;
      if (method) return this.callUser(method, args, kwargs, node, ctx, recv);
      return join(...args, ...kwargs.values());
    }
    if (ref?.startsWith('class:')) return { taints: [], ref: `inst:${ref.slice(6)}` };
    if (recv?.ref?.startsWith('inst:')) {
      const method = this.instMethod(recv.ref, name);
      if (method) return this.callUser(method, args, kwargs, node, ctx, recv);
    }
    // conn.escape_string(x), sql.Identifier(x): quoted for SQL.
    if (SQL_ESCAPERS.has(name) || /\.sql\.(Identifier|Literal)$/.test(ref ?? ''))
      return sanitizeValue(join(...args, ...kwargs.values()), ['SQLI']);
    // xs.append(v) / xs.extend(v) / s.add(v) / d.update(v): the container now (also) holds v.
    if (
      fnNode.type === 'attribute' &&
      ['append', 'extend', 'add', 'insert', 'update', 'appendleft'].includes(name)
    ) {
      const base = identName(fnNode.childForFieldName('object'));
      const added = join(...args, ...kwargs.values());
      if (base && isTainted(added)) ctx.env.set(base, join(this.lookup(base, ctx), added));
    }
    if (fnNode.type === 'attribute' && BOOLEAN_METHODS.has(name)) return CLEAN;
    // hashlib.md5(x).hexdigest(): hex digits only, whatever x was.
    if (fnNode.type === 'attribute' && (name === 'hexdigest' || name === 'digest')) return CLEAN;
    // args.get("db_name"[, default]) on a dict with known keys: that key's value.
    if (
      fnNode.type === 'attribute' &&
      name === 'get' &&
      recv?.fields &&
      positional[0]?.type === 'string'
    ) {
      const field = recv.fields.get(strValue(positional[0]));
      if (field) return join(field, args[1] ?? kwargs.get('default') ?? CLEAN);
    }
    // TABLE.get(key[, default]) on trusted data: the result is one of the table's values, whatever the key.
    if (fnNode.type === 'attribute' && name === 'get' && recv && !isTainted(recv) && !recv.ref)
      return args[1] ?? kwargs.get('default') ?? CLEAN;
    if (CLEAN_FUNCTIONS.has(ref ?? name)) return CLEAN;
    // min(arguments.get("limit", 5), 20): a number (a str next to an int raises).
    if (
      (fnNode.text === 'min' || fnNode.text === 'max') &&
      !ref?.startsWith('user:') &&
      positional.some((a) => a.type === 'integer' || a.type === 'float')
    )
      return CLEAN;
    if (ref && PATH_JOINERS.has(ref)) return joinPathParts(args, this.isBase);
    // service.files().get(fileId=x).execute(): the response of an injected client, whatever was asked for.
    if (fnNode.type === 'attribute' && recv?.ref?.startsWith('ext:'))
      return { taints: recv.taints, ref: recv.ref };
    return join(recv, ...args, ...kwargs.values());
  }

  private isClassmethod(fn: FnDef): boolean {
    const dd = fn.node.parent?.type === 'decorated_definition' ? fn.node.parent : undefined;
    return kids(dd).some((k) => k.type === 'decorator' && kids(k)[0]?.text === 'classmethod');
  }

  /** Parameters of `fn` bound to a string literal at this call (positional or keyword). */
  private literalArgs(fn: FnDef, callNode: Node, method: boolean): Map<string, string> {
    const out = new Map<string, string>();
    if (callNode.type !== 'call') return out;
    const params = this.params(fn.node).slice(method ? 1 : 0);
    let i = 0;
    for (const a of kids(callNode.childForFieldName('arguments'))) {
      if (a.type === 'keyword_argument') {
        const v = a.childForFieldName('value');
        const n = a.childForFieldName('name')?.text;
        if (n && v?.type === 'string' && !v.descendantsOfType('interpolation').length)
          out.set(n, strValue(v));
        continue;
      }
      if (a.type === 'list_splat' || a.type === 'dictionary_splat') break;
      const n = params[i++]?.name;
      if (n && a.type === 'string' && !a.descendantsOfType('interpolation').length)
        out.set(n, strValue(a));
    }
    return out;
  }

  /** `name == "lit"` / `"lit" == name` for a parameter the caller passed a literal for: whether it holds. */
  private literalTest(cond: Node | null | undefined, ctx: Ctx): boolean | undefined {
    if (!ctx.literals || cond?.type !== 'comparison_operator') return undefined;
    const ops = operators(cond);
    const [a, b, ...rest] = kids(cond).filter(
      (k) => !ops.includes(k.type) && !ops.includes(k.text),
    );
    if (rest.length || ops.length !== 1 || !['==', '!='].includes(ops[0] ?? '')) return undefined;
    const [id, lit] = a?.type === 'identifier' ? [a, b] : [b, a];
    const known = id?.type === 'identifier' ? ctx.literals.get(id.text) : undefined;
    if (known === undefined || lit?.type !== 'string') return undefined;
    return (known === strValue(lit)) === (ops[0] === '==');
  }

  /** if/elif dispatch on a literal argument (`if name == "exec_query": ...`): run only the branch it selects. */
  private execDispatch(node: Node, ctx: Ctx): boolean {
    const branches = [
      node,
      ...kids(node).filter((k) => k.type === 'elif_clause' || k.type === 'else_clause'),
    ];
    for (const b of branches) {
      const cond = b.childForFieldName('condition');
      const test = b.type === 'else_clause' ? true : this.literalTest(cond, ctx);
      if (test === false) continue;
      if (test === undefined) {
        // Not decidable from here on: the rest is an ordinary if/elif chain (handled conservatively).
        if (cond) this.eval(cond, ctx);
        const body = b.childForFieldName('consequence') ?? b.childForFieldName('body');
        mergeBranches(ctx.env, [() => (body ? this.exec(body, ctx) : false)], true);
        continue;
      }
      const body = b.childForFieldName('consequence') ?? b.childForFieldName('body');
      return body ? this.exec(body, ctx) : false;
    }
    return false;
  }

  /**
   * Where a SQL helper call passes its statement: a keyword or a positional index. For our own helper, the argument
   * bound to its `sql`/`query`/... parameter (none: not a SQL helper). For an unresolved one, a `sql=`-style keyword,
   * else the positional argument that is named like SQL or builds a string (never a session id or None).
   */
  private sqlHelperArg(
    ref: string | undefined,
    recv: Value | undefined,
    name: string,
    positional: Node[],
    kwNodes: Map<string, Node>,
    userOnly: boolean,
  ): string | number | undefined {
    const user = ref?.startsWith('user:')
      ? this.fns.get(ref.slice(5))
      : recv?.ref?.startsWith('inst:') || recv?.ref?.startsWith('class:')
        ? this.instMethod(`inst:${recv.ref.slice(recv.ref.indexOf(':') + 1)}`, name)
        : undefined;
    if (user) {
      const params = this.params(user.node).filter(
        (p, i) => !(i === 0 && user.name.includes('.') && (p.name === 'self' || p.name === 'cls')),
      );
      const i = params.findIndex((p) => p.name && SQL_KWARGS.includes(p.name));
      const pname = params[i]?.name;
      if (!pname) return undefined;
      return kwNodes.has(pname) ? pname : i < positional.length ? i : undefined;
    }
    if (userOnly || ref?.startsWith('user:') || recv?.ref?.startsWith('class:')) return undefined;
    const kw = SQL_KWARGS.find((k) => kwNodes.has(k));
    if (kw) return kw;
    const i = positional.findIndex((a) =>
      a.type === 'identifier'
        ? /^(sql|query|statement)$|_(sql|query)$/i.test(a.text)
        : (a.type === 'string' && a.descendantsOfType('interpolation').length > 0) ||
          a.type === 'concatenated_string' ||
          a.type === 'binary_operator' ||
          (a.type === 'call' && /\.format$/.test(a.childForFieldName('function')?.text ?? '')),
    );
    return i >= 0 ? i : undefined;
  }

  /** Method `name` of the user class an `inst:` ref points to, or inherited from its bases (mixins), in Python's MRO. */
  private instMethod(instRef: string, name: string): FnDef | undefined {
    for (const id of this.mro(instRef.slice('inst:'.length))) {
      const [file, cls] = id.split('#');
      const method = file && cls ? this.modules.get(file)?.classes.get(cls)?.get(name) : undefined;
      if (method) return method;
    }
    return undefined;
  }

  /**
   * C3 linearisation of a user class (`file#Cls`) over the bases we can resolve: a subclass always comes before its
   * bases, so `AttachmentsMixin.upload` wins over the empty `AttachmentsProto.upload` stub another mixin inherits.
   */
  private mro(id: string, seen = new Set<string>()): string[] {
    const cached = this.mros.get(id);
    if (cached) return cached;
    if (seen.has(id)) return [id];
    seen.add(id);
    const [file, cls] = id.split('#');
    const mod = file ? this.modules.get(file) : undefined;
    const bases = (mod && cls ? (mod.bases.get(cls) ?? []) : []).flatMap((b) => {
      const ref = this.eval(b, {
        mod: mod as Module,
        env: new Map(),
        depth: 0,
        tool: '*',
        returns: [],
      }).ref;
      return ref?.startsWith('class:') ? [ref.slice('class:'.length)] : [];
    });
    const seqs = [...bases.map((b) => [...this.mro(b, seen)]), [...bases]].filter((q) => q.length);
    const out = [id];
    while (seqs.length) {
      const head = seqs.map((q) => q[0]).find((h) => !seqs.some((q) => q.indexOf(h as string) > 0));
      // Inconsistent hierarchy (Python would refuse it): fall back to depth-first order.
      const next = head ?? (seqs[0]?.[0] as string);
      out.push(next);
      for (const q of seqs) if (q[0] === next) q.shift();
      for (let k = seqs.length - 1; k >= 0; k--) if (!seqs[k]?.length) seqs.splice(k, 1);
    }
    this.mros.set(id, out);
    return out;
  }

  /** `def get_fetcher(ctx) -> Fetcher` / `-> Optional[Fetcher]` / `-> "Fetcher | None"`: an instance of a user class. */
  private returnInstance(fn: FnDef): Value | undefined {
    const type = fn.node.childForFieldName('return_type');
    const cls = type ? this.typeClass(fn.mod, type.text) : undefined;
    return cls ? { taints: [], ref: `inst:${cls}` } : undefined;
  }

  private reportViaShell(call: string, v: Value | undefined, step: Step, ctx: Ctx): void {
    if (v) this.report('CMDI', call, { taints: v.taints.filter((t) => t.viaShell) }, step, ctx);
  }

  private report(
    cls: VulnClass,
    call: string,
    v: Value,
    step: Step,
    ctx: Ctx,
    rule?: string,
    navigation?: boolean,
    redirects?: boolean,
    writes?: boolean,
  ): void {
    const withTool: Value = {
      taints: v.taints.map((t) =>
        t.tool === '*' && ctx.tool !== '*' ? { ...t, tool: ctx.tool } : t,
      ),
    };
    checkSink(
      this.findings,
      cls,
      call,
      withTool,
      step,
      rule,
      navigation,
      redirects,
      writes ? (tool) => this.readOnlyTools.has(tool) : undefined,
    );
  }
}
