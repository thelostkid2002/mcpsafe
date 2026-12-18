// Taint analysis for TypeScript/JavaScript MCP servers, directly over tree-sitter syntax trees.
// Sources: MCP tool handler arguments. Sinks: shell commands, filesystem paths, outbound request URLs, SQL text,
// code evaluation.
import { builtinModules } from 'node:module';
import { posix } from 'node:path';
import type { Node } from 'web-tree-sitter';
import {
  ALL_CLASSES,
  argumentKey,
  CLEAN,
  clearInSql,
  concatParts,
  flags,
  mergeBranches,
  isShellProgram,
  markViaShell,
  checkSink,
  declaresReadOnly,
  regexCleans,
  isTainted,
  join,
  joinPathParts,
  kids,
  line,
  makeTaint,
  mergeValues,
  renameParam,
  sanitizeValue,
  SHAPE_CLASSES,
  unwrap,
  withStep,
  type RawFinding,
  type Step,
  type Taint,
  type Value,
  type VulnClass,
} from './core.js';

const MAX_DEPTH = 12;

interface Sink {
  cls: VulnClass;
  args: number[];
  /** Only a sink when an options argument sets `shell: true` (spawn/execFile family). */
  needsShell?: boolean;
  /** Every argument is a sink (`new Function(...params, body)` compiles all of them). */
  allArgs?: boolean;
  /** Browser navigation (ADR-009). */
  navigation?: boolean;
}

const SINKS: Record<string, Sink> = {};
/** fs functions (without `Sync`) that create, change or remove what their path names (ADR-014). */
const WRITE_FS = new Set([
  'writeFile',
  'appendFile',
  'createWriteStream',
  'rm',
  'rmdir',
  'unlink',
  'truncate',
  'mkdir',
  'rename',
]);
for (const f of ['exec', 'execSync']) SINKS[`child_process.${f}`] = { cls: 'CMDI', args: [0] };
for (const f of ['spawn', 'spawnSync', 'execFile', 'execFileSync']) {
  SINKS[`child_process.${f}`] = { cls: 'CMDI', args: [0, 1], needsShell: true };
}
for (const f of ['execaCommand', 'execaCommandSync'])
  SINKS[`execa.${f}`] = { cls: 'CMDI', args: [0] };
for (const f of [
  'readFile',
  'readFileSync',
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'createReadStream',
  'createWriteStream',
  'rm',
  'rmSync',
  'rmdir',
  'rmdirSync',
  'unlink',
  'unlinkSync',
  'readdir',
  'readdirSync',
  'open',
  'openSync',
  'truncate',
  'truncateSync',
  'mkdir',
  'mkdirSync',
]) {
  SINKS[`fs.${f}`] = { cls: 'PATH', args: [0] };
}
for (const f of [
  'copyFile',
  'copyFileSync',
  'cp',
  'cpSync',
  'rename',
  'renameSync',
  'symlink',
  'symlinkSync',
]) {
  SINKS[`fs.${f}`] = { cls: 'PATH', args: [0, 1] };
}
for (const f of ['fetch', 'node-fetch', 'axios', 'got', 'undici.request', 'undici.fetch']) {
  SINKS[f] = { cls: 'SSRF', args: [0] };
}
for (const m of ['get', 'post', 'put', 'patch', 'delete', 'head', 'options']) {
  SINKS[`axios.${m}`] = { cls: 'SSRF', args: [0] };
  SINKS[`got.${m}`] = { cls: 'SSRF', args: [0] };
}
for (const m of ['http', 'https']) {
  SINKS[`${m}.get`] = { cls: 'SSRF', args: [0] };
  SINKS[`${m}.request`] = { cls: 'SSRF', args: [0] };
}
/**
 * How each fetch-style SSRF sink handles redirects (ADR-013): fetch (and node-fetch, undici's fetch) follows unless
 * `redirect` is set to something other than 'follow'; axios follows unless `maxRedirects: 0` or a `beforeRedirect` hook
 * that can check each hop; got follows unless `followRedirect: false` or a `beforeRedirect` hook. undici.request and
 * http(s).get/request never follow, so they are not listed.
 */
/** fetch keeps following unless `redirect` is set to something other than 'follow' ('manual', 'error', a variable). */
const fetchFollows = (o: string): boolean =>
  /\bredirect\s*:\s*['"`]follow['"`]/.test(o) || !/\bredirect\b/.test(o);
/**
 * Whether options written as an object literal leave redirects on, per sink library. A setting we can't read
 * (`maxRedirects: n`) counts as off: precision first.
 */
const REDIRECT_OPTIONS: Record<string, (opts: string) => boolean> = {
  fetch: fetchFollows,
  'node-fetch': fetchFollows,
  'undici.fetch': fetchFollows,
  axios: (o) =>
    !/\bbeforeRedirect\b/.test(o) &&
    (/\bmaxRedirects\s*:\s*[1-9]\d*\s*[,}]/.test(o) || !/\bmaxRedirects\b/.test(o)),
  got: (o) =>
    !/\bbeforeRedirect\b/.test(o) &&
    (/\bfollowRedirect\s*:\s*true\b/.test(o) || !/\bfollowRedirect\b/.test(o)),
};

/**
 * True if the response of an SSRF call is checked for where it ended up: `const res = await fetch(url)` and the
 * enclosing function reads `res.url`, `res.redirected` or (axios) `res.request` (ADR-013).
 */
function responseRechecked(call: Node): boolean {
  let n: Node = call;
  while (n.parent && ['await_expression', 'parenthesized_expression'].includes(n.parent.type))
    n = n.parent;
  const p = n.parent;
  let name: string | undefined;
  if (p?.type === 'variable_declarator' && p.childForFieldName('name')?.type === 'identifier')
    name = p.childForFieldName('name')?.text;
  else if (
    p?.type === 'assignment_expression' &&
    p.childForFieldName('left')?.type === 'identifier'
  )
    name = p.childForFieldName('left')?.text;
  if (!name) return false;
  let fn: Node | null = p;
  while (
    fn &&
    !FUNCTION_NODES.has(fn.type) &&
    !['function_declaration', 'method_definition', 'generator_function_declaration'].includes(
      fn.type,
    )
  )
    fn = fn.parent;
  const body = fn?.childForFieldName('body')?.text ?? '';
  return new RegExp(`\\b${name.replace(/\$/g, '\\$')}\\.(url|redirected|request)\\b`).test(body);
}

/** The redirect policy of a sink ref: `axios.get` -> axios's, `fetch` -> fetch's. */
function redirectPolicy(ref: string): ((opts: string) => boolean) | undefined {
  return REDIRECT_OPTIONS[ref] ?? REDIRECT_OPTIONS[ref.split('.')[0] ?? ''];
}

/**
 * Methods of Puppeteer/Playwright objects, matched by name on a receiver that is not our own class: `page.goto(url)`
 * makes the browser fetch the URL (ADR-009), `download.saveAs(path)` writes the downloaded file there.
 */
const BROWSER_METHOD_SINKS = new Map<string, Sink>([
  ['goto', { cls: 'SSRF', args: [0], navigation: true }],
  ['saveAs', { cls: 'PATH', args: [0] }],
]);
/**
 * SDK entry points that take the API host from an options object (contentful-export/-import send the management
 * token there): a caller-chosen `host` or `proxy` redirects the SDK's requests.
 */
const HOST_OPTION_SINKS = new Map<string, string[]>();
for (const lib of ['contentful-export', 'contentful-import'])
  HOST_OPTION_SINKS.set(lib, ['host', 'hostDelivery', 'proxy']);
for (const lib of ['contentful', 'contentful-management'])
  HOST_OPTION_SINKS.set(`${lib}.createClient`, ['host', 'hostDelivery', 'hostUpload', 'proxy']);
SINKS['eval'] = { cls: 'CODE', args: [0] };
SINKS['Function'] = { cls: 'CODE', args: [], allArgs: true };
for (const f of [
  'runInNewContext',
  'runInThisContext',
  'runInContext',
  'compileFunction',
  'Script',
])
  SINKS[`vm.${f}`] = { cls: 'CODE', args: [0] };

/**
 * Methods that run their first argument as SQL on the database clients MCP servers use (pg, mysql2, better-sqlite3,
 * sqlite3, knex, sequelize, prisma, postgres.js, drizzle, duckdb). Matched by name, because clients are created in
 * many ways; only taint spliced into SQL text is reported, so `map.get(key)` or `re.exec(s)` cannot match.
 */
const SQL_METHODS = new Set([
  'query',
  'execute',
  'exec',
  'prepare',
  'run',
  'all',
  'get',
  'each',
  'raw',
  'unsafe',
  '$queryRawUnsafe',
  '$executeRawUnsafe',
]);
/** Driver methods that quote a value or identifier for SQL (conn.escape, mysql.escapeId, client.escapeLiteral). */
/**
 * Classes cleaned by `s.replace(/[^a-z0-9_-]/g, '_')`: a global negated class of word characters, with a replacement
 * drawn from the same characters, leaves only those characters. Keeping `.` still allows `..`, so PATH needs it gone.
 */
export function replaceCleans(pattern: string, flags: string, replacement: string): VulnClass[] {
  if (!flags.includes('g')) return [];
  const m = /^\[\^((?:a-z|A-Z|0-9|\\w|\\d|_|\\?-|\\?\.)+)\]\+?$/.exec(pattern);
  if (!m?.[1]) return [];
  const dot = /\.|\\\./.test(m[1]);
  if (!/^[\w-]*$/.test(replacement) && !(dot && /^[\w.-]*$/.test(replacement))) return [];
  return dot ? ['CMDI', 'SQLI'] : ['CMDI', 'SQLI', 'PATH'];
}

const SQL_ESCAPERS = new Set(['escape', 'escapeId', 'escapeIdentifier', 'escapeLiteral']);

const BOOLEAN_METHODS = new Set([
  'test',
  'includes',
  'has',
  'startsWith',
  'endsWith',
  'some',
  'every',
]);
/**
 * Calls that test a value against something (prefix, membership, pattern, relative position): an attempted check.
 * A checked argument is never reported as an intended capability, even when the check is not a sanitiser (ADR-006).
 * Not endsWith: an extension test says nothing about where a path points.
 */
const CHECK_METHODS = new Set([
  'startsWith',
  'includes',
  'has',
  'test',
  'match',
  'matchAll',
  'search',
  'relative',
]);
/** Path builders whose later arguments sit under the earlier ones. */
const PATH_JOINERS = new Set([
  'path.join',
  'path.resolve',
  'path.posix.join',
  'path.posix.resolve',
  'path.win32.join',
  'path.win32.resolve',
]);
const NUMERIC_FUNCTIONS = new Set([
  'Number',
  'parseInt',
  'parseFloat',
  'Boolean',
  'isNaN',
  'isFinite',
]);
const GLOBAL_REFS = new Set(['fetch', 'require', 'eval', 'Function']);
const NODE_BUILTINS = new Set(builtinModules);
/** Declared parameter types that cannot hold a path, command or URL. */
const NON_STRING_PARAM =
  /^(readonly)?(number|boolean|bigint)(\[\])*$|^(Readonly)?Array<(number|boolean|bigint)>$/;

interface ZodShape {
  nodes: Node[];
  complete: boolean;
}

/** An object literal of zod fields; complete unless a spread or computed key hides some keys. */
function literalShape(node: Node): ZodShape {
  return {
    nodes: [node],
    complete:
      node.type === 'object' &&
      kids(node).every(
        (p) =>
          p.type === 'comment' ||
          (p.type === 'pair' &&
            ['property_identifier', 'string'].includes(p.childForFieldName('key')?.type ?? '')),
      ),
  };
}

function shapeKeys(node: Node): string[] {
  return kids(node).flatMap((p) => {
    const k = p.type === 'pair' ? p.childForFieldName('key') : undefined;
    return k ? [k.type === 'string' ? strValue(k) : k.text] : [];
  });
}

/** Ways a path string can be shaped, learned from checks such as `!p.includes('/')` or `!path.isAbsolute(p)`. */
type Shape = 'noSep' | 'notDotDot' | 'noDotDotPrefix' | 'noDotDotAnywhere' | 'notAbs';
const FUNCTION_NODES = new Set(['arrow_function', 'function_expression', 'function']);

/** Normalises module refs so aliases of the same API match one sink spec. */
export function normRef(ref: string): string {
  return ref
    .replace(/^node:/, '')
    .replace(/^fs\/promises(?=$|\.)/, 'fs')
    .replace(/^fs-extra(?=$|\.)/, 'fs')
    .replace(/^fs\.promises(?=$|\.)/, 'fs')
    .replace(/^child_process\.promises(?=$|\.)/, 'child_process');
}

function strValue(node: Node): string {
  if (node.type === 'string') {
    return kids(node)
      .filter((k) => k.type === 'string_fragment' || k.type === 'escape_sequence')
      .map((k) => k.text)
      .join('');
  }
  return node.text.replace(/^['"`]|['"`]$/g, '');
}

interface FnDef {
  id: string;
  mod: Module;
  name: string;
  node: Node;
}

interface ClassDef {
  id: string;
  methods: Map<string, FnDef>;
  mod: Module;
  node: Node;
  /** Field name → id of the class its value is an instance of; computed on first use. */
  fields?: Map<string, string>;
}

interface ImportRef {
  module: string;
  /** "default", "*" or the exported name. */
  name: string;
}

interface Module {
  rel: string;
  root: Node;
  imports: Map<string, ImportRef>;
  functions: Map<string, FnDef>;
  classes: Map<string, ClassDef>;
  regexes: Map<string, string>;
  /** `export * from './x'` sources and `export { a as b } from './x'` re-exports. */
  starExports: string[];
  reexports: Map<string, ImportRef>;
  /** Local name behind `export default <name>` / `export default function name` / `export default class Name`. */
  defaultExport?: string;
  env?: Map<string, Value>;
}

interface Ctx {
  mod: Module;
  env: Map<string, Value>;
  depth: number;
  tool: string;
  returns: Value[];
  thisVal?: Value;
  /** Initialiser of each local, so `const ok = check(x); if (!ok) throw` can be reasoned about. */
  defs?: Map<string, Node>;
  /** Summary mode: names derived from the function's (tainted) parameters, instead of a taint env. */
  taintedNames?: Set<string>;
  guardDepth?: number;
  /** The function being analysed (to resolve variables captured from enclosing functions). */
  fnNode?: Node;
  /** Inside a Promise executor while summarising: the name of its resolve parameter. */
  resolver?: string;
  /** The function being summarised and its local derivations (for configuration-switch detection). */
  scope?: { node: Node; deriv: Map<string, Set<string>> };
}

type Summary = Map<number, Set<VulnClass>>;
/**
 * What a validator summary describes: 'pred' = facts when it returns truthy, 'assert' = facts when it returns at all,
 * 'key:<k>' = facts when the object it returns has a truthy `k` (`{ valid: false, error }` on the reject path).
 */
type Kind = 'pred' | 'assert' | `key:${string}`;

interface Tsconfig {
  dir: string;
  baseUrl?: string;
  paths: [string, string[]][];
  extends?: string;
}

/** JSON with comments and trailing commas (tsconfig). Comment markers inside strings are kept. */
export function parseJsonc(text: string): unknown {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j;
    } else if (ch === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      out += '\n';
    } else if (ch === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      i = end === -1 ? text.length : end + 1;
    } else {
      out += ch;
    }
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1'));
}

type Facts = Map<string, Set<VulnClass>>;

/**
 * The value of `c ? a : b` when field-sensitivity would otherwise be lost (kordoc: `...(ocr !== undefined ? { ocr } : {})`
 * and `opts = c ? { ...options, filePath } : options`): a key of the result holds what either branch holds under it.
 * A clean branch with no identity (`undefined`, `null`, a literal) adds nothing to any key. Undefined: plain join.
 */
function mergeObjects(a: Value, b: Value): Value | undefined {
  const inert = (v: Value) => !isTainted(v) && !v.ref && !v.fields && !v.spreads && !v.closedFields;
  const objectLike = (v: Value) => !!(v.fields || v.spreads || v.closedFields);
  if (inert(b) && objectLike(a)) return a;
  if (inert(a) && objectLike(b)) return b;
  if (!objectLike(a) || !objectLike(b)) return undefined;
  if (a.closedFields && b.closedFields && !a.spreads && !b.spreads) {
    const fields = new Map<string, Value>();
    for (const key of new Set([...(a.fields?.keys() ?? []), ...(b.fields?.keys() ?? [])])) {
      fields.set(key, mergeValues(a.fields?.get(key), b.fields?.get(key)));
    }
    return { ...join(a, b), ...(fields.size ? { fields } : {}), closedFields: true };
  }
  // member() of a value with spreads merges what each spread holds under the key: exactly "either branch".
  return { ...join(a, b), spreads: [a, b] };
}

function unionFacts(a: Facts, b: Facts): Facts {
  const out = new Map(a);
  for (const [k, v] of b) out.set(k, new Set([...(out.get(k) ?? []), ...v]));
  return out;
}

function interFacts(a: Facts, b: Facts): Facts {
  const out: Facts = new Map();
  for (const [k, v] of a) {
    const other = b.get(k);
    if (!other) continue;
    const both = [...v].filter((c) => other.has(c));
    if (both.length) out.set(k, new Set(both));
  }
  return out;
}

function fact(name: string | undefined, classes: readonly VulnClass[]): Facts {
  return name ? new Map([[name, new Set(classes)]]) : new Map();
}

function isFalsy(node: Node): boolean {
  const n = unwrap(node);
  return (
    ['false', 'null', 'undefined'].includes(n.type) ||
    n.text === '0' ||
    n.text === "''" ||
    n.text === '""'
  );
}

/** Identifiers mentioned anywhere in an expression (not property names). */
function identifiers(node: Node): string[] {
  const out =
    node.type === 'identifier' || node.type === 'shorthand_property_identifier' ? [node.text] : [];
  for (const d of node.descendantsOfType(['identifier', 'shorthand_property_identifier']))
    if (d) out.push(d.text);
  return out;
}

/** Identifiers whose whole value flows into `node`: not `o` in `o.f` or `o[k]` (a field says nothing about `o`). */
function wholeIdentifiers(node: Node): string[] {
  return identifiers(node).length === 0
    ? []
    : [node, ...node.descendantsOfType(['identifier', 'shorthand_property_identifier'])]
        .filter((d): d is Node => !!d)
        .filter(
          (d) =>
            (d.type === 'identifier' || d.type === 'shorthand_property_identifier') &&
            !(
              (d.parent?.type === 'member_expression' ||
                d.parent?.type === 'subscript_expression') &&
              d.parent.childForFieldName('object')?.id === d.id
            ),
        )
        .map((d) => d.text);
}

function identName(node: Node | null | undefined): string | undefined {
  if (!node) return undefined;
  const n = unwrap(node);
  return n.type === 'identifier' ? n.text : undefined;
}

export class TsAnalyzer {
  private readonly modules = new Map<string, Module>();
  private readonly fns = new Map<string, FnDef>();
  private readonly classes = new Map<string, ClassDef>();
  private readonly memo = new Map<string, Value>();
  private readonly stack: string[] = [];
  private readonly summaries = new Map<string, Summary>();
  private readonly tsconfigs: Tsconfig[] = [];
  /** `registerTool(t.title, { inputSchema: t.inputParams }, t.tool)`: the descriptor keys (name, handler, schema). */
  private readonly descriptorKeys = new Map<
    string,
    { name: string; handler: string; schema?: string }
  >();
  private readonly summarizing = new Set<string>();
  /** Path shapes earlier throwing guards established about a value, until they add up (getnote: two `if`s). */
  private readonly knownShapes = new WeakMap<Value, Set<Shape>>();
  readonly findings: RawFinding[] = [];
  /** Tool arguments some check was applied to, by argumentKey (ADR-006). */
  readonly checkedArgs = new Set<string>();
  /** Tools whose registration sets `readOnlyHint: true` (ADR-014). */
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
      regexes: new Map(),
      starExports: [],
      reexports: new Map(),
    };
    this.modules.set(rel, mod);
    for (const stmt of kids(root)) this.index(mod, stmt);
  }

  addTsconfig(rel: string, text: string): void {
    const json = parseJsonc(text) as {
      extends?: string;
      compilerOptions?: { baseUrl?: string; paths?: Record<string, string[]> };
    };
    const options = json.compilerOptions ?? {};
    this.tsconfigs.push({
      dir: posix.dirname(rel),
      ...(options.baseUrl !== undefined ? { baseUrl: options.baseUrl } : {}),
      paths: Object.entries(options.paths ?? {}),
      ...(typeof json.extends === 'string' ? { extends: json.extends } : {}),
    });
  }

  analyze(): RawFinding[] {
    for (const mod of this.modules.values()) this.noteReadOnlyDescriptors(mod);
    for (const mod of this.modules.values()) this.analyzeRegistrations(mod);
    this.analyzeHandlerMaps();
    this.analyzeDescriptors();
    return this.findings;
  }

  // ------------------------------------------------------------------ indexing

  private index(mod: Module, stmt: Node): void {
    switch (stmt.type) {
      case 'import_statement': {
        const source = stmt.childForFieldName('source');
        if (!source) return;
        const module = strValue(source);
        const clause = kids(stmt).find((k) => k.type === 'import_clause');
        for (const part of kids(clause)) {
          if (part.type === 'identifier') mod.imports.set(part.text, { module, name: 'default' });
          if (part.type === 'namespace_import') {
            const id = kids(part)[0];
            if (id) mod.imports.set(id.text, { module, name: '*' });
          }
          if (part.type === 'named_imports') {
            for (const spec of kids(part)) {
              if (spec.type !== 'import_specifier') continue;
              const name = spec.childForFieldName('name')?.text;
              const alias = spec.childForFieldName('alias')?.text ?? name;
              if (name && alias) mod.imports.set(alias, { module, name });
            }
          }
        }
        return;
      }
      case 'export_statement': {
        const decl = stmt.childForFieldName('declaration');
        if (decl) this.index(mod, decl);
        if (stmt.children.some((c) => c.type === 'default')) {
          // export default function h / class C / h / (args) => ...
          const value = stmt.childForFieldName('value');
          const named = decl?.childForFieldName('name')?.text;
          if (named) mod.defaultExport = named;
          else if (value?.type === 'identifier') mod.defaultExport = value.text;
          else if (value && FUNCTION_NODES.has(unwrap(value).type)) {
            this.registerFn(mod, 'default', `${mod.rel}#default`, unwrap(value));
            mod.defaultExport = 'default';
          } else if (decl && FUNCTION_NODES.has(decl.type)) {
            this.registerFn(mod, 'default', `${mod.rel}#default`, decl);
            mod.defaultExport = 'default';
          }
        }
        const source = stmt.childForFieldName('source');
        if (!source) return;
        const module = strValue(source);
        const clause = kids(stmt).find((k) => k.type === 'export_clause');
        const nsExport = kids(stmt).find((k) => k.type === 'namespace_export');
        if (clause) {
          for (const spec of kids(clause)) {
            const name = spec.childForFieldName('name')?.text;
            const alias = spec.childForFieldName('alias')?.text ?? name;
            if (name && alias) mod.reexports.set(alias, { module, name });
          }
        } else if (nsExport) {
          const id = kids(nsExport)[0]?.text;
          if (id) mod.reexports.set(id, { module, name: '*' });
        } else {
          mod.starExports.push(module);
        }
        return;
      }
      case 'function_declaration':
      case 'generator_function_declaration': {
        const name = stmt.childForFieldName('name')?.text;
        if (name) this.registerFn(mod, name, `${mod.rel}#${name}`, stmt);
        return;
      }
      case 'class_declaration': {
        const name = stmt.childForFieldName('name')?.text;
        if (!name) return;
        const cls: ClassDef = { id: `${mod.rel}#${name}`, methods: new Map(), mod, node: stmt };
        for (const member of kids(stmt.childForFieldName('body'))) {
          if (member.type !== 'method_definition') continue;
          const m = member.childForFieldName('name')?.text;
          if (m) cls.methods.set(m, this.registerFn(mod, `${name}.${m}`, `${cls.id}.${m}`, member));
        }
        mod.classes.set(name, cls);
        this.classes.set(cls.id, cls);
        return;
      }
      case 'lexical_declaration':
      case 'variable_declaration': {
        for (const d of kids(stmt)) {
          if (d.type !== 'variable_declarator') continue;
          const nameNode = d.childForFieldName('name');
          const value = d.childForFieldName('value');
          if (!nameNode || !value) continue;
          const v = unwrap(value);
          if (nameNode.type === 'identifier' && FUNCTION_NODES.has(v.type)) {
            this.registerFn(mod, nameNode.text, `${mod.rel}#${nameNode.text}`, v);
          }
          if (nameNode.type === 'identifier' && v.type === 'regex') {
            mod.regexes.set(
              nameNode.text,
              `(?${v.childForFieldName('flags')?.text || 'u'})${v.childForFieldName('pattern')?.text ?? ''}`,
            );
          }
          // const { exec } = require('child_process') / const cp = require('child_process')
          if (v.type === 'call_expression' && v.childForFieldName('function')?.text === 'require') {
            const arg = kids(v.childForFieldName('arguments'))[0];
            if (!arg || arg.type !== 'string') continue;
            const module = strValue(arg);
            if (nameNode.type === 'identifier')
              mod.imports.set(nameNode.text, { module, name: '*' });
            for (const p of nameNode.type === 'object_pattern' ? kids(nameNode) : []) {
              if (p.type === 'shorthand_property_identifier_pattern') {
                mod.imports.set(p.text, { module, name: p.text });
              } else if (p.type === 'pair_pattern') {
                const key = p.childForFieldName('key')?.text;
                const local = p.childForFieldName('value')?.text;
                if (key && local) mod.imports.set(local, { module, name: key });
              }
            }
          }
        }
        return;
      }
      default:
        return;
    }
  }

  private registerFn(mod: Module, name: string, id: string, node: Node): FnDef {
    const fn: FnDef = { id, mod, name, node };
    if (!name.includes('.')) mod.functions.set(name, fn);
    this.fns.set(id, fn);
    return fn;
  }

  private resolveModule(from: Module, spec: string): Module | undefined {
    if (spec.startsWith('.')) return this.moduleAt(posix.join(posix.dirname(from.rel), spec));
    return this.resolveAlias(from, spec);
  }

  /** tsconfig `paths` (e.g. "~/*": ["./src/*"]) and `baseUrl`, from the nearest tsconfig above the importing file. */
  private resolveAlias(from: Module, spec: string): Module | undefined {
    const configs = this.tsconfigs
      .filter((c) => c.dir === '.' || from.rel.startsWith(`${c.dir}/`))
      .sort((a, b) => b.dir.length - a.dir.length);
    for (const own of configs) {
      // Inherit paths/baseUrl through a local `extends` chain.
      let cfg: Tsconfig | undefined = own;
      const seen = new Set<Tsconfig>();
      while (cfg && !seen.has(cfg)) {
        seen.add(cfg);
        const base = posix.join(cfg.dir, cfg.baseUrl ?? '.');
        for (const [pattern, targets] of cfg.paths) {
          const star = pattern.indexOf('*');
          const prefix = star === -1 ? pattern : pattern.slice(0, star);
          const suffix = star === -1 ? '' : pattern.slice(star + 1);
          const matches =
            star === -1 ? spec === pattern : spec.startsWith(prefix) && spec.endsWith(suffix);
          if (!matches) continue;
          const wildcard =
            star === -1 ? '' : spec.slice(prefix.length, spec.length - suffix.length);
          for (const target of targets) {
            const m = this.moduleAt(posix.join(base, target.replace('*', wildcard)));
            if (m) return m;
          }
        }
        if (cfg.baseUrl !== undefined) {
          const m = this.moduleAt(posix.join(base, spec));
          if (m) return m;
        }
        const parentRef: string | undefined = cfg.extends;
        const parentDir: string | undefined = parentRef?.startsWith('.')
          ? posix.dirname(posix.normalize(posix.join(cfg.dir, parentRef)))
          : undefined;
        cfg = parentDir === undefined ? undefined : this.tsconfigs.find((c) => c.dir === parentDir);
      }
    }
    return undefined;
  }

  private moduleAt(path: string): Module | undefined {
    const base = posix.normalize(path);
    const stem = base.replace(/\.(m|c)?(j|t)sx?$/, '');
    for (const cand of [
      base,
      `${stem}.ts`,
      `${stem}.tsx`,
      `${stem}.mts`,
      `${stem}.cts`,
      `${stem}.js`,
      `${stem}.mjs`,
      `${stem}.cjs`,
      `${stem}.jsx`,
      `${stem}/index.ts`,
      `${stem}/index.js`,
    ]) {
      const m = this.modules.get(cand);
      if (m) return m;
    }
    return undefined;
  }

  private moduleEnv(mod: Module): Map<string, Value> {
    if (mod.env) return mod.env;
    mod.env = new Map();
    const ctx: Ctx = { mod, env: mod.env, depth: 0, tool: '*', returns: [] };
    for (let stmt of kids(mod.root)) {
      if (stmt.type === 'export_statement') stmt = stmt.childForFieldName('declaration') ?? stmt;
      if (stmt.type === 'lexical_declaration' || stmt.type === 'variable_declaration')
        this.exec(stmt, ctx);
    }
    return mod.env;
  }

  private symbol(mod: Module, name: string, seen = new Set<string>()): Value | undefined {
    if (seen.has(mod.rel)) return undefined;
    seen.add(mod.rel);
    if (name === 'default' && mod.defaultExport && mod.defaultExport !== 'default') {
      seen.delete(mod.rel);
      return this.symbol(mod, mod.defaultExport, seen);
    }
    const fn = mod.functions.get(name);
    if (fn) return { taints: [], ref: `user:${fn.id}` };
    const cls = mod.classes.get(name);
    if (cls) return { taints: [], ref: `class:${cls.id}` };
    const imp = mod.imports.get(name) ?? mod.reexports.get(name);
    if (!imp) {
      // export * from './x': the name may live in any star-exported module.
      for (const spec of mod.starExports) {
        const target = this.resolveModule(mod, spec);
        const found =
          target && (this.symbol(target, name, seen) ?? this.moduleEnv(target).get(name));
        if (found) return found;
      }
      return undefined;
    }
    const target = this.resolveModule(mod, imp.module);
    if (target) {
      if (imp.name === '*') return { taints: [], ref: `usermod:${target.rel}` };
      return this.symbol(target, imp.name, seen) ?? this.moduleEnv(target).get(imp.name) ?? CLEAN;
    }
    if (imp.module.startsWith('.')) return CLEAN;
    return {
      taints: [],
      ref: normRef(
        imp.name === 'default' || imp.name === '*' ? imp.module : `${imp.module}.${imp.name}`,
      ),
    };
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
    if (GLOBAL_REFS.has(name)) return { taints: [], ref: name };
    return this.capturedInstance(name, ctx) ?? CLEAN;
  }

  /** `x: Cls` (or `x?: Cls`, `x: Cls | null`): an instance of a user class, by declared type. */
  private declaredInstance(param: Node, mod: Module): Value | undefined {
    return this.typeInstance(param.childForFieldName('type'), mod);
  }

  /** An instance of the user class a type annotation names: `: Svc`, `: Svc | null`, `: Promise<Svc>`. */
  private typeInstance(type: Node | null, mod: Module): Value | undefined {
    let name = type && kids(type)[0];
    if (name?.type === 'generic_type' && name.childForFieldName('name')?.text === 'Promise')
      name = kids(name.childForFieldName('type_arguments'))[0];
    const typeName =
      name?.type === 'type_identifier'
        ? name.text
        : name?.type === 'union_type'
          ? name.descendantsOfType('type_identifier')[0]?.text
          : undefined;
    const cls = typeName ? this.symbol(mod, typeName) : undefined;
    return cls?.ref?.startsWith('class:')
      ? { taints: [], ref: `inst:${cls.ref.slice('class:'.length)}` }
      : undefined;
  }

  /**
   * The class of an instance field (`this.svc.run()`), from a typed field or its `= new Service()` initialiser, a TS
   * parameter property, or the constructor's `this.svc = new Service()` / `this.svc = param`. An untyped parameter is
   * resolved from the `new Cls(...)` sites: `new Cls(this)` inside another class, or `new Cls(new Service())`.
   */
  private fieldClass(classId: string, key: string): string | undefined {
    const cls = this.classes.get(classId);
    if (!cls) return undefined;
    if (!cls.fields) {
      const fields = new Map<string, string>();
      cls.fields = fields;
      const { mod } = cls;
      const instOf = (v: Value | undefined) =>
        v?.ref?.startsWith('inst:') ? v.ref.slice('inst:'.length) : undefined;
      const newOf = (n: Node | null | undefined) => {
        const u = n && unwrap(n);
        const ctor = u?.type === 'new_expression' ? u.childForFieldName('constructor') : null;
        const c = ctor?.type === 'identifier' ? this.symbol(mod, ctor.text) : undefined;
        return c?.ref?.startsWith('class:') ? c.ref.slice('class:'.length) : undefined;
      };
      const ctor = cls.methods.get('constructor')?.node;
      const params = ctor ? this.params(ctor) : [];
      for (const member of kids(cls.node.childForFieldName('body'))) {
        if (member.type !== 'public_field_definition' && member.type !== 'field_definition')
          continue;
        const name = (member.childForFieldName('name') ?? member.childForFieldName('property'))
          ?.text;
        const c =
          instOf(this.declaredInstance(member, mod)) ?? newOf(member.childForFieldName('value'));
        if (name && c) fields.set(name, c);
      }
      for (const p of params) {
        const id = p.childForFieldName('pattern') ?? p;
        if (kids(p).some((k) => k.type === 'accessibility_modifier' || k.text === 'readonly')) {
          const c = instOf(this.declaredInstance(p, mod));
          if (c) fields.set(id.text, c);
        }
      }
      for (const a of ctor?.descendantsOfType('assignment_expression') ?? []) {
        const left = a?.childForFieldName('left');
        const right = a?.childForFieldName('right');
        if (left?.type !== 'member_expression' || left.childForFieldName('object')?.type !== 'this')
          continue;
        const name = left.childForFieldName('property')?.text;
        if (!name || !right || fields.has(name)) continue;
        let c = newOf(right);
        const r = unwrap(right);
        const pi =
          r.type === 'identifier'
            ? params.findIndex((p) => (p.childForFieldName('pattern') ?? p).text === r.text)
            : -1;
        if (!c && pi >= 0) {
          const p = params[pi];
          c = (p && instOf(this.declaredInstance(p, mod))) ?? this.constructedArg(cls, pi);
        }
        if (c) fields.set(name, c);
      }
    }
    return cls.fields.get(key);
  }

  /** The class of argument `i` at `new Cls(...)` sites: `this` inside another class's method, or `new Other()`. */
  private constructedArg(cls: ClassDef, i: number): string | undefined {
    for (const m of this.modules.values()) {
      for (const n of m.root.descendantsOfType('new_expression')) {
        const ctor = n?.childForFieldName('constructor');
        if (!n || ctor?.type !== 'identifier') continue;
        if (this.classNamed(m, ctor) !== cls.id) continue;
        const arg = kids(n.childForFieldName('arguments'))[i];
        const a = arg && unwrap(arg);
        if (a?.type === 'this') {
          let f: Node | null = n.parent;
          while (f && f.type !== 'method_definition') f = f.parent;
          const owner = f?.parent?.parent;
          const name =
            owner?.type === 'class_declaration' ? owner.childForFieldName('name')?.text : undefined;
          const def = name ? m.classes.get(name) : undefined;
          if (def) return def.id;
        } else if (a?.type === 'new_expression') {
          const c = a.childForFieldName('constructor');
          const id = c?.type === 'identifier' ? this.classNamed(m, c) : undefined;
          if (id) return id;
        }
      }
    }
    return undefined;
  }

  /** The class an identifier names: a module symbol, or `const { Cls } = await import('./x')` in an enclosing function. */
  private classNamed(mod: Module, ident: Node): string | undefined {
    const ref = this.symbol(mod, ident.text)?.ref;
    if (ref?.startsWith('class:')) return ref.slice('class:'.length);
    for (let f = ident.parent; f; f = f.parent) {
      if (!FUNCTION_NODES.has(f.type) && f.type !== 'method_definition') continue;
      for (const d of f.descendantsOfType('variable_declarator')) {
        const pattern = d?.childForFieldName('name');
        const value = d?.childForFieldName('value');
        if (pattern?.type !== 'object_pattern' || !value) continue;
        if (!kids(pattern).some((k) => k.text === ident.text)) continue;
        const call = unwrap(value);
        const spec = kids(call.childForFieldName('arguments'))[0];
        if (call.childForFieldName('function')?.type !== 'import' || spec?.type !== 'string')
          continue;
        const target = this.resolveModule(mod, strValue(spec));
        const r = target && this.symbol(target, ident.text)?.ref;
        if (r?.startsWith('class:')) return r.slice('class:'.length);
      }
    }
    return undefined;
  }

  /**
   * A closure using a variable of an enclosing function (registerTools(server, svc: Service) { server.tool(..., () =>
   * svc.get(...)) }): resolve it from that function's typed parameter or its `const svc = new Service()`.
   */
  private capturedInstance(name: string, ctx: Ctx): Value | undefined {
    for (let n = ctx.fnNode?.parent ?? null; n; n = n.parent) {
      if (
        !FUNCTION_NODES.has(n.type) &&
        n.type !== 'function_declaration' &&
        n.type !== 'method_definition'
      )
        continue;
      for (const p of this.params(n)) {
        const id = p.childForFieldName('pattern') ?? p;
        if (id.type === 'identifier' && id.text === name) return this.declaredInstance(p, ctx.mod);
      }
      for (const d of n.descendantsOfType('variable_declarator')) {
        if (d?.childForFieldName('name')?.text !== name) continue;
        const value = d.childForFieldName('value');
        const ctor =
          value && unwrap(value).type === 'new_expression'
            ? unwrap(value).childForFieldName('constructor')
            : null;
        const cls = ctor?.type === 'identifier' ? this.symbol(ctx.mod, ctor.text) : undefined;
        if (cls?.ref?.startsWith('class:'))
          return { taints: [], ref: `inst:${cls.ref.slice('class:'.length)}` };
      }
    }
    return undefined;
  }

  // ------------------------------------------------------------------ sources

  private analyzeRegistrations(mod: Module): void {
    for (const call of mod.root.descendantsOfType('call_expression')) {
      if (!call) continue;
      const fn = call.childForFieldName('function');
      if (fn?.type !== 'member_expression') continue;
      const method = fn.childForFieldName('property')?.text;
      const args = kids(call.childForFieldName('arguments'));
      const last = args[args.length - 1];
      if (!method || !last) continue;

      if (
        method === 'setRequestHandler' &&
        args.length >= 2 &&
        /CallToolRequestSchema$/.test(args[0]?.text ?? '')
      ) {
        const handler = this.handlerFn(last, mod);
        const param = handler && this.params(handler.node)[0];
        if (!handler || !param) continue;
        const source: Step = { file: mod.rel, line: line(param), note: 'MCP tool call arguments' };
        const request: Value = {
          taints: [],
          partial: { path: ['params', 'arguments'], tool: '*', source },
        };
        this.runHandler(handler, param, request, '*');
        continue;
      }

      // FastMCP (TS): server.addTool({ name, parameters: z.object({...}), execute: async (args) => ... })
      if (method === 'addTool' && args[0]?.type === 'object') {
        const pairs = new Map(
          kids(args[0])
            .filter((p) => p.type === 'pair' || p.type === 'method_definition')
            .map(
              (p) =>
                [p.childForFieldName(p.type === 'pair' ? 'key' : 'name')?.text ?? '', p] as const,
            ),
        );
        const nameNode = pairs.get('name')?.childForFieldName('value');
        const toolName = nameNode?.type === 'string' ? strValue(nameNode) : '*';
        const exec = pairs.get('execute');
        const handler =
          exec?.type === 'method_definition'
            ? (this.fns.get(`${mod.rel}#handler@${line(exec)}:${exec.startPosition.column}`) ??
              this.registerFn(
                mod,
                'execute',
                `${mod.rel}#handler@${line(exec)}:${exec.startPosition.column}`,
                exec,
              ))
            : exec && this.handlerFn(exec.childForFieldName('value') ?? exec, mod);
        const param = handler && this.params(handler.node)[0];
        if (!handler || !param) continue;
        const paramsValue = pairs.get('parameters')?.childForFieldName('value');
        const schema = paramsValue?.descendantsOfType('object')[0] ?? undefined;
        const argsVal: Value = {
          taints: [makeTaint(toolName, '*', mod.rel, line(param))],
          fields: this.schemaFields(schema, toolName, mod.rel, line(param)),
        };
        this.runHandler(handler, param, argsVal, toolName);
        continue;
      }

      if (args.length < 2) continue;
      if (method === 'tool' || method === 'registerTool')
        this.analyzeSdkTool(mod, call, method, args);
    }
  }

  /**
   * server.tool(name, [description], [shape], handler, [options]) / server.registerTool(name, config, handler). The
   * handler is the last argument that is a function: an options object may follow it (`{ description }`, adb-mcp).
   * A name that is a parameter of the enclosing function makes that function a local registration wrapper.
   */
  private analyzeSdkTool(mod: Module, call: Node, method: string, args: Node[]): void {
    const nameNode = args[0];
    if (!nameNode) return;
    let h = args.length - 1;
    while (h > 0 && !this.handlerFn(args[h] as Node, mod)) h--;
    const handler = h > 0 ? this.handlerFn(args[h] as Node, mod) : undefined;
    if (!handler) {
      this.noteDescriptorKeys(method, args);
      return;
    }
    if (nameNode.type !== 'string' && !this.looksLikeToolName(nameNode, mod)) {
      this.analyzeWrapper(mod, call, method, args, h, handler);
      return;
    }
    if (args.some((a, i) => i > 0 && i !== h && this.declaresReadOnlyArg(a, mod)))
      this.readOnlyTools.add(this.staticString(nameNode, mod) ?? nameNode.text);
    let schema: Node | undefined;
    if (method === 'tool') {
      schema = args
        .slice(1, h)
        .map((a) => this.resolveStatic(a, mod)?.node)
        .find((n) => n?.type === 'object' && /\bz\s*\./.test(n.text));
    } else if (args[1]) {
      schema = this.inputSchemaOf(args[1], mod);
    }
    this.runTool(mod, nameNode, handler, schema);
  }

  private runTool(
    mod: Module,
    nameNode: Node,
    handler: FnDef,
    schema: Node | ZodShape | undefined,
  ): void {
    const param = this.params(handler.node)[0];
    if (!param) return;
    const toolName = this.staticString(nameNode, mod) ?? nameNode.text;
    const shape = schema && 'nodes' in schema ? schema : schema ? literalShape(schema) : undefined;
    const fields = new Map<string, Value>();
    for (const node of shape?.nodes ?? [])
      for (const [k, v] of this.schemaFields(node, toolName, mod.rel, line(param)))
        fields.set(k, v);
    // The SDK parses arguments with z.object(shape), which drops unknown keys: with the whole shape known, a key
    // outside it is never set (`{ ...args }` cannot carry a `host` the schema doesn't declare).
    if (shape?.complete) {
      for (const node of shape.nodes)
        for (const key of shapeKeys(node))
          if (!fields.has(key))
            fields.set(key, { taints: [makeTaint(toolName, key, mod.rel, line(param))] });
    }
    const argsVal: Value = {
      taints: [makeTaint(toolName, '*', mod.rel, line(param))],
      fields,
      ...(shape?.complete ? { closedFields: true } : {}),
    };
    this.runHandler(handler, param, argsVal, toolName);
  }

  /**
   * Tool definitions written as objects away from the handler (`{ name: 'kubectl_get', annotations: { readOnlyHint:
   * true }, inputSchema }` for a ListTools reply or a descriptor): the named tool is read-only (ADR-014).
   */
  private noteReadOnlyDescriptors(mod: Module): void {
    for (const obj of mod.root.descendantsOfType('object')) {
      if (!obj) continue;
      const pairs = kids(obj).filter((p) => p.type === 'pair');
      const value = (key: string) =>
        pairs.find((p) => p.childForFieldName('key')?.text === key)?.childForFieldName('value');
      const name = value('name');
      const ann = value('annotations');
      if (name?.type !== 'string' || !ann) continue;
      const resolved = this.resolveStatic(ann, mod)?.node ?? ann;
      if (resolved.type === 'object' && declaresReadOnly(resolved.text))
        this.readOnlyTools.add(strValue(name));
    }
  }

  /**
   * An argument of server.tool(...) / registerTool's config that sets `readOnlyHint: true`: an annotations object, or a
   * config whose `annotations` is literal or a constant (ADR-014).
   */
  private declaresReadOnlyArg(arg: Node, mod: Module): boolean {
    const r = this.resolveStatic(arg, mod)?.node ?? arg;
    if (r.type !== 'object') return false;
    if (declaresReadOnly(r.text)) return true;
    const ann = kids(r).find(
      (p) => p.type === 'pair' && p.childForFieldName('key')?.text === 'annotations',
    );
    const v = ann?.childForFieldName('value');
    const resolved = v ? this.resolveStatic(v, mod)?.node : undefined;
    return !!resolved && declaresReadOnly(resolved.text);
  }

  /**
   * Does argument `i` of a PATH sink name something the call creates, changes or removes (ADR-014)? `fs.open` writes
   * only with a write flag; copyFile, cp and symlink write only at their second argument.
   */
  private writesPath(ref: string, i: number, argNodes: Node[], mod: Module): boolean {
    const fn = ref.replace(/^fs\./, '').replace(/Sync$/, '');
    if (fn === ref) return false;
    if (['copyFile', 'cp', 'symlink'].includes(fn)) return i === 1;
    if (fn !== 'open') return WRITE_FS.has(fn);
    const flags = argNodes[1];
    if (!flags) return false;
    const text = (this.resolveStatic(flags, mod)?.node ?? flags).text;
    const f = unwrap(flags);
    if (f.type === 'string') return /[wa+]/.test(strValue(f));
    return /\bO_(WRONLY|RDWR|CREAT|TRUNC|APPEND)\b/.test(text);
  }

  /** The `inputSchema` object of a registerTool config (literal or a const it names). */
  private inputSchemaOf(configNode: Node, mod: Module): Node | undefined {
    const config = this.resolveStatic(configNode, mod);
    const pair =
      config?.node.type === 'object'
        ? kids(config.node).find(
            (p) =>
              (p.type === 'pair' && p.childForFieldName('key')?.text === 'inputSchema') ||
              (p.type === 'shorthand_property_identifier' && p.text === 'inputSchema'),
          )
        : undefined;
    const valueNode = pair?.type === 'pair' ? pair.childForFieldName('value') : pair;
    const value = valueNode && config ? this.resolveStatic(valueNode, config.mod)?.node : undefined;
    return value?.type === 'object' ? value : undefined;
  }

  /**
   * A local registration wrapper (mobile-mcp): `const tool = (name, ..., shape, cb) => server.registerTool(name,
   * { inputSchema: shape }, async (args) => cb(args))`. The tools are the calls of the wrapper: their name, schema and
   * callback sit at the positions of the wrapper's parameters that reach the registration.
   */
  private analyzeWrapper(
    mod: Module,
    call: Node,
    method: string,
    args: Node[],
    h: number,
    inner: FnDef,
  ): void {
    let wrapper: Node | null = call.parent;
    while (wrapper && !FUNCTION_NODES.has(wrapper.type) && wrapper.type !== 'function_declaration')
      wrapper = wrapper.parent;
    if (!wrapper) return;
    const names = this.params(wrapper).map((p) => {
      const id = p.childForFieldName('pattern') ?? p;
      return id.type === 'identifier' ? id.text : undefined;
    });
    const nameIdx = names.indexOf(args[0]?.text);
    if (nameIdx < 0) return;
    // The callback: a wrapper parameter called inside the inner handler.
    const called = new Set(
      inner.node
        .descendantsOfType('call_expression')
        .map((c) => c?.childForFieldName('function'))
        .filter((f): f is Node => f?.type === 'identifier')
        .map((f) => f.text),
    );
    const cbIdx = names.findIndex((n) => n !== undefined && called.has(n));
    if (cbIdx < 0) return;
    const schemaNode =
      method === 'registerTool'
        ? this.inputSchemaPairValue(args[1])
        : args.slice(1, h).find((a) => a.type === 'identifier' && names.includes(a.text));
    const schemaIdx = schemaNode?.type === 'identifier' ? names.indexOf(schemaNode.text) : -1;

    const decl = wrapper.parent;
    const wrapperName =
      wrapper.type === 'function_declaration'
        ? wrapper.childForFieldName('name')?.text
        : decl?.type === 'variable_declarator'
          ? decl.childForFieldName('name')?.text
          : undefined;
    if (!wrapperName) return;
    // Calls of the wrapper in the scope that declares it.
    let scope: Node | null = (decl?.type === 'variable_declarator' ? decl : wrapper).parent;
    while (scope && scope.type !== 'statement_block' && scope.type !== 'program')
      scope = scope.parent;
    for (const site of scope?.descendantsOfType('call_expression') ?? []) {
      const fn = site?.childForFieldName('function');
      if (!site || fn?.type !== 'identifier' || fn.text !== wrapperName) continue;
      const siteArgs = kids(site.childForFieldName('arguments'));
      const nameNode = siteArgs[nameIdx];
      const cb = siteArgs[cbIdx];
      const handler = cb && this.handlerFn(cb, mod);
      if (!nameNode || !handler) continue;
      if (nameNode.type !== 'string' && !this.looksLikeToolName(nameNode, mod)) continue;
      const shape =
        schemaIdx >= 0 && siteArgs[schemaIdx]
          ? this.resolveStatic(siteArgs[schemaIdx], mod)?.node
          : undefined;
      this.runTool(mod, nameNode, handler, shape?.type === 'object' ? shape : undefined);
    }
  }

  /** The node given for `inputSchema` in an object literal config (`{ inputSchema: shape }` or `{ inputSchema }`). */
  private inputSchemaPairValue(config: Node | undefined): Node | undefined {
    if (config?.type !== 'object') return undefined;
    for (const p of kids(config)) {
      if (p.type === 'pair' && p.childForFieldName('key')?.text === 'inputSchema')
        return p.childForFieldName('value') ?? undefined;
      if (p.type === 'shorthand_property_identifier' && p.text === 'inputSchema') return p;
    }
    return undefined;
  }

  /**
   * Name-keyed handler maps (browse-mcp): tool modules export `{ tools: [{ name: 'x', inputSchema }], handlers: {
   * x(a) {...} } }` and the CallTool handler calls `handlers[name](args)`. When some CallTool handler looks a handler
   * up by a computed key, every function stored under a declared tool name is a tool handler.
   */
  private analyzeHandlerMaps(): void {
    const toolNames = new Set<string>();
    let computedDispatch = false;
    for (const mod of this.modules.values()) {
      for (const obj of mod.root.descendantsOfType('object')) {
        const pairs = kids(obj).filter((p) => p.type === 'pair');
        const name = pairs
          .find((p) => p.childForFieldName('key')?.text === 'name')
          ?.childForFieldName('value');
        if (
          name?.type === 'string' &&
          pairs.some((p) => p.childForFieldName('key')?.text === 'inputSchema')
        )
          toolNames.add(strValue(name));
      }
      for (const call of mod.root.descendantsOfType('call_expression')) {
        const fn = call?.childForFieldName('function');
        const args = kids(call?.childForFieldName('arguments'));
        if (
          fn?.type !== 'member_expression' ||
          fn.childForFieldName('property')?.text !== 'setRequestHandler' ||
          !/CallToolRequestSchema$/.test(args[0]?.text ?? '')
        )
          continue;
        computedDispatch ||= (args[1]?.descendantsOfType('subscript_expression') ?? []).some(
          (s) => s?.childForFieldName('index')?.type !== 'string',
        );
      }
    }
    if (!computedDispatch || toolNames.size === 0) return;
    for (const mod of this.modules.values()) {
      for (const obj of mod.root.descendantsOfType('object')) {
        for (const p of kids(obj)) {
          const keyNode = p.childForFieldName(p.type === 'method_definition' ? 'name' : 'key');
          if (!keyNode) continue;
          const key = keyNode.type === 'string' ? strValue(keyNode) : keyNode.text;
          if (!toolNames.has(key)) continue;
          const id = `${mod.rel}#handler@${line(p)}:${p.startPosition.column}`;
          const handler =
            p.type === 'method_definition'
              ? (this.fns.get(id) ?? this.registerFn(mod, key, id, p))
              : p.type === 'pair' && p.childForFieldName('value')
                ? this.handlerFn(p.childForFieldName('value') as Node, mod)
                : undefined;
          const param = handler && this.params(handler.node)[0];
          if (!handler || !param) continue;
          this.runHandler(
            handler,
            param,
            { taints: [makeTaint(key, '*', mod.rel, line(param))] },
            key,
          );
        }
      }
    }
  }

  /**
   * Tools registered from descriptor objects (contentful): `Object.values(tools).forEach((t) =>
   * server.registerTool(t.title, { inputSchema: t.inputParams }, t.tool))`. Name and handler are fields of one variable;
   * remember the field names so the descriptor literals can be found wherever they are built.
   */
  private noteDescriptorKeys(method: string, args: Node[]): void {
    const field = (n: Node | undefined): [string, string] | undefined => {
      const m = n && unwrap(n);
      const obj = m?.type === 'member_expression' ? m.childForFieldName('object') : undefined;
      const prop = m?.childForFieldName('property')?.text;
      return obj?.type === 'identifier' && prop ? [obj.text, prop] : undefined;
    };
    const name = field(args[0]);
    const handler = field(args[args.length - 1]);
    if (!name || !handler || name[0] !== handler[0] || name[1] === handler[1]) return;
    const schemaNode =
      method === 'registerTool' ? this.inputSchemaPairValue(args[1]) : args[args.length - 2];
    const schema = field(schemaNode);
    const keys = {
      name: name[1],
      handler: handler[1],
      ...(schema && schema[0] === name[0] ? { schema: schema[1] } : {}),
    };
    this.descriptorKeys.set(JSON.stringify(keys), keys);
  }

  /** Object literals with a static string under the name key and a function under the handler key are tools. */
  private analyzeDescriptors(): void {
    for (const keys of this.descriptorKeys.values()) {
      for (const mod of this.modules.values()) {
        for (const obj of mod.root.descendantsOfType('object')) {
          if (!obj) continue;
          const value = (key: string): Node | undefined => {
            for (const p of kids(obj)) {
              if (p.type === 'pair' && p.childForFieldName('key')?.text === key)
                return p.childForFieldName('value') ?? undefined;
              if (p.type === 'shorthand_property_identifier' && p.text === key) return p;
            }
            return undefined;
          };
          const nameNode = value(keys.name);
          const handlerNode = value(keys.handler);
          if (!nameNode || !handlerNode || this.staticString(nameNode, mod) === undefined) continue;
          const handler = this.descriptorHandler(handlerNode, mod);
          if (!handler) continue;
          const schemaNode = keys.schema ? value(keys.schema) : undefined;
          this.runTool(mod, nameNode, handler, schemaNode && this.zodShape(schemaNode, mod));
        }
      }
    }
  }

  /**
   * The function a descriptor's handler field holds: a function, or a local `const h = makeTool(config)` whose factory
   * returns a function or passes one through a wrapper (`return withErrorHandling(tool, 'Error')`).
   */
  private descriptorHandler(node: Node, mod: Module, depth = 0): FnDef | undefined {
    if (depth > 4) return undefined;
    const n = unwrap(node);
    const direct =
      this.handlerFn(n, mod) ??
      (n.type === 'identifier' ? this.localFn(n.text, n, mod) : undefined);
    if (direct) return direct;
    if (n.type === 'identifier') {
      // const h = makeTool(config) / const h = importedTool: follow the name to its value.
      const local = this.localInit(n.text, n);
      if (local) return this.descriptorHandler(local, mod, depth + 1);
      const r = this.resolveStatic(n, mod);
      return r && r.node.id !== n.id ? this.descriptorHandler(r.node, r.mod, depth + 1) : undefined;
    }
    if (n.type !== 'call_expression') return undefined;
    // A wrapper call (`withErrorHandling(tool, ...)`): its function argument is what runs, not the wrapper's closure.
    for (const a of kids(n.childForFieldName('arguments'))) {
      const inner =
        this.handlerFn(a, mod) ??
        (a.type === 'identifier' ? this.localFn(a.text, a, mod) : undefined);
      if (inner) return inner;
    }
    // A factory: what it returns.
    const callee = n.childForFieldName('function');
    const factory = callee && this.handlerFn(callee, mod);
    const body = factory?.node.childForFieldName('body');
    if (!factory || !body) return undefined;
    const returned =
      body.type === 'statement_block'
        ? body
            .descendantsOfType('return_statement')
            .filter((r) => r && this.enclosingFn(r)?.id === factory.node.id)
            .map((r) => r && kids(r)[0])
        : [body];
    for (const r of returned) {
      const fn = r && this.descriptorHandler(r, factory.mod, depth + 1);
      if (fn) return fn;
    }
    return undefined;
  }

  private enclosingFn(node: Node): Node | undefined {
    for (let p = node.parent; p; p = p.parent)
      if (
        FUNCTION_NODES.has(p.type) ||
        p.type === 'function_declaration' ||
        p.type === 'method_definition'
      )
        return p;
    return undefined;
  }

  /** The initializer of `const name = ...` declared in a block enclosing `at`. */
  private localInit(name: string, at: Node): Node | undefined {
    for (let p = at.parent; p; p = p.parent) {
      if (p.type !== 'statement_block' && p.type !== 'program') continue;
      for (const stmt of kids(p)) {
        if (stmt.type !== 'lexical_declaration' && stmt.type !== 'variable_declaration') continue;
        for (const d of kids(stmt))
          if (d.type === 'variable_declarator' && d.childForFieldName('name')?.text === name)
            return d.childForFieldName('value') ?? undefined;
      }
    }
    return undefined;
  }

  /** A function declared as `function name()` or `const name = () => ...` in a block enclosing `at`. */
  private localFn(name: string, at: Node, mod: Module): FnDef | undefined {
    for (let p = at.parent; p; p = p.parent) {
      if (p.type !== 'statement_block') continue;
      for (const stmt of kids(p)) {
        if (stmt.type === 'function_declaration' && stmt.childForFieldName('name')?.text === name) {
          const id = `${mod.rel}#handler@${line(stmt)}:${stmt.startPosition.column}`;
          return this.fns.get(id) ?? this.registerFn(mod, name, id, stmt);
        }
      }
      const init = this.localInit(name, at);
      if (init && FUNCTION_NODES.has(unwrap(init).type)) return this.handlerFn(init, mod);
    }
    return undefined;
  }

  /**
   * The zod field objects behind `Params.shape`, `z.object({...})` or `Base.extend({...})` (base first). `complete` when
   * every part resolved to an object literal without spreads, so the keys are all the keys the SDK lets through.
   */
  private zodShape(node: Node, mod: Module, depth = 0): ZodShape | undefined {
    if (depth > 6) return undefined;
    const n = unwrap(node);
    if (n.type === 'member_expression' && n.childForFieldName('property')?.text === 'shape') {
      const obj = n.childForFieldName('object');
      return obj ? this.zodShape(obj, mod, depth + 1) : undefined;
    }
    const r = this.resolveStatic(n, mod);
    if (!r) return undefined;
    if (r.node.type === 'object') return literalShape(r.node);
    if (r.node.type === 'call_expression') {
      const fn = r.node.childForFieldName('function');
      const prop =
        fn?.type === 'member_expression' ? fn.childForFieldName('property')?.text : undefined;
      const arg = kids(r.node.childForFieldName('arguments'))[0];
      const own =
        arg && (prop === 'object' || prop === 'extend')
          ? this.zodShape(arg, r.mod, depth + 1)
          : undefined;
      if (!own) return undefined;
      if (prop === 'object') return own;
      const recv = fn?.childForFieldName('object');
      const base = recv ? this.zodShape(recv, r.mod, depth + 1) : undefined;
      return {
        nodes: [...(base?.nodes ?? []), ...own.nodes],
        complete: !!base?.complete && own.complete,
      };
    }
    return undefined;
  }

  /** A non-literal first argument only counts as a tool name if it resolves to a string or is `<x>.name`. */
  private looksLikeToolName(node: Node, mod: Module): boolean {
    if (this.staticString(node, mod) !== undefined) return true;
    const n = unwrap(node);
    return n.type === 'member_expression' && n.childForFieldName('property')?.text === 'name';
  }

  /** The value exported as `name` from a module, following `export { a as b } from` and `export * from` barrels. */
  private exportedValue(
    mod: Module,
    name: string,
    seen = new Set<string>(),
  ): { node: Node; mod: Module } | undefined {
    if (seen.has(mod.rel)) return undefined;
    seen.add(mod.rel);
    const local = this.topLevelValue(mod, name);
    if (local) return { node: local, mod };
    const re = mod.reexports.get(name);
    const reTarget = re && re.name !== '*' ? this.resolveModule(mod, re.module) : undefined;
    if (re && reTarget) return this.exportedValue(reTarget, re.name, seen);
    for (const spec of mod.starExports) {
      const t = this.resolveModule(mod, spec);
      const found = t && this.exportedValue(t, name, seen);
      if (found) return found;
    }
    return undefined;
  }

  /** Top-level `const NAME = value` (possibly exported) in a module. */
  private topLevelValue(mod: Module, name: string): Node | undefined {
    for (let stmt of kids(mod.root)) {
      if (stmt.type === 'export_statement') stmt = stmt.childForFieldName('declaration') ?? stmt;
      if (stmt.type !== 'lexical_declaration' && stmt.type !== 'variable_declaration') continue;
      for (const d of kids(stmt)) {
        if (d.type === 'variable_declarator' && d.childForFieldName('name')?.text === name) {
          return d.childForFieldName('value') ?? undefined;
        }
      }
    }
    return undefined;
  }

  /**
   * Follows a reference to the expression it names, purely syntactically: identifiers to top-level consts (across
   * imports and re-exports) and `obj.prop` into object literals. Nothing is evaluated or executed.
   */
  private resolveStatic(
    node: Node,
    mod: Module,
    depth = 0,
  ): { node: Node; mod: Module } | undefined {
    if (depth > 8) return undefined;
    const n = unwrap(node);
    if (n.type === 'identifier') {
      const local = this.topLevelValue(mod, n.text);
      if (local) return this.resolveStatic(local, mod, depth + 1);
      const imp = mod.imports.get(n.text) ?? mod.reexports.get(n.text);
      const target = imp && this.resolveModule(mod, imp.module);
      if (imp && target && imp.name !== '*' && imp.name !== 'default') {
        const found = this.exportedValue(target, imp.name);
        return found ? this.resolveStatic(found.node, found.mod, depth + 1) : undefined;
      }
      for (const spec of imp ? [] : mod.starExports) {
        const t = this.resolveModule(mod, spec);
        const found = t && this.topLevelValue(t, n.text);
        if (t && found) return this.resolveStatic(found, t, depth + 1);
      }
      return undefined;
    }
    if (n.type === 'member_expression') {
      const obj = n.childForFieldName('object');
      const prop = n.childForFieldName('property')?.text;
      // import * as ns from './x'  ->  ns.X is X in that module
      const ns = obj?.type === 'identifier' ? mod.imports.get(obj.text) : undefined;
      const nsTarget = ns?.name === '*' ? this.resolveModule(mod, ns.module) : undefined;
      if (nsTarget && prop) {
        const value = this.topLevelValue(nsTarget, prop);
        return value ? this.resolveStatic(value, nsTarget, depth + 1) : undefined;
      }
      const base = obj && this.resolveStatic(obj, mod, depth + 1);
      if (!base || !prop || base.node.type !== 'object') return undefined;
      for (const p of kids(base.node)) {
        if (p.type === 'pair' && p.childForFieldName('key')?.text === prop) {
          const value = p.childForFieldName('value');
          return value ? this.resolveStatic(value, base.mod, depth + 1) : undefined;
        }
        if (p.type === 'shorthand_property_identifier' && p.text === prop) {
          return this.resolveStatic(p, base.mod, depth + 1) ?? undefined;
        }
      }
      return undefined;
    }
    // ToolSchema.parse({...}), Object.freeze({...}): the value is the literal argument.
    if (n.type === 'call_expression') {
      const fn = n.childForFieldName('function');
      const prop =
        fn?.type === 'member_expression' ? fn.childForFieldName('property')?.text : undefined;
      const arg = kids(n.childForFieldName('arguments'))[0];
      if (arg && prop && ['parse', 'freeze', 'strict'].includes(prop))
        return this.resolveStatic(arg, mod, depth + 1);
    }
    return { node: n, mod };
  }

  private staticString(node: Node, mod: Module): string | undefined {
    const r = this.resolveStatic(node, mod);
    if (r?.node.type === 'string') return strValue(r.node);
    if (
      r?.node.type === 'template_string' &&
      !kids(r.node).some((k) => k.type === 'template_substitution')
    ) {
      return r.node.text.slice(1, -1);
    }
    return undefined;
  }

  private handlerFn(node: Node, mod: Module): FnDef | undefined {
    const n = unwrap(node);
    if (FUNCTION_NODES.has(n.type)) {
      const id = `${mod.rel}#handler@${line(n)}:${n.startPosition.column}`;
      return this.fns.get(id) ?? this.registerFn(mod, 'handler', id, n);
    }
    if (n.type === 'identifier') {
      const ref = this.lookup(n.text, {
        mod,
        env: new Map(),
        depth: 0,
        tool: '*',
        returns: [],
      }).ref;
      if (ref?.startsWith('user:')) return this.fns.get(ref.slice(5));
    }
    return undefined;
  }

  /** zod-aware: numeric/boolean/enum params are clean; an anchored .regex() sanitises CMDI and PATH. */
  private schemaFields(
    schema: Node | undefined,
    tool: string,
    file: string,
    ln: number,
  ): Map<string, Value> {
    const fields = new Map<string, Value>();
    for (const pair of kids(schema)) {
      if (pair.type !== 'pair') continue;
      const keyNode = pair.childForFieldName('key');
      const value = pair.childForFieldName('value');
      if (!keyNode || !value) continue;
      const key = keyNode.type === 'string' ? strValue(keyNode) : keyNode.text;
      const text = value.text.replace(/\s+/g, '');
      if (
        /^z\.(number|boolean|bigint|date|enum|nativeEnum|literal)\(/.test(text) ||
        /^z\.array\(z\.(number|boolean|bigint|enum|nativeEnum|literal)\(/.test(text)
      ) {
        fields.set(key, CLEAN);
        continue;
      }
      const regex = value.descendantsOfType('regex')[0];
      if (/^z\.string\(\)/.test(text) && /\.regex\(/.test(text) && regex) {
        const cleans = regexCleans(
          regex.childForFieldName('pattern')?.text ?? '',
          regex.childForFieldName('flags')?.text ?? '',
        );
        if (cleans.length) {
          fields.set(key, sanitizeValue({ taints: [makeTaint(tool, key, file, ln)] }, cleans));
        }
      }
    }
    return fields;
  }

  /**
   * `this` of a handler registered inside a class method (`this.server.setRequestHandler(..., async (req) =>
   * this.run(req))`): arrows keep the method's `this`, an instance of the enclosing class. A `function` rebinds it.
   */
  private handlerThis(fn: Node, mod: Module): Value | undefined {
    let n: Node | null = fn;
    while (n?.type === 'arrow_function') {
      n = n.parent;
      while (n && !FUNCTION_NODES.has(n.type) && n.type !== 'method_definition') n = n.parent;
    }
    return n ? this.methodThis(n, mod) : undefined;
  }

  /** `this` inside a class method: an instance of its class. */
  private methodThis(method: Node, mod: Module): Value | undefined {
    if (method.type !== 'method_definition') return undefined;
    const cls = method.parent?.parent;
    const name =
      cls?.type === 'class_declaration' ? cls.childForFieldName('name')?.text : undefined;
    const def = name ? mod.classes.get(name) : undefined;
    return def ? { taints: [], ref: `inst:${def.id}` } : undefined;
  }

  private runHandler(handler: FnDef, param: Node, value: Value, tool: string): void {
    const thisVal = this.handlerThis(handler.node, handler.mod);
    const ctx: Ctx = {
      mod: handler.mod,
      env: new Map(),
      depth: 0,
      tool,
      returns: [],
      fnNode: handler.node,
      ...(thisVal ? { thisVal } : {}),
    };
    this.bindPattern(param, value, ctx);
    this.runBody(handler.node, ctx);
  }

  // ------------------------------------------------------------------ functions

  private params(fn: Node): Node[] {
    const ps = fn.childForFieldName('parameters');
    if (ps) return kids(ps);
    const single = fn.childForFieldName('parameter');
    return single ? [single] : [];
  }

  private runBody(fn: Node, ctx: Ctx): void {
    const body = fn.childForFieldName('body');
    if (!body) return;
    if (body.type === 'statement_block') this.exec(body, ctx);
    else ctx.returns.push(this.eval(body, ctx));
  }

  private signature(values: (Value | undefined)[]): string {
    return values.map((v) => (v ? this.valueSig(v, 0) : '')).join('|');
  }

  /** Taints and identity of a value, and of its fields: an object tainted in another field is a different call. */
  private valueSig(v: Value, depth: number): string {
    let sig =
      `${v.taints.map((t) => `${t.tool}:${t.param}@${t.source.line}/${[...t.sanitized].sort().join('')}/${flags(t)}`).join(',')}` +
      `${v.ref ?? ''}${v.partial ? `P${v.partial.path.join('.')}` : ''}`;
    if (depth >= 3) return sig;
    const parts: string[] = [];
    for (const [k, f] of v.fields ?? []) {
      const s = this.valueSig(f, depth + 1);
      if (s) parts.push(`${k}=${s}`);
    }
    for (const s of v.spreads ?? []) parts.push(`...${this.valueSig(s, depth + 1)}`);
    if (parts.length) sig += `{${parts.join(';')}${v.closedFields ? '' : ';*'}}`;
    return sig;
  }

  private callUser(
    fn: FnDef,
    argVals: Value[],
    thisVal: Value | undefined,
    callNode: Node,
    ctx: Ctx,
  ): Value {
    if (ctx.depth >= MAX_DEPTH || this.stack.includes(fn.id)) return join(...argVals);
    const key = `${fn.id}|${ctx.tool}|${this.signature(argVals)}|${this.signature([thisVal])}`;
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
      ...(thisVal ? { thisVal } : {}),
    };
    this.params(fn.node).forEach((p, i) => {
      let v = p.type === 'rest_pattern' ? join(...argVals.slice(i)) : (argVals[i] ?? CLEAN);
      // An argument we know nothing about, for a parameter declared as a user class: assume an instance of it.
      if (!v.ref) {
        const inst = this.declaredInstance(p, fn.mod);
        if (inst) v = { ...v, ref: inst.ref ?? '' };
      }
      // `ids: number[]`: whatever the caller passes, the function treats it as numbers.
      const declared = (p.childForFieldName('type')?.text ?? '')
        .replace(/^:\s*/, '')
        .replace(/\s+/g, '');
      if (NON_STRING_PARAM.test(declared))
        v = { ...v, taints: v.taints.map((t) => ({ ...t, nonString: true })) };
      this.bindPattern(p, withStep(v, step), c);
    });
    this.stack.push(fn.id);
    this.runBody(fn.node, c);
    this.stack.pop();
    // A declared non-string return type (Promise<Buffer>, number, ...) means the result can't be a path/command/URL.
    const returnType = (fn.node.childForFieldName('return_type')?.text ?? '')
      .replace(/^:\s*/, '')
      .replace(/\s+/g, '');
    const nonString =
      /^(Promise<)?(Buffer|Uint8Array|ArrayBuffer|Blob|number|boolean|void|undefined|never)(\[\])?>?$/.test(
        returnType,
      );
    let joined = join(...c.returns);
    // A factory returning an SDK client instance (getClient() { return new Client() }) keeps it recognisable.
    const ext = c.returns.find((r) => r.ref?.startsWith('ext:'))?.ref;
    if (ext && !isTainted(joined)) joined = { ...joined, ref: ext };
    // A factory of our own classes (getSmartUser(): SmartUser { return new SmartUser() }): its methods are followed.
    const inst =
      c.returns.find((r) => r.ref?.startsWith('inst:'))?.ref ??
      this.typeInstance(fn.node.childForFieldName('return_type'), fn.mod)?.ref;
    if (!ext && inst && !isTainted(joined)) joined = { ...joined, ref: inst };
    const ret = withStep(
      nonString ? { taints: joined.taints.map((t) => ({ ...t, nonString: true })) } : joined,
      {
        file: fn.mod.rel,
        line: line(fn.node),
        note: `returned from ${fn.name}()`,
      },
    );
    this.memo.set(key, ret);
    return ret;
  }

  private runCallback(fn: Node, value: Value, ctx: Ctx): Value {
    if (ctx.depth >= MAX_DEPTH) return value;
    const c: Ctx = { ...ctx, env: new Map(ctx.env), depth: ctx.depth + 1, returns: [], fnNode: fn };
    for (const p of this.params(fn)) this.bindPattern(p, value, c);
    this.runBody(fn, c);
    return join(...c.returns);
  }

  private bindPattern(p: Node, v: Value, ctx: Ctx): void {
    switch (p.type) {
      case 'identifier':
      case 'shorthand_property_identifier_pattern':
        ctx.env.set(p.text, v);
        return;
      case 'required_parameter':
      case 'optional_parameter': {
        const pattern =
          p.childForFieldName('pattern') ??
          kids(p).find((k) => k.type !== 'accessibility_modifier');
        if (pattern) this.bindPattern(pattern, v, ctx);
        return;
      }
      case 'object_pattern':
        for (const c of kids(p)) {
          if (c.type === 'shorthand_property_identifier_pattern') {
            ctx.env.set(c.text, this.member(v, c.text, line(c)));
          } else if (c.type === 'pair_pattern') {
            const key = c.childForFieldName('key');
            const value = c.childForFieldName('value');
            if (!key || !value) continue;
            this.bindPattern(
              value,
              this.member(v, key.type === 'string' ? strValue(key) : key.text, line(c)),
              ctx,
            );
          } else if (c.type === 'object_assignment_pattern') {
            const left = c.childForFieldName('left');
            const right = c.childForFieldName('right');
            if (left)
              this.bindPattern(
                left,
                join(this.member(v, left.text, line(c)), this.eval(right, ctx)),
                ctx,
              );
          } else if (c.type === 'rest_pattern') {
            const inner = kids(c)[0];
            if (inner) this.bindPattern(inner, v, ctx);
          }
        }
        return;
      case 'array_pattern':
        for (const c of kids(p)) this.bindPattern(c, { taints: v.taints }, ctx);
        return;
      case 'assignment_pattern': {
        const left = p.childForFieldName('left');
        if (left)
          this.bindPattern(left, join(v, this.eval(p.childForFieldName('right'), ctx)), ctx);
        return;
      }
      case 'rest_pattern': {
        const inner = kids(p)[0];
        if (inner) this.bindPattern(inner, v, ctx);
        return;
      }
      default:
        return;
    }
  }

  private member(v: Value, key: string, ln?: number): Value {
    const field = v.fields?.get(key);
    if (field) return field;
    if (v.closedFields) return CLEAN;
    if (v.spreads) {
      return (
        v.spreads
          .map((s) => this.member(s, key, ln))
          .reduce<Value | undefined>((a, b) => mergeValues(a, b), undefined) ?? CLEAN
      );
    }
    if (v.partial) {
      const [head, ...rest] = v.partial.path;
      if (head !== key) return CLEAN;
      if (rest.length > 0) return { taints: [], partial: { ...v.partial, path: rest } };
      const { tool, source } = v.partial;
      return { taints: [makeTaint(tool, '*', source.file, ln ?? source.line)] };
    }
    if (isTainted(v)) {
      if (key === 'length') return CLEAN;
      return { taints: v.taints.map((t: Taint) => renameParam(t, key)) };
    }
    if (v.ref?.startsWith('usermod:')) {
      const mod = this.modules.get(v.ref.slice('usermod:'.length));
      return (mod && (this.symbol(mod, key) ?? this.moduleEnv(mod).get(key))) ?? CLEAN;
    }
    if (v.ref?.startsWith('inst:')) {
      const cls = this.fieldClass(v.ref.slice('inst:'.length), key);
      return cls ? { taints: [], ref: `inst:${cls}` } : CLEAN;
    }
    if (v.ref?.startsWith('class:')) {
      // Static method: Cls.method
      const method = this.classes.get(v.ref.slice('class:'.length))?.methods.get(key);
      return method ? { taints: [], ref: `user:${method.id}` } : CLEAN;
    }
    if (v.ref && !v.ref.startsWith('user:') && !v.ref.startsWith('class:')) {
      return { taints: [], ref: normRef(`${v.ref}.${key}`) };
    }
    return CLEAN;
  }

  // ------------------------------------------------------------------ statements

  private exec(node: Node, ctx: Ctx): boolean {
    switch (node.type) {
      case 'statement_block':
      case 'program':
      case 'else_clause':
        for (const s of kids(node)) if (this.exec(s, ctx)) return true;
        return false;
      case 'expression_statement': {
        const e = kids(node)[0];
        this.eval(e, ctx);
        const call = e && unwrap(e);
        if (call?.type === 'call_expression')
          this.applyFacts(this.userFactsAt(call, 'assert', ctx), ctx);
        return false;
      }
      case 'lexical_declaration':
      case 'variable_declaration':
        for (const d of kids(node)) if (d.type === 'variable_declarator') this.declare(d, ctx);
        return false;
      case 'return_statement': {
        const e = kids(node)[0];
        if (e) ctx.returns.push(this.eval(e, ctx));
        return true;
      }
      case 'throw_statement':
        this.eval(kids(node)[0], ctx);
        return true;
      case 'if_statement': {
        const cond = node.childForFieldName('condition');
        const cons = node.childForFieldName('consequence');
        const alt = node.childForFieldName('alternative');
        if (cond) this.eval(cond, ctx);
        const [consExits = false, altExits = false] = mergeBranches(
          ctx.env,
          [
            () => (cons ? this.exec(cons, ctx) : false),
            ...(alt ? [() => this.exec(alt, ctx)] : []),
          ],
          !alt,
        );
        if (cond && consExits && !altExits)
          this.applyFacts(
            unionFacts(this.neg(cond, ctx), this.guardShapeFacts(cond, ctx)),
            ctx,
            cond,
          );
        if (cond && altExits && !consExits) this.applyFacts(this.pos(cond, ctx), ctx);
        return consExits && altExits;
      }
      case 'try_statement': {
        const body = node.childForFieldName('body');
        const handler = node.childForFieldName('handler');
        const finalizer = node.childForFieldName('finalizer');
        const bodyExits = body ? this.exec(body, ctx) : false;
        const handlerBody = handler?.childForFieldName('body');
        const handlerExits = handlerBody ? this.exec(handlerBody, ctx) : !handler;
        if (finalizer) this.exec(kids(finalizer)[0] ?? finalizer, ctx);
        return bodyExits && handlerExits;
      }
      case 'switch_statement': {
        this.eval(node.childForFieldName('value'), ctx);
        for (const c of kids(node.childForFieldName('body'))) {
          const value = c.childForFieldName('value');
          const prevTool = ctx.tool;
          // case 'x': or case tools.X.name: (resolved statically) names the tool handled here.
          const caseName =
            value &&
            (value.type === 'string' ? strValue(value) : this.staticString(value, ctx.mod));
          if (caseName && ctx.tool === '*') ctx.tool = caseName;
          for (const s of kids(c)) if (s !== value && s.id !== value?.id) this.exec(s, ctx);
          ctx.tool = prevTool;
        }
        return false;
      }
      case 'for_in_statement': {
        const left = node.childForFieldName('left');
        const rightNode = node.childForFieldName('right');
        const right = this.eval(rightNode, ctx);
        if (left) this.bindPattern(left, { taints: right.taints }, ctx);
        const body = node.childForFieldName('body');
        if (body) this.exec(body, ctx);
        // for (const s of paths) { if (bad(s)) throw ... }: code after the loop only runs if every element passed.
        const loopVar = left?.type === 'identifier' ? left.text : undefined;
        const arr = rightNode?.type === 'identifier' ? rightNode.text : undefined;
        const after = loopVar ? ctx.env.get(loopVar) : undefined;
        if (
          loopVar &&
          arr &&
          after &&
          isTainted(right) &&
          node.childForFieldName('kind')?.text === 'const' &&
          node.childForFieldName('operator')?.text === 'of'
        ) {
          const classes = ALL_CLASSES.filter((c) => after.taints.every((t) => t.sanitized.has(c)));
          if (classes.length) this.applyFacts(fact(arr, classes), ctx);
        }
        return false;
      }
      case 'for_statement':
      case 'while_statement':
      case 'do_statement':
        for (const k of kids(node)) {
          if (
            k.type.endsWith('statement') ||
            k.type === 'statement_block' ||
            k.type.endsWith('declaration')
          ) {
            this.exec(k, ctx);
          } else {
            this.eval(k, ctx);
          }
        }
        return false;
      case 'export_statement': {
        const decl = node.childForFieldName('declaration');
        if (decl) this.exec(decl, ctx);
        return false;
      }
      case 'function_declaration':
      case 'generator_function_declaration':
      case 'class_declaration':
      case 'import_statement':
      case 'empty_statement':
      case 'type_alias_declaration':
      case 'interface_declaration':
      case 'enum_declaration':
        return false;
      default:
        this.eval(node, ctx);
        return false;
    }
  }

  private declare(d: Node, ctx: Ctx): void {
    const nameNode = d.childForFieldName('name');
    const value = d.childForFieldName('value');
    if (!nameNode) return;
    if (!value) {
      this.bindPattern(nameNode, CLEAN, ctx);
      return;
    }
    let v = this.eval(value, ctx);
    if (nameNode.type === 'identifier') (ctx.defs ??= new Map()).set(nameNode.text, value);
    const call = unwrap(value);
    if (call.type === 'call_expression')
      this.applyFacts(this.userFactsAt(call, 'assert', ctx), ctx);
    const origins = this.origins(value);
    if (origins.length) v = { ...v, origins };
    if (nameNode.type === 'identifier') {
      v = withStep(v, { file: ctx.mod.rel, line: line(d), note: `assigned to ${nameNode.text}` });
    }
    this.bindPattern(nameNode, v, ctx);
  }

  /**
   * Variables a value is derived from through calls: `x`, `new URL(x)`, `path.resolve(ROOT, x)`,
   * `path.resolve(expandHome(x))`. A check on the result also covers them.
   */
  private origins(value: Node): string[] {
    const v = unwrap(value);
    if (v.type === 'identifier') return [v.text];
    if (v.type === 'call_expression' || v.type === 'new_expression') {
      return kids(v.childForFieldName('arguments')).flatMap((a) => {
        const inner = unwrap(a);
        return inner.type === 'call_expression' ||
          inner.type === 'new_expression' ||
          inner.type === 'identifier'
          ? this.origins(inner)
          : [];
      });
    }
    return [];
  }

  // ------------------------------------------------------------------ guards (sanitisers)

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
    // `if (request.params.name !== 'convert_image') throw ...` tells us which tool this code serves.
    const m = cond && ctx.tool === '*' ? /\bname\s*!==?\s*['"]([\w.-]+)['"]/.exec(cond.text) : null;
    if (m?.[1]) ctx.tool = m[1];
  }

  /** Facts known to hold when `e` is true. */
  private pos(node: Node, ctx: Ctx): Facts {
    const e = unwrap(node);
    const def = this.definition(e, ctx);
    if (def) return this.pos(def, { ...ctx, guardDepth: (ctx.guardDepth ?? 0) + 1 });
    if (e.type === 'unary_expression' && e.childForFieldName('operator')?.text === '!') {
      const arg = e.childForFieldName('argument');
      return arg ? this.neg(arg, ctx) : new Map();
    }
    if (e.type === 'binary_expression') {
      const op = e.childForFieldName('operator')?.text;
      const l = e.childForFieldName('left');
      const r = e.childForFieldName('right');
      if (!l || !r) return new Map();
      if (op === '||') return interFacts(this.pos(l, ctx), this.pos(r, ctx));
      if (op === '&&')
        return unionFacts(
          unionFacts(this.pos(l, ctx), this.pos(r, ctx)),
          this.shapeFacts(e, true, ctx),
        );
      if (op === '===' || op === '==') return this.equalityFacts(l, r, ctx);
      return new Map();
    }
    if (e.type === 'call_expression') return this.callFacts(e, ctx);
    return this.resultFacts(e, ctx) ?? new Map();
  }

  /** Facts known to hold when `e` is false. */
  private neg(node: Node, ctx: Ctx): Facts {
    const e = unwrap(node);
    const def = this.definition(e, ctx);
    if (def) return this.neg(def, { ...ctx, guardDepth: (ctx.guardDepth ?? 0) + 1 });
    if (e.type === 'unary_expression' && e.childForFieldName('operator')?.text === '!') {
      const arg = e.childForFieldName('argument');
      return arg ? this.pos(arg, ctx) : new Map();
    }
    if (e.type === 'binary_expression') {
      const op = e.childForFieldName('operator')?.text;
      const l = e.childForFieldName('left');
      const r = e.childForFieldName('right');
      if (!l || !r) return new Map();
      if (op === '||')
        return unionFacts(
          unionFacts(this.neg(l, ctx), this.neg(r, ctx)),
          this.shapeFacts(e, false, ctx),
        );
      if (op === '&&') return interFacts(this.neg(l, ctx), this.neg(r, ctx));
      if (op === '!==' || op === '!=') return this.equalityFacts(l, r, ctx);
    }
    // `if (s && bad(s)) throw`: on the path where s is falsy ('', undefined), it carries no payload.
    if (e.type === 'identifier') return fact(e.text, ALL_CLASSES);
    return new Map();
  }

  private definition(e: Node, ctx: Ctx): Node | undefined {
    if (e.type !== 'identifier' || (ctx.guardDepth ?? 0) >= 4) return undefined;
    return ctx.defs?.get(e.text);
  }

  /** Is the expression free of attacker data? (Summary mode reasons by name instead of evaluating.) */
  private isClean(node: Node, ctx: Ctx): boolean {
    if (ctx.taintedNames) {
      const names = ctx.taintedNames;
      return !identifiers(node).some((n) => names.has(n));
    }
    return !isTainted(this.eval(node, ctx));
  }

  private equalityFacts(l: Node, r: Node, ctx: Ctx): Facts {
    const [a, b] = [unwrap(l), unwrap(r)];
    for (const [x, y] of [
      [a, b],
      [b, a],
    ] as const) {
      // path.basename(name) === name: no directory components.
      if (
        x.type === 'call_expression' &&
        /basename$/.test(x.childForFieldName('function')?.text ?? '')
      ) {
        const arg = kids(x.childForFieldName('arguments'))[0];
        if (arg && y.type === 'identifier' && arg.text === y.text) return fact(y.text, ['PATH']);
      }
      // name === 'literal' or name === <clean value>: the value is pinned.
      if (x.type === 'identifier' && this.isClean(y, ctx)) return fact(x.text, ALL_CLASSES);
    }
    return new Map();
  }

  /**
   * Path checks that only add up in combination (a chain of && / ||, as in `if (a || b || c) throw`):
   * - no separator and not '..' (`!name.includes('/') && name !== '..'`): a single file name;
   * - not absolute and no '..' anywhere: stays under any base it is joined to;
   * - not absolute and not starting with '..', for the result of path.relative(base, p) or path.normalize(p):
   *   `!rel.startsWith('..') && !path.isAbsolute(rel)` is the standard containment check.
   */
  private shapeFacts(e: Node, truth: boolean, ctx: Ctx): Facts {
    const shapes = new Map<string, Set<Shape>>();
    this.shapes(e, truth, shapes);
    let out: Facts = new Map();
    for (const [name, s] of shapes) {
      if (this.confines(name, s, ctx)) out = unionFacts(out, fact(name, ['PATH']));
    }
    return out;
  }

  private confines(name: string, s: Set<Shape>, ctx: Ctx): boolean {
    const def = ctx.defs?.get(name);
    const defFn =
      def && unwrap(def).type === 'call_expression' ? this.callee(unwrap(def)) : undefined;
    const relOrNormal = /(^|\.)(relative|normalize)$/.test(defFn?.text ?? '');
    return (
      (s.has('noSep') && s.has('notDotDot')) ||
      (s.has('notAbs') && s.has('noDotDotAnywhere')) ||
      (s.has('notAbs') && s.has('noDotDotPrefix') && s.has('notDotDot') && relOrNormal)
    );
  }

  /**
   * Shapes from consecutive throwing guards add up (`if (isAbsolute(p)) throw ...; if (p.split('/').includes('..'))
   * throw ...`). They are remembered per value, so a reassignment in between starts over.
   */
  private guardShapeFacts(cond: Node, ctx: Ctx): Facts {
    const now = new Map<string, Set<Shape>>();
    this.shapes(cond, false, now);
    let out: Facts = new Map();
    for (const [name, s] of now) {
      const v = ctx.env.get(name);
      if (!v || !isTainted(v)) continue;
      const all = new Set([...(this.knownShapes.get(v) ?? []), ...s]);
      if (this.confines(name, all, ctx)) out = unionFacts(out, fact(name, ['PATH']));
      else this.knownShapes.set(v, all);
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
    if (e.type === 'unary_expression' && e.childForFieldName('operator')?.text === '!') {
      const arg = e.childForFieldName('argument');
      if (arg) this.shapes(arg, !truth, out);
      return;
    }
    if (e.type === 'binary_expression') {
      const op = e.childForFieldName('operator')?.text;
      const l = e.childForFieldName('left');
      const r = e.childForFieldName('right');
      if (!l || !r) return;
      if ((op === '&&' && truth) || (op === '||' && !truth)) {
        this.shapes(l, truth, out);
        this.shapes(r, truth, out);
        return;
      }
      const notEqual =
        ((op === '===' || op === '==') && !truth) || ((op === '!==' || op === '!=') && truth);
      if (notEqual) {
        for (const [x, y] of [
          [l, r],
          [r, l],
        ] as const) {
          if (unwrap(y).type === 'string' && strValue(unwrap(y)) === '..') add(x, 'notDotDot');
        }
      }
      return;
    }
    if (e.type !== 'call_expression' || truth) return;
    // The call is false from here on.
    const fn = this.callee(e);
    const arg = kids(e.childForFieldName('arguments'))[0];
    if (!fn || !arg) return;
    if (/(^|\.)isAbsolute$/.test(fn.text)) {
      add(arg, 'notAbs');
      return;
    }
    if (fn.type !== 'member_expression') return;
    const obj = fn.childForFieldName('object');
    const method = fn.childForFieldName('property')?.text;
    const a = unwrap(arg);
    const lit = a.type === 'string' ? strValue(a) : undefined;
    // '..' + path.sep, `..${path.sep}`
    const dotDotSep = /^['"`]\.\.['"`]\s*\+\s*[\w.]*\bsep$|^`\.\.\$\{[\w.]*\bsep\}`$/.test(a.text);
    if (method === 'includes') {
      if (lit === '/' || lit === '\\' || /(^|\.)sep$/.test(a.text)) add(obj, 'noSep');
      if (lit === '..') add(obj, 'noDotDotAnywhere', 'noDotDotPrefix', 'notDotDot');
      // p.split(/[/\\]/).includes('..') / p.split(path.sep).includes('..'): no '..' segment.
      const o = obj && unwrap(obj);
      const splitFn = o?.type === 'call_expression' ? this.callee(o) : undefined;
      const sepArg = o && kids(o.childForFieldName('arguments'))[0];
      if (
        lit === '..' &&
        splitFn?.type === 'member_expression' &&
        splitFn.childForFieldName('property')?.text === 'split' &&
        sepArg &&
        /\/|(^|\.)sep$/.test(sepArg.text)
      ) {
        add(splitFn.childForFieldName('object'), 'noDotDotAnywhere', 'notDotDot');
      }
    } else if (method === 'startsWith') {
      // A relative path doesn't start with a separator (POSIX; isAbsolute also covers drive letters).
      if (lit === '/' || lit === '\\') add(obj, 'notAbs');
      else if (lit === '..') add(obj, 'noDotDotPrefix', 'notDotDot');
      else if (lit === '../' || lit === '..\\' || dotDotSep) add(obj, 'noDotDotPrefix');
    }
  }

  private callFacts(e: Node, ctx: Ctx): Facts {
    const fn = e.childForFieldName('function');
    const args = kids(e.childForFieldName('arguments'));
    // A user-defined validator: isInside(x, root), isSafeName(x), ...
    const user = this.userFactsAt(e, 'pred', ctx);
    if (user.size) return user;
    if (fn?.type === 'identifier' && fn.text === 'Boolean' && args[0])
      return this.pos(args[0], ctx);
    if (fn?.type !== 'member_expression') return new Map();
    const obj = fn.childForFieldName('object');
    const method = fn.childForFieldName('property')?.text;
    const arg0 = args[0];
    if (!obj || !method || !arg0) return new Map();
    switch (method) {
      case 'test': {
        // REGEX.test(x): an anchored pattern constrains the whole value, to the characters it lets through.
        const o = unwrap(obj);
        const pattern =
          o.type === 'regex'
            ? `(?${o.childForFieldName('flags')?.text || 'u'})${o.childForFieldName('pattern')?.text ?? ''}`
            : ctx.mod.regexes.get(o.text);
        // A pattern we can't read (imported, built at run time) is taken at its word.
        const cleans = pattern === undefined ? SHAPE_CLASSES : regexCleans(pattern);
        return cleans.length ? fact(identName(arg0), cleans) : new Map();
      }
      case 'has':
      case 'includes': {
        // Allowlist membership. For a URL, an allowlisted hostname makes the URL safe for SSRF only.
        const a = unwrap(arg0);
        if (a.type === 'member_expression') {
          const prop = a.childForFieldName('property')?.text ?? '';
          if (['hostname', 'host', 'origin'].includes(prop)) {
            return fact(identName(a.childForFieldName('object')), ['SSRF']);
          }
          return new Map();
        }
        return fact(identName(a), ALL_CLASSES);
      }
      case 'startsWith': {
        // Containment needs a separator boundary: startsWith(root) alone admits "/root-evil" (CVE-2025-53110).
        const name = identName(arg0);
        const text = `${arg0.text} ${(name && ctx.defs?.get(name)?.text) ?? ''}`;
        // Separator: path.sep / os.sep, or a literal ending in '/' or '\\'.
        if (/\bsep\b|\/['"`]\s*$|\/['"`]\s|\\\\['"`]/.test(text)) {
          let out: Facts = new Map();
          for (const n of this.subjectNames(obj, ctx)) out = unionFacts(out, fact(n, ['PATH']));
          return out;
        }
        return new Map();
      }
      case 'some':
      case 'every': {
        const cb = unwrap(arg0);
        if (!FUNCTION_NODES.has(cb.type)) return new Map();
        return this.truthyFacts(cb, ctx);
      }
      default:
        return new Map();
    }
  }

  // ------------------------------------------------------------------ validator summaries

  /**
   * Facts a call to a user-defined validator establishes about its arguments.
   * 'pred': true only if the facts hold (use in a guard). 'assert': returns normally only if they hold.
   */
  private userFactsAt(call: Node, kind: Kind, ctx: Ctx): Facts {
    const fnNode = this.callee(call);
    if (!fnNode) return new Map();
    let ref: string | undefined;
    if (fnNode.type === 'identifier') {
      ref = this.lookup(fnNode.text, { ...ctx, env: ctx.taintedNames ? new Map() : ctx.env }).ref;
    } else if (fnNode.type === 'member_expression') {
      const obj = fnNode.childForFieldName('object');
      const prop = fnNode.childForFieldName('property')?.text;
      if (obj?.type === 'identifier' && prop) {
        const base = this.lookup(obj.text, { ...ctx, env: ctx.taintedNames ? new Map() : ctx.env });
        if (base.ref?.startsWith('usermod:')) ref = this.member(base, prop).ref;
      }
      // this.isAllowed(p) / this.paths.validate(p) / server.paths.validate(p): a method of a known instance.
      if (!ref && obj && prop && /^[\w$.]+$/.test(obj.text)) {
        const base = this.eval(obj, { ...ctx, env: ctx.taintedNames ? new Map() : ctx.env });
        const method = base.ref?.startsWith('inst:')
          ? this.classes.get(base.ref.slice('inst:'.length))?.methods.get(prop)
          : undefined;
        if (method) ref = `user:${method.id}`;
      }
    }
    const fn = ref?.startsWith('user:') ? this.fns.get(ref.slice(5)) : undefined;
    if (!fn) return new Map();
    const args = kids(call.childForFieldName('arguments'));
    const argNames = args.map((a) => this.attackerNames(a, ctx));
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
      for (const n of argNames[i] ?? []) out = unionFacts(out, fact(n, [...classes]));
    }
    return out;
  }

  /** The checked value's variables: the identifier itself, or attacker-derived names inside e.g. path.resolve(x). */
  private subjectNames(node: Node, ctx: Ctx): string[] {
    const name = identName(node);
    return name ? [name] : this.attackerNames(node, ctx);
  }

  /** Names in an expression that currently hold attacker data. */
  private attackerNames(node: Node, ctx: Ctx): string[] {
    const names = identifiers(unwrap(node));
    if (ctx.taintedNames) return names.filter((n) => ctx.taintedNames?.has(n));
    return names.filter((n) => isTainted(ctx.env.get(n)));
  }

  private summary(fn: FnDef, kind: Kind, tainted: boolean[]): Summary {
    const key = `${fn.id}|${kind}|${tainted.map((t) => (t ? 1 : 0)).join('')}`;
    const cached = this.summaries.get(key);
    if (cached) return cached;
    if (this.summarizing.has(fn.id)) return new Map();

    const params = this.params(fn.node).map((p) => {
      const n =
        p.type === 'required_parameter' || p.type === 'optional_parameter'
          ? p.childForFieldName('pattern')
          : p;
      return n?.type === 'identifier' ? n.text : undefined;
    });
    // Which locals derive from which names, and how each local was initialised.
    const deriv = new Map<string, Set<string>>();
    // Derivations that carry the whole value: a check on `op = options.operation` holds for op, not for options.
    const whole = new Map<string, Set<string>>();
    const defs = new Map<string, Node>();
    const record = (name: string, value: Node) => {
      deriv.set(name, new Set([...(deriv.get(name) ?? []), ...identifiers(value)]));
      whole.set(name, new Set([...(whole.get(name) ?? []), ...wholeIdentifiers(value)]));
      defs.set(name, value);
    };
    for (const d of fn.node.descendantsOfType(['variable_declarator', 'assignment_expression'])) {
      if (!d) continue;
      const left = d.childForFieldName(d.type === 'variable_declarator' ? 'name' : 'left');
      const value = d.childForFieldName(d.type === 'variable_declarator' ? 'value' : 'right');
      if (!left || !value) continue;
      if (left.type === 'identifier') record(left.text, value);
      else for (const n of identifiers(left)) record(n, value);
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
        for (const f of whole.get(n) ?? []) visit(f);
      };
      visit(name);
      return out;
    };

    const thisVal = this.methodThis(fn.node, fn.mod);
    const ctx: Ctx = {
      mod: fn.mod,
      env: new Map(),
      depth: MAX_DEPTH,
      tool: '*',
      returns: [],
      defs,
      taintedNames,
      scope: { node: fn.node, deriv },
      ...(thisVal ? { thisVal } : {}),
    };
    const exits: Facts[] = [];
    this.summarizing.add(fn.id);
    const body = fn.node.childForFieldName('body');
    if (body?.type === 'statement_block') {
      const r = this.walk(body, new Map(), ctx, kind, exits, false);
      if (!r.exits && kind === 'assert') exits.push(r.acc);
    } else if (body) {
      if (kind === 'assert') exits.push(new Map());
      else this.returnExit(body, new Map(), ctx, kind, exits);
    }
    this.summarizing.delete(fn.id);

    // Map each exit's facts onto parameters, then keep what holds on every exit.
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

  /** Facts that hold whenever a callback such as `dirs.some(d => ...)` returns truthy. */
  private truthyFacts(cb: Node, ctx: Ctx): Facts {
    const body = cb.childForFieldName('body');
    if (!body) return new Map();
    if (body.type !== 'statement_block') return this.pos(body, ctx);
    const exits: Facts[] = [];
    const scoped = ctx.scope
      ? ctx
      : { ...ctx, scope: { node: cb, deriv: new Map<string, Set<string>>() } };
    this.walk(body, new Map(), scoped, 'pred', exits, false);
    return exits.length ? exits.reduce(interFacts) : new Map();
  }

  /**
   * Walks a function body collecting the facts that hold at each exit: truthy returns for 'pred', normal returns
   * for 'assert'. In 'assert' mode a branch whose condition involves no attacker data (e.g. `if (!allowedRoot)
   * return` = validation disabled by configuration) is ignored, i.e. we assume the validator is configured.
   */
  private walk(
    node: Node,
    acc: Facts,
    ctx: Ctx,
    kind: Kind,
    out: Facts[],
    skip: boolean,
  ): { exits: boolean; acc: Facts } {
    switch (node.type) {
      case 'statement_block':
      case 'else_clause': {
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
        const executor = kind === 'pred' && e ? this.promiseExecutor(e) : undefined;
        if (executor && !skip) {
          // return new Promise((resolve) => { ... resolve(check) ... }): each resolve(x) is a return of x.
          const [resolveParam] = this.params(executor);
          const body = executor.childForFieldName('body');
          if (resolveParam && body) {
            this.walk(body, acc, { ...ctx, resolver: resolveParam.text }, kind, out, skip);
          }
          return { exits: true, acc };
        }
        if (!skip) {
          if (kind === 'assert') out.push(acc);
          else if (e) this.returnExit(e, acc, ctx, kind, out);
        }
        return { exits: true, acc };
      }
      case 'throw_statement':
        return { exits: true, acc };
      case 'if_statement': {
        const cond = node.childForFieldName('condition');
        const cons = node.childForFieldName('consequence');
        const alt = node.childForFieldName('alternative');
        if (!cond) return { exits: false, acc };
        // A branch on configuration only (no attacker data) = validator disabled by config; assume it is configured.
        const configOnly = this.isConfigSwitch(cond, ctx);
        const c = cons
          ? this.walk(
              cons,
              unionFacts(acc, this.pos(cond, ctx)),
              ctx,
              kind,
              out,
              skip || configOnly,
            )
          : { exits: false, acc };
        const a = alt
          ? this.walk(alt, unionFacts(acc, this.neg(cond, ctx)), ctx, kind, out, skip)
          : { exits: false, acc };
        if (c.exits && !alt) return { exits: false, acc: unionFacts(acc, this.neg(cond, ctx)) };
        if (c.exits && a.exits) return { exits: true, acc };
        if (c.exits) return { exits: false, acc: a.acc };
        if (a.exits) return { exits: false, acc: c.acc };
        return { exits: false, acc };
      }
      case 'try_statement': {
        const body = node.childForFieldName('body');
        const handler = node.childForFieldName('handler')?.childForFieldName('body');
        const b = body ? this.walk(body, acc, ctx, kind, out, skip) : { exits: false, acc };
        const h = handler ? this.walk(handler, acc, ctx, kind, out, skip) : { exits: true, acc };
        // Facts from the try body only survive if a failing check can't be swallowed by the handler.
        return { exits: b.exits && h.exits, acc: h.exits ? b.acc : acc };
      }
      case 'expression_statement': {
        const call = kids(node)[0] && unwrap(kids(node)[0] as Node);
        if (ctx.resolver && call) {
          this.walkResolves(call, acc, ctx, out, skip);
          return { exits: false, acc };
        }
        if (kind === 'assert' && call?.type === 'call_expression') {
          return { exits: false, acc: unionFacts(acc, this.userFactsAt(call, 'assert', ctx)) };
        }
        return { exits: false, acc };
      }
      case 'switch_statement':
      case 'for_statement':
      case 'for_in_statement':
      case 'while_statement':
      case 'do_statement':
      case 'switch_body':
      case 'switch_case':
      case 'switch_default':
        for (const k of kids(node)) {
          if (
            k.type === 'statement_block' ||
            k.type.endsWith('statement') ||
            k.type.startsWith('switch_')
          ) {
            this.walk(k, acc, ctx, kind, out, skip);
          }
        }
        return { exits: false, acc };
      default:
        return { exits: false, acc };
    }
  }

  /** Records the facts at `return e` for a 'pred' or 'key:' summary (nothing if the caller's check fails there). */
  private returnExit(e: Node, acc: Facts, ctx: Ctx, kind: Kind, out: Facts[]): void {
    if (isFalsy(e)) return;
    if (kind === 'pred') {
      out.push(unionFacts(acc, this.pos(e, ctx)));
      return;
    }
    const v = this.resultValue(e, kind.slice(4));
    if (v === undefined) out.push(acc);
    else if (v && !isFalsy(v)) out.push(unionFacts(acc, this.pos(v, ctx)));
  }

  /**
   * The value a returned object literal holds under `key` (later entries win): its node, null if the object has no
   * such key, undefined if unknown (not an object literal, or a spread may supply it).
   */
  private resultValue(e: Node, key: string): Node | null | undefined {
    const o = unwrap(e);
    if (o.type !== 'object') return undefined;
    let v: Node | null | undefined = null;
    for (const k of kids(o)) {
      if (k.type === 'spread_element') v = undefined;
      else if (k.type === 'shorthand_property_identifier' && k.text === key) v = k;
      else if (k.type === 'pair') {
        const keyNode = k.childForFieldName('key');
        const name = keyNode?.type === 'string' ? strValue(keyNode) : keyNode?.text;
        if (name === key) v = k.childForFieldName('value');
      }
    }
    return v;
  }

  /**
   * `check.valid` / `check['valid']` where `check = await validate(x, ...)` (or `(await validate(x)).valid`) is a user
   * validator's result object: what holds about x when the key is truthy.
   */
  private resultFacts(e: Node, ctx: Ctx): Facts | undefined {
    if (e.type !== 'member_expression' && e.type !== 'subscript_expression') return undefined;
    const obj = e.childForFieldName('object');
    const keyNode = e.childForFieldName(e.type === 'member_expression' ? 'property' : 'index');
    const key =
      keyNode?.type === 'property_identifier'
        ? keyNode.text
        : keyNode?.type === 'string'
          ? strValue(keyNode)
          : undefined;
    const def = obj?.type === 'identifier' ? ctx.defs?.get(obj.text) : obj;
    const call = def && unwrap(def);
    if (call?.type !== 'call_expression' || key === undefined) return undefined;
    return this.userFactsAt(call, `key:${key}`, ctx);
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
    for (const use of scope.node.descendantsOfType(['call_expression', 'binary_expression'])) {
      if (!use || (use.startIndex >= cond.startIndex && use.endIndex <= cond.endIndex)) continue;
      const ids = identifiers(use);
      if (ids.some((n) => config.has(n)) && ids.some(tainted)) return true;
    }
    return false;
  }

  private promiseExecutor(e: Node): Node | undefined {
    const n = unwrap(e);
    if (n.type !== 'new_expression' || n.childForFieldName('constructor')?.text !== 'Promise')
      return undefined;
    const fn = kids(n.childForFieldName('arguments'))[0];
    return fn && FUNCTION_NODES.has(fn.type) ? fn : undefined;
  }

  /** Inside a Promise executor: resolve(x) records an exit; callbacks (e.g. .then(cb)) are walked with the same facts. */
  private walkResolves(expr: Node, acc: Facts, ctx: Ctx, out: Facts[], skip: boolean): void {
    if (
      expr.type === 'call_expression' &&
      expr.childForFieldName('function')?.text === ctx.resolver
    ) {
      const arg = kids(expr.childForFieldName('arguments'))[0];
      if (!skip && arg && !isFalsy(arg)) out.push(unionFacts(acc, this.pos(arg, ctx)));
      return;
    }
    for (const k of kids(expr)) {
      if (FUNCTION_NODES.has(k.type)) {
        const body = k.childForFieldName('body');
        if (body?.type === 'statement_block') this.walk(body, acc, ctx, 'pred', out, skip);
        else if (body) this.walkResolves(unwrap(body), acc, ctx, out, skip);
      } else {
        this.walkResolves(k, acc, ctx, out, skip);
      }
    }
  }

  // ------------------------------------------------------------------ expressions

  private eval(node: Node | null | undefined, ctx: Ctx): Value {
    if (!node) return CLEAN;
    switch (node.type) {
      case 'identifier':
      case 'shorthand_property_identifier':
        return this.lookup(node.text, ctx);
      case 'this':
        return ctx.thisVal ?? CLEAN;
      case 'string':
      case 'number':
      case 'regex':
      case 'true':
      case 'false':
      case 'null':
      case 'undefined':
        return CLEAN;
      case 'template_string':
        return concatParts(
          node.children
            .filter((k) => k.text !== '`')
            .map((k) =>
              k.type === 'template_substitution'
                ? { value: this.eval(kids(k)[0], ctx) }
                : { text: k.text },
            ),
          this.isBase,
        );
      case 'binary_expression': {
        const op = node.childForFieldName('operator')?.text ?? '';
        const l = this.eval(node.childForFieldName('left'), ctx);
        const r = this.eval(node.childForFieldName('right'), ctx);
        if (op === '||' || op === '??' || op === '&&') {
          const joined = join(l, r);
          return isTainted(joined) ? joined : l.ref ? l : r;
        }
        // target.protocol !== 'https:': an attempted URL check (it keeps a navigation finding high, ADR-009).
        if (['===', '!==', '==', '!='].includes(op)) {
          for (const side of [node.childForFieldName('left'), node.childForFieldName('right')]) {
            const m = side && unwrap(side);
            const prop =
              m?.type === 'member_expression' ? m.childForFieldName('property')?.text : '';
            if (prop && ['protocol', 'hostname', 'host', 'origin'].includes(prop))
              this.noteCheck(this.eval(m?.childForFieldName('object'), ctx));
          }
        }
        if (op !== '+') return CLEAN;
        // 'https://api.x.com/' + id: keep track of where in a URL each operand lands.
        const operands = this.plusOperands(node);
        if (operands.some((o) => o.type === 'string' || o.type === 'template_string')) {
          return concatParts(
            operands.map((o) =>
              o.type === 'string' ? { text: strValue(o) } : { value: this.eval(o, ctx) },
            ),
            this.isBase,
          );
        }
        return join(l, r);
      }
      case 'unary_expression':
      case 'update_expression':
        this.eval(kids(node)[0], ctx);
        return CLEAN;
      case 'parenthesized_expression':
      case 'as_expression':
      case 'non_null_expression':
      case 'satisfies_expression':
      case 'await_expression':
      case 'type_assertion':
        return this.eval(kids(node)[0], ctx);
      case 'ternary_expression': {
        this.eval(node.childForFieldName('condition'), ctx);
        const a = this.eval(node.childForFieldName('consequence'), ctx);
        const b = this.eval(node.childForFieldName('alternative'), ctx);
        return mergeObjects(a, b) ?? join(a, b);
      }
      case 'member_expression': {
        const obj = this.eval(node.childForFieldName('object'), ctx);
        return this.member(obj, node.childForFieldName('property')?.text ?? '', line(node));
      }
      case 'subscript_expression': {
        const obj = this.eval(node.childForFieldName('object'), ctx);
        const index = node.childForFieldName('index');
        this.eval(index, ctx);
        if (index?.type === 'string') return this.member(obj, strValue(index), line(node));
        return { taints: obj.taints };
      }
      case 'call_expression':
        return this.evalCall(node, ctx);
      case 'new_expression': {
        const ctor = this.eval(node.childForFieldName('constructor'), ctx);
        const argNodes = kids(node.childForFieldName('arguments'));
        const args = argNodes.map((a) => this.eval(a, ctx));
        const sink = ctor.ref ? SINKS[ctor.ref] : undefined;
        if (sink && ctor.ref) this.reportSink(sink, `new ${ctor.ref}`, argNodes, args, node, ctx);
        if (ctor.ref?.startsWith('class:')) return { taints: [], ref: `inst:${ctor.ref.slice(6)}` };
        const ext = this.externalClass(node.childForFieldName('constructor'), ctx);
        if (ext) return { ...join(...args), ref: `ext:${ext}` };
        return join(...args);
      }
      case 'array':
        return markViaShell(
          kids(node).map((k) => ({
            ...(k.type === 'string' ? { literal: strValue(k) } : {}),
            ...(k.type === 'spread_element' ? { spread: true } : {}),
            value: this.eval(k, ctx),
          })),
        );
      case 'object': {
        // Field-sensitive: obj.url only carries what was stored under `url`. Other keys come from the objects spread
        // into the literal (`{ ...opts, prompt }`); with neither, they fall back to the whole object.
        const vals: Value[] = [];
        const fields = new Map<string, Value>();
        const spreads: Value[] = [];
        for (const k of kids(node)) {
          if (k.type === 'pair') {
            const keyNode = k.childForFieldName('key');
            const v = this.eval(k.childForFieldName('value'), ctx);
            vals.push(v);
            if (keyNode && keyNode.type !== 'computed_property_name') {
              fields.set(keyNode.type === 'string' ? strValue(keyNode) : keyNode.text, v);
            }
          } else if (k.type === 'shorthand_property_identifier') {
            const v = this.lookup(k.text, ctx);
            vals.push(v);
            fields.set(k.text, v);
          } else if (k.type === 'method_definition') {
            const name = k.childForFieldName('name')?.text;
            const id = `${ctx.mod.rel}#method@${line(k)}:${k.startPosition.column}`;
            // Dotted name: object methods must not shadow module-level functions of the same name.
            if (!this.fns.has(id)) this.registerFn(ctx.mod, `<object>.${name ?? 'method'}`, id, k);
            if (name) fields.set(name, { taints: [], ref: `user:${id}` });
          } else if (k.type === 'spread_element') {
            const sv = this.eval(kids(k)[0], ctx);
            vals.push(sv);
            // The spread overwrites keys written before it: certainly if it lists the key, possibly if unknown.
            for (const [key, fv] of fields) {
              const over = this.member(sv, key);
              if (sv.fields?.has(key)) fields.set(key, over);
              else if (isTainted(over)) fields.set(key, join(fv, over));
            }
            spreads.push(sv);
          }
        }
        const shellPair = kids(node).find(
          (k) => k.type === 'pair' && k.childForFieldName('key')?.text === 'shell',
        );
        const shellValue = shellPair?.childForFieldName('value');
        const closed = !kids(node).some((k) => k.type === 'spread_element');
        const joined: Value = {
          ...join(...vals),
          ...(fields.size ? { fields } : {}),
          // `{}` is closed too: it holds no key at all.
          ...(closed && (fields.size || kids(node).length === 0) ? { closedFields: true } : {}),
          ...(spreads.length ? { spreads } : {}),
        };
        if (shellValue && !['false', 'undefined', 'null'].includes(shellValue.type))
          return { ...joined, shellOpt: true };
        return joined;
      }
      case 'spread_element':
        return this.eval(kids(node)[0], ctx);
      case 'assignment_expression': {
        const left = node.childForFieldName('left');
        const v = this.eval(node.childForFieldName('right'), ctx);
        if (left?.type === 'identifier') {
          ctx.env.set(
            left.text,
            withStep(v, { file: ctx.mod.rel, line: line(node), note: `assigned to ${left.text}` }),
          );
        } else if (left && (left.type === 'object_pattern' || left.type === 'array_pattern')) {
          this.bindPattern(left, v, ctx);
        } else if (
          left?.type === 'member_expression' &&
          left.childForFieldName('property')?.text === 'shell'
        ) {
          // opts.shell = <non-false>: later spawn(cmd, args, opts) runs through a shell.
          const obj = left.childForFieldName('object');
          const rhs = node.childForFieldName('right');
          if (
            obj?.type === 'identifier' &&
            rhs &&
            !['false', 'undefined', 'null'].includes(rhs.type)
          ) {
            ctx.env.set(obj.text, { ...this.lookup(obj.text, ctx), shellOpt: true });
          }
        }
        return v;
      }
      case 'augmented_assignment_expression': {
        const left = node.childForFieldName('left');
        const v = this.eval(node.childForFieldName('right'), ctx);
        if (left?.type === 'identifier')
          ctx.env.set(left.text, join(this.lookup(left.text, ctx), v));
        return v;
      }
      case 'arrow_function':
      case 'function_expression':
      case 'function': {
        const id = `${ctx.mod.rel}#closure@${line(node)}:${node.startPosition.column}`;
        if (!this.fns.has(id)) this.registerFn(ctx.mod, '<anonymous>', id, node);
        return { taints: [], ref: `user:${id}` };
      }
      case 'sequence_expression': {
        let v: Value = CLEAN;
        for (const k of kids(node)) v = this.eval(k, ctx);
        return v;
      }
      default:
        return join(...kids(node).map((k) => this.eval(k, ctx)));
    }
  }

  /** A regex literal, or a name bound to one (`PATTERN.exec(s)` is not a database call). */
  private isRegex(node: Node | null, ctx: Ctx): boolean {
    if (!node) return false;
    const n = unwrap(node);
    if (n.type === 'regex') return true;
    if (n.type !== 'identifier') return false;
    const def = ctx.defs?.get(n.text);
    return def ? unwrap(def).type === 'regex' : ctx.mod.regexes.has(n.text);
  }

  /** Operands of a left-nested '+' chain, in order. */
  private plusOperands(node: Node): Node[] {
    const n = unwrap(node);
    if (n.type === 'binary_expression' && n.childForFieldName('operator')?.text === '+') {
      const l = n.childForFieldName('left');
      const r = n.childForFieldName('right');
      return [...(l ? this.plusOperands(l) : []), ...(r ? [r] : [])];
    }
    return [node];
  }

  /**
   * `new X()` / `new sdk.X()` where X is imported from a package (not a Node built-in) or from a local file we could
   * not resolve to a class (e.g. CommonJS). Returns the constructor text.
   */
  private externalClass(ctor: Node | null, ctx: Ctx): string | undefined {
    if (!ctor) return undefined;
    let root = unwrap(ctor);
    while (root.type === 'member_expression') {
      const obj = root.childForFieldName('object');
      if (!obj) return undefined;
      root = unwrap(obj);
    }
    if (root.type !== 'identifier' || ctx.env.has(root.text)) return undefined;
    const imp = ctx.mod.imports.get(root.text);
    if (!imp) return undefined;
    const spec = imp.module.replace(/^node:/, '');
    if (NODE_BUILTINS.has(spec) || NODE_BUILTINS.has(spec.split('/')[0] ?? spec)) return undefined;
    return ctor.text;
  }

  /**
   * The callee of a call. tree-sitter parses `await this.m<T>(x)` with the `await` inside the function position
   * (call(function: await(this.m), type_arguments, arguments)), so unwrap it.
   */
  private callee(call: Node): Node | undefined {
    const fn = call.childForFieldName('function');
    return fn ? unwrap(fn) : undefined;
  }

  private evalCall(node: Node, ctx: Ctx): Value {
    const fnNode = this.callee(node);
    const argsNode = node.childForFieldName('arguments');
    if (!fnNode) return CLEAN;
    const argNodes = argsNode?.type === 'template_string' ? [argsNode] : kids(argsNode);

    let recv: Value | undefined;
    let callee: Value;
    let calleeName: string;
    if (fnNode.type === 'member_expression') {
      recv = this.eval(fnNode.childForFieldName('object'), ctx);
      calleeName = fnNode.childForFieldName('property')?.text ?? '';
      callee = this.member(recv, calleeName, line(fnNode));
    } else {
      callee = this.eval(fnNode, ctx);
      calleeName = fnNode.text;
    }

    const tagged = argsNode?.type === 'template_string';
    // sql`... ${x}` (postgres.js, slonik, Prisma.sql, drizzle): a tag receives the values separately, as parameters.
    const argVals = argNodes.map((a) =>
      FUNCTION_NODES.has(a.type)
        ? CLEAN
        : tagged
          ? clearInSql(this.eval(a, ctx))
          : this.eval(a, ctx),
    );
    const ref = callee.ref;
    if (
      (fnNode.type === 'member_expression' && CHECK_METHODS.has(calleeName)) ||
      (ref && /^path(\.posix|\.win32)?\.relative$/.test(ref))
    )
      this.noteCheck(recv, ...argVals);

    // require('x') and dynamic import('x') (`const fs = await import('fs')`): the module itself.
    if (ref === 'require' || fnNode.type === 'import') {
      const spec = argNodes[0];
      if (spec?.type !== 'string') return CLEAN;
      const target = this.resolveModule(ctx.mod, strValue(spec));
      return { taints: [], ref: target ? `usermod:${target.rel}` : normRef(strValue(spec)) };
    }
    if (ref === 'util.promisify')
      return { taints: [], ...(argVals[0]?.ref ? { ref: argVals[0].ref } : {}) };

    if (ref) {
      const sink = SINKS[ref];
      if (sink) this.reportSink(sink, ref, argNodes, argVals, node, ctx);
    }
    // db.prepare(sql), pool.query(sql), ...: unless the method is our own code, which is analysed instead.
    if (
      fnNode.type === 'member_expression' &&
      SQL_METHODS.has(calleeName) &&
      !tagged &&
      argVals[0] &&
      !(ref && (SINKS[ref] || ref.startsWith('user:'))) &&
      !(
        recv?.ref?.startsWith('inst:') &&
        this.classes.get(recv.ref.slice(5))?.methods.has(calleeName)
      ) &&
      !this.isRegex(fnNode.childForFieldName('object'), ctx)
    ) {
      const call = fnNode.text.replace(/\s+/g, '');
      this.reportSink({ cls: 'SQLI', args: [0] }, call, argNodes, argVals, node, ctx);
      argVals[0] = clearInSql(argVals[0]);
    }

    // page.goto(url), download.saveAs(path) of Puppeteer/Playwright, unless the method is our own code.
    const browserSink =
      fnNode.type === 'member_expression' ? BROWSER_METHOD_SINKS.get(calleeName) : undefined;
    if (
      browserSink &&
      argVals[0] &&
      !(ref && (SINKS[ref] || ref.startsWith('user:'))) &&
      !(
        recv?.ref?.startsWith('inst:') &&
        this.classes.get(recv.ref.slice(5))?.methods.has(calleeName)
      )
    ) {
      const call = fnNode.text.replace(/\s+/g, '');
      this.reportSink(browserSink, call, argNodes, argVals, node, ctx);
    }
    // contentfulExport({ ...args, managementToken }): the SDK sends its requests (and the token) to options.host.
    const hostOptions = ref ? HOST_OPTION_SINKS.get(ref.replace(/\.default$/, '')) : undefined;
    if (hostOptions && argVals[0]) {
      const opts = argVals[0];
      const name = ref?.replace(/\.default$/, '') ?? '';
      // One finding per call: the first host-like option the caller controls (on an open object, all of them are).
      const field = hostOptions
        .map((k) => this.member(opts, k, line(node)))
        .find((v) => isTainted(v));
      if (field) this.reportSink({ cls: 'SSRF', args: [0] }, name, argNodes, [field], node, ctx);
    }

    // A method of an SDK/client instance (new Client() from a package): its result is the service's data, not an
    // echo of the arguments (a job ID returned by a remote API is not attacker-controlled).
    const extCall = fnNode.type === 'member_expression' && !!recv?.ref?.startsWith('ext:');
    const cbRets: Value[] = [];
    argNodes.forEach((a, i) => {
      if (FUNCTION_NODES.has(a.type)) {
        const input = extCall ? (recv ?? CLEAN) : join(recv, ...argVals.filter((_, j) => j !== i));
        cbRets.push(this.runCallback(a, input, ctx));
      }
    });

    if (ref?.startsWith('user:')) {
      const fn = this.fns.get(ref.slice(5));
      // For a static call Cls.method(), `this` inside the method is the class.
      const self = recv?.ref?.startsWith('class:') ? recv : undefined;
      if (fn) return this.callUser(fn, argVals, self, node, ctx);
    }
    if (recv?.ref?.startsWith('inst:')) {
      const method = this.classes.get(recv.ref.slice(5))?.methods.get(calleeName);
      if (method) return this.callUser(method, argVals, recv, node, ctx);
    }
    if (fnNode.type === 'member_expression' && SQL_ESCAPERS.has(calleeName))
      return sanitizeValue(join(...argVals), ['SQLI']);
    // xs.push(v) / xs.unshift(v) / s.add(v): the container now (also) holds v.
    if (
      fnNode.type === 'member_expression' &&
      ['push', 'unshift', 'add', 'set'].includes(calleeName)
    ) {
      const base = identName(fnNode.childForFieldName('object'));
      const added = join(...argVals);
      if (base && isTainted(added) && ctx.env.has(base))
        ctx.env.set(base, join(ctx.env.get(base), added));
    }
    if (fnNode.type === 'member_expression' && BOOLEAN_METHODS.has(calleeName)) return CLEAN;
    // s.replace(/[^a-z0-9_-]/g, '_'): only word characters are left.
    if (
      fnNode.type === 'member_expression' &&
      (calleeName === 'replace' || calleeName === 'replaceAll') &&
      argNodes[0]?.type === 'regex' &&
      argNodes[1]?.type === 'string' &&
      recv
    ) {
      const cleans = replaceCleans(
        argNodes[0].childForFieldName('pattern')?.text ?? '',
        argNodes[0].childForFieldName('flags')?.text ?? '',
        strValue(argNodes[1]),
      );
      if (cleans.length) return sanitizeValue(recv, cleans);
    }
    // Object.keys({ a: x }): the keys of an object literal without spreads are its literal keys.
    if (fnNode.text === 'Object.keys' && argVals[0]?.closedFields) return CLEAN;
    // xs.map(() => '?'): the elements are what the callback returns, not the receiver's (SQL placeholder lists).
    if (fnNode.type === 'member_expression' && calleeName === 'map' && cbRets.length === 1)
      return cbRets[0] ?? CLEAN;
    if (fnNode.type === 'identifier' && NUMERIC_FUNCTIONS.has(calleeName)) return CLEAN;
    // createHash('sha1').update(x).digest('hex'): a fixed-alphabet digest, whatever x was.
    if (
      fnNode.type === 'member_expression' &&
      calleeName === 'digest' &&
      /\bcreateH(ash|mac)\s*\(/.test(fnNode.childForFieldName('object')?.text ?? '')
    )
      return CLEAN;
    if (extCall && recv) return { taints: recv.taints, ref: recv.ref ?? '' };
    // TABLE.get(key) on trusted data: the result is one of the table's values, whatever the key.
    if (
      fnNode.type === 'member_expression' &&
      calleeName === 'get' &&
      recv &&
      !isTainted(recv) &&
      !recv.ref
    )
      return argVals[1] ?? CLEAN;
    // path.join(BASE, name): name sits under a server-chosen directory.
    if (ref && PATH_JOINERS.has(ref)) return joinPathParts(argVals, this.isBase);
    // fetch(url, { body }): the response is the caller's data only if the caller picks the origin (as for SSRF); a
    // body, headers or a path under a fixed origin make it the service's answer.
    if (ref === 'fetch')
      return { taints: (argVals[0]?.taints ?? []).filter((t) => !t.urlPathOnly) };
    // path.basename(p): no directory components left (the same fact as a `basename(p) === p` check).
    if (ref && /^path(\.posix|\.win32)?\.basename$/.test(ref))
      return sanitizeValue(argVals[0] ?? CLEAN, ['PATH']);
    // pathToFileURL(p): always a file:// URL, so it can't send a request anywhere (the path itself is a PATH question).
    if (ref && /(^|\.)pathToFileURL$/.test(ref))
      return sanitizeValue(argVals[0] ?? CLEAN, ['SSRF']);
    // Unknown function: assume taint passes through from receiver and arguments to the result.
    return join(recv, ...argVals, ...cbRets);
  }

  private reportSink(
    sink: Sink,
    ref: string,
    argNodes: Node[],
    argVals: Value[],
    call: Node,
    ctx: Ctx,
  ): void {
    let onlyViaShell = false;
    if (sink.needsShell) {
      const shellOption =
        argVals.some((v) => v.shellOpt) ||
        argNodes.some((a) => /\bshell\s*:\s*(true|['"`])/.test(a.text));
      if (!shellOption) {
        // No shell option: only a command placed after `-c` of an explicit shell (spawn('bash', ['-c', cmd])) counts.
        const program = argNodes[0];
        if (program?.type === 'string' && !isShellProgram(strValue(program))) return;
        onlyViaShell = true;
      }
    }
    const step: Step = { file: ctx.mod.rel, line: line(call), note: `reaches ${ref}()` };
    const redirects =
      sink.cls === 'SSRF' &&
      !sink.navigation &&
      this.followsRedirects(ref, argNodes, ctx) &&
      !responseRechecked(call);
    for (const i of sink.allArgs ? argVals.map((_, j) => j) : sink.args) {
      const raw = argVals[i];
      const v = raw && onlyViaShell ? { taints: raw.taints.filter((t) => t.viaShell) } : raw;
      if (!v || !isTainted(v)) continue;
      const withTool: Value = {
        taints: v.taints.map((t) =>
          t.tool === '*' && ctx.tool !== '*' ? { ...t, tool: ctx.tool } : t,
        ),
      };
      const writes = sink.cls === 'PATH' && this.writesPath(ref, i, argNodes, ctx.mod);
      checkSink(
        this.findings,
        sink.cls,
        ref,
        withTool,
        step,
        undefined,
        sink.navigation,
        redirects,
        writes ? (tool) => this.readOnlyTools.has(tool) : undefined,
      );
    }
  }

  /**
   * True if a fetch-style call follows redirects (ADR-013): no options, or options written as an object literal (here
   * or in a local constant) that leave redirects on. Options we can't see count as not following.
   */
  private followsRedirects(ref: string, argNodes: Node[], ctx: Ctx): boolean {
    const policy = redirectPolicy(ref);
    if (!policy) return false;
    // axios(config) / got(options): the first argument is the options object, URL included.
    const opts = argNodes.filter((a, i) => i > 0 || unwrap(a).type === 'object');
    for (const a of opts) {
      let o = unwrap(a);
      if (o.type === 'identifier') {
        const def = ctx.defs?.get(o.text);
        if (!def) return false;
        o = unwrap(def);
      }
      if (o.type !== 'object') return false;
      // A spread may carry the setting from somewhere we can't see.
      if (kids(o).some((k) => k.type === 'spread_element')) return false;
      if (!policy(o.text)) return false;
    }
    return true;
  }
}
