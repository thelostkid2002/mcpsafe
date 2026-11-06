// Connection exposure (ADR-012): who can reach an MCP server over HTTP? Structural, no taint.
// When in doubt there is no finding: an unresolved host, an unknown middleware or an external auth helper all stay silent.
import type { Node } from 'web-tree-sitter';
import type { Step } from './core.js';

export type NetRule = 'MCPSAFE-NET-001' | 'MCPSAFE-NET-002' | 'MCPSAFE-NET-003';

export interface NetFinding {
  rule: NetRule;
  lang: 'ts' | 'py';
  sink: Step;
  call: string;
  message: string;
  /** Exposed only when the operator widens a loopback default: medium, and it doesn't escalate other findings. */
  configurable?: boolean;
}

/** configurable: loopback unless the operator sets a host, read from a setting, flag or environment variable. */
type Bind = 'all' | 'loopback' | 'configurable' | 'unknown';
/** enforced: can reject (or we can't tell). optional: lets requests through when no key is set. none: no auth seen. */
type Auth = 'enforced' | 'optional' | 'none';

interface Listener {
  line: number;
  call: string;
  bind: Bind;
  /** Inside a function that also holds the transport or route, so not a helper server such as an OAuth callback. */
  scoped: boolean;
}

interface FileFacts {
  rel: string;
  lang: 'ts' | 'py';
  /** Speaks MCP over HTTP here. */
  mcpHttp: boolean;
  listeners: Listener[];
  corsWild: { line: number; call: string }[];
  /** A Host/Origin check applies, from code or an SDK default. */
  hostCheck: boolean;
  /** Evidence of auth outside named middleware. */
  auth: boolean;
  /** A credential check that says yes when no key is configured (`if (!secret) return true`). */
  authOptional: boolean;
  /** Refuses to start on a non-loopback host without auth (`if (!auth && !isLoopback(host)) raise SystemExit`). */
  startupGuard: boolean;
  /** Names used as middleware. */
  middleware: string[];
}

const SKIP_PATH =
  /(^|\/)(tests?|__tests__|e2e|spec|examples?|samples?|demos?|fixtures|mocks?|benchmarks?)(\/|$)|\.(test|spec)\.[cm]?[jt]sx?$|(^|\/)(test_[^/]*|[^/]*_test|conftest)\.py$/;
const AUTH_NAME = /auth|bearer|token|api_?key|jwt|credential|verif|protect|guard|secur/i;
const BENIGN_MW =
  /cors|helmet|compress|morgan|log|json|urlencoded|limit|static|parser|trace|metric|telemetry|timeout|error|host|origin|rebind|router|routes|session|context|gzip/i;
const CRED_HEADER =
  /^(authorization|proxy-authorization|x-[a-z0-9-]*(key|token|auth)[a-z0-9-]*|api[-_]?key)$/i;
const CAN_REJECT =
  /\b40[13]\b|unauthori[sz]ed|forbidden|HTTPException|PermissionError|\braise\b|\bthrow\b|sendError|\.status\(|writeHead|\.sendStatus\(/i;
const HOST_CHECK_NAME =
  /rebind|hostHeaderValidation|localhostHostValidation|(validate|check|verify)(Host|Origin)|is(Allowed)?(Host|Origin)(Allowed|Valid)?\b|HostOriginGuard|TrustedHost/i;
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const ALL_IFACES = new Set(['0.0.0.0', '::', '[::]', '*']);
const ROUTE_METHODS = new Set(['get', 'post', 'all', 'put', 'delete', 'use']);

const literalBind = (s: string): Bind =>
  LOOPBACK.has(s) ? 'loopback' : ALL_IFACES.has(s) ? 'all' : 'unknown';
const unquote = (t: string) => t.replace(/^[a-zA-Z]*['"`]+|['"`]+$/g, '');
const isString = (n: Node) => n.type === 'string' || n.type === 'template_string';
const lastName = (t: string) => t.split(/\.|\?\./).pop() ?? t;

/** The outermost function around a node, or null at module level. */
function outerFunction(n: Node): Node | null {
  let found: Node | null = null;
  for (let p = n.parent; p; p = p.parent) {
    if (/function|arrow_function|method_definition/.test(p.type)) found = p;
  }
  return found;
}

const normName = (s: string) => s.replace(/_/g, '').toLowerCase();

function* walk(root: Node): Generator<Node> {
  const stack = [root];
  while (stack.length) {
    const n = stack.pop();
    if (!n) continue;
    if (n.type === 'comment') continue;
    yield n;
    for (let i = n.namedChildCount - 1; i >= 0; i--) {
      const c = n.namedChild(i);
      if (c) stack.push(c);
    }
  }
}

function args(call: Node): Node[] {
  return (call.childForFieldName('arguments')?.namedChildren ?? []).filter(
    (c): c is Node => !!c && c.type !== 'comment',
  );
}

/** Text of a function or class without comments, for name and rejection tests. */
function codeText(n: Node): string {
  const parts: string[] = [];
  for (const x of walk(n)) if (x.namedChildCount === 0) parts.push(x.text);
  return parts.join(' ');
}

export class TransportAnalyzer {
  private files: FileFacts[] = [];
  /** Declared host-like values by name, per language: `HOST = "0.0.0.0"`, `host: str = ...`, `--host` defaults. */
  private decls: Record<'ts' | 'py', Map<string, Set<Bind>>> = { ts: new Map(), py: new Map() };
  /** The same, per file: a declaration next to the listener beats a same-named one elsewhere. */
  private fileDecls = new Map<string, Map<string, Set<Bind>>>();
  private current = '';
  /** `{ hostname: httpHost }`: a host-like key that takes its value from another name. */
  private aliases = new Map<string, string>();
  /** Python declarations by class: `class ServerConfig: host: str = ...` and `ServerConfig(host=...)`. */
  private classDecls = new Map<string, Set<Bind>>();
  /** Middleware definitions by name, per language. */
  private defs: Record<'ts' | 'py', Map<string, Auth>> = { ts: new Map(), py: new Map() };
  private pending: { facts: FileFacts; root: Node; fastify: boolean }[] = [];
  private pyServerAuth: Auth = 'none';

  addFile(rel: string, lang: 'ts' | 'py', root: Node): void {
    if (SKIP_PATH.test(rel)) return;
    const facts: FileFacts = {
      rel,
      lang,
      mcpHttp: false,
      listeners: [],
      corsWild: [],
      hostCheck: false,
      auth: false,
      authOptional: false,
      startupGuard: false,
      middleware: [],
    };
    this.files.push(facts);
    this.current = rel;
    if (lang === 'ts') this.collectDeclsTs(root);
    else this.collectDeclsPy(root);
    this.collectDefs(lang, root);
    this.pending.push({ facts, root, fastify: /['"]fastify['"]/.test(root.text) });
  }

  analyze(): NetFinding[] {
    for (const { facts, root, fastify } of this.pending) {
      this.current = facts.rel;
      if (facts.lang === 'ts') this.factsTs(facts, root, fastify);
      else this.factsPy(facts, root);
    }
    const out: NetFinding[] = [];
    for (const f of this.files) if (f.mcpHttp) this.report(f, out);
    return out;
  }

  private auth(f: FileFacts): Auth {
    if (f.lang === 'py' && this.pyServerAuth === 'enforced') return 'enforced';
    if (f.auth || f.startupGuard) return 'enforced';
    let result: Auth = f.authOptional ? 'optional' : f.lang === 'py' ? this.pyServerAuth : 'none';
    for (const name of f.middleware) {
      const def = this.defs[f.lang].get(name);
      if (def === 'enforced') return 'enforced';
      if (def === 'optional') result = 'optional';
      // Not defined here: a library or an import we can't see. Assume it does its job, unless it's known benign.
      if (def === undefined && !BENIGN_MW.test(name)) return 'enforced';
    }
    return result;
  }

  private report(f: FileFacts, out: NetFinding[]): void {
    const auth = this.auth(f);
    if (auth === 'enforced') return;
    const scoped = f.listeners.filter((l) => l.scoped);
    for (const l of scoped.length ? scoped : f.listeners) {
      const sink: Step = { file: f.rel, line: l.line, note: `HTTP listener: ${l.call}` };
      if (l.bind === 'all') {
        const why =
          auth === 'optional'
            ? 'its auth check lets requests through when no key is configured'
            : 'no check rejects a request without credentials';
        out.push({
          rule: 'MCPSAFE-NET-001',
          lang: f.lang,
          sink,
          call: l.call,
          message: `MCP over HTTP listens on all network interfaces and ${why}: anyone who can reach this port can call every tool. Ignore this only if a gateway you control always authenticates in front of it.`,
        });
      } else if (l.bind === 'configurable' && (auth === 'optional' || f.hostCheck)) {
        out.push({
          rule: 'MCPSAFE-NET-001',
          lang: f.lang,
          sink,
          call: l.call,
          configurable: true,
          message:
            auth === 'optional'
              ? 'MCP over HTTP skips authentication unless a key is configured. It defaults to loopback, but its host is configurable, and once widened without a key anyone who can reach the port can call every tool.'
              : 'MCP over HTTP has no authentication at all. It defaults to loopback, but its host is configurable, and once widened anyone who can reach the port can call every tool.',
        });
      } else if (
        (l.bind === 'loopback' || l.bind === 'configurable') &&
        auth === 'none' &&
        !f.hostCheck
      ) {
        out.push({
          rule: 'MCPSAFE-NET-002',
          lang: f.lang,
          sink,
          call: l.call,
          message:
            'MCP over HTTP on loopback with no auth and no Host or Origin check: a web page the user opens can rebind its domain to this address and call every tool (DNS rebinding).',
        });
      }
    }
    // An unset key means no auth, and a wildcard then opens the endpoint to every page (CVE-2026-46701).
    for (const c of f.corsWild) {
      out.push({
        rule: 'MCPSAFE-NET-003',
        lang: f.lang,
        sink: { file: f.rel, line: c.line, note: `CORS policy: ${c.call}` },
        call: c.call,
        message: `A CORS policy answers every origin on an MCP HTTP endpoint ${auth === 'optional' ? 'whose auth is off unless a key is configured' : 'with no auth'}: any web page the user opens can call every tool and read the results.`,
      });
    }
  }

  // ---- Host declarations ----

  /**
   * `settable`: a parameter default, a settings field or a CLI flag, so its loopback value is only a default. A plain
   * local constant (`const HOST = "127.0.0.1"`) stays loopback.
   */
  private addDecl(lang: 'ts' | 'py', name: string, value: Bind, settable = false): void {
    if (!/host|bind|address|addr|interface/i.test(name)) return;
    const bind: Bind = settable && value === 'loopback' ? 'configurable' : value;
    const m = this.decls[lang];
    m.set(name, (m.get(name) ?? new Set()).add(bind));
    const local = this.fileDecls.get(this.current) ?? new Map<string, Set<Bind>>();
    local.set(name, (local.get(name) ?? new Set()).add(bind));
    this.fileDecls.set(this.current, local);
  }

  /** The nearest earlier assignment in the enclosing function: `host = getenv(...)` right above the listener. */
  private localAssignment(n: Node): Node | null {
    const name = n.text;
    for (let fn = n.parent; fn; fn = fn.parent) {
      if (!/function|arrow_function|method_definition/.test(fn.type)) continue;
      let best: Node | null = null;
      for (const x of walk(fn)) {
        if (x.startIndex >= n.startIndex) continue;
        const left =
          x.type === 'assignment'
            ? x.childForFieldName('left')
            : x.type === 'variable_declarator'
              ? x.childForFieldName('name')
              : null;
        if (left?.text !== name) continue;
        best = x.childForFieldName(x.type === 'assignment' ? 'right' : 'value');
      }
      if (best) return best;
    }
    return null;
  }

  /** A name's value when every declaration in the project agrees; a mixed set is 'unknown' (never a guess). */
  private resolveName(lang: 'ts' | 'py', name: string): Bind {
    let s = this.fileDecls.get(this.current)?.get(name) ?? this.decls[lang].get(name);
    if (s?.size === 1 && s.has('unknown') && lang === 'ts') {
      const target = this.aliases.get(name);
      if (target) s = this.decls.ts.get(target) ?? s;
    }
    if (!s || s.size !== 1) return 'unknown';
    return [...s][0] ?? 'unknown';
  }

  // ---- TypeScript / JavaScript ----

  private bindTs(n: Node | null | undefined, depth = 0): Bind {
    if (!n || depth > 4) return 'unknown';
    if (isString(n)) return literalBind(unquote(n.text));
    switch (n.type) {
      case 'null':
      case 'undefined':
        return 'all';
      case 'parenthesized_expression':
        return this.bindTs(n.namedChild(0), depth + 1);
      case 'as_expression':
      case 'non_null_expression':
        return this.bindTs(n.namedChild(0), depth + 1);
      case 'binary_expression': {
        const op = n.childForFieldName('operator')?.text;
        if (op === '||' || op === '??') {
          const b = this.bindTs(n.childForFieldName('right'), depth + 1);
          return b === 'loopback' ? 'configurable' : b;
        }
        return 'unknown';
      }
      case 'ternary_expression': {
        const a = this.bindTs(n.childForFieldName('consequence'), depth + 1);
        const b = this.bindTs(n.childForFieldName('alternative'), depth + 1);
        return a === b ? a : 'unknown';
      }
      case 'identifier':
      case 'member_expression': {
        // `process.env.HOST` alone is undefined when unset, and Node then binds all interfaces.
        if (/^process\.env\.\w+$/.test(n.text)) return 'all';
        if (n.type === 'identifier') {
          const local = this.localAssignment(n);
          if (local) return this.bindTs(local, depth + 1);
        }
        return this.resolveName('ts', lastName(n.text));
      }
      default:
        return 'unknown';
    }
  }

  private collectDeclsTs(root: Node): void {
    for (const n of walk(root)) {
      if (n.type === 'variable_declarator' || n.type === 'public_field_definition') {
        const name = n.childForFieldName('name')?.text;
        const value = n.childForFieldName('value');
        if (name && value)
          this.addDecl('ts', name, this.literalOnlyTs(value), n.type === 'public_field_definition');
      } else if (n.type === 'pair') {
        const key = unquote(n.childForFieldName('key')?.text ?? '');
        const value = n.childForFieldName('value');
        if (value) this.addDecl('ts', key, this.literalOnlyTs(value), true);
        if (value?.type === 'identifier' && /host/i.test(key)) this.aliases.set(key, value.text);
      } else if (n.type === 'required_parameter' || n.type === 'optional_parameter') {
        const name = n.childForFieldName('pattern')?.text;
        const value = n.childForFieldName('value');
        if (name && value) this.addDecl('ts', name, this.literalOnlyTs(value), true);
      } else if (n.type === 'assignment_pattern' || n.type === 'object_assignment_pattern') {
        const name = n.childForFieldName('left')?.text;
        const value = n.childForFieldName('right');
        if (name && value) this.addDecl('ts', name, this.literalOnlyTs(value), true);
      }
    }
  }

  /** A declaration's value without following names, which aren't all collected yet. */
  private literalOnlyTs(n: Node): Bind {
    if (n.type === 'identifier' || n.type === 'member_expression') return 'unknown';
    return this.bindTs(n, 3);
  }

  private factsTs(f: FileFacts, root: Node, fastify: boolean): void {
    const markers: Node[] = [];
    for (const n of walk(root)) {
      if (n.type === 'new_expression') {
        const ctor = n.childForFieldName('constructor')?.text ?? '';
        if (/(StreamableHTTP|SSE)ServerTransport$/.test(ctor)) markers.push(n);
      } else if (n.type === 'identifier' || n.type === 'property_identifier') {
        if (HOST_CHECK_NAME.test(n.text)) f.hostCheck = true;
      } else if (n.type === 'pair') {
        this.pairTs(f, n);
      } else if (n.type === 'member_expression' || n.type === 'subscript_expression') {
        this.headerReadTs(f, n);
      } else if (n.type === 'string' && /^(tools\/call|\/mcp\/?)$/.test(unquote(n.text))) {
        markers.push(n);
      } else if (n.type === 'if_statement') {
        if (refusesToStart(n)) f.startupGuard = true;
      } else if (n.type === 'call_expression') {
        const callee = n.childForFieldName('function');
        const text = callee?.text ?? '';
        const name = lastName(text);
        if (name === 'createMcpExpressApp' || name === 'createMcpHonoApp') {
          markers.push(n);
          this.sdkAppTs(f, n);
        } else if (name === 'createMcpHandler') {
          markers.push(n);
        } else if (name === 'listen' && callee?.type === 'member_expression') {
          this.listenerTs(f, n, text, fastify);
        } else if (name === 'cors') {
          this.corsCallTs(f, n);
        } else if (ROUTE_METHODS.has(name) && callee?.type === 'member_expression') {
          this.routeTs(f, n, markers);
        }
        if (/^(setHeader|header|set)$/.test(name)) {
          const [k, v] = args(n);
          if (
            k &&
            v &&
            isString(k) &&
            /^access-control-allow-origin$/i.test(unquote(k.text)) &&
            isString(v) &&
            unquote(v.text) === '*'
          )
            f.corsWild.push({ line: n.startPosition.row + 1, call: text });
        }
        if (name === 'get' || name === 'header') {
          const a = args(n);
          const k = a[0];
          if (a.length === 1 && k && isString(k)) {
            if (CRED_HEADER.test(unquote(k.text))) {
              if (this.insideFailOpen(n)) f.authOptional = true;
              else f.auth = true;
            }
            if (/^(origin|host)$/i.test(unquote(k.text))) f.hostCheck = true;
          }
        }
      }
    }
    if (!markers.length) {
      f.listeners = [];
      return;
    }
    f.mcpHttp = f.listeners.length > 0 || f.corsWild.length > 0;
    const scopes = new Set(markers.map(outerFunction));
    this.scopeListeners(f, root, scopes);
  }

  private scopeListeners(f: FileFacts, root: Node, scopes: Set<Node | null>): void {
    for (const n of walk(root)) {
      if (n.type !== 'call_expression') continue;
      if (lastName(n.childForFieldName('function')?.text ?? '') !== 'listen') continue;
      const l = f.listeners.find((x) => x.line === n.startPosition.row + 1);
      if (!l) continue;
      const fn = outerFunction(n);
      l.scoped = fn !== null && [...scopes].some((s) => s?.id === fn.id);
    }
  }

  private pairTs(f: FileFacts, n: Node): void {
    const key = unquote(n.childForFieldName('key')?.text ?? '');
    const value = n.childForFieldName('value');
    if (key === 'enableDnsRebindingProtection' && value?.text !== 'false') f.hostCheck = true;
    if (
      (key === 'allowedHosts' || key === 'allowedOrigins') &&
      n.parent?.parent?.parent?.type === 'new_expression'
    )
      f.hostCheck = true;
    if (/^access-control-allow-origin$/i.test(key) && value && unquote(value.text) === '*') {
      f.corsWild.push({ line: n.startPosition.row + 1, call: 'Access-Control-Allow-Origin' });
    }
  }

  private headerReadTs(f: FileFacts, n: Node): void {
    const obj = n.childForFieldName('object')?.text ?? '';
    if (!/headers$/i.test(obj)) return;
    const raw =
      n.type === 'member_expression'
        ? n.childForFieldName('property')?.text
        : n.childForFieldName('index')?.text;
    const key = unquote(raw ?? '');
    if (CRED_HEADER.test(key)) {
      if (this.insideFailOpen(n)) f.authOptional = true;
      else f.auth = true;
    }
    // Reading `headers.host` to build a URL is common and isn't a check; reading `origin` nearly always is.
    if (/^origin$/i.test(key)) f.hostCheck = true;
    if (/^host$/i.test(key)) {
      for (let p = n.parent; p && !/statement_block|program/.test(p.type); p = p.parent) {
        if (p.type === 'if_statement' || p.type === 'binary_expression') {
          if (/[!=]==?/.test(p.text) || p.type === 'if_statement') f.hostCheck = true;
        }
      }
    }
  }

  /** The read sits in a middleware that can't reject: reading the key there isn't auth (CVE-2026-54446). */
  private insideFailOpen(n: Node): boolean {
    const fn = outerFunction(n);
    if (!fn) return false;
    const text = codeText(fn);
    if (/\bnext\b/.test(text) && classifyMiddleware(fn, text) !== 'enforced') return true;
    // Also the helper shape: `if (!this.secret) return true;` before the header is compared.
    for (const x of walk(fn)) {
      if (x.type !== 'if_statement') continue;
      const c = (x.childForFieldName('condition')?.text ?? '').replace(/^\(|\)$/g, '').trim();
      const then = x.childForFieldName('consequence')?.text ?? '';
      if (x.startIndex < n.startIndex && /^!/.test(c) && /\breturn\s+true\b/.test(then))
        return true;
    }
    return false;
  }

  private sdkAppTs(f: FileFacts, n: Node): void {
    const opts = args(n)[0];
    if (!opts) {
      f.hostCheck = true;
      return;
    }
    if (opts.type !== 'object') return;
    let host: Node | null = null;
    let allowed = false;
    for (const p of opts.namedChildren) {
      if (p?.type !== 'pair') continue;
      const key = p.childForFieldName('key')?.text;
      if (key === 'allowedHosts') allowed = true;
      if (key === 'host') host = p.childForFieldName('value');
    }
    if (allowed) {
      f.hostCheck = true;
      return;
    }
    const b: Bind = host ? this.bindTs(host) : 'loopback';
    // `{ host: null }` skips the SDK check, and so does any non-loopback host. An unresolved host stays silent.
    if (b !== 'all' && host?.type !== 'null') f.hostCheck = true;
  }

  private listenerTs(f: FileFacts, n: Node, text: string, fastify: boolean): void {
    const a = args(n);
    const first = a[0];
    if (!first) return;
    // A unix socket path or a net.Server helper isn't an HTTP endpoint for this rule.
    if (isString(first) && !/^\d+$/.test(unquote(first.text))) return;
    if (/callback|oauth/i.test(first.text)) return;
    let bind: Bind;
    const second = a[1];
    if (first.type === 'object') {
      const host = first.namedChildren.find(
        (p) =>
          p?.type === 'pair' && /^(host|hostname)$/.test(p.childForFieldName('key')?.text ?? ''),
      );
      bind = host
        ? this.bindTs(host.childForFieldName('value'))
        : fastify
          ? 'loopback'
          : first.namedChildren.some((p) => p?.type === 'spread_element')
            ? 'unknown'
            : 'all';
    } else if (!second || /function|arrow_function/.test(second.type)) {
      bind = fastify ? 'loopback' : 'all';
    } else {
      bind = this.bindTs(second);
    }
    f.listeners.push({ line: n.startPosition.row + 1, call: text, bind, scoped: false });
  }

  private corsCallTs(f: FileFacts, n: Node): void {
    const opts = args(n)[0];
    const line = n.startPosition.row + 1;
    if (!opts) {
      f.corsWild.push({ line, call: 'cors()' });
      return;
    }
    if (opts.type !== 'object') return;
    const origin = opts.namedChildren.find(
      (p) => p?.type === 'pair' && p.childForFieldName('key')?.text === 'origin',
    );
    if (!origin) {
      if (!opts.namedChildren.some((p) => p?.type === 'spread_element'))
        f.corsWild.push({ line, call: 'cors()' });
      return;
    }
    const v = origin.childForFieldName('value');
    if (v && (v.text === 'true' || (isString(v) && unquote(v.text) === '*')))
      f.corsWild.push({ line, call: `cors({ origin: ${v.text} })` });
  }

  private routeTs(f: FileFacts, n: Node, markers: Node[]): void {
    const a = args(n);
    const name = lastName(n.childForFieldName('function')?.text ?? '');
    const path = a[0] && isString(a[0]) ? unquote(a[0].text) : undefined;
    if (path && /^\/(mcp|sse|messages)\b/.test(path) && name !== 'use') markers.push(n);
    // The last argument of a route is its handler; `app.use(x)` has only middleware.
    const mws = name === 'use' ? a : a.slice(0, -1);
    for (const m of mws) {
      if (isString(m)) continue;
      if (m.type === 'identifier' || m.type === 'member_expression') {
        f.middleware.push(lastName(m.text));
      } else if (m.type === 'call_expression') {
        f.middleware.push(lastName(m.childForFieldName('function')?.text ?? ''));
      }
    }
  }

  // ---- Python ----

  private bindPy(n: Node | null | undefined, depth = 0): Bind {
    if (!n || depth > 4) return 'unknown';
    if (n.type === 'string') return literalBind(unquote(n.text));
    switch (n.type) {
      case 'parenthesized_expression':
        return this.bindPy(n.namedChild(0), depth + 1);
      case 'boolean_operator': {
        const b = this.bindPy(n.childForFieldName('right'), depth + 1);
        return b === 'loopback' ? 'configurable' : b;
      }
      case 'conditional_expression': {
        const [a, , b] = n.namedChildren;
        const x = this.bindPy(a, depth + 1);
        return x === this.bindPy(b, depth + 1) ? x : 'unknown';
      }
      case 'identifier': {
        const local = this.localAssignment(n);
        return local ? this.bindPy(local, depth + 1) : this.resolveName('py', n.text);
      }
      case 'attribute': {
        // `server_config.host` reads `class ServerConfig`, not the database `host` declared elsewhere.
        const parts = n.text.split('.');
        const owner = parts[parts.length - 2];
        const name = parts[parts.length - 1] ?? '';
        const s = owner ? this.classDecls.get(`${normName(owner)}.${name}`) : undefined;
        if (s?.size === 1) return [...s][0] ?? 'unknown';
        return this.resolveName('py', name);
      }
      case 'call': {
        const fn = n.childForFieldName('function')?.text ?? '';
        const a = args(n);
        if (/(getenv|environ\.get|\.get)$/.test(fn) && a[1]) {
          const b = this.bindPy(a[1], depth + 1);
          return b === 'loopback' ? 'configurable' : b;
        }
        if (/^(Field|field)$/.test(fn)) {
          const d = a.find((x) => x.type === 'keyword_argument' && /default/.test(x.text));
          return d ? this.bindPy(d.childForFieldName('value'), depth + 1) : 'unknown';
        }
        return 'unknown';
      }
      default:
        return 'unknown';
    }
  }

  private addClassDecl(owner: string, name: string, bind: Bind): void {
    const key = `${normName(owner)}.${name}`;
    const b: Bind = bind === 'loopback' ? 'configurable' : bind;
    this.classDecls.set(key, (this.classDecls.get(key) ?? new Set()).add(b));
  }

  private literalOnlyPy(n: Node): Bind {
    if (n.type === 'identifier' || n.type === 'attribute') return 'unknown';
    return this.bindPy(n, 2);
  }

  private collectDeclsPy(root: Node): void {
    for (const n of walk(root)) {
      if (n.type === 'assignment') {
        const left = n.childForFieldName('left')?.text;
        const right = n.childForFieldName('right');
        if (left && right) {
          let cls: Node | null = n.parent;
          while (cls && cls.type !== 'class_definition') cls = cls.parent;
          const owner = cls?.childForFieldName('name')?.text;
          this.addDecl(
            'py',
            lastName(left),
            this.literalOnlyPy(right),
            !!owner || left.includes('.'),
          );
          if (owner) this.addClassDecl(owner, left, this.literalOnlyPy(right));
        }
      } else if (n.type === 'keyword_argument') {
        const name = n.childForFieldName('name')?.text;
        const value = n.childForFieldName('value');
        if (name && value && value.type !== 'identifier' && value.type !== 'attribute') {
          this.addDecl('py', name, this.literalOnlyPy(value), true);
          const call = n.parent?.parent;
          const owner =
            call?.type === 'call' ? call.childForFieldName('function')?.text : undefined;
          if (owner) this.addClassDecl(lastName(owner), name, this.literalOnlyPy(value));
        }
      } else if (n.type === 'default_parameter' || n.type === 'typed_default_parameter') {
        const name = n.childForFieldName('name')?.text;
        const value = n.childForFieldName('value');
        if (name && value) this.addDecl('py', name, this.literalOnlyPy(value), true);
      } else if (n.type === 'call') {
        // argparse and click: add_argument("--host", default="0.0.0.0"), click.option("--host", default=...)
        const a = args(n);
        const flag = a.find((x) => x.type === 'string' && /^--?[\w-]+$/.test(unquote(x.text)));
        const def = a.find(
          (x) => x.type === 'keyword_argument' && x.childForFieldName('name')?.text === 'default',
        );
        if (flag && def) {
          const value = def.childForFieldName('value');
          if (value)
            this.addDecl(
              'py',
              unquote(flag.text).replace(/^-+/, '').replace(/-/g, '_'),
              this.literalOnlyPy(value),
              true,
            );
        }
      }
    }
  }

  private factsPy(f: FileFacts, root: Node): void {
    let marker = false;
    let lowLevel = false;
    let explicitOff = false;
    let securitySet = false;
    // `x.run(host=...)` is only MCP in a module that talks about MCP (not a Flask dashboard next to it).
    const mentionsMcp =
      /\b(fast)?mcp\b/i.test(root.text) && !/^\s*from flask\b|^\s*import flask\b/m.test(root.text);
    const pendingListeners: { n: Node; call: string; host: Node | null }[] = [];
    for (const n of walk(root)) {
      if (n.type === 'identifier' && HOST_CHECK_NAME.test(n.text)) f.hostCheck = true;
      if (n.type === 'if_statement' && refusesToStart(n)) f.startupGuard = true;
      if (n.type === 'call') {
        const fnNode = n.childForFieldName('function');
        const fn = fnNode?.text ?? '';
        const name = lastName(fn);
        const a = args(n);
        const kw = (k: string) =>
          a
            .find((x) => x.type === 'keyword_argument' && x.childForFieldName('name')?.text === k)
            ?.childForFieldName('value') ?? null;
        if (
          /^(http_app|streamable_http_app|sse_app|create_sse_app|create_streamable_http_app)$/.test(
            name,
          )
        )
          marker = true;
        // A hand-written JSON-RPC route has no SDK guard: `include_router(r, prefix="/mcp")`, `Route("/mcp", ...)`.
        if (
          /^(include_router|Route|Mount|post|api_route|add_route)$/.test(name) &&
          a.some((x) => /^(prefix\s*=\s*)?['"]\/mcp\/?['"]$/.test(x.text))
        ) {
          marker = true;
          lowLevel = true;
        }
        if (name === 'SseServerTransport' || name === 'StreamableHTTPSessionManager') {
          marker = true;
          lowLevel = true;
          if (kw('security_settings')) securitySet = true;
        }
        if (name === 'TransportSecuritySettings') {
          const on = kw('enable_dns_rebinding_protection');
          if (on?.text === 'False') explicitOff = true;
          else securitySet = true;
        }
        if (/^(BearerAuthBackend|AuthenticationMiddleware|RequireAuthMiddleware)$/.test(name))
          this.pyServerAuth = 'enforced';
        if (name === 'FastMCP') {
          for (const k of ['auth', 'token_verifier', 'auth_server_provider']) {
            this.noteServerAuth(kw(k), root);
          }
        }
        if (name === 'run' || /^run_(http|sse|streamable_http)_async$/.test(name)) {
          const t = kw('transport') ?? a[0] ?? null;
          const lit = t && t.type === 'string' ? unquote(t.text) : undefined;
          const host = kw('host');
          this.noteServerAuth(kw('auth'), root);
          const isHttpLit =
            lit !== undefined && /^(sse|http|streamable-http|streamable_http)$/.test(lit);
          if (
            mentionsMcp &&
            fn !== 'uvicorn.run' &&
            (isHttpLit || name !== 'run' || (host && lit !== 'stdio'))
          ) {
            marker = true;
            pendingListeners.push({ n, call: fn, host });
          }
        }
        if (fn === 'uvicorn.run' || fn === 'uvicorn.Config')
          pendingListeners.push({ n, call: fn, host: kw('host') });
        if (name === 'add_middleware' || name === 'Middleware') {
          const m = a[0];
          if (m) {
            const mw = lastName(m.text);
            if (mw === 'CORSMiddleware') {
              const origins = kw('allow_origins');
              if (origins && /(^|[[\s,(])["']\*["']/.test(origins.text))
                f.corsWild.push({
                  line: n.startPosition.row + 1,
                  call: 'CORSMiddleware(allow_origins=["*"])',
                });
            } else if (mw === 'TrustedHostMiddleware') {
              f.hostCheck = true;
            } else {
              f.middleware.push(mw);
            }
          }
        }
        // Auth elsewhere in a FastAPI project doesn't cover `/mcp`; auth in the MCP route's own module does (CVE-2026-55786).
        if (name === 'Depends' && a[0] && AUTH_NAME.test(a[0].text)) {
          if (/mcp/i.test(f.rel)) this.pyServerAuth = 'enforced';
          else f.auth = true;
        }
        if (name === 'get' && a[0]?.type === 'string' && CRED_HEADER.test(unquote(a[0].text))) {
          if (!this.insideFailOpenPy(n)) f.auth = true;
        }
      }
      if (n.type === 'assignment' && /\.auth$/.test(n.childForFieldName('left')?.text ?? ''))
        this.noteServerAuth(n.childForFieldName('right'), root);
      if (n.type === 'subscript') {
        const idx = n.childForFieldName('subscript');
        if (
          idx?.type === 'string' &&
          CRED_HEADER.test(unquote(idx.text)) &&
          /headers/i.test(n.childForFieldName('value')?.text ?? '')
        )
          if (!this.insideFailOpenPy(n)) f.auth = true;
      }
    }
    if (!marker) return;
    f.mcpHttp = true;
    // The SDK protects a loopback FastMCP unless the code opts out; low-level transports need their own settings.
    if (explicitOff) f.hostCheck = false;
    else if (!lowLevel || securitySet) f.hostCheck = true;
    for (const { n, call, host } of pendingListeners) {
      const bind: Bind = host ? this.bindPy(host) : this.pyDefaultBind();
      f.listeners.push({ line: n.startPosition.row + 1, call, bind, scoped: true });
    }
  }

  /** `auth=x` where x is None on some path (`x = None`, `p if on else None`) is off unless configured (CVE-2026-49257). */
  private noteServerAuth(v: Node | null, root: Node): void {
    if (!v || v.text === 'None') return;
    let optional = /\bNone\b/.test(v.text);
    if (v.type === 'identifier') {
      for (const n of walk(root)) {
        if (n.type !== 'assignment' || n.childForFieldName('left')?.text !== v.text) continue;
        const right = n.childForFieldName('right');
        if (right?.text === 'None' || /\bif\b.*\bNone\b/.test(right?.text ?? '')) optional = true;
      }
    }
    if (!optional) this.pyServerAuth = 'enforced';
    else if (this.pyServerAuth === 'none') this.pyServerAuth = 'optional';
  }

  /** `FastMCP("x", host=...)` or `mcp.settings.host = ...` when set, else the SDK's and uvicorn's 127.0.0.1. */
  private pyDefaultBind(): Bind {
    const s = this.fileDecls.get(this.current)?.get('host') ?? this.decls.py.get('host');
    if (!s || !s.size) return 'loopback';
    if (s.size !== 1) return 'unknown';
    return [...s][0] ?? 'unknown';
  }

  private insideFailOpenPy(n: Node): boolean {
    let cls: Node | null = null;
    let fn: Node | null = null;
    for (let p = n.parent; p; p = p.parent) {
      if (p.type === 'class_definition') cls = p;
      if (p.type === 'function_definition') fn = p;
    }
    const scope = cls ?? fn;
    if (!scope) return false;
    const text = codeText(scope);
    return /\bcall_next\b/.test(text) && classifyMiddleware(scope, text) !== 'enforced';
  }

  // ---- Middleware definitions ----

  private collectDefs(lang: 'ts' | 'py', root: Node): void {
    const add = (name: string | undefined, n: Node | null | undefined) => {
      if (!name || !n) return;
      const text = codeText(n);
      this.defs[lang].set(name, classifyMiddleware(n, text));
    };
    for (const n of walk(root)) {
      if (
        n.type === 'function_declaration' ||
        n.type === 'function_definition' ||
        n.type === 'class_definition'
      )
        add(n.childForFieldName('name')?.text, n);
      else if (n.type === 'variable_declarator') {
        const v = n.childForFieldName('value');
        if (v && /function|arrow_function/.test(v.type)) add(n.childForFieldName('name')?.text, v);
      }
    }
  }
}

/** `if not auth and not is_loopback(host): raise SystemExit(...)`: this deployment can't start exposed (the CVE-2026-49257 fix). */
function refusesToStart(n: Node): boolean {
  const cond = n.childForFieldName('condition')?.text ?? '';
  if (!/auth|key|token|secret/i.test(cond) || !/loopback|localhost|127\.0\.0\.1/i.test(cond))
    return false;
  const then = n.childForFieldName('consequence')?.text ?? '';
  return /\braise\b|\bthrow\b|sys\.exit|process\.exit|\bSystemExit\b/.test(then);
}

/** Can this middleware say no, and does it say yes when nothing is configured? */
function classifyMiddleware(n: Node, text: string): Auth {
  if (!CAN_REJECT.test(text)) return 'none';
  for (const x of walk(n)) {
    if (x.type !== 'if_statement') continue;
    const cond = x.childForFieldName('condition');
    const then = x.childForFieldName('consequence');
    if (!cond || !then) continue;
    const c = cond.text.replace(/^\(|\)$/g, '').trim();
    if (!/^(!|not\s)/.test(c)) continue;
    if (/\b(next|call_next)\b/.test(then.text) && !CAN_REJECT.test(then.text)) return 'optional';
  }
  return 'enforced';
}
