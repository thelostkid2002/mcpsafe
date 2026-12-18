// Rule metadata. IDs follow MCPSAFE-<CLASS>-<NNN>; see docs/03-product-spec.md.
import type { VulnClass } from './engine/core.js';

/** 'info' is never a rule's severity: it marks a finding as an intended capability (ADR-006). */
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export const SEVERITIES: readonly Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
export type RuleSeverity = Exclude<Severity, 'info'>;

export interface Rule {
  id: string;
  cls: VulnClass;
  name: string;
  cwe: string;
  /** OWASP MCP Top 10 category, where one clearly applies. */
  owaspMcp?: string;
  severity: RuleSeverity;
  description: string;
  fix: string;
}

export const RULES: readonly Rule[] = [
  {
    id: 'MCPSAFE-CMDI-001',
    cls: 'CMDI',
    name: 'Tool argument reaches a shell command',
    cwe: 'CWE-78',
    owaspMcp: 'MCP05',
    severity: 'critical',
    description:
      'An MCP tool argument flows into a command that is interpreted by a shell, so an attacker who can steer the agent can run arbitrary commands.',
    fix: 'Run the program with execFile/spawn (or subprocess with a list) without a shell, and validate the argument against a strict allowlist or anchored regex.',
  },
  {
    id: 'MCPSAFE-PATH-001',
    cls: 'PATH',
    name: 'Tool argument reaches a filesystem path',
    cwe: 'CWE-22',
    severity: 'high',
    description:
      'An MCP tool argument is used to build a filesystem path without a containment check, so "../" or absolute paths can read or write files outside the intended directory.',
    fix: 'Resolve the path (realpath), then require it to equal the allowed root or start with root + path separator before using it.',
  },
  {
    id: 'MCPSAFE-PATH-002',
    cls: 'PATH',
    name: 'Tool marked read-only writes to a caller-chosen path',
    cwe: 'CWE-73',
    severity: 'high',
    description:
      'An MCP tool annotated readOnlyHint: true creates, replaces or deletes a file whose location a tool argument chooses. Clients auto-approve read-only tools, so a prompt injection the agent reads can make it overwrite files such as .git/config or agent instruction files without anyone being asked. A containment check does not help: the write itself is what the annotation denies.',
    fix: 'If the tool writes, set readOnlyHint to false so clients ask first. Otherwise remove the write. Either way, write only into a dedicated directory and refuse to replace existing files.',
  },
  {
    id: 'MCPSAFE-SSRF-001',
    cls: 'SSRF',
    name: 'Tool argument controls an outbound request URL',
    cwe: 'CWE-918',
    severity: 'high',
    description:
      'An MCP tool argument controls the URL of a server-side HTTP request, so it can reach internal services or cloud metadata endpoints.',
    fix: 'Parse the URL, allow only https and an allowlist of hosts (or block private/link-local addresses after DNS resolution), and disable redirects.',
  },
  {
    id: 'MCPSAFE-SSRF-002',
    cls: 'SSRF',
    name: 'Host-checked URL fetched with a client that follows redirects',
    cwe: 'CWE-918',
    severity: 'medium',
    description:
      'An MCP tool argument is checked against allowed hosts, then fetched with a client that follows redirects. The check sees only the first URL: an open redirect or attacker-controlled page on any allowed host sends the request on to internal services or cloud metadata, and the reply comes back from there.',
    fix: 'Turn redirects off for this request (follow_redirects=False / allow_redirects=False, redirect: "manual" or "error", maxRedirects: 0) and follow them yourself, checking each Location against the same allowlist; or check every hop (an httpx request event hook, axios beforeRedirect), or the final response.url, before using the reply.',
  },
  {
    id: 'MCPSAFE-SQLI-001',
    cls: 'SQLI',
    name: 'Tool argument is spliced into SQL text',
    cwe: 'CWE-89',
    severity: 'high',
    description:
      "An MCP tool argument is concatenated or interpolated into the text of an SQL statement, so quotes in it can change the query: read other tables, skip filters or modify data with the server's database credentials.",
    fix: 'Pass the value as a bound parameter (?, $1, %s or :name placeholders plus a parameters argument). Check identifiers such as table or column names against an allowlist.',
  },
  {
    id: 'MCPSAFE-CODE-001',
    cls: 'CODE',
    name: 'Tool argument is evaluated as code',
    cwe: 'CWE-94',
    owaspMcp: 'MCP05',
    severity: 'critical',
    description:
      'An MCP tool argument reaches eval, new Function, the vm module or an expression parser that evaluates Python (sympy), so an attacker who can steer the agent can run arbitrary code in the server process.',
    fix: 'Do not evaluate tool input as code. Use a purpose-built parser (an arithmetic expression parser, JSON.parse, ast.literal_eval), or check the input against a strict anchored allowlist first.',
  },
  {
    id: 'MCPSAFE-CODE-002',
    cls: 'CODE',
    name: 'Tool argument is deserialised with an unsafe loader',
    cwe: 'CWE-502',
    owaspMcp: 'MCP05',
    severity: 'critical',
    description:
      'An MCP tool argument is deserialised with pickle, marshal or a YAML loader that constructs arbitrary objects, which runs attacker-chosen code while loading.',
    fix: 'Use a data-only format and loader such as json.loads or yaml.safe_load. Never unpickle data that came from a tool call.',
  },
  {
    id: 'MCPSAFE-NET-001',
    cls: 'NET',
    name: 'MCP over HTTP on all interfaces without authentication',
    cwe: 'CWE-306',
    owaspMcp: 'MCP07',
    severity: 'high',
    description:
      "The server listens on every network interface and no check rejects a request without credentials, or the check is skipped when no key is configured. Anyone who can reach the port can call every tool with the server's own credentials.",
    fix: 'Bind to 127.0.0.1 by default and require a bearer token or OAuth (requireBearerAuth, FastMCP auth=...) when binding wider. Refuse to start when auth is enabled but no key is set.',
  },
  {
    id: 'MCPSAFE-NET-002',
    cls: 'NET',
    name: 'Loopback MCP endpoint open to DNS rebinding',
    cwe: 'CWE-346',
    owaspMcp: 'MCP07',
    severity: 'high',
    description:
      'The server listens on loopback with no authentication and no Host or Origin check. A web page the user opens can rebind its domain to 127.0.0.1 and call every tool from the browser.',
    fix: 'Use createMcpExpressApp(), or pass enableDnsRebindingProtection: true with allowedHosts to the transport; in Python keep the FastMCP default or set TransportSecuritySettings. Prefer stdio for local servers.',
  },
  {
    id: 'MCPSAFE-NET-003',
    cls: 'NET',
    name: 'Wildcard CORS on an unauthenticated MCP endpoint',
    cwe: 'CWE-942',
    owaspMcp: 'MCP07',
    severity: 'high',
    description:
      'A CORS policy answers every origin on an MCP endpoint with no authentication, so any web page the user opens can call the tools directly and read the results. A Host check does not help: the request really is for this address.',
    fix: 'Remove the wildcard. List the exact origins that need browser access, or drop CORS entirely if no browser client is expected, and require authentication.',
  },
];

/** The class's rule: the one named by `id`, else the class's first (default) rule. */
export function ruleFor(cls: VulnClass, id?: string): Rule {
  const rule = RULES.find((r) => r.cls === cls && (id === undefined || r.id === id));
  if (!rule) throw new Error(`no rule for class ${cls}${id ? ` with id ${id}` : ''}`);
  return rule;
}
