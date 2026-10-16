// Rule metadata. IDs follow MCPSAFE-<CLASS>-<NNN>; see docs/03-product-spec.md.
import type { VulnClass } from './engine/core.js';

export type Severity = 'low' | 'medium' | 'high' | 'critical';
export const SEVERITIES: readonly Severity[] = ['low', 'medium', 'high', 'critical'];

export interface Rule {
  id: string;
  cls: VulnClass;
  name: string;
  cwe: string;
  /** OWASP MCP Top 10 category, where one clearly applies. */
  owaspMcp?: string;
  severity: Severity;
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
    id: 'MCPSAFE-SSRF-001',
    cls: 'SSRF',
    name: 'Tool argument controls an outbound request URL',
    cwe: 'CWE-918',
    severity: 'high',
    description:
      'An MCP tool argument controls the URL of a server-side HTTP request, so it can reach internal services or cloud metadata endpoints.',
    fix: 'Parse the URL, allow only https and an allowlist of hosts (or block private/link-local addresses after DNS resolution), and disable redirects.',
  },
];

export function ruleFor(cls: VulnClass): Rule {
  const rule = RULES.find((r) => r.cls === cls);
  if (!rule) throw new Error(`no rule for class ${cls}`);
  return rule;
}
