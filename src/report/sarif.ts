// SARIF 2.1.0 output for GitHub Code Scanning. The taint path becomes a codeFlow.
import type { Log, ReportingDescriptor, Result } from 'sarif';
import { RULES, type RuleSeverity, type Severity } from '../rules.js';
import type { ScanResult } from '../scan.js';
import { VERSION } from '../version.js';

const INFO_URI = 'https://github.com/thelostkid2002/mcpsafe';

const LEVEL: Record<Severity, Result.level> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  // Intended capability (ADR-006): shown, never an error.
  info: 'note',
};

// GitHub's security-severity: critical >= 9.0, high 7.0-8.9.
const SECURITY_SEVERITY: Record<RuleSeverity, string> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '3.0',
};

export function toSarif(result: ScanResult): Log {
  const rules: ReportingDescriptor[] = RULES.map((r) => ({
    id: r.id,
    name: r.name.replace(/[^A-Za-z0-9]+/g, ''),
    shortDescription: { text: r.name },
    fullDescription: { text: r.description },
    help: { text: r.fix },
    helpUri: `${INFO_URI}#${r.id.toLowerCase()}`,
    defaultConfiguration: { level: LEVEL[r.severity] },
    properties: {
      tags: ['security', r.cwe, ...(r.owaspMcp ? [`OWASP-${r.owaspMcp}`] : [])],
      cwe: r.cwe,
      'security-severity': SECURITY_SEVERITY[r.severity],
    },
  }));

  const results: Result[] = result.findings.map((f) => ({
    ruleId: f.ruleId,
    ruleIndex: RULES.findIndex((r) => r.id === f.ruleId),
    level: LEVEL[f.severity],
    message: {
      text: f.intendedCapability
        ? `${f.message}. Informational (intended capability): ${f.intendedCapability}`
        : f.message,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.sink.file },
          region: { startLine: f.sink.line },
        },
      },
    ],
    codeFlows: [
      {
        threadFlows: [
          {
            locations: f.path.map((s) => ({
              location: {
                physicalLocation: {
                  artifactLocation: { uri: s.file },
                  region: { startLine: s.line },
                },
                message: { text: s.note },
              },
            })),
          },
        ],
      },
    ],
    partialFingerprints: { mcpsafe: `${f.ruleId}:${f.sink.file}:${f.tool}:${f.source.param}` },
    properties: {
      tool: f.tool,
      param: f.source.param,
      cwe: f.cwe,
      ...(f.intendedCapability
        ? { tags: ['intended-capability'], intendedCapability: f.intendedCapability }
        : {}),
    },
  }));

  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: { driver: { name: 'mcpsafe', version: VERSION, informationUri: INFO_URI, rules } },
        results,
        invocations: [
          {
            executionSuccessful: result.filesScanned > 0,
            toolExecutionNotifications: result.errors.map((e) => ({
              message: { text: e },
              level: 'warning',
            })),
          },
        ],
      },
    ],
  };
}
