import type { Finding, ScanResult } from '../scan.js';

export function toText(result: ScanResult): string {
  const lines: string[] = [];
  const issues = result.findings.filter((f) => !f.intendedCapability);
  const intended = result.findings.filter((f) => f.intendedCapability);
  for (const f of issues) {
    lines.push(`${f.severity.toUpperCase()} ${f.ruleId} (${f.cwe}) ${f.sink.file}:${f.sink.line}`);
    lines.push(`  ${f.message}`);
    for (const s of f.path) lines.push(`    ${s.file}:${s.line}  ${s.note}`);
    lines.push(`  Fix: ${f.fix}`, '');
  }
  if (intended.length) {
    lines.push(
      `Intended capabilities (informational): ${intended.length}. These flows look like what the tool is for.`,
    );
    // One explanation per rule, then one line per flow.
    const byRule = new Map<string, Finding[]>();
    for (const f of intended) byRule.set(f.ruleId, [...(byRule.get(f.ruleId) ?? []), f]);
    for (const [ruleId, fs] of byRule) {
      lines.push(`  ${ruleId}: ${fs[0]?.intendedCapability ?? ''}`);
      for (const f of fs) {
        const tool = f.tool === '*' ? 'unknown tool' : `'${f.tool}'`;
        lines.push(
          `    INFO ${f.sink.file}:${f.sink.line}  tool ${tool} argument '${f.source.param}' reaches ${f.sink.call}()`,
        );
      }
    }
    lines.push('');
  }
  for (const e of result.errors) lines.push(`warning: ${e}`);
  const n = result.findings.length;
  const info = intended.length ? ` (${intended.length} informational)` : '';
  lines.push(`${n} finding${n === 1 ? '' : 's'}${info} in ${result.filesScanned} files.`);
  return `${lines.join('\n')}\n`;
}
