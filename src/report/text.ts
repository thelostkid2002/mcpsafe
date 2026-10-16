import type { ScanResult } from '../scan.js';

export function toText(result: ScanResult): string {
  const lines: string[] = [];
  for (const f of result.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.ruleId} (${f.cwe}) ${f.sink.file}:${f.sink.line}`);
    lines.push(`  ${f.message}`);
    for (const s of f.path) lines.push(`    ${s.file}:${s.line}  ${s.note}`);
    lines.push(`  Fix: ${f.fix}`, '');
  }
  for (const e of result.errors) lines.push(`warning: ${e}`);
  const n = result.findings.length;
  lines.push(`${n} finding${n === 1 ? '' : 's'} in ${result.filesScanned} files.`);
  return `${lines.join('\n')}\n`;
}
