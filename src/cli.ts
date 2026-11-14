#!/usr/bin/env node
import { realpathSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { toSarif } from './report/sarif.js';
import { toText } from './report/text.js';
import { RULES, SEVERITIES, type Severity } from './rules.js';
import { scan } from './scan.js';
import { VERSION, VERSION_LONG } from './version.js';

// Exit codes (docs/03-product-spec.md): 0 = clean, 1 = findings, 2 = scanner error.
export const EXIT_OK = 0;
export const EXIT_FINDINGS = 1;
export const EXIT_ERROR = 2;

const FORMATS = ['text', 'json', 'sarif'] as const;
type Format = (typeof FORMATS)[number];

const HELP = `mcpsafe ${VERSION}: static security scanner for MCP servers

Usage:
  mcpsafe scan <path> [--format text|json|sarif] [--fail-on info|low|medium|high|critical] [--strict]

  --fail-on  lowest severity that makes the exit code 1 (default: low). Informational
             findings (intended capabilities, severity info) only fail with --fail-on info.
  --strict   exit 2 when any file was not fully analysed (too large, unreadable, syntax errors).
             A target with no source files at all always exits 2.
  mcpsafe rules
  mcpsafe version
`;

export interface Io {
  out: (s: string) => void;
  err: (s: string) => void;
}

const defaultIo: Io = {
  out: (s) => process.stdout.write(s),
  err: (s) => process.stderr.write(s),
};

export async function run(argv: string[], io: Io = defaultIo): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
        format: { type: 'string', default: 'text' },
        'fail-on': { type: 'string', default: 'low' },
        strict: { type: 'boolean', default: false },
      },
      strict: true,
    });
  } catch (e) {
    io.err(`${(e as Error).message}\n`);
    return EXIT_ERROR;
  }

  const [command, target] = parsed.positionals;

  if (parsed.values.version || command === 'version') {
    io.out(`${VERSION_LONG}\n`);
    return EXIT_OK;
  }
  if (parsed.values.help || command === undefined || command === 'help') {
    io.out(HELP);
    return EXIT_OK;
  }
  if (command === 'rules') {
    for (const r of RULES) {
      io.out(
        `${r.id}  ${r.severity.padEnd(8)} ${r.cwe.padEnd(8)} ${r.owaspMcp ?? '-'.padEnd(5)}  ${r.name}\n`,
      );
    }
    return EXIT_OK;
  }
  if (command === 'scan') {
    const format = parsed.values.format as Format;
    const failOn = parsed.values['fail-on'] as Severity;
    if (!FORMATS.includes(format)) {
      io.err(`--format must be one of ${FORMATS.join(', ')}\n`);
      return EXIT_ERROR;
    }
    if (!SEVERITIES.includes(failOn)) {
      io.err(`--fail-on must be one of ${SEVERITIES.join(', ')}\n`);
      return EXIT_ERROR;
    }
    if (!target) {
      io.err(`Missing <path>.\n\n${HELP}`);
      return EXIT_ERROR;
    }
    const root = resolve(target);
    try {
      if (!statSync(root).isDirectory()) throw new Error('not a directory');
    } catch {
      io.err(`Cannot scan '${target}': not a directory.\n`);
      return EXIT_ERROR;
    }
    try {
      const result = await scan(root);
      if (format === 'sarif') io.out(`${JSON.stringify(toSarif(result), null, 2)}\n`);
      else if (format === 'json')
        io.out(`${JSON.stringify({ version: VERSION, ...result }, null, 2)}\n`);
      else io.out(toText(result));
      // "No findings" must not be read as "clean" when nothing (or, with --strict, not everything) was analysed.
      if (result.filesScanned === 0 || (parsed.values.strict && result.errors.length)) {
        if (format !== 'text') for (const e of result.errors) io.err(`mcpsafe: warning: ${e}\n`);
        return EXIT_ERROR;
      }
      const threshold = SEVERITIES.indexOf(failOn);
      const failing = result.findings.some((f) => SEVERITIES.indexOf(f.severity) >= threshold);
      return failing ? EXIT_FINDINGS : EXIT_OK;
    } catch (e) {
      io.err(`mcpsafe: scan failed: ${(e as Error).message}\n`);
      return EXIT_ERROR;
    }
  }

  io.err(`Unknown command '${command}'.\n\n${HELP}`);
  return EXIT_ERROR;
}

// Run only when executed directly (not when imported by tests).
const invokedPath = process.argv[1] ? realpathSync(process.argv[1]) : '';
if (invokedPath === fileURLToPath(import.meta.url)) {
  process.exitCode = await run(process.argv.slice(2));
}
