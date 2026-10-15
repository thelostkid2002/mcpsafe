#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { VERSION } from './version.js';

// Exit codes (docs/03-product-spec.md): 0 = clean, 1 = findings, 2 = scanner error.
export const EXIT_OK = 0;
export const EXIT_FINDINGS = 1;
export const EXIT_ERROR = 2;

const HELP = `mcpsafe ${VERSION}: static security scanner for MCP servers

Usage:
  mcpsafe scan <path> [--format text|json|sarif] [--fail-on low|medium|high|critical]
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

export function run(argv: string[], io: Io = defaultIo): number {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
      },
      strict: false,
    });
  } catch (e) {
    io.err(`${(e as Error).message}\n`);
    return EXIT_ERROR;
  }

  const [command] = parsed.positionals;

  if (parsed.values.version || command === 'version') {
    io.out(`${VERSION}\n`);
    return EXIT_OK;
  }
  if (parsed.values.help || command === undefined || command === 'help') {
    io.out(HELP);
    return EXIT_OK;
  }
  if (command === 'scan' || command === 'rules') {
    io.err(`'${command}' is not implemented yet.\n`);
    return EXIT_ERROR;
  }

  io.err(`Unknown command '${command}'.\n\n${HELP}`);
  return EXIT_ERROR;
}

// Run only when executed directly (not when imported by tests).
const invokedPath = process.argv[1] ? realpathSync(process.argv[1]) : '';
if (invokedPath === fileURLToPath(import.meta.url)) {
  process.exitCode = run(process.argv.slice(2));
}
