import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { FULL_SOURCE_COVERAGE } from '../classes.js';
import { cliAdapter } from './cli.js';

const CLI = fileURLToPath(new URL('../../dist/cli.js', import.meta.url));

// Runs the built CLI (npm run bench builds first). Exit 1 = findings, still a successful scan.
export const mcpsafe = cliAdapter({
  name: 'mcpsafe',
  // Declared in full so mcpsafe can't shrink its coverage to hide misses.
  coverage: FULL_SOURCE_COVERAGE('static source analysis of every benchmark class, docs/03'),
  command: process.execPath,
  args: (c) => [CLI, 'scan', c.serverDir, '--format', 'sarif'],
  versionArgs: [CLI, 'version'],
  successCodes: [0, 1],
  precheck: () => {
    if (!existsSync(CLI)) throw new Error('dist/cli.js not found: run `npm run build` first');
  },
});
