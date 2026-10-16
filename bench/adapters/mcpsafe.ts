import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { cliAdapter } from './cli.js';

const CLI = fileURLToPath(new URL('../../dist/cli.js', import.meta.url));

// Runs the built CLI (npm run bench builds first). Exit 1 = findings, still a successful scan.
export const mcpsafe = cliAdapter({
  name: 'mcpsafe',
  command: process.execPath,
  args: (c) => [CLI, 'scan', c.serverDir, '--format', 'sarif'],
  versionArgs: [CLI, 'version'],
  successCodes: [0, 1],
  precheck: () => {
    if (!existsSync(CLI)) throw new Error('dist/cli.js not found: run `npm run build` first');
  },
});
