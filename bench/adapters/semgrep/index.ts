import { cliAdapter } from '../cli.js';
import { checkRules, dockerArgs, LOCK } from './config.js';

// Baseline: Semgrep CE with its recommended default ruleset, offline. Semgrep exits 0 with or without findings
// (we don't pass --error); exit 1 is accepted for robustness across versions.
export const semgrep = {
  ...cliAdapter({
    name: 'semgrep',
    command: 'docker',
    args: (c) => dockerArgs(c.serverDir),
    versionArgs: ['version'],
    successCodes: [0, 1],
    precheck: () => checkRules(),
  }),
  version: () =>
    Promise.resolve(
      `${LOCK.version} ${LOCK.ruleset}@${(LOCK.rulesSha256 ?? 'unpinned').slice(0, 8)}`,
    ),
};
