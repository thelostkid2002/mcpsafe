import { FULL_SOURCE_COVERAGE } from '../../classes.js';
import { cliAdapter } from '../cli.js';
import { checkRules, dockerArgs, LOCK } from './config.js';

// Baseline: Semgrep CE with its recommended default ruleset, offline. Semgrep exits 0 with or without findings
// (we don't pass --error); exit 1 is accepted for robustness across versions.
export const semgrep = {
  ...cliAdapter({
    name: 'semgrep',
    // The pinned p/default ruleset has rules tagged with CWEs of every benchmark class (CWE-78, 22, 918, 89, 94,
    // 942/346/306), so a miss in any class is a real miss.
    coverage: FULL_SOURCE_COVERAGE('CWE tags in the pinned p/default ruleset cover every class'),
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
