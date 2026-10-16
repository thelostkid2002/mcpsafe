// Shared pieces for competitor adapters that run a scanner in a locally built Docker image.
// Same isolation as the Semgrep adapter: no network, no pulls, read-only root and case mount, no capabilities.
import type { Log, Result } from 'sarif';

export function isolatedDockerArgs(
  image: string,
  serverDir: string,
  command: string[],
  env: Record<string, string> = {},
): string[] {
  return [
    'run',
    '--rm',
    '--network',
    'none',
    '--pull',
    'never',
    '--read-only',
    '--tmpfs',
    '/tmp',
    '--env',
    'HOME=/tmp',
    ...Object.entries(env).flatMap(([k, v]) => ['--env', `${k}=${v}`]),
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--memory',
    '2g',
    '--volume',
    `${serverDir}:/src:ro`,
    '--workdir',
    '/src',
    image,
    ...command,
  ];
}

/**
 * Adds a `cwe` property to SARIF results whose tool doesn't emit CWEs, so the scorer can classify them.
 * `cweFor` returns undefined to leave a result unclassified (reported as such, never silently dropped).
 */
export function withCwes(
  log: Log,
  cweFor: (ruleId: string, result: Result) => string | undefined,
): Log {
  return {
    ...log,
    runs: log.runs.map((run) => ({
      ...run,
      results: (run.results ?? []).map((r) => {
        const cwe = cweFor(r.ruleId ?? r.rule?.id ?? '', r);
        return cwe ? { ...r, properties: { ...r.properties, cwe } } : r;
      }),
    })),
  };
}
