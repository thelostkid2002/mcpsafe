// Adapter for scanners that are a local CLI printing SARIF to stdout. Runs the *scanner*, never corpus code.
import { execFile } from 'node:child_process';
import type { Log } from 'sarif';
import type { Coverage } from '../classes.js';
import type { Case } from '../corpus.js';
import type { Adapter } from './types.js';

export interface CliAdapterOptions {
  name: string;
  coverage: Coverage;
  command: string;
  args: (c: Case) => string[];
  versionArgs: string[];
  /** Exit codes that still mean "scan completed" (many scanners exit 1 when they find something). */
  successCodes?: number[];
  /** Thrown before running, e.g. when a build step is missing. */
  precheck?: () => void;
}

interface ProcessResult {
  code: number | null;
  stdout: string;
  stderr: string;
  error: string | undefined;
}

export function runProcess(
  command: string,
  args: string[],
  timeoutMs: number,
): Promise<ProcessResult> {
  return new Promise((resolve) => {
    execFile(
      command,
      args,
      { timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024, encoding: 'utf8' },
      (err, stdout, stderr) => {
        if (!err) return resolve({ code: 0, stdout, stderr, error: undefined });
        const timedOut = err.killed && err.signal === 'SIGTERM';
        resolve({
          code: typeof err.code === 'number' ? err.code : null,
          stdout,
          stderr,
          error: timedOut ? `timed out after ${timeoutMs} ms` : err.message,
        });
      },
    );
  });
}

export function cliAdapter(opts: CliAdapterOptions): Adapter {
  const successCodes = opts.successCodes ?? [0];
  return {
    name: opts.name,
    coverage: opts.coverage,
    async version() {
      opts.precheck?.();
      const r = await runProcess(opts.command, opts.versionArgs, 30_000);
      return r.code === 0 ? r.stdout.trim() : 'unknown';
    },
    async scan(c, timeoutMs) {
      opts.precheck?.();
      const r = await runProcess(opts.command, opts.args(c), timeoutMs);
      if (r.code === null || !successCodes.includes(r.code)) {
        const detail = (r.stderr.trim() || r.error || '').split('\n')[0];
        throw new Error(`${opts.name} exited with ${r.code ?? 'no code'}: ${detail}`);
      }
      try {
        return JSON.parse(r.stdout) as Log;
      } catch {
        throw new Error(`${opts.name} did not print JSON on stdout`);
      }
    },
  };
}
