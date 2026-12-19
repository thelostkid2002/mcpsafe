// Runs an adapter over corpus cases. A crash or timeout is recorded per case, never fatal for the run.
import type { Log } from 'sarif';
import type { Adapter } from './adapters/types.js';
import type { Coverage } from './classes.js';
import type { Case } from './corpus.js';
import { scoreCorpus, summarise, type CaseScore, type Summary } from './score.js';

export type CaseRun =
  | { case: Case; status: 'ok'; log: Log; ms: number }
  | { case: Case; status: 'error'; error: string; ms: number };

export interface AdapterResult {
  adapter: string;
  version: string;
  sanityOnly: boolean;
  coverage: Coverage;
  runs: CaseRun[];
  scores: CaseScore[];
  summary: Summary;
  errors: number;
  medianMs: number;
}

function isSarifLog(value: unknown): value is Log {
  const v = value as Partial<Log> | null;
  return typeof v === 'object' && v !== null && v.version === '2.1.0' && Array.isArray(v.runs);
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timed out after ${ms} ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

export async function runCase(adapter: Adapter, c: Case, timeoutMs: number): Promise<CaseRun> {
  const start = performance.now();
  const ms = () => Math.round(performance.now() - start);
  try {
    const log = await withTimeout(adapter.scan(c, timeoutMs), timeoutMs);
    if (!isSarifLog(log))
      return { case: c, status: 'error', error: 'output is not SARIF 2.1.0', ms: ms() };
    return { case: c, status: 'ok', log, ms: ms() };
  } catch (e) {
    return { case: c, status: 'error', error: (e as Error).message, ms: ms() };
  }
}

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length === 0) return 0;
  return sorted.length % 2
    ? (sorted[mid] ?? 0)
    : Math.round(((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2);
}

/** Errored cases are scored as "no findings" (their labels become FNs) and counted in `errors`. */
export async function runAdapter(
  adapter: Adapter,
  cases: Case[],
  timeoutMs: number,
): Promise<AdapterResult> {
  let version: string;
  try {
    version = await adapter.version();
  } catch (e) {
    version = `unavailable (${(e as Error).message})`;
  }
  const runs: CaseRun[] = [];
  for (const c of cases) runs.push(await runCase(adapter, c, timeoutMs));

  const logs = new Map<string, Log>();
  for (const r of runs) if (r.status === 'ok') logs.set(r.case.meta.id, r.log);
  const scores = scoreCorpus(cases, logs, adapter.coverage);
  return {
    adapter: adapter.name,
    version,
    sanityOnly: adapter.sanityOnly ?? false,
    coverage: adapter.coverage,
    runs,
    scores,
    summary: summarise(scores),
    errors: runs.filter((r) => r.status === 'error').length,
    medianMs: median(runs.map((r) => r.ms)),
  };
}
