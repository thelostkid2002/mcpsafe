import type { Log } from 'sarif';
import type { Case } from '../corpus.js';

/** Wraps one scanner so the harness can run it over corpus cases and get SARIF back. */
export interface Adapter {
  name: string;
  /** Sanity-check adapters (e.g. the oracle) must never appear in a published scoreboard. */
  sanityOnly?: boolean;
  version(): Promise<string>;
  /** Scan `c.serverDir` statically. Throw (or reject) if the scanner fails; return [] findings as an empty run. */
  scan(c: Case, timeoutMs: number): Promise<Log>;
}
