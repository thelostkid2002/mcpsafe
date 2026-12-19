import type { Log } from 'sarif';
import type { Coverage } from '../classes.js';
import type { Case } from '../corpus.js';

/** Wraps one scanner so the harness can run it over corpus cases and get SARIF back. */
export interface Adapter {
  name: string;
  /** Sanity-check adapters (e.g. the oracle) must never appear in a published scoreboard. */
  sanityOnly?: boolean;
  /** What the scanner reads and reports; labels outside it are scored as unsupported, not missed. */
  coverage: Coverage;
  version(): Promise<string>;
  /** Scan `c.serverDir` statically. Throw (or reject) if the scanner fails; return [] findings as an empty run. */
  scan(c: Case, timeoutMs: number): Promise<Log>;
}
