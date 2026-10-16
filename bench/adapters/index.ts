import { redteam, valtik } from './competitors.js';
import { mcpsafe } from './mcpsafe.js';
import { oracle } from './oracle.js';
import { semgrep } from './semgrep/index.js';
import type { Adapter } from './types.js';

// Competitor adapters run in Docker with pinned versions and no network. Each needs its own setup step
// (e.g. npm run bench:setup:semgrep) before `npm run bench -- --adapter <name>`.
export const ADAPTERS: Record<string, Adapter> = {
  mcpsafe,
  oracle,
  semgrep,
  'mcp-redteam': redteam,
  valtik,
};
export const DEFAULT_ADAPTERS = ['mcpsafe'];
