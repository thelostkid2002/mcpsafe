import { mcpsafe } from './mcpsafe.js';
import { oracle } from './oracle.js';
import type { Adapter } from './types.js';

// Competitor adapters (Docker, pinned versions, no network) are added here in week 2.
export const ADAPTERS: Record<string, Adapter> = { mcpsafe, oracle };
export const DEFAULT_ADAPTERS = ['mcpsafe'];
