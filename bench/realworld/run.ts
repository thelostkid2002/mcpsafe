// npm run bench:realworld [-- --offline] [--adapter <name>]
// Scans the last vulnerable and first fixed commit of real MCP servers with published CVEs (bench/realworld/cases.json).
// Network is used only to fetch missing sources into bench/.cache/realworld (git clone --filter=blob:none + git archive;
// no checkout, no hooks, no installs). The code is only ever parsed, never executed.
// --adapter runs a competitor adapter (pinned Docker image, no network) instead of mcpsafe and writes
// bench/results/realworld-<name>.md; their SARIF is classified by CWE exactly as in the corpus benchmark.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../../src/scan.js';
import { ADAPTERS } from '../adapters/index.js';
import type { Case as CorpusCase } from '../corpus.js';
import { extractFindings } from '../score.js';
import data from './cases.json' with { type: 'json' };
import { scoreRealWorld, type Expected, type FoundSink } from './score.js';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const CACHE = join(ROOT, 'bench', '.cache', 'realworld');
const offline = process.argv.includes('--offline');
const adapterFlag = process.argv.indexOf('--adapter');
const adapterName = adapterFlag >= 0 ? process.argv[adapterFlag + 1] : undefined;
const adapter =
  adapterName === undefined || adapterName === 'mcpsafe' ? undefined : ADAPTERS[adapterName];
if (adapterName !== undefined && adapterName !== 'mcpsafe' && !adapter) {
  throw new Error(`unknown adapter ${adapterName}; known: ${Object.keys(ADAPTERS).join(', ')}`);
}
// Whole repositories, some large: far more than a corpus case needs.
const ADAPTER_TIMEOUT_MS = 20 * 60_000;

interface Case {
  id: string;
  cve: string;
  repo: string;
  vulnerable: { rev: string; commit: string };
  fixed: { rev: string; commit: string };
  expected: Expected[];
  /** Labelling date; each batch is committed before its first scan, so its first run is blind. */
  added: string;
}

const git = (args: string[], opts: { input?: Buffer } = {}) =>
  execFileSync('git', ['-c', 'core.hooksPath=/dev/null', ...args], {
    maxBuffer: 512 * 1024 * 1024,
    ...opts,
  });

function source(c: Case, commit: string): string {
  const repoDir = join(CACHE, c.id, 'repo.git');
  const dest = join(CACHE, c.id, commit);
  if (existsSync(dest)) return dest;
  if (offline) throw new Error(`${c.id}@${commit} not cached; run without --offline once`);
  if (!existsSync(repoDir)) {
    mkdirSync(join(CACHE, c.id), { recursive: true });
    git(['clone', '--quiet', '--bare', '--filter=blob:none', c.repo, repoDir]);
  }
  mkdirSync(dest, { recursive: true });
  const tarball = git(['--git-dir', repoDir, 'archive', commit]);
  execFileSync('tar', ['-x', '-C', dest], { input: tarball });
  return dest;
}

async function sinks(dir: string): Promise<FoundSink[]> {
  if (adapter) {
    // Adapters only read serverDir; the rest of a corpus case doesn't exist for a whole repository.
    const log = await adapter.scan({ serverDir: dir } as CorpusCase, ADAPTER_TIMEOUT_MS);
    return extractFindings(log, dir).flatMap((f) =>
      f.class && f.file && f.line !== undefined
        ? [{ cls: f.class, file: f.file, line: f.line, ...(f.flow ? { flow: f.flow } : {}) }]
        : [],
    );
  }
  const result = await scan(dir);
  return result.findings.map((f) => ({
    cls: f.cls,
    file: f.sink.file,
    line: f.sink.line,
    ...(f.severity === 'info' ? { info: true } : {}),
    flow: f.path.map((p) => ({ file: p.file, line: p.line })),
  }));
}

const rows: string[] = [];
let expectedTotal = 0;
let detectedTotal = 0;
let infoOnlyTotal = 0;
let viaFlowTotal = 0;
let stillFlagged = 0;
// Sinks outside the scanner's declared coverage (docs/05): left out of the denominators, listed separately.
let unsupportedTotal = 0;
// Per labelling batch: sinks and CVEs (a CVE counts as detected when any of its sinks is flagged).
const batches = new Map<
  string,
  {
    sinks: number;
    detected: number;
    unsupported: number;
    cves: number;
    cvesDetected: number;
    cvesUnsupported: number;
  }
>();
for (const c of data.cases as Case[]) {
  let before: FoundSink[] = [];
  let after: FoundSink[] = [];
  let failure: string | undefined;
  try {
    before = await sinks(source(c, c.vulnerable.commit));
    after = await sinks(source(c, c.fixed.commit));
  } catch (e) {
    // A competitor that crashes or times out on one repository scores 0 there; mcpsafe failures stop the run.
    if (!adapter) throw e;
    // Drop the docker command line (it carries local absolute paths) from the committed report.
    failure = (e as Error).message.split('\n')[0]?.replace(/Command failed: .*/, 'command failed');
  }
  const r = scoreRealWorld(c.expected, before, after, adapter?.coverage);
  const supportedSinks = c.expected.length - r.unsupported.length;
  expectedTotal += c.expected.length;
  detectedTotal += r.detected.length;
  infoOnlyTotal += r.detectedOnlyAsInfo.length;
  viaFlowTotal += r.detectedViaFlow.length;
  stillFlagged += r.stillFlaggedAfterFix.length;
  unsupportedTotal += r.unsupported.length;
  const b = batches.get(c.added) ?? {
    sinks: 0,
    detected: 0,
    unsupported: 0,
    cves: 0,
    cvesDetected: 0,
    cvesUnsupported: 0,
  };
  b.sinks += c.expected.length;
  b.detected += r.detected.length;
  b.unsupported += r.unsupported.length;
  b.cves += 1;
  b.cvesDetected += r.detected.length > 0 ? 1 : 0;
  // A CVE none of whose sinks the scanner covers is unsupported as a whole.
  b.cvesUnsupported += supportedSinks === 0 ? 1 : 0;
  batches.set(c.added, b);
  rows.push(
    `| ${c.cve} | ${c.added} | ${c.repo.replace('https://github.com/', '')} | ${c.vulnerable.rev} → ${c.fixed.rev} | ` +
      `${r.detected.length}/${supportedSinks}${r.unsupported.length ? ` (+${r.unsupported.length} not covered)` : ''}${r.detectedOnlyAsInfo.length ? ` (${r.detectedOnlyAsInfo.length} info)` : ''}${r.detectedViaFlow.length ? ` (${r.detectedViaFlow.length} via flow)` : ''} | ` +
      `${r.stillFlaggedAfterFix.length} | ${r.otherBefore.length} | ` +
      `${failure ? `scan failed: ${failure}<br>` : ''}` +
      `${
        [
          ...r.missed.map((m) => `${m.class} ${m.file}:${m.line}`),
          ...r.unsupported.map((m) => `${m.class} ${m.file}:${m.line} (not covered)`),
        ].join('<br>') || '-'
      } |`,
  );
}

const scanner = adapter ? `${adapter.name} ${await adapter.version()}` : 'mcpsafe';
const md = [
  '# Real-world regression (CVE servers)',
  '',
  `Scanner: ${scanner}.`,
  '',
  `Recall on real vulnerable commits: **${detectedTotal}/${expectedTotal - unsupportedTotal}**` +
    (unsupportedTotal
      ? ` (${unsupportedTotal} more sinks are outside the scanner's declared coverage: unsupported, not misses)`
      : '') +
    (infoOnlyTotal ? ` (${infoOnlyTotal} only as informational, ADR-006)` : '') +
    (viaFlowTotal
      ? `; ${viaFlowTotal} through a flow that passes the labelled call (sink inside a helper)`
      : '') +
    `. Still flagged after the fix: ${stillFlagged}.`,
  '',
  ...[...batches].map(
    ([added, b]) =>
      `- Batch added ${added}: ${b.detected}/${b.sinks - b.unsupported} sinks, ` +
      `${b.cvesDetected}/${b.cves - b.cvesUnsupported} CVEs` +
      (b.unsupported ? ` (+${b.unsupported} sinks, ${b.cvesUnsupported} CVEs not covered)` : '') +
      '.',
  ),
  '',
  '| CVE | Added | Repo | Commits | Detected | Still flagged after fix | Other findings (vulnerable) | Missed |',
  '| --- | --- | --- | --- | --- | --- | --- | --- |',
  ...rows,
  '',
].join('\n');
mkdirSync(join(ROOT, 'bench', 'results'), { recursive: true });
writeFileSync(
  join(ROOT, 'bench', 'results', adapter ? `realworld-${adapter.name}.md` : 'realworld.md'),
  md,
);
console.log(md);
