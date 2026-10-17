// npm run bench:realworld [-- --offline]
// Scans the last vulnerable and first fixed commit of real MCP servers with published CVEs (bench/realworld/cases.json).
// Network is used only to fetch missing sources into bench/.cache/realworld (git clone --filter=blob:none + git archive;
// no checkout, no hooks, no installs). The code is only ever parsed, never executed.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../../src/scan.js';
import data from './cases.json' with { type: 'json' };
import { scoreRealWorld, type Expected, type FoundSink } from './score.js';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const CACHE = join(ROOT, 'bench', '.cache', 'realworld');
const offline = process.argv.includes('--offline');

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
  const result = await scan(dir);
  return result.findings.map((f) => ({ cls: f.cls, file: f.sink.file, line: f.sink.line }));
}

const rows: string[] = [];
let expectedTotal = 0;
let detectedTotal = 0;
let stillFlagged = 0;
// Per labelling batch: sinks and CVEs (a CVE counts as detected when any of its sinks is flagged).
const batches = new Map<string, { sinks: number; detected: number; cves: number; cvesDetected: number }>();
for (const c of data.cases as Case[]) {
  const before = await sinks(source(c, c.vulnerable.commit));
  const after = await sinks(source(c, c.fixed.commit));
  const r = scoreRealWorld(c.expected, before, after);
  expectedTotal += c.expected.length;
  detectedTotal += r.detected.length;
  stillFlagged += r.stillFlaggedAfterFix.length;
  const b = batches.get(c.added) ?? { sinks: 0, detected: 0, cves: 0, cvesDetected: 0 };
  b.sinks += c.expected.length;
  b.detected += r.detected.length;
  b.cves += 1;
  b.cvesDetected += r.detected.length > 0 ? 1 : 0;
  batches.set(c.added, b);
  rows.push(
    `| ${c.cve} | ${c.added} | ${c.repo.replace('https://github.com/', '')} | ${c.vulnerable.rev} → ${c.fixed.rev} | ` +
      `${r.detected.length}/${c.expected.length} | ${r.stillFlaggedAfterFix.length} | ${r.otherBefore.length} | ` +
      `${r.missed.map((m) => `${m.class} ${m.file}:${m.line}`).join('<br>') || '-'} |`,
  );
}

const md = [
  '# Real-world regression (CVE servers)',
  '',
  `Recall on real vulnerable commits: **${detectedTotal}/${expectedTotal}**. Still flagged after the fix: ${stillFlagged}.`,
  '',
  ...[...batches].map(
    ([added, b]) =>
      `- Batch added ${added}: ${b.detected}/${b.sinks} sinks, ${b.cvesDetected}/${b.cves} CVEs.`,
  ),
  '',
  '| CVE | Added | Repo | Commits | Detected | Still flagged after fix | Other findings (vulnerable) | Missed |',
  '| --- | --- | --- | --- | --- | --- | --- | --- |',
  ...rows,
  '',
].join('\n');
mkdirSync(join(ROOT, 'bench', 'results'), { recursive: true });
writeFileSync(join(ROOT, 'bench', 'results', 'realworld.md'), md);
console.log(md);
