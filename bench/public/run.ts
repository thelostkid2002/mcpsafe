// npm run bench:public [-- --offline] [--set <dir>]
// Precision on code we never tune on: re-scans a private set of public MCP servers at pinned commits and carries the
// hand verdicts of earlier runs over to today's findings, so only new findings need reading.
//
// The set lives in a gitignored folder (default bench/results/public-scan-2026-10-31): targets.tsv (repo, batch, commit)
// and triage.tsv (one verdict per finding: REAL, REAL_UNSHIPPED, BY_DESIGN, FP). It names unfixed third-party flaws, so
// nothing from it is ever committed (docs/07#responsible-disclosure). Sources are fetched into bench/.cache/public with
// `git fetch --depth 1` + `git archive` (no checkout, no hooks, no LFS, no installs); they are only parsed.
//
// Writes <set>/now.tsv (every finding with its carried verdict, NEW if none) and prints the summary that goes into PRs.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../../src/scan.js';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const CACHE = join(ROOT, 'bench', '.cache', 'public');
const offline = process.argv.includes('--offline');
const setFlag = process.argv.indexOf('--set');
const SET =
  setFlag >= 0
    ? (process.argv[setFlag + 1] ?? '')
    : join(ROOT, 'bench', 'results', 'public-scan-2026-10-31');

const git = (args: string[], opts: { input?: Buffer } = {}) =>
  execFileSync('git', ['-c', 'core.hooksPath=/dev/null', ...args], {
    maxBuffer: 1024 * 1024 * 1024,
    stdio: ['pipe', 'pipe', 'ignore'],
    ...opts,
  });

const tsv = (path: string): string[][] =>
  readFileSync(path, 'utf8')
    .trim()
    .split('\n')
    .slice(1)
    .map((l) => l.split('\t'));

function source(repo: string, commit: string): string {
  const dest = join(CACHE, repo.replace('/', '__'), commit);
  if (existsSync(dest)) return dest;
  if (offline) throw new Error(`${repo}@${commit} not cached; run without --offline once`);
  const repoDir = join(CACHE, repo.replace('/', '__'), 'repo.git');
  if (!existsSync(repoDir)) {
    mkdirSync(repoDir, { recursive: true });
    git(['init', '--quiet', '--bare', repoDir]);
  }
  // Extract next to dest and rename, so an interrupted run never leaves a half-extracted tree that looks cached.
  const part = `${dest}.part`;
  try {
    git([
      '--git-dir',
      repoDir,
      'fetch',
      '--quiet',
      '--depth',
      '1',
      `https://github.com/${repo}.git`,
      commit,
    ]);
    rmSync(part, { recursive: true, force: true });
    mkdirSync(part, { recursive: true });
    execFileSync('tar', ['-x', '-C', part], {
      input: git(['--git-dir', repoDir, 'archive', commit]),
      maxBuffer: 1024 * 1024 * 1024,
    });
    renameSync(part, dest);
  } catch (e) {
    throw new Error(`${repo}@${commit}: ${(e as Error).message.split('\n')[0]}`, { cause: e });
  }
  return dest;
}

/** Verdict without its markers: `info:` (reported as informational), `~` (inherited), `?` (not checked closely). */
const base = (v: string) => v.replace(/^info:/, '').replace(/[~?]$/, '');

const targets = tsv(join(SET, 'targets.tsv'));
const triage = tsv(join(SET, 'triage.tsv'));
// columns: repo rule severity tool param source sink verdict gap note
const bySink = new Map(triage.map((t) => [`${t[0]}|${t[4]}|${t[6]}`, t]));
const bySource = new Map<string, Set<string>>();
for (const t of triage) {
  const k = `${t[0]}|${t[4]}|${t[5]}`;
  bySource.set(k, new Set([...(bySource.get(k) ?? []), base(t[7] ?? '')]));
}

const rows: string[][] = [];
for (const [repo, , commit] of targets) {
  if (!repo || !commit) continue;
  const result = await scan(source(repo, commit));
  for (const f of result.findings) {
    const src = `${f.source.file}:${f.source.line}`;
    const sink = `${f.sink.call} @ ${f.sink.file}:${f.sink.line}`;
    const exact = bySink.get(`${repo}|${f.source.param}|${sink}`);
    // Same repo, argument and source: a sibling sink of a judged flow (e.g. the mkdir before a judged write).
    const sibling = bySource.get(`${repo}|${f.source.param}|${src}`);
    const verdict = exact
      ? base(exact[7] ?? '')
      : sibling?.size === 1
        ? `${[...sibling][0]}~`
        : 'NEW';
    rows.push([
      repo,
      f.ruleId,
      f.severity,
      f.tool,
      f.source.param,
      src,
      sink,
      (f.severity === 'info' ? 'info:' : '') + verdict,
      exact?.[8] ?? '',
      exact?.[9] ?? '',
    ]);
  }
}

writeFileSync(
  join(SET, 'now.tsv'),
  [
    'repo\trule\tseverity\ttool\tparam\tsource\tsink\tverdict\tgap\tnote',
    ...rows.map((r) => r.join('\t')),
  ].join('\n') + '\n',
);

const nonInfo = rows.filter((r) => r[2] !== 'info');
const count = (rs: string[][], v: string) => rs.filter((r) => base(r[7] ?? '') === v).length;
const reposWith = new Set(nonInfo.map((r) => r[0]));
const fpOnly = [...reposWith].filter((repo) =>
  nonInfo.filter((r) => r[0] === repo).every((r) => base(r[7] ?? '') === 'FP'),
);
const lines = [
  `Public set: ${targets.length} repos; ${targets.length - reposWith.size} with no non-info finding, ${fpOnly.length} with only false alarms.`,
  `Non-info findings: ${nonInfo.length} = REAL ${count(nonInfo, 'REAL')} + REAL_UNSHIPPED ${count(nonInfo, 'REAL_UNSHIPPED')} + BY_DESIGN ${count(nonInfo, 'BY_DESIGN')} + FP ${count(nonInfo, 'FP')} + NEW ${count(nonInfo, 'NEW')} (needs triage).`,
  `Informational: ${rows.length - nonInfo.length}. Details: ${join(SET, 'now.tsv')}`,
];
console.log(lines.join('\n'));
