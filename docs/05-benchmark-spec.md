# 05 — MCP-Bench-Sec: benchmark spec

## Purpose
A public, labelled set of MCP servers (vulnerable and safe) that measures any static MCP scanner's **precision and recall**,
per vulnerability class and language. It's a credibility engine and a distribution channel.

## Case layout
```
corpus/dev/cmdi-ts-001/
  case.yaml          # metadata + ground-truth labels
  server/            # minimal MCP server source (never executed)
    package.json
    src/index.ts
```
Every vulnerable case should have a **safe twin** (`cmdi-ts-001-safe`) that is identical except the flaw is correctly fixed.
Twins are how we measure false positives honestly.

## `case.yaml` schema (v0)
```yaml
id: cmdi-ts-001
title: git branch name concatenated into exec()
language: ts            # ts | js | py
sdk: mcp-ts-sdk         # mcp-ts-sdk | fastmcp | mcp-python-sdk | lowlevel
class: CMDI             # CMDI | PATH | SSRF | SQLI | CODE | NONE
difficulty: easy        # easy | medium | hard (hard = cross-file, aliasing, wrapper fns)
twin_of: null           # for safe cases: id of the vulnerable twin
origin: synthetic       # synthetic | derived-from-cve | real-world
reference: null         # CVE / advisory / commit URL if derived
labels:                 # empty list for safe cases
  - class: CMDI
    cwe: CWE-78
    tool: run_git
    source: {file: src/index.ts, line: 18, param: branch}
    sink:   {file: src/index.ts, line: 22}
notes: >
  Template string `git checkout ${branch}` passed to exec.
```

Validation: `corpus/schema/case.schema.json` + `npm run corpus:check`. Labelling conventions: `corpus/README.md`.
Class ↔ CWE mapping used for matching: `bench/classes.ts`.

## Matching rules (scoring)
- A reported finding **matches** a label if: same class (or a CWE that maps to the class), same sink file, and sink line within ±2.
  If a scanner reports no sink line (some don't), match on file + class only and mark it `loose`.
- Each label can be matched at most once (TP). Extra findings in that case count as FP.
  Any finding in a safe twin is an FP.
- Per class and language report: TP, FP, FN, precision, recall, F1. Also report "strict" (line-matched) vs "loose".
- Findings from unrelated classes (e.g. a "missing auth" warning) are reported separately as "out-of-scope" and don't count
  as FP, so we're fair to broader tools.
- Findings with **no CWE at all** are reported as "unclassified" (not FP). Adapters must map each tool's rules to CWEs so this
  stays at zero; a non-zero count is an adapter bug, not a scanner win.
- Class comes from the finding's CWE (`bench/classes.ts`), read from rule tags (incl. CodeQL `external/cwe/cwe-078`),
  `cwe` properties, CWE taxonomy relationships or `result.taxa`. Location = the result's primary location (the sink).
- In the **strict** view a loose match counts as FP + FN; the **loose** view counts it as TP.
- Results are grouped by the **case's** class and language, so FPs in a safe twin count against the class it tests.
- Precision is undefined (n/a) when a tool reports nothing; F1 = 2TP / (2TP + FP + FN), so it is 0, not n/a, in that case.
- Implementation: `bench/score.ts`.

## Difficulty mix target for v0 (≈40 cases → ~20 vulnerable + ~20 safe twins)
| Class | TS/JS | Python |
|---|---|---|
| CMDI | 3+3 | 2+2 |
| PATH | 3+3 | 2+2 |
| SSRF | 2+2 | 2+2 |
| SQLI | 1+1 | 1+1 |
| CODE | 1+1 | 1+1 |
Include at least 25% "hard" cases (cross-file flow, helper wrappers, destructured imports, aliasing, async/await, class methods)
and at least 25% `derived-from-cve` cases (re-implement the pattern minimally; don't copy proprietary code; credit the advisory).

## Running
```
npm run bench                                   # mcpsafe on corpus/dev
npm run bench -- --adapter mcpsafe,oracle       # add the oracle sanity check (must score 1.00)
npm run bench -- --split test                   # held-out split: publication runs only
```
Each adapter (`bench/adapters/`) turns one scanner into `scan(case) → SARIF`. A crash, timeout or non-SARIF output is
recorded per case and listed under "Errors"; that case is scored as "no findings" (its labels count as FN).
Raw SARIF and per-case `scores.json` go to `bench/results/<split>/<adapter>/` (gitignored, kept for audit).
Only `bench/results/scoreboard-test.md` is committed.

### Competitor adapters
| Adapter | Setup | Configuration |
|---|---|---|
| `semgrep` | `npm run bench:setup:semgrep` | Semgrep CE 1.181.0 (`-nonroot` image, pinned by digest), ruleset `p/default` pinned by SHA-256 in `bench/adapters/semgrep/semgrep.lock.json` |
| `mcp-redteam` | `npm run bench:setup:competitors -- redteam` | redteam-mcp 0.5.2 + Semgrep 1.181.0 on `python:3.12-slim@sha256:…`, `--no-llm`; CWEs from its own rules' `metadata.cwe` (sdist SHA-256 pinned) |
| `valtik` | `npm run bench:setup:competitors -- valtik` | valtik-mcp-security-scanner 0.2.0 from commit `e71f911` (not on npm; tarball SHA-256 pinned) on `node:20-slim@sha256:…`; CWE map from its check descriptions |
| Cisco mcp-scanner | not built | Offline YARA mode scans tool descriptions, not code; source mode needs an LLM API key and network |

Containers run with `--network none --pull never --read-only --cap-drop ALL`, with the case mounted read-only. Setup is the only
step that uses the network. Rulesets are fetched into `bench/.cache/` and never committed: Semgrep registry rules are under the
Semgrep Rules License v1.0, which restricts redistribution. **Check that licence before publishing Semgrep results.** If upstream
rules change, setup refuses to re-pin unless run with `--update`, because scores from different rule versions aren't comparable.

## Real-world regression set (`bench/realworld/`)
Synthetic cases can't show whether the engine handles real code. `bench/realworld/cases.json` pins public MCP servers
with published, fixed CVEs to their **last vulnerable** and **first fixed** commit (full SHAs) and to the CVE's sink.
`npm run bench:realworld` fetches the sources into `bench/.cache/realworld` (blobless clone + `git archive`: no checkout,
hooks or installs; `--offline` reuses the cache), scans both commits and reports:
- **Detected**: the expected sink is flagged in the vulnerable commit (same class and file, line ±2).
- **Still flagged after fix**: the class is still reported in that file in the fixed commit (lines move, so any line counts).
- **Other findings**: anything else in the vulnerable commit, to triage; not scored.
Third-party source is never committed. Only public, already-fixed CVEs belong here (see responsible disclosure in 07).

Baseline (2026-10-16, engine after PR #8): **0/3**. After feat/realworld-recall: **2/3**. After feat/tsconfig-paths-and-typed-instances: **3/3**, with no CVE class still reported in the fixed file except markdownify, where the `private-ip` hostname check is not modelled (open policy question). Root causes, each a general gap rather than a CVE-specific quirk:
- Figma (CVE-2025-53967): `server.tool(getFigmaDataTool.name, …)` (non-literal tool name), handler stored in an object
  (`tool.handler(...)`), tsconfig path alias `~/…`, service instance passed as a parameter.
- markdownify (CVE-2025-5276): static class method `Markdownify.toMarkdown(...)` not resolved.
- aws-mcp-server (CVE-2025-5277): Python src-layout absolute import `from aws_mcp_server.cli_executor import …`.

### Expanded set (2026-10-16): 9 CVEs, 10 expected sinks
Six CVEs were added with ground truth taken from the advisories' cited lines and committed **before** the first scan.
Measured once, with no engine changes: **8/10 sinks, 7/9 CVEs**. On the six new CVEs alone: **5/7 sinks, 4/6 CVEs**.
| Missed | Root cause (not fixed in that PR) |
|---|---|
| CVE-2025-53372 node-code-sandbox `src/tools/stop.ts:22` | handler is a **default import** (`import stopSandbox from './tools/stop.ts'`); default exports aren't indexed |
| CVE-2025-68143 mcp-server-git `server.py:188` | sink is a **third-party library API** (GitPython `git.Repo.init(path=...)`); only stdlib/fs/subprocess sinks are modelled |

Findings beyond the labelled sinks are reported separately. A useful signal is whether they **disappear in the fixed commit**:
for CVE-2025-53107, 72 of 73 extra findings vanish with the fix (it rewrote `exec` in ~15 tools), so they are very likely true
positives the label set under-counts.

**After feat/default-exports-and-gitpython: 10/10 sinks, 9/9 CVEs.** That PR was written *because of* the two misses
above, so this set no longer gives an unbiased recall estimate: these 9 CVEs are now effectively development data. The next
honest number needs new CVEs added the same way (ground truth committed before the first scan), measured before any change.
For CVE-2025-53372, all 6 extra findings disappear in the fixed commit (the PR replaced `execSync` in the other sandbox tools).

Excluded (documented in `cases.json`): CVE-2025-54994 (disputed: the only argument reaching `exec` is `z.number()`, validated by
the SDK), CVE-2025-68144 (argument injection, CWE-88, no rule), CVE-2025-68145 (advisory lists no fix commit).

## Splits
`dev/` (~60%) for building rules, `test/` (~40%) held out and only run for published numbers.
Rotate in new test cases each release so nobody (including us) overfits.

## Competitors to run (v0)
mcpsafe · Cisco mcp-scanner (YARA mode, offline) · Snyk Agent Scan (if usable on source, requires token) ·
mcp-redteam `--no-llm` · valtik-mcp-security-scanner · @syntrophy/mcp-scan · Semgrep OSS with default rules (baseline).
Pin versions; record exact commands in `bench/adapters/*`. Publish raw SARIF so others can audit.

## Fairness rules (publish these with the results)
- Report each tool's best documented offline configuration. Invite maintainers to submit config/PRs before publishing.
- Clearly state which tools are designed for a different purpose (config scanning, description scanning).
- Corpus and scorer are open source. Anyone can reproduce with `npm run bench`.
