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
    input: source        # optional, default source: source | config | metadata | runtime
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
- **Locations are scored, not reports** (ADR-006). Each label can be matched at most once (TP). Another report of a matched
  sink (same class and file, line within ±2, or line-less for a loose match), e.g. a second argument reaching the same
  `exec()`, is a **duplicate**: neither TP nor FP. Every other in-scope report is an FP, counted once per
  (class, file, line). So any finding in a safe twin is an FP, once per location.
- **Severity is not scored.** A SARIF `note` at a labelled sink is a TP; an `error` anywhere else is an FP. Scanners'
  severity scales aren't comparable, and a scanner must not gain by marking its own findings informational (ADR-006).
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
- **Unsupported is not a miss** (from #29's method review, 2026-12-14). Each label says what a scanner must read to
  find it (`input`: `source` by default, or `config`, `metadata` for tool names/descriptions/schemas, `runtime`), and
  each adapter declares its coverage: the inputs it reads and the classes it reports (`coverage` in
  `bench/adapters/*`). A label the scanner didn't find is **unsupported**, not FN, when its class or input is outside
  that coverage. Unsupported labels are left out of recall and counted in their own column; a label found anyway is
  still a TP.
- Coverage is declared from the tool's documentation or rule metadata, never from its results, and says where it comes
  from (`basis`): mcp-redteam's classes are derived from the CWEs of its bundled rules, valtik's from its check map,
  Semgrep's from the CWE tags of the pinned ruleset (every class). mcpsafe declares every class, so it can't declare its
  own misses away.
- The scoreboard reports both levels: finding-level precision/recall over supported labels (plus "Recall (all labels)",
  which counts unsupported ones as misses) and **coverage by class** (labels found / labels covered per class, "not
  covered", and how many classes the tool found at least once). The real-world reports leave unsupported sinks out of
  the denominators and list them as "not covered".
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
- **Detected**: the expected sink is flagged in the vulnerable commit (same class and file, line ±2), at any severity.
  Sinks that mcpsafe reports only as informational (intended capability, ADR-006) are counted separately as `(n info)`.
  A sink behind a project helper is labelled at the tool's call into the helper. A finding at the helper's own sink also
  detects it when the flow the scanner reports passes through the labelled line (same class, ±2, not counting the source
  step), counted as `(n via flow)` (rule added 2026-10-31). Flows come from mcpsafe's trace and from SARIF `codeFlows`,
  so any scanner that reports a flow gets the same credit; a scanner that reports only the sink line needs the call line.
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

### Blind batch (2026-10-17): 35 new CVEs, 51 sinks
**How it was built.** 158 MCP-related advisories from the GitHub Advisory Database (npm + pip; CWEs 22, 23, 36, 73, 77, 78,
89, 94, 95, 502, 918). Kept: fixed CVEs in MCP *servers* (TS/JS or Python) where a tool argument reaches the sink. Each case
is pinned to the last vulnerable and first fixed commit, and its sinks come from the advisory and the fix diff: **one sink per
tool the advisory names, at most 3 per CVE**. Every labelled line was checked against the vulnerable commit. mcp-atlassian
(about 20 advisories) is capped at 3 CVEs. All 158 advisories are accounted for in `cases.json`: 35 cases, 29 individual
exclusions with reasons (no fix published, source is a header or config rather than a tool argument, intended capability,
Go, Stata-language injection, a library function that isn't a tool, ...), 62 screened out by category (MCP clients and hosts,
transport/auth/config sources, bypasses of an existing check, mcp-atlassian beyond the cap, URL-path-only taint) and 23
GHSA-only advisories. Class mix: 21 CMDI, 20 PATH, 8 SSRF, 2 SQLI sinks. No CODE case survived screening (the one candidate,
CVE-2026-55546 in qwed-mcp, isn't reachable from a tool in the affected version).

**Ground truth committed before the first scan** (f15a63d); scanned once at 251df0b with the engine unchanged.

| Batch | Sinks | CVEs |
|---|---|---|
| 2026-10-17 (blind) | **18 / 51** (35%) | **13 / 35** (37%) |
| 2026-10-16 (tuned, unchanged) | 10 / 10 | 9 / 9 |
| 2026-10-17, tuned after the class-based gaps (2026-10-23) | 27 / 51 | 19 / 35 |
| 2026-10-17, tuned after factories and mixins (2026-10-24) | 31 / 51 | 23 / 35 |

By class (blind batch): CMDI 12/21 sinks (8/15 CVEs), PATH 2/20 (2/13), SSRF 4/8 (3/5), SQLI 0/2 (0/2). By language:
TS/JS 17/36 sinks (12/24 CVEs), Python 1/15 (1/11). The earlier blind batch scored 5/7 sinks; real servers' structure, more
than their sinks, is what the engine doesn't follow yet.

**One label was wrong, found while triaging the misses.** For CVE-2026-27825 (mcp-atlassian) the advisory's fix commit
(52b9b09) only hardened library code that PR #929 (00142d0, a day earlier) had already made unreachable from tools, so at the
old pin no tool argument reached the labelled sink. The case was re-pinned to 22540aa → 00142d0 (acb0689) and that case
alone re-scanned with the same engine: still a miss, so the blind figure is unchanged. A miss-driven audit can only move a
number one way; hits were not audited for the same error, but a hit needs a real tool-argument flow to the labelled line.

**Root causes of the 22 missed CVEs** (confirmed with minimal repros or by editing the target code in a scratch copy;
the engine was not changed):

| Root cause | Missed CVEs |
|---|---|
| **`this.method(args)` called from a `setRequestHandler` handler registered inside a class** isn't followed (class-based low-level servers) | CVE-2025-54073 package-docs, CVE-2026-25546 godot, CVE-2026-2130 maigret, CVE-2026-7446 semgrep, CVE-2026-55609 sublinear (instance passed into the constructor), CVE-2026-5323 a11y, CVE-2026-61647 notebooklm |
| Python: **`self.method()` from a tool nested in a method**, plus DB helpers outside `SQL_METHODS` (`conn.execute_query(session, sql, None)`, `execute_sql_query(sql=...)`) | CVE-2025-66335, CVE-2025-66336 doris |
| **Instances from factory functions** (`const u = getSmartUser()`, `f = await get_confluence_fetcher(ctx) -> ConfluenceFetcher`) and **methods inherited from mixin base classes** | CVE-2026-73498, CVE-2026-77255, CVE-2026-27825 mcp-atlassian, CVE-2026-55157 token-optimizer (also `this.method`) |
| **Registration shapes not recognised:** trailing options object after the handler (`server.tool(name, shape, handler, { description })`), a local wrapper (`tool(name, …, cb)` → `server.registerTool(name, …)`), call form `mcp.tool()(fn)`, a name-keyed handler map (`handlers: { browser_save_state(a) {…} }`) | CVE-2025-59834 adb-mcp, CVE-2026-33989 mobile-mcp, CVE-2025-59377 mcp-kubernetes-server, CVE-2026-55557 browse-mcp |
| **Framework registry:** PraisonAI's own `@register_tool` and JSON-RPC dispatcher, not the MCP SDK | CVE-2026-44336, CVE-2026-47394 |
| **Sink not modelled:** GitPython `repo.index.add`; `Path(p).parent.mkdir` + openpyxl `save`; SDK options carrying a host (`contentful-export`/`contentful-import` `host`) | CVE-2026-27735 mcp-server-git, CVE-2026-40576 excel, CVE-2026-53957 contentful |

Secondary gaps behind some of the rows above: `fs.mkdir`/`fs.promises.mkdir` isn't a PATH sink (notebooklm), Playwright
`download.saveAs`/`storageState({ path })` and Puppeteer `page.goto` aren't sinks (browse-mcp, a11y). Whether godot's
array-built command and semgrep's `validateAbsolutePath` would also block the flow is unverified, because the `this.method`
gap stops the analysis first.

**Closed on 2026-10-23 (the batch is development data from here on):** 6 of the 7 class-based CVEs. Handlers registered
inside a class method get the class instance as `this`; instance fields carry their class (typed field or `= new C()`,
TS parameter properties, constructor `this.f = new C()` or `this.f = param`, an untyped parameter resolved from the
`new Cls(this)` / `new Cls(new D())` sites, including a class destructured from `await import()`); dynamic `import('fs')`
resolves like `require`; `fs.mkdir`/`mkdirSync` are PATH sinks. package-docs, godot, maigret, semgrep (3 sinks),
sublinear (2, informational) and notebooklm (informational) are detected. Newly reachable code exposed three false-positive
shapes, fixed in the same change: `ids.map(() => '?')` placeholder lists, `Object.keys({ literal })`, and validator
methods (`this.paths.check(p)`, `server.pathManager.validatePathForWriting(p)`) that weren't recognised as sanitisers;
plus `s.replace(/[^a-z0-9_-]/g, '_')` as a sanitiser (CMDI/SQLI, PATH only without `.`). Still missed: a11y (Puppeteer
`page.goto` is not a sink: browser-automation servers navigate anywhere by design, so this needs a policy decision first).

**Closed on 2026-10-24:** factory instances and mixins (token-optimizer, mcp-atlassian ×3). TS: a factory keeps the
instance it returns or the class its return type names (`getSmartUser(): SmartUser`, `Promise<X>`). Python: a factory
annotated `-> Fetcher` / `Optional[Fetcher]`, methods inherited through base classes in C3 order (an empty `Protocol`
stub inherited by an earlier mixin no longer shadows the real method), `**dict` arguments bound to `**kwargs` and to named
parameters, `*args`, per-key dict literals, and calls inside comprehensions after the loop variable is bound. Also fixed:
a validator summary mapped a fact about a field (`switch (options.operation)` with a throwing default) onto the whole
object, so `options.username` counted as sanitised; that hid token-optimizer's sink once `run()` became reachable.

**Closed on 2026-10-24:** the four registration shapes (adb-mcp, mobile-mcp, mcp-kubernetes-server, browse-mcp; 5 of their
6 sinks). The handler of `server.tool()` is its last function argument, so an options object may follow it. A local
wrapper whose name parameter reaches `registerTool`/`tool` is followed to its call sites (name, schema and callback taken
from the matching positions). Python `mcp.tool()(fn)` / `mcp.tool(name=...)(fn)` registers a nested, module-level or
imported function like the decorator. When a CallTool handler looks a handler up by a computed key, functions stored under
a declared tool name (`{ name: 'x', inputSchema }`) are tool handlers. mobile-mcp and two browse-mcp sinks are
informational (the caller names the whole path, ADR-006). Newly reachable code exposed three false-positive shapes, fixed
in the same change: `path.basename(p)` (now PATH-clean, the same fact as a `basename(p) === p` check), a
`createHash(...).update(x).digest()` result, and a `fetch()` response, which now carries only the taint of a
caller-chosen origin (not of the body, headers or a path under a fixed origin). Still missed: browse-mcp's Playwright
`download.saveAs` (not a sink yet). Known leftover false alarms there: a `page.evaluate(fn, max)` result is treated as an
echo of `max`, and `new Function()` passed to `page.evaluate` (it runs in the page, not in Node) is reported as CODE.
token-optimizer's vulnerable commit has 77 command-injection findings across its `smart_*` tools and the fixed commit 0.
Still flagged after the fix 8 → 9: the per-file metric, since mcp-atlassian's 27825 fixed commit still has the
confluence *upload* flaw (CVE-2026-73498, fixed later) in the same file as the labelled download sink.

**Closed on 2026-10-29:** the library sinks (mcp-server-git, excel, browse-mcp's `saveAs`; 3 of the 5 sinks left). Python:
`Path.mkdir` on a known `Path` (so `sftp.mkdir` is not one), `os.mkdir`/`os.makedirs`, and GitPython's
`repo.index.add`/`remove` in a module that imports `git` (`index.add` is also a FAISS index or a set). TS: Playwright's
`download.saveAs(path)` on a receiver that isn't our own class (as for `goto`, ADR-009), and SDK entry points that take
their API host from an options object (`contentful-export`, `contentful-import`, `contentful(-management).createClient`):
a caller-controlled `host`, `hostDelivery` or `proxy` is SSRF, reported once per call. mcp-server-git's `git_add` and
browse-mcp's download are informational (the caller names the whole path, ADR-006). Same day, contentful (ADR-010): its tools live in a workspace package and are
registered by iterating descriptor objects (`Object.values(c).forEach(t => registerTool(t.title, …, t.tool))`) through
`withErrorHandling(tool)`. Such descriptors are now tools, and a fully known zod shape closes the arguments (the SDK
strips undeclared keys), so the fix, which removed `host` from the schemas, scans clean. **All 61 sinks are detected;
the 2026-10-17 batch is fully tuned and the next unbiased number needs a fresh blind batch.**

**Still flagged after the fix (7 labelled sinks).** Expected or policy questions: markdownify, fetch-mcp and ckan (×2) fix SSRF
with hostname-string checks (`private-ip`, literal-IP regexes) that DNS names bypass, the open private-IP policy question;
gitlab-mcp's fix is mode-gated (local mode reads `file_path` by design). Likely false positive: magento2-dev-mcp quotes each
argument with its own `shellQuote()` (`'` + `s.replace(/'/g, "'\\''")` + `'`), which isn't recognised as a CMDI sanitiser.
Coarse metric: mcp-memory-keeper is flagged for a *different* sink in the same file (`context_export` writes
`sessionId.substring(0, 8)` into a filename).

**Competitors on the same commits** (`npm run bench:realworld -- --offline --adapter <name>`: pinned images, no network, SARIF
classified by CWE as in the corpus benchmark; reports in `bench/results/realworld-<name>.md`). "Clean" counts CVEs flagged
before the fix with nothing of that class left in the sink's file after it, a rough check that a tool tells fixed code from
vulnerable code.

| Scanner (2026-10-17 batch) | Sinks | CVEs | Clean CVEs | Still flagged after fix | Other findings (vulnerable) | Failed repos |
|---|---|---|---|---|---|---|
| mcpsafe | 18 / 51 | 13 / 35 | 8 | 6 | 286 | 0 |
| mcp-redteam 0.5.2 (`--no-llm`) | 18 / 51 | 14 / 35 | 2 | 18 | 1,123 | 1 (PraisonAI: its Semgrep timed out at 120 s) |
| Semgrep CE 1.181.0 (`p/default`) | 6 / 51 | 4 / 35 | 2 | 3 | 1,383 | 2 (sublinear, gitlab-mcp: no SARIF) |
| valtik 0.2.0 | 0 / 51 | 0 / 35 | 0 | 0 | 1 | 4 (no SARIF on large repos) |

On the tuned 2026-10-16 batch: mcp-redteam 3/10 sinks (3/9 CVEs), Semgrep 0/10, valtik 0/10.

**Read this honestly: on blind real-world recall, mcpsafe is level with mcp-redteam, not ahead.** Their hits barely overlap:
22 of 35 CVEs are found by at least one tool. mcp-redteam's Semgrep rules work within one file and, judging by its hits,
treat parameters that reach a sink as untrusted wherever the function sits, so the structural gaps above don't hurt it. It found 8 CVEs mcpsafe
missed (mcp-kubernetes-server, mcp-atlassian ×3, mobile-mcp, excel, browse-mcp, sublinear). The price is that it can't tell
the fix apart: 12 of its 14 CVEs are still flagged after the fix, against 5 of mcpsafe's 13 (one by design, two
hostname-check policy cases, one a different sink in the same file, one likely false positive; see above). mcpsafe found 7
CVEs mcp-redteam missed (github-kanban, lara, serverless, xcode, nmap, heim, magento), all CMDI and mostly through
`promisify(exec)` aliases and helpers. valtik parses these repositories (it found all 6 heim-mcp tools) but none
of its checks fire on them.

This batch is now spent as a blind set: any engine change aimed at the gaps above makes it development data, like the
2026-10-16 batch. The next unbiased number needs another fresh batch.

### Blind batch (2026-10-30): 20 new CVEs, 28 sinks
**How it was built.** The 2026-10-17 query, re-run, found only 8 new advisories (1 usable: djust). So the source was widened
to GitHub's *unreviewed* (NVD-imported) advisories since 2025-01-01, same CWEs plus 88, with MCP in the summary,
description or repository: 262 MCP CVEs nobody had screened, mostly VulDB entries for small servers. Only the 48 whose
references link a fix commit or a merged fix PR were considered (the other 214 have no fix to pin, the same rule as
before). Same labelling rule as 2026-10-17 (one sink per advisory-named tool, at most 3 per CVE, the described sink or the
first one on that tool's path; a sink behind a project helper is labelled at the tool's call into the helper). Every line
was checked against the vulnerable commit by reading the source, and every fix commit is reachable from a bare clone with
the vulnerable commit as its parent. All advisories are accounted for in `cases.json`: 20 cases, 8 individual exclusions
(the cited patch doesn't touch the named functions, a fix only in a fork or an unmerged branch, a request made by a remote
Apify Actor, an OAuth URL rather than a tool argument, dead code, second-order injection through an env file), and 28
screened out by category (Go/Rust/C, unmerged fix PRs, clients and hosts, bypasses and sandboxes, URL-path-only taint).
Class mix: 15 PATH, 11 CMDI, 2 SSRF. No SQLI or CODE case survived screening.

**Ground truth committed before the first scan** (6dfd266); scanned once on that commit, engine unchanged from main
(cf8094d).

| Batch | Sinks | CVEs |
|---|---|---|
| 2026-10-30 (blind) | **18 / 28** (64%) | **14 / 20** (70%) |
| 2026-10-30, rescored with the flow-through-call rule (same engine, 2026-10-31) | 21 / 28 (75%) | 15 / 20 (75%) |
| 2026-10-30, tuned (precision fixes + `Path()`-typed instance fields, 2026-10-31) | 23 / 28 (82%) | 16 / 20 (80%) |
| 2026-10-17 (blind, for comparison) | 18 / 51 (35%) | 13 / 35 (37%) |
| 2026-10-16 + 2026-10-17 (tuned, unchanged in this run) | 61 / 61 | 44 / 44 |

By class: PATH 12/15 sinks (9/11 CVEs), CMDI 5/11 (4/7), SSRF 1/2 (1/2). By language: TS/JS 14/21 sinks (10/14 CVEs),
Python 4/7 (4/6). Read the jump from 35% to 64% with care. This batch is mostly small single-file servers (VulDB-reported),
which are easier than the 2026-10-17 mix, and the engine has had two weeks of gap-closing since then. Both effects are in
the number, and nothing here separates them.

**Misses (10 sinks, 6 CVEs), by root cause** (diagnosed after the blind number was recorded, which doesn't change it):

| Gap | Sinks | CVE |
|---|---|---|
| (Resolved by the 2026-10-31 rule, not counted in the blind figure.) Labelled at the helper call site, engine reports the helper's `exec` (`src/index.ts:37`, for every tool, including the three labelled ones). This is a location-convention mismatch, not a missed flow | 3 | CVE-2026-19978 android-mcp-server |
| Tools declared in `openapi.yaml` and dispatched by `operationId` (`toolService.mjs`): no tool found, 0 findings | 2 | CVE-2026-18482 neo.mjs |
| (Closed 2026-10-31, tuned.) Python, 0 findings: tools reach the sink through a module-level `ThoughtStorage` instance whose `self.x = Path(...)` fields weren't known to be paths, so `self.x / name` was never a path join | 2 | CVE-2026-81845 mcp-sequential-thinking |
| Class-based tools (`WriteToFileTool` with a static `TOOL_NAME` and an instance `execute`) through an injected `fileSystemService`: the tool isn't recognised, so other findings in the monorepo name tool `*` | 1 | CVE-2026-7237 scaffold-mcp |
| `sh -c` argv through a project exec API passed as a parameter (`exec(pi, "sh", ["-c", ...])` → `ExecApi.exec` → `spawn`) | 1 | CVE-2026-102911 pi-llm-wiki |
| Library sink not modelled: scrapling `AsyncFetcher.get` / `StealthyFetcher.async_fetch` | 1 | CVE-2026-81848 scrapling-fetch-mcp |

**Still flagged after the fix: 7 of the 14 detected CVEs, triaged 2026-10-31.** None is a fix that left the labelled flaw
in place. 6 are mcpsafe false positives on a correct fix, and 1 is the per-file check counting a different sink:

| CVE | Fix | Why it's still flagged |
|---|---|---|
| CVE-2026-19038 la-forge-mcp | `output_name` confined | Per-file artefact: the labelled sink is clean, but other tools in `src/index.ts` (`capture_reference`, `verify_against_reference`) are flagged |
| CVE-2026-113731 djust | realpath + `commonpath` over the template roots | The non-absolute branch reads `engine.get_template(p).origin.name`: a Django loader result carries the argument's taint (G2 for Python, open) |
| CVE-2026-82111 getnote-mcp | path helper throws on `isAbsolute(p)` and on `p.split(/[/\\]/).includes('..')`, then returns `resolve(cwd, p)` | Throwing guards in a helper that *returns* the path aren't summarised as a PATH sanitiser |
| CVE-2026-19956 facebook-ads | `parsed.scheme != "https" or parsed.hostname != "graph.facebook.com"` → raise, `allow_redirects=False` | Exact hostname equality with a literal isn't SSRF-clean for `requests.get` |
| CVE-2026-19336 spec-workflow | `safeJoin(base, ...paths)`: rejects a segment containing `..` or starting with `/` in a loop over the rest parameter | Checks in a `for (const s of paths)` loop over a rest parameter don't clean the arguments |
| CVE-2026-58171 Vibe-Trading | `Path(run_id)`: reject absolute, `len(parts) != 1`, `..`/`.` parts, `/` or `\` in it | Python single-segment checks on `Path(x).parts` and `"/" in x` aren't a PATH sanitiser |
| CVE-2026-7386 mail-mcp-bridge | id → `base64.urlsafe_b64encode`, then `resolve()` + `relative_to(base)` in a helper that raises | Neither the urlsafe-base64 name (no `/` in its alphabet) nor `relative_to` in a returning helper is recognised |

**Precision fixes (2026-10-31, the batch is development data from here on).** Five of the six false positives are
fixed, each with a dev pair written first (path-ts-012, path-ts-013, path-py-009, path-py-010, ssrf-py-005; the safe twins
are what main flagged): path shapes from consecutive throwing guards add up (getnote); a `for (const s of xs)` loop whose
throwing guard cleans `s` cleans `xs`, and a falsy `s` in `s && bad(s)` carries nothing (spec-workflow); Python path
shapes in one `or`/`and` chain (`"/" in x`, `".." in p.parts`, `any(part in {..} for part in p.parts)`, `is_absolute()`,
`isabs`, `startswith("/")`; Vibe-Trading); `parsed.hostname == "literal"` pins the host for SSRF (facebook-ads); imports
inside `try: ... except ImportError:` resolve to the project module (mail-mcp-bridge: the helper's `relative_to` check was
already understood, the helper just wasn't found). djust stays open (G2 for Python). Still flagged after the fix: 7 → 2
for this batch (la-forge and spec-workflow, both the per-file artefact: the labelled sinks scan clean).

**Competitors on this batch** (run 2026-10-31, same pinned images and offline commands as for 2026-10-17; the reports
use the flow-through-call rule, but none of the three emits SARIF `codeFlows`, so the rule changes nothing for them).
Everything below is blind for the competitors; the mcpsafe row is its blind run (1f0d765), for a like-for-like comparison.

| Scanner (2026-10-30 batch) | Sinks | CVEs | Clean CVEs | Still flagged after fix | Other findings (vulnerable) | Failed repos |
|---|---|---|---|---|---|---|
| mcpsafe (blind) | 18 / 28 | 14 / 20 | 7 | 7 | 189 | 0 |
| mcp-redteam 0.5.2 (`--no-llm`) | 13 / 28 | 11 / 20 | 2 | 9 | 2,949 | 0 |
| Semgrep CE 1.181.0 (`p/default`) | 2 / 28 | 2 / 20 | 0 | 2 | 877 | 0 |
| valtik 0.2.0 | 1 / 28 | 1 / 20 | 0 | 1 | 0 | 6 (no SARIF on stdout) |

On this batch mcpsafe is ahead of mcp-redteam on blind recall (14 vs 11 CVEs) and better at telling the fix apart
(7 of 14 clean against 2 of 11), with about 16x fewer other findings. 17 of 20 CVEs are found by at least one tool.
mcp-redteam found 3 that mcpsafe missed (pi-llm-wiki, scrapling, sequential-thinking: its per-file rules don't need the
exec-API, library or `Path()`-field models mcpsafe lacked). mcpsafe found 6 that it missed (github-kanban, mac-shell,
spec-workflow, skill-ninja, Vibe-Trading, mail-mcp-bridge). Semgrep's two hits (spec-workflow, la-forge) and valtik's one
(facebook-ads) are also found by mcpsafe. No tool finds neo.mjs or scaffold-mcp, and android-mcp-server is found only by
mcpsafe through the flow rule.

Re-running the competitors on the older batches changed two rows, both run-to-run variance rather than the scoring rule.
mcp-redteam's Semgrep didn't time out on PraisonAI this time (2026-10-17 batch 18/51 → 22/51 sinks, 14/35 → 16/35 CVEs),
and Semgrep produced SARIF for sublinear and gitlab-mcp (no new hits). The 2026-10-17 table above is the original run.

**Both blind batches together**, using the 2026-10-31 reports for competitors (so mcp-redteam gets its better PraisonAI run) and
mcpsafe's original blind runs. This supersedes "level with mcp-redteam" on the 2026-10-17 batch alone, where the re-run puts
mcp-redteam ahead (16 vs 13 CVEs).

| Scanner | Sinks | CVEs | Clean CVEs |
|---|---|---|---|
| mcpsafe (blind) | 36 / 79 | 27 / 55 | 15 |
| mcp-redteam 0.5.2 (`--no-llm`) | 35 / 79 | 27 / 55 | 5 |
| Semgrep CE 1.181.0 (`p/default`) | 8 / 79 | 6 / 55 | 2 |
| valtik 0.2.0 | 1 / 79 | 1 / 55 | 0 |

### Connection exposure batches (2026-11-06): NET rules (ADR-012)
Two batches, labelled at the bind/serve or CORS line, with vulnerable and fixed commits pinned. A NET label has no tool: the
finding is about the listener.

| Batch | How chosen | First run | Tuned |
|---|---|---|---|
| 2026-11-06 (7 CVEs, 9 sinks) | Web search. Labels committed before any engine code, but these shapes informed the design | 2/9 sinks, 2/7 CVEs | 6/9, 5/7 |
| 2026-11-06b (13 advisories, 14 sinks) | GitHub Advisory Database: npm/pip, CWE-306/346/350/942/1327/284/862/668, mentions MCP (75 advisories). Labels committed, engine frozen at b9c08ca, one run | **6/14 sinks, 6/13 advisories (blind)** | 14/14, 13/13 |

Quote the blind row. The tuned row is a regression target for shapes we have now seen; expect the next blind batch to land
well below it. Root causes of the blind misses: a same-named declaration beat the assignment right above the listener (mysql),
auth assumed for a project middleware that can't reject (Windows-MCP), `if (!secret) return true` (Network-AI, gmaps), hand-written
JSON-RPC routes with no SDK transport (Uni-CLI, flyto), a host alias across files (pdf-reader).

Still missed: CVE-2026-44895 and CVE-2026-61568, where auth depends on a runtime mode in application code. Catching them
structurally would mean treating real auth as absent, so we left them.

Still flagged after the fix, each read by hand: 5 advisories, all true (details kept private, docs/07: a fix that closes one route can leave another open). Reading these
found 4 false positives on correct fixes, now fixed: a refusal to start exposed without auth (pinot, gmaps), a named origin guard
(Uni-CLI), and FastAPI `Depends` on the MCP route's own module (flyto).

Excluded with reasons in `cases.json`: code not in the repo at that tag (playwright-mcp), application authorization logic
(obsidian-web-mcp, mcp-atlassian), no release tags (line-desktop-mcp), monorepo sub-package tags not pinned yet (PraisonAI).
No competitor has been run on these batches yet.

## Precision on unseen code (`npm run bench:public`, private set)
The corpus and the real-world set measure recall and twin precision on code we've studied. Neither says how a scan of a
stranger's server reads. `bench:public` does: it re-scans a private set of public MCP servers (69 repos, pinned commits,
picked before any tuning, `docs/12`) and carries the hand verdicts of earlier runs (REAL, REAL_UNSHIPPED, BY_DESIGN, FP)
over to today's findings by repo, argument and sink, so only NEW findings need reading. The set and its verdicts live in
a gitignored folder because they name unfixed third-party flaws (`07#responsible-disclosure`); only the summary line
(counts per verdict, repos with no finding) is quoted in PRs and docs. Engine PRs quote it next to the dev and real-world
numbers. Its first figures: 200 non-info findings = 8 real + 63 by design + 127 false alarms (2026-10-31, before the
G15/G10 fixes); 129 = 8 + 60 + 59 after them.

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
- Score a label outside a tool's declared coverage as unsupported, not as a miss, and show coverage by class next to
  recall, so the comparison shows where tools complement each other instead of ranking them on things they never
  claimed to check.
- Keep vulnerable servers (honest developer, insecure code) apart from malicious ones (poisoned descriptions, hidden
  behaviour). MCP-Bench-Sec v0 covers only the first, from source code.
- Corpus and scorer are open source. Anyone can reproduce with `npm run bench`.
