# CLAUDE.md — MCP Security Scanner (working name: `mcpsafe`)

This file is read automatically by Claude Code. It explains what this project is, where things stand,
and how to work in it. Keep it short and current: update **Current status** and **Next tasks** as work lands.

## What we're building (one paragraph)
A **high-precision static security scanner for MCP (Model Context Protocol) servers**, plus a **public,
labelled benchmark** that scores every MCP scanner (ours and competitors) on recall and precision.
Lots of MCP "linters" already exist, and they're regex/description-based, noisy and disagree with each other.
Our wedge is **real data-flow (taint) analysis** from MCP tool arguments to dangerous sinks, and being the
**referee of the category** through the benchmark. Full reasoning: `docs/01-problem-and-thesis.md`.

## Who is building it
Solo builder (Vikhilesh, Bengaluru), building part-time (~10–15 hrs/week) next to a full-time SDE job.
No language barrier: pick languages and tools on technical merit, not builder familiarity.
Explain unfamiliar static-analysis concepts briefly when they come up; don't over-explain the basics.

## Read these before non-trivial work
| Doc | What's in it |
|---|---|
| `docs/01-problem-and-thesis.md` | Why this, why now, what we believe |
| `docs/02-competitive-landscape.md` | Every known competitor and where each one is weak |
| `docs/03-product-spec.md` | MVP scope, vulnerability classes, CLI UX, output formats |
| `docs/04-architecture.md` | Engine design, repo layout, tech choices |
| `docs/05-benchmark-spec.md` | Corpus format, labelling schema, scoring rules |
| `docs/06-roadmap-and-kill-criteria.md` | 4-week plan, metrics, when to stop |
| `docs/07-go-to-market.md` | Launch plan, monetisation, pricing hypotheses |
| `docs/08-research-notes-and-sources.md` | Stats, CVEs, links (verify before quoting publicly) |
| `docs/10-validation-plan.md` | Week-1 validation: segments, outreach, script, scoring, exit check |
| `docs/11-validation-targets.md` | 30 outreach targets (projects/channels), first messages, give-first scan results (internal) |
| `docs/drafts/benchmark-writeup.md` | Launch post draft (NOT for publication; checklist at the bottom) |
| `docs/research/2026-12-mcp-security-landscape/` | Oct–Dec 2026 landscape: vendors, 447 MCP CVEs/advisories (catalogue in `data/`), what it means for mcpsafe (verify claims before quoting) |
| `docs/decisions/` | Architecture Decision Records (ADRs). Add one for every significant choice |
| `TASKS.md` | Living backlog. Tick items off, add new ones |

## Planning lives in Notion
Hub: "AI Venture Lab" (https://app.notion.com/p/3fac66a54dbf8114ac2dcde11d98c654). This project is opportunity **S01**.
Tasks are tracked in the Notion **Planner** database (linked to S01). `TASKS.md` here mirrors the engineering backlog;
if the Notion connector is available in Claude Code, update task statuses there when work lands.

## Non-negotiable rules
1. **Never execute scanned code.** The scanner is purely static. No `npm install`, `pip install`, `node`, or `python`
   on corpus or target servers. Corpus servers are intentionally vulnerable. Treat them as hostile.
2. **No network in a default scan.** Any LLM-assisted or online feature must be opt-in behind a flag.
3. **Benchmark-driven development.** Every new rule ships with: ≥1 vulnerable corpus case, ≥1 "safe twin" case
   (same code, properly sanitised), and a passing test. Precision matters more than recall: a noisy scanner gets uninstalled.
4. **Never tune against the held-out test split** (`corpus/test/`). Develop against `corpus/dev/` only.
5. **Responsible disclosure.** If a real public MCP server turns out vulnerable, don't publish details before
   following `docs/07-go-to-market.md#responsible-disclosure`.
6. **Keep it small.** Prefer the simplest thing that moves benchmark numbers. No speculative abstractions.
7. Employment hygiene: build only on personal hardware and accounts, outside work hours. Don't use employer code or data.

## Conventions
- Language: TypeScript (strict mode) on Node ≥ 20. See `docs/decisions/ADR-001-language-and-parser.md`.
- Parsing: `web-tree-sitter` (WASM) with grammars vendored in `grammars/` (pinned; see `grammars/README.md`). Load via `src/parse/loader.ts`.
- Tests: Vitest. `npm test` must stay green. Benchmark run: `npm run bench`.
- Output: human-readable text, JSON, and **SARIF 2.1.0** (for GitHub Code Scanning).
- Rule IDs: `MCPSAFE-<CLASS>-<NNN>`, e.g. `MCPSAFE-CMDI-001`. Map each rule to a CWE and an OWASP MCP Top 10 category.
- Commits: small, conventional (`feat:`, `fix:`, `bench:`, `docs:`).
- **Never commit to `main` directly.** Every change, docs included: branch from an up-to-date `main`
  (`feat/…`, `fix/…`, `bench/…`, `docs/…`, `chore/…`) → push → open a PR → CI green → squash-merge → delete the branch.

## Current status (update me)
- [x] Ideation and competitive research done (October 2026)
- [x] Project docs written (this folder)
- [x] `git init`, scaffold the repo per `docs/04-architecture.md` (2026-10-16; private GitHub repo `thelostkid2002/mcpsafe` (moved from `thelostkid24`), CI on Node 20/22)
- [x] Parser spike: `web-tree-sitter` + vendored grammars work; ADR-001 accepted (2026-10-16)
- [ ] Week-1 validation conversations: plan in `docs/10-validation-plan.md`, log in `docs/09-interview-log.md`; 14 of 15 batch 1 messages sent by 2026-11-14 (only #3 left), 4 replies (#27 mcp-redteam, #23 Juspay, #9 nextcloud-mcp-server; calls offered, none confirmed; #9 call brief in `docs/briefs/`; #29 windshock/mcpscan sent a written method review 2026-12-14), no calls yet; follow-ups sent 2026-12-13/14
- [x] Real-world CVE regression set: `npm run bench:realworld`; recall 0/3 → 3/3, grown to 9 CVEs (8/10 measured blind), then **10/10** after fixing the two misses, so the set is now tuned (2026-10-16)
- [x] Real-world set grown to 44 CVEs / 61 sinks with a blind batch of 35 (ground truth committed before the scan): **18/51 sinks, 13/35 CVEs**; competitors run on the same set; root causes in docs/05 and TASKS.md (2026-10-17)
- [x] Engine v0: `mcpsafe scan` (TS/JS + Python; CMDI/PATH/SSRF; SARIF/JSON/text). Dev: P 1.00 / R 1.00, test split not yet run (2026-10-16)
- [x] Competitor adapters mcp-redteam + valtik (pinned offline Docker images); write-up tables filled (2026-10-16)
- [x] Semgrep CE baseline adapter (Docker, pinned digest + ruleset hash, no network): dev P 1.00 / R 0.11 (2026-10-16)
- [x] Harness `npm run bench` (adapters: mcpsafe, oracle sanity check) → `bench/results/scoreboard-<split>.md` (2026-10-16)
- [x] Scorer `bench/score.ts`: SARIF → TP/FP/FN, strict/loose precision/recall/F1 (2026-10-16)
- [x] Precision gaps G1-G6 from the 18-repo outreach scan fixed: 26 false alarms → 0; dev 16/0/0 on 28 dev cases, real-world 10/10 (2026-10-16)
- [x] Benchmark corpus v0: 30 cases (CMDI/PATH/SSRF × TS/Python), 18 dev / 12 test, 4 derived from CVEs (2026-10-16)
- [x] SQLI + CODE rules (SQLI-001, CODE-001, CODE-002; ADR-005) with 5 dev pairs: dev 21/0/0, real-world 10/10, 8 public DB servers 0 false alarms (2026-10-17)
- [x] Scoring by sink location (duplicates aren't FPs, severity not scored) and an informational "intended capability" severity for PATH/CMDI (ADR-006) (2026-10-17)
- [x] Precision gaps G7/G9/G11 from the private 50-server scan (result-dict validators TS+Py, object-spread fields TS, decorator-injected params Py; ADR-007): dev 25/0/0 on 46 dev cases (main: 25/4/0), real-world unchanged (10/10 tuned, 13/35 CVEs blind) (2026-10-17)
- [x] Class-based servers (`this.method()` from handlers, instance field types, method validators) + `fs.mkdir` sinks + 3 precision fixes (`map(() => '?')`, `Object.keys` of literals, `replace(/[^\w-]/g)`): dev 28/0/0 on 52 cases; real-world 37/61 sinks, 2026-10-17 batch 27/51 sinks, 19/35 CVEs (tuned now; blind figure stays 18/51, 13/35) (2026-10-23)
- [x] Factories and mixins (TS factory return types; Python `-> Cls` factories, C3 MRO, `**kwargs` splats, comprehensions) + a fix for field facts over-cleaning whole objects: dev 30/0/0 on 56 cases; real-world 41/61 sinks, 2026-10-17 batch 23/35 CVEs (tuned) (2026-10-24)
- [x] Registration shapes (trailing options, local wrappers, `mcp.tool()(fn)`, name-keyed handler maps) + 3 precision fixes (`basename`, hash digests, fixed-origin `fetch` responses): dev 35/0/0 on 64 cases; real-world 46/61 sinks, 2026-10-17 batch 27/35 CVEs (tuned) (2026-10-24)
- [x] Python class-based servers (`self` in nested tools, instance field types, `Cls.method` aliases, literal `call_tool` dispatch, SQL helpers reported at the call) + 4 precision fixes (digests, ternary conditions, `if x: validate(x)`, `min(x, N)`): dev 36/0/0 on 66 cases; real-world 48/61 sinks, 2026-10-17 batch 29/35 CVEs (tuned); public set vs main 225 → 205 findings (2026-10-24)
- [x] Framework tool registries that serve MCP themselves (ADR-008, PraisonAI) + function-local imports, nested helper functions, a re-export cycle guard: dev 38/0/0 on 68 cases; real-world 54/61 sinks, 2026-10-17 batch 31/35 CVEs (tuned); public set vs main 205 → 206 findings (2026-10-24)
- [x] Browser navigation as SSRF (ADR-009: `page.goto`, info when unchecked, high behind a check that redirects bypass): dev 39/0/0 on 70 cases; real-world 56/61 sinks, 2026-10-17 batch 32/35 CVEs (tuned); public set 206 → 207 (2026-10-25)
- [x] Library sinks (Python `Path.mkdir`/`os.makedirs`, GitPython `index.add`; TS Playwright `download.saveAs`, SDK host options for contentful): dev 43/0/0 on 78 cases; real-world 59/61 sinks, 2026-10-17 batch 34/35 CVEs (tuned); public set 207 → 249 (`mkdir` beside writes already reported, +1 new flow) (2026-10-29)
- [x] Descriptor-registered tools + closed zod shapes (ADR-010, contentful): dev 44/0/0 on 80 cases; real-world **61/61 sinks**, 2026-10-17 batch 35/35 CVEs (tuned); public set unchanged (2026-10-29)
- [x] Fresh blind batch from unreviewed NVD-imported advisories (20 CVEs, 28 sinks, ground truth committed first): **18/28 sinks, 14/20 CVEs** blind; misses: OpenAPI-declared tools, class-based tools, exec API as a parameter, scrapling sinks, a helper-location convention question (2026-10-30)
- [x] Helper-sink convention (labels stay at the tool's call; a finding whose reported flow passes the labelled line counts, mcpsafe trace + SARIF `codeFlows`): 2026-10-30 batch rescored 21/28 sinks, 15/20 CVEs; blind figure stays 18/28 (2026-10-31)
- [x] Triage of the 2026-10-30 "still flagged after fix" CVEs: 6 of 7 are mcpsafe false positives on correct fixes, 1 is the per-file artefact; table in docs/05 (2026-10-31)
- [x] Precision fixes for 5 of those 6 (consecutive throwing guards, `for…of` guards over a rest parameter, Python path shapes in `or` chains, exact `hostname == "literal"`, imports inside `try/except ImportError`) + `Path()`-typed Python instance fields: dev 50/0/0 on 90 cases; 2026-10-30 batch 23/28 sinks, 16/20 CVEs (tuned), still flagged after fix 7 → 2 (2026-10-31)
- [x] Market and readiness review (`docs/12`): MCPScan, two new taint scanners, a Fudan scanner study and two small
  public benchmarks appeared; unseen-code precision measured for the first time (8 real / 63 by design / 127 false alarms
  in 200 findings, 54/69 repos clean); real-world sample 14/30 real (2026-10-31)
- [x] `npm run bench:public` (private unseen-code precision tracker) + G15 ternary-of-objects field sensitivity (TS) and
  Python HTTP replies / client fields: dev 54/0/0 on 94 cases; real-world unchanged; public non-info 200 → 129, false
  alarms 127 → 59 (2026-10-31)
- [x] Competitors on the 2026-10-30 batch (blind for them): mcp-redteam 13/28 sinks, 11/20 CVEs (2 clean), Semgrep 2/28, valtik 1/28, against mcpsafe's blind 18/28, 14/20 (7 clean); 17/20 CVEs found by some tool (2026-10-31)
- [x] Write-up real-world section aligned with the committed reports: 64 CVEs / 89 sinks; blind batches together mcpsafe 36/79 sinks, 27/55 CVEs (15 clean), mcp-redteam 35/79, 27/55 (5 clean), Semgrep 8/79, valtik 1/79 (2026-11-06)

- [x] Connection exposure (ADR-012): NET-001/002/003 for HTTP transports (bind, auth including fail-open, Host/Origin, CORS) and escalation of exposed intended capabilities. Dev 63/0/0 on 112 cases; blind batch from the advisory database **6/14 sinks, 6/13 advisories**, tuned 14/14; other batches unchanged; public set non-info 129 → 147, the 18 new ones (10 repos, clean repos 54 → 45) hand-read as 5 real, 13 by design, 0 false alarms left (tuned); all 5 disclosures sent privately, one still waiting on a channel for its details (2026-11-07)
- [x] Redirects after host checks (ADR-013): MCPSAFE-SSRF-002 (medium) when a host-checked URL goes to a client that follows redirects (httpx `follow_redirects=True`, requests, fetch, axios, got); clean with redirects off, a per-hop hook or a `response.url` re-check; browser navigation unchanged. Dev 67/0/0 on 120 cases; real-world unchanged (104/112); `bench:public` still to run locally (2026-11-12)
- [x] Project review fixes: unanalysed code is reported (no source files exits 2; oversized files and syntax errors warn, `--strict` exits 2) and regex checks are judged by what the pattern lets through, not by anchors alone. Dev 69/0/0 on 124 cases; real-world and public set unchanged; remaining review gaps listed in TASKS.md (2026-11-13)

- [x] G10 for Python (narrow): methods of a decorator-injected client return the service's data, not an echo of the tool arguments. Dev 70/0/0 on 126 cases; real-world unchanged; public set non-info 148 → 141, false alarms 59 → 52 (2026-11-14)

- [x] Injected Python clients named by the decorator (`"param_name"`) or hinted `Any` (ADR-007 amendment, ssrf-py-010): dev 71/0/0 on 128 cases; real-world unchanged; public set non-info 141 → 128, false alarms 52 → 39 (2026-11-14)

- [x] Scoring separates "unsupported" from a miss (from the 2026-12-14 method review): labels carry the input a scanner needs, adapters declare their coverage, and the scoreboard adds an Unsupported column, recall over all labels and coverage by class. mcpsafe dev 71/0/0 and real-world report unchanged; mcp-redteam blind real-world 35/79 → 35/77 sinks (2 SQLI sinks it has no rule for); competitor reports re-run in Docker with the NET batches (all 23 NET sinks unsupported for mcp-redteam and valtik, Semgrep 0/23) (2026-12-19)
- [x] Read-only tools that write (ADR-014, MCPSAFE-PATH-002, high): a tool annotated `readOnlyHint: true` whose argument picks the path of a file write, delete or mkdir, even when the path is confined (GHSA-vhp9 in gitlab-mcp). Dev 74/0/0 on 132 cases; real-world recall unchanged (104/112), CVE-2026-27825 info → high; public set unchanged, 0 PATH-002 (2026-12-19)

## Next tasks (top of `TASKS.md`)
1. **Validation and disclosure first** (`docs/12-readiness-review.md`): send the rest of the outreach (`docs/10`, `docs/11`)
   and follow up the private disclosures sent 2026-11-07 (no maintainer has confirmed yet). Zero conversations so far; the
   engine is ahead of the evidence for demand.
2. Declared intent + CI suppressions/baseline: the engine can't tell "save anywhere" from "should stay in its folder"
   (ADR-011, rejected), so projects declare it. Then the remaining false-alarm shapes (G2 for Python, G14, zod arrays);
   quote `npm run bench:public` in every engine PR.
3. Adapters for MCPScan (Ant Group), badchars/mcp-security-scanner and AgentAuditKit; then the test-split rotation.
