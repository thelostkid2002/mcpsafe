<!--
DRAFT: NOT FOR PUBLICATION. Every number below was measured in this repo on 2026-10-16. See the pre-publication
checklist at the bottom. Anything not yet measured is marked TODO; do not replace a TODO with an estimate.
-->

# How well do MCP security scanners actually work? We built a benchmark to find out.

*Draft v0 · 2026-10-16*

MCP servers hand an AI agent a set of tools, and the agent chooses every argument it passes to them. Prompt injection from
anything the agent reads can steer those choices. So **every MCP tool argument is attacker-controllable input**. A server that
drops one into a shell command, a file path or an outbound URL has a real vulnerability, and 2025–26 produced a steady stream of
CVEs of exactly that shape.

There is no shortage of MCP scanners (we count more than a dozen). What's missing is a way to tell **which ones find real
bugs without burying you in noise**. Every vendor benchmarks on its own private examples. So we built an open one, and
measured ourselves on it too.

## The benchmark: MCP-Bench-Sec v0
- **30 labelled cases**: 15 vulnerable MCP servers, each paired with a **safe twin** that is identical except for the fix.
  Twins are how we measure false positives honestly: any finding on a twin is wrong.
- **Classes:** command injection (CWE-78), path traversal (CWE-22), SSRF (CWE-918).
- **Languages / SDKs:** TypeScript (`server.tool`, `registerTool`, low-level `CallToolRequestSchema`) and Python (official-SDK FastMCP,
  standalone `fastmcp`, low-level `@server.call_tool`).
- **Difficulty:** 33% hard (cross-file flows, wrappers, aliasing). 27% re-implement real CVE patterns.
- **Splits:** 18 development cases, 12 held-out test cases.
- **Scoring:** a finding counts if it has the right class and file and the sink line is within ±2 lines. Findings outside the three
  classes are reported as out of scope, not as false positives. Full rules: `docs/05-benchmark-spec.md`.
- **Real-world set:** 64 public, already-fixed MCP CVEs (89 sinks), each pinned to its last vulnerable and first fixed commit. A
  scanner should flag the sink before the fix and stop flagging it after. 35 of them were added in one batch whose labels were
  committed before any scan, so their first run is a blind measurement.

Corpus: CC-BY-4.0. Scorer and harness: Apache-2.0. One command reproduces every number: `npm run bench`.

## Results

### Held-out test split (12 cases)
| Scanner | Precision | Recall | F1 | TP / FP / FN |
|---|---|---|---|---|
| mcpsafe v0 | 0.78 | 1.00 | 0.88 | 7 / 2 / 0 |
| mcp-redteam 0.5.2 (`--no-llm`, Semgrep 1.181.0) | 0.36 | 0.71 | 0.48 | 5 / 9 / 2 |
| valtik-mcp-security-scanner 0.2.0 | n/a | 0.00 | 0.00 | 0 / 0 / 7 |
| Semgrep CE 1.181.0 (`p/default`, offline) | n/a | 0.00 | 0.00 | 0 / 0 / 7 |
| Cisco mcp-scanner 4.8.6 | not run: no offline source-code mode (see below) | | | |
| Snyk Agent Scan | TODO: needs a Snyk account and `SNYK_TOKEN` (hosted analysis) | | | |

### Development split (18 cases)
| Scanner | Precision | Recall | TP / FP / FN | Median time per case |
|---|---|---|---|---|
| mcpsafe v0 | 1.00 | 1.00 | 9 / 0 / 0 | ~75 ms |
| mcp-redteam 0.5.2 (`--no-llm`) | 0.67 | 0.67 | 6 / 3 / 3 | ~2.1 s (container) |
| valtik-mcp-security-scanner 0.2.0 | 0.80 | 0.44 | 4 / 1 / 5 | ~0.2 s (container) |
| Semgrep CE 1.181.0 (`p/default`) | 1.00 | 0.11 | 1 / 0 / 8 | ~2.9 s (container) |

All competitors ran in pinned Docker images with no network (`bench/adapters/`). Neither mcp-redteam nor valtik emits CWEs, so
their rule IDs were mapped to CWEs: mcp-redteam's from the `cwe` metadata of its own bundled rules, valtik's from each check's
own title and description (documented in `bench/adapters/competitors.ts`). Their non-security checks (error handling, signal
handlers, unpinned dependencies) are reported as out of scope or unclassified, never as false positives.

### Real CVEs (64 CVEs, 89 vulnerable sinks)
Two blind batches: 55 CVEs labelled and committed before mcpsafe scanned them, each measured once (35 on 2026-10-17, 20 on 2026-10-30).

| Scanner | Sinks | CVEs | Clean CVEs (flagged before, silent after the fix) |
|---|---|---|---|
| mcpsafe (its blind runs) | 36 / 79 | 27 / 55 | 15 |
| mcp-redteam 0.5.2 (`--no-llm`) | 35 / 77 (+2 unsupported) | 27 / 53 (+2 unsupported) | 4 |
| Semgrep CE 1.181.0 (`p/default`) | 8 / 79 | 6 / 55 | 2 |
| valtik-mcp-security-scanner 0.2.0 | 1 / 79 | 1 / 55 | 0 |

By batch (sinks, CVEs, clean CVEs):

| Scanner | 2026-10-17 (51 sinks, 35 CVEs) | 2026-10-30 (28 sinks, 20 CVEs) |
|---|---|---|
| mcpsafe (its blind runs) | 18, 13, 8 | 18, 14, 7 |
| mcp-redteam 0.5.2 (`--no-llm`) | 22 of 49, 16 of 33, 2 | 13, 11, 2 |
| Semgrep CE 1.181.0 (`p/default`) | 6, 4, 2 | 2, 2, 0 |
| valtik-mcp-security-scanner 0.2.0 | 0, 0, 0 | 1, 1, 0 |

How to read these figures:
- **Competitors:** the committed reports (`bench/results/realworld-<name>.md`), re-run 2026-12-19 with the unsupported scoring; recall
  is unchanged from the 2026-10-31 run. mcp-redteam's original 2026-10-17 run scored 18 sinks and 14 CVEs because its Semgrep timed out
  on PraisonAI; the table uses the complete runs. In the 2026-12-19 run it also still flags the fix of CVE-2026-47394 (PraisonAI), which
  the 2026-10-31 run reported as clean, so its clean CVEs drop from 5 to 4.
- **Unsupported:** mcp-redteam's rules have no SQL injection CWE, so the 2 doris-mcp-server SQLI sinks (2 CVEs) are left out of its
  denominators in the first batch.
- **mcpsafe:** the original blind runs, not today's engine. Its misses have since been fixed (84 of 89 sinks across all 64 CVEs), so
  that number is tuned and isn't comparable.
- **Flow rule:** counting a finding whose reported flow passes the labelled line lifts mcpsafe's second batch to 21 sinks and 15 CVEs. No
  competitor emits SARIF `codeFlows`, so the rule can't help them, and the table leaves it out.
- **Failures:** valtik produced no SARIF on 4 CVEs in the first batch and 6 in the second, and those count as misses.
- **Tuned CVEs:** the first 9 CVEs are excluded (10 sinks): mcpsafe 10/10 after fixing the misses they revealed; mcp-redteam 3/10, Semgrep and valtik 0/10.

TODO before publishing: this is the uncomfortable result and the post should say it plainly. On blind real-world recall
mcpsafe and mcp-redteam both find 27 CVEs (of 55, and of the 53 in mcp-redteam's classes), and each leads one batch. mcpsafe's edge is telling fixed code from vulnerable
code (15 clean CVEs against 4). Most of mcpsafe's misses were server structure it didn't follow yet (class-based handlers, factories and
mixins, unusual tool registration), not missing sinks. Details: `docs/05-benchmark-spec.md`.

### Why tools scored the way they did (from the per-case results)
- **mcp-redteam** is the closest in spirit (Semgrep taint rules aimed at MCP). It finds direct flows well, but it misses aliased
  imports (`execSync as run`), flows that cross files, and the low-level Python `call_tool` handler. Most of its false positives are
  on **safe twins** with a real fix (containment check, `basename`, host allowlist, allowlisted URL), because its rules don't model
  sanitisers. On the test split it reports 9 FPs against 5 TPs.
- **valtik** is fast and precise on the shapes its regex parser recognises (official-SDK `server.tool` / `@mcp.tool()` in one file).
  It finds nothing in low-level `CallToolRequestSchema` servers, standalone `fastmcp` (`@mcp.tool` without parentheses), or
  cross-file flows, which is all of the test split's vulnerable cases.
- **Cisco mcp-scanner** wasn't scored. Its offline mode (YARA) scans tool *descriptions*, not code, and its source-code mode
  ("Behavioral Analyzer") uses LLM-powered alignment checking, which needs an API key and network. It was built for a different job
  (detecting malicious or poisoned tools), and we say so rather than give it a zero. Our rule: only scanners that can analyse
  source code offline and deterministically are scored (ADR-004).

## What we learned
1. **Generic SAST rules don't know what an MCP tool argument is.** Semgrep's default rules are careful (no false positives in
   our runs), but its injection rules expect framework inputs such as Express `req` or Lambda `event`. A tool argument is
   untrusted input those rules have never heard of, so recall is near zero. That isn't a criticism of Semgrep's design: it's the gap
   an MCP-specific scanner has to fill.
2. **Real code is much harder than benchmark code.** Our first engine scored perfectly on its own development cases and found
   **0 of 3** real CVEs. The real servers used tool names held in constants, handlers stored in objects, tsconfig path aliases, static
   methods, Python `src/` layouts and default exports. None of these are exotic, and every one broke the analysis. Any scanner benchmark
   built only from synthetic snippets will overstate recall. That's why the real-world CVE set exists.
3. **The hardest part of precision is recognising real validation.** Most false positives on popular servers came from code that *was*
   validated: through a helper like `isPathWithinAllowedDirectories()`, a `relative_to()` check, or a domain allowlist. A scanner that
   doesn't understand the project's own validators will flag the safest code. We summarise user-defined validators and only accept
   containment checks with a real path-separator boundary. `startsWith(root)` alone is exactly the bug behind CVE-2025-53110.
4. **"Intended capability" needs its own category.** Some servers run shell commands or read arbitrary files *on purpose*, and
   document it. Reporting that as command injection is technically true and practically noise. mcpsafe reports a path or command
   flow as informational when the tool argument is the whole value and nothing ever checks it (ADR-006). No rule gets this right
   every time: CVE-2025-68143 has exactly that shape. So the benchmark scores detection and ignores every scanner's severity.

## Caveats (read these before quoting any number)
- **We built both the benchmark and mcpsafe.** The development split was written alongside the engine, so its 1.00/1.00 is expected
  and proves little. The test split was held out from tuning, but it was written by the same person in the same session. It is not
  independent. The fix is cases contributed by others (please send some).
- **The test split has now been run once** and must be rotated before these numbers are published as current (see checklist).
- **Only the blind real-world batches are unbiased.** The first 9 CVEs scored 10/10 after fixing the misses they revealed, so they
  are tuned. The two later batches were labelled and committed before their single scans: 13 of 35 and 14 of 20 CVEs. One label in
  the first of them was found wrong while triaging misses and re-pinned; the corrected case is still a miss, so the figure is unchanged.
  Both batches are tuned now, so the next quoted blind figure needs a fresh batch.
- **Unsupported is not a miss** (scoring change 2026-12-18): a label in a class a tool has no rule for is now left out of
  its recall. On the blind real-world batches this changes one figure: mcp-redteam's rules have no SQL injection CWE, so
  its 2 missed doris-mcp-server SQLI sinks become unsupported and it scores 35/77 sinks, 27/53 CVEs (was 35/79, 27/55).
  The competitor reports were re-run with it on 2026-12-19, now including the NET batches (2026-11-06, 23 sinks in 20
  advisories): mcp-redteam and valtik have no transport rules, so all 23 are unsupported for them; Semgrep's ruleset has
  CORS and missing-auth CWEs, so they count against it, and it finds 0/23.
- **Small sample:** 30 cases and 64 CVEs. Treat differences of one or two cases as noise.
- **Four scanners compared so far** (mcpsafe, mcp-redteam, valtik, Semgrep CE), each in its best documented offline configuration.
  Cisco mcp-scanner has no offline source-code mode; Snyk Agent Scan needs an account. Maintainers will be invited to review
  their tool's configuration and CWE mapping before publication.
- **The test split has been run twice for mcpsafe** (after PR #8 and with all competitors, same result both times). It was never
  used for tuning, but it must still be rotated before publication.
- **Three CVEs were excluded, with reasons:** one disputed (the only argument reaching `exec` is a schema-validated number), one argument
  injection (no rule yet), one without a published fix commit.

## Try it / contribute
```bash
npx mcpsafe scan ./my-mcp-server --format sarif   # TODO: not yet published to npm
```
- Add a case: a vulnerable MCP server, its safe twin and a `case.yaml`. `npm run corpus:check` validates it.
- Add a scanner: one adapter file in `bench/adapters/`, run offline in Docker.
- Found a disagreement with a label? Open an issue; the labels are the product.

---

## Pre-publication checklist (delete this section before publishing)
- [x] Employment-agreement check done (2026-10-16, TASKS.md); publish under a personal account.
- [ ] Semgrep Rules License v1.0 permits publishing results that use registry rules (TASKS.md).
- [x] Competitor adapters built and run: mcp-redteam, valtik (Semgrep earlier). Cisco: no offline source mode, explained in the post.
- [ ] Decide on Snyk Agent Scan (needs an account / `SNYK_TOKEN`); scored only with an offline source-code mode (ADR-004). Cisco: decided, not scored.
- [ ] Maintainers of mcp-redteam and valtik invited to review the configuration and CWE mapping.
- [ ] Test split rotated: fresh test cases written **before** the final engine run, run exactly once, and that run published.
- [x] Real-world set extended with CVEs not used for tuning (ground truth committed before scanning); blind number reported
      (2026-10-17: 18/51 sinks, 13/35 CVEs; 2026-10-30: 18/28 sinks, 14/20 CVEs). Both are tuned now: needs a fresh batch before publishing.
- [x] Scoring-convention decision made: locations are scored, a second argument at a matched sink is a duplicate, severity is not scored (ADR-006).
- [ ] No unfixed third-party vulnerability is named or hinted at (07 responsible disclosure). The 12-server triage stays private.
- [ ] `npx mcpsafe` published, or the snippet removed; repo made public; corpus/LICENSE (CC-BY-4.0) added.
- [ ] Every number re-generated from a clean checkout with `npm run bench` and `npm run bench:realworld`, and the commit hash quoted.
- [ ] Competitor descriptions re-verified against their current docs (02 says: re-verify before any public claim).
