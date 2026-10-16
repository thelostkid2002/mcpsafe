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
- **Real-world set:** 9 public, already-fixed MCP CVEs, each pinned to its last vulnerable and first fixed commit. A scanner should
  flag the sink before the fix and stop flagging it after.

Corpus: CC-BY-4.0. Scorer and harness: Apache-2.0. One command reproduces every number: `npm run bench`.

## Results

### Held-out test split (12 cases)
| Scanner | Precision | Recall | F1 | TP / FP / FN |
|---|---|---|---|---|
| mcpsafe v0 | 0.78 | 1.00 | 0.88 | 7 / 2 / 0 |
| Semgrep CE 1.181.0 (`p/default`, offline) | n/a | 0.00 | 0.00 | 0 / 0 / 7 |
| Cisco mcp-scanner | TODO | TODO | TODO | TODO |
| Snyk Agent Scan | TODO | TODO | TODO | TODO |
| mcp-redteam (`--no-llm`) | TODO | TODO | TODO | TODO |
| valtik-mcp-security-scanner | TODO | TODO | TODO | TODO |

### Development split (18 cases)
| Scanner | Precision | Recall | TP / FP / FN | Median time per case |
|---|---|---|---|---|
| mcpsafe v0 | 1.00 | 1.00 | 9 / 0 / 0 | ~75 ms |
| Semgrep CE 1.181.0 (`p/default`) | 1.00 | 0.11 | 1 / 0 / 8 | ~3 s (container) |

### Real CVEs (9 servers, 10 vulnerable sinks)
| | Sinks | CVEs |
|---|---|---|
| mcpsafe, measured **before** seeing the six newest CVEs | 5 / 7 | 4 / 6 |
| mcpsafe today (after fixing the two misses) | 10 / 10 | 9 / 9 |
| Other scanners | TODO | TODO |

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
   document it. Reporting that as command injection is technically true and practically noise. We think scanners should report it as
   informational (TODO: implement before launch).

## Caveats (read these before quoting any number)
- **We built both the benchmark and mcpsafe.** The development split was written alongside the engine, so its 1.00/1.00 is expected
  and proves little. The test split was held out from tuning, but it was written by the same person in the same session. It is not
  independent. The fix is cases contributed by others (please send some).
- **The test split has now been run once** and must be rotated before these numbers are published as current (see checklist).
- **The real-world set is now tuned.** The 10/10 came after fixing the misses it revealed. The unbiased figure is the blind one: 4 of 6 new CVEs.
- **Small sample:** 30 cases and 9 CVEs. Treat differences of one or two cases as noise.
- **Only Semgrep has been run so far.** Other scanners are TODO. They will each be run in their best documented offline configuration, and
  their maintainers will be invited to review the setup before publication.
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
- [ ] Employment-agreement check done (TASKS.md), and publishing under a personal account is OK.
- [ ] Semgrep Rules License v1.0 permits publishing results that use registry rules (TASKS.md).
- [ ] Competitor adapters built (Cisco, Snyk, mcp-redteam, valtik) and run in their best offline configuration; maintainers invited to review.
- [ ] Test split rotated: fresh test cases written **before** the final engine run, run exactly once, and that run published.
- [ ] Real-world set extended with CVEs not used for tuning (ground truth committed before scanning); report the blind number.
- [ ] Scoring-convention decision made (a second correct argument at a labelled sink currently counts as a FP).
- [ ] No unfixed third-party vulnerability is named or hinted at (07 responsible disclosure). The 12-server triage stays private.
- [ ] `npx mcpsafe` published, or the snippet removed; repo made public; corpus/LICENSE (CC-BY-4.0) added.
- [ ] Every number re-generated from a clean checkout with `npm run bench` and `npm run bench:realworld`, and the commit hash quoted.
- [ ] Competitor descriptions re-verified against their current docs (02 says: re-verify before any public claim).
