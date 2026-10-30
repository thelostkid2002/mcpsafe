# 12 — Market and readiness review (2026-10-31)

Two weeks into the 4-week bet (`06`). The question: is what we've built what the market needs, and is the product good
enough to launch? Evidence below; the verdict is at the end. Re-run this review before launch and at the week-4 decision.

## 1. Market: what changed since the October research (`02`)

| Change | What it means for us |
|---|---|
| **Academic study of 8 MCP scanners** ([arXiv 2607.11086](https://arxiv.org/html/2607.11086v1), Fudan, July 2026): average precision **45.5%**, average recall **24.2%** on a 10-CVE set; pairwise agreement 15.7%; "not yet reliable enough to support ecosystem-level security claims" | Confirms the problem (thesis 1) with independent numbers. Also means **we are not the first to measure scanners**: the launch can't claim "first public benchmark" |
| **Ant Group MCPScan** ([antgroup/MCPScan](https://github.com/antgroup/MCPScan), 228★): Semgrep taint rules + optional DeepSeek LLM stages. Best recall in the study (**74.3%**, precision 45.5%) | The closest competitor to our approach, and **not in our benchmark yet**. Its static stage runs without the LLM (`--no-monitor-desc --no-monitor-code`), so it fits ADR-004 |
| **MCP-BiFlow** ([arXiv 2605.07836](https://arxiv.org/abs/2605.07836v1), May 2026): MCP-aware inter-procedural taint, request- and return-side flows; 30/32 confirmed cases; 118 confirmed vulnerable paths in 87 of 15,452 servers | Academic proof that MCP taint analysis works at scale. Tool release status unknown. Their "return-side flows" are our parking-lot idea (cross-tool flows) |
| **New OSS taint scanners**: [badchars/mcp-security-scanner](https://github.com/badchars/mcp-security-scanner) (ts-morph taint, TS/JS, 6★), [AgentAuditKit](https://github.com/marketplace/actions/agentauditkit-mcp-security-scan) (Python AST taint, regex for TS, 12★) | "Taint for MCP" is no longer unique as a claim. Neither publishes precision/recall, so measurement still differentiates |
| **Neutral benchmarks appeared**: [mcp-sec-bench](https://github.com/falc0n007/mcp-sec-bench) (11 vulnerable + 4 benign Python servers, accepts adapters, 0★), [mcp-vulnlab](https://github.com/mriver15/mcp-vulnlab) | Thesis 2 ("whoever owns the benchmark") is contested, but these are small synthetic corpora scored by server+class. Ours is larger, location-scored, has safe twins, and has a **real-CVE set with pinned vulnerable/fixed commits (64 CVEs, 89 sinks)**, which nobody else has |
| Snyk Agent Scan moved to v0.6 (risk indicators for agents, skills, MCP servers); still config/description-focused | No change to A4 yet: no big vendor ships source-level MCP taint |

**Market verdict:** the *problem* is real and independently confirmed (scanners are noisy and miss known CVEs). The
*differentiation* has narrowed: taint analysis alone is not a moat, and "first benchmark" is not true. What is still
distinctive: a real-CVE regression set with fixed commits (it measures both recall and "still flagged after the fix"),
location-level scoring, and safe twins. Demand (A1, A3) is **still untested**: zero conversations logged.

## 2. Product: how good is it, measured

### Recall (strong)
| Set | mcpsafe | Best competitor scored |
|---|---|---|
| Dev corpus (90 cases, tuned) | 50/0/0 | — |
| Real-world 2026-10-17 batch, **blind** | 18/51 sinks, 13/35 CVEs | mcp-redteam 14/35 CVEs (blind run) |
| Real-world 2026-10-30 batch, **blind** | **18/28 sinks, 14/20 CVEs** | mcp-redteam 13/28 sinks, 11/20 CVEs |
| Real-world, all 64 CVEs (tuned) | 84/89 sinks | mcp-redteam 38/89 (2026-10-31 run, flow rule), Semgrep `p/default` 6/61, valtik 0/61 |
| Still flagged after the fix (lower is better) | 21 | mcp-redteam 43 |

Blind recall went 37% → 70% (CVEs) between batches. Part of that is the easier second batch (`05`). Not yet scored:
MCPScan, the two new taint scanners.

### Precision on real code (the weak spot)
Nothing in the benchmark measured it until now: the dev corpus is ours, and the real-world set only labels the CVE sinks.

**(a) Sample of real-world vulnerable commits.** 850 unlabelled non-info findings across 61 vulnerable commits; one
finding per repository, seeded random, 30 triaged by reading the code:

| Verdict | Findings | Shape |
|---|---|---|
| Real flaw | 14 | Mostly siblings of the CVE in the same repo (other shell strings, other unquoted paths, unrestricted-by-default fetch) |
| Intended capability, reported as high | 6 | "List/read/write the directory or file the caller names": should be informational (ADR-006) |
| False positive | 5 | Value from a service's reply or a command's output; sanitisers not recognised (separator replacement, `is_relative_to` in a returning loop, a short prefix under tmpdir) |
| Uncertain | 5 | Shell-quoted args re-shelled inside a container, numeric JSON-schema params with no runtime validation, chained flows through stored files |

Precision: **47%** strict (real only) to **67%** if intended capabilities count, 56–80% excluding the uncertain ones.
This sample is biased upwards: these repos are known to be vulnerable, and flaws cluster.

**(b) Unseen public code.** The private 69-repo public scan (2026-10-17 targets, same pinned commits), re-run with
today's engine (`5982469`). The 2026-10-17 verdicts were carried over by repo, argument and sink, and the 87 findings left
over were triaged by hand (private: `bench/results/public-scan-2026-10-31/`):

| | 2026-10-17 engine | Today |
|---|---|---|
| Repos with no high/medium finding | — | **54 / 69** |
| Findings (non-info) | 172 | 200 |
| Real | 9 (1 repo, + 1 unshipped) | 8 (same repo) + 2 unshipped |
| By design (the tool's documented job) | 64 | 63 |
| False alarm | 99 | **127** |

So on code we never tuned on, **about 1 in 20 reported findings is a real bug, about 1 in 3 is the tool doing its job,
and about 2 in 3 are false alarms.** The quiet part is good: 78% of repos get no finding at all. The 50 false alarms the
G7/G9/G11 fixes targeted are confirmed gone. But one new shape (an options object whose taint reaches fixed model-download
URLs and cache paths) adds 60 in a single repo, and service replies (G10) and "must match a DB row" keys (G14) still add
more. False alarms concentrate: 6 of the 15 repos with findings see only false alarms. That's exactly the first-run
experience that gets a scanner uninstalled.

### Product verdict
- **Recall is the strength** and beats every scanner we've scored, on blind data.
- **Precision is not yet at the level the product promises** ("high-precision", success metric ≥ 0.85). On unseen code most
  findings are either the tool's intended job or false alarms. This is the opposite of thesis 1, and it is the thing a
  user would notice in the first five minutes.
- The biggest single lever is **severity calibration of intended capabilities** (whole-path file tools, project-directory
  tools): they are real flows but read as false alarms when reported as high.

## 3. Against the week-4 success metrics (`06`)
| Metric | Target | Now |
|---|---|---|
| Precision, held-out test split | ≥ 0.85 | 0.78 (one run, stale; the split has no SQLI/CODE cases) |
| Recall, test split, above every competitor | ≥ 0.60 | 1.00 (same run) |
| Real bugs confirmed by maintainers | ≥ 3 | **0** (1 reportable repo found; its disclosure draft is **not sent**) |
| Conversations with "I'd try this in CI" / concrete pain | ≥ 5 of 15 | **0 conversations** |
| Stars, Action users, inbound | after launch | not launched |

Kill/pivot check (`06`): no kill trigger is met (precision on the test split > 0.7, and we beat ≥ 2 competitors), but the
third leg, "nobody in conversations shows real pain", **cannot be evaluated** because there have been no conversations.

## 4. Verdict and what to do next
1. **Validation is now the critical path, not the engine.** Run `10-validation-plan.md` this week: employer check on the
   targets, ~30 messages, log every reply in `09`. The engine has had two weeks; demand has had none.
2. **Send the one ready disclosure** (private, per `07`). It is the only route to the "real bugs confirmed" metric, and a
   credible story for outreach.
3. **Precision before launch**: calibrate intended-capability severity, then the FP shapes in section 2. Re-measure (b)
   after each change; a launch should quote unseen-code precision, not dev numbers.
4. **Benchmark MCPScan** (static mode) and the two new taint scanners on the real-world set. If MCPScan's recall is close
   to ours at similar precision, the differentiation is the benchmark, not the engine (the "benchmark-only" pivot in `06`).
5. **Reposition the launch narrative**: not "the first benchmark" but "the first benchmark scored on real CVEs at the
   vulnerable *and* fixed commit", citing the Fudan study as independent context.
