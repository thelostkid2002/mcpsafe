# 06 — Roadmap and kill criteria

Time budget: ~10–15 hrs/week. One 4-week "bet", then a decision.

## Week 1 — Validate + foundations
- 15 conversations: MCP server maintainers (GitHub), security engineers adopting MCP, 2–3 dev-tool startup founders.
  Questions: How do you vet MCP servers today? Have you been burned? What did the last scanner you tried get wrong? Would you
  put a scanner in CI? Who signs off on paying for security tooling?
- Repo scaffold, corpus schema, 6 CMDI-TS cases (3 vulnerable + 3 twins), harness skeleton.
- Exit check: ≥5 people say "I'd try this in CI" or name a concrete pain.

## Week 2 — Benchmark first
- Grow corpus to ~25 cases (TS heavy). Adapters for 3 competitors + Semgrep baseline. First scoreboard (competitors only).
- This alone is publishable ("How well do MCP scanners actually work?"), which de-risks the whole project.

## Week 3 — Engine v0 (TS/JS)
- tree-sitter TS front-end, MCP tool detection (official SDK), taint for CMDI, PATH, SSRF (intra + bounded inter-procedural).
- SARIF reporter. Target: ≥0.85 precision, ≥0.6 recall on `dev/` TS cases.

## Week 4 — Python + launch
- Python front-end (FastMCP + official SDK), SQLI and CODE classes, ~40 cases total, run on `test/` split.
- Scan the top ~50 public MCP servers; manually triage; responsibly disclose real bugs (see 07).
- Launch: blog post + leaderboard + `npx mcpsafe` + GitHub Action.

## Success metrics (end of week 4)
| Metric | Target |
|---|---|
| Precision on held-out test split | ≥ 0.85 |
| Recall on held-out test split | ≥ 0.60 and higher than every competitor |
| Real bugs found in public servers (confirmed by maintainers) | ≥ 3 |
| GitHub stars in 2 weeks after launch | ≥ 150 |
| Repos using the Action / weekly npm downloads | ≥ 20 / ≥ 200 |
| Inbound "can you audit our server / do you have a paid tier" | ≥ 3 |

## Kill / pivot criteria
- **Kill** if by end of week 4: precision < 0.7 *or* we don't beat at least 2 competitors on F1, *and* nobody in conversations shows real pain.
- **Pivot to benchmark-only** if the engine underperforms but the scoreboard gets traction: maintain MCP-Bench-Sec as the
  neutral standard and sell audits/consulting.
- **Pivot to rule packs** if a major vendor ships comparable taint analysis: publish Semgrep/CodeQL MCP packs and the corpus instead.
- **Graduate** (keep investing) if ≥3 paid pilots/audits or clear pull from a design partner within 60 days.

## Later phases (only if graduated)
- Phase 2 (months 2–3): phase-2 checks from the spec, Go support, VS Code extension, auto-fix suggestions, PR bot.
- Phase 3 (months 4–6): **continuous registry monitoring** (scan public MCP registries, publish trust scores and badges);
  paid private-repo tier; audit service.
- Phase 4: runtime policy proxy (execution boundaries for agents): stepping stone to "verifiably safe agents that touch money"
  (UPI agent payments, property-based and then formal verification of agent policies).
