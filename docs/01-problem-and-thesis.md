# 01 — Problem and thesis

## The problem
MCP (Model Context Protocol) lets AI agents call "tools" exposed by servers. Each tool takes arguments the
**LLM chooses**, and the LLM can be steered by prompt injection from any untrusted content it reads
(web pages, emails, tickets, files). So **every MCP tool argument is attacker-controllable input**, yet most MCP servers
are written as if their caller is trusted.

Evidence (vendor/aggregator figures, directional; see `08-research-notes-and-sources.md`):
- Endor Labs: in 2,614 MCP implementations, 82% use file operations prone to path traversal and 67% use code-injection-related APIs.
- 30+ MCP CVEs filed in Jan–Feb 2026 alone. CVE-2025-6514 (mcp-remote) scored CVSS 9.6 and the package had 437k+ downloads.
- Censys: ~12.5k internet-exposed MCP services, ~40% unauthenticated.
- GitGuardian: 24,008 secrets in MCP configs on public GitHub, 2,117 still valid.

## Why existing scanners aren't enough
The space is crowded (see `02-competitive-landscape.md`), but the tools are **shallow**:
- Many inspect only **tool descriptions/metadata** (tool poisoning) and not the code path behind the tool.
- Others use **regex/YARA** over source and flag every `exec(` regardless of whether user input reaches it, which gives high false positives.
- They **disagree with each other**. One third-party lab benchmark (windshock/mcpscan) found Cisco's YARA mode caught 1 of 24 planted bugs
  and Snyk/Invariant 4 of 24, with zero overlap. Another project claims Cisco's scanner had ~78% false positives on 106 public servers.
  Both are competitor claims. We will re-measure them ourselves in our benchmark.
- **Nobody publishes ground truth.** Every vendor benchmarks on its own private set.

## Thesis
1. **Precision wins adoption.** Dev tools that cry wolf get removed from CI. A scanner that reports only reachable
   source→sink paths, with the path shown, earns trust.
2. **Whoever owns the benchmark owns the narrative.** A public, labelled corpus plus leaderboard makes us the neutral
   referee. It's also free distribution: every vendor that wants to look good has to engage with it.
3. **Taint analysis is a skill ladder.** The same program-analysis muscles lead to the long-term goal:
   *verifiably safe agents that touch money* (agent runtime policy, then property-based testing, then formal verification).

## What we are NOT building (for now)
- Not a runtime proxy/firewall (later, maybe: see roadmap phase 3).
- Not a generic SAST tool. MCP-specific sources (tool handlers) are the whole point.
- Not LLM-first. An LLM may assist triage later (opt-in), but detections must be deterministic and reproducible.

## Riskiest assumptions (test these first)
| # | Assumption | How we test it | By |
|---|---|---|---|
| A1 | MCP server authors/teams care enough to add a scanner to CI | 15 conversations + GitHub PRs offering fixes | Week 1 |
| A2 | Taint analysis gives materially better precision than existing tools | Benchmark v0 results | Week 4 |
| A3 | Someone will pay (audits, private repos, monitoring) | ≥3 paid pilots/LOIs | Week 8 |
| A4 | A big vendor (Snyk/Cisco/Semgrep) won't ship equivalent taint coverage within ~6 months | Watch changelogs; differentiate via benchmark | Ongoing |
