# 02 — Competitive landscape (as of October 2026)

> Re-verify before any public claim. This space moves weekly. Add new entrants at the bottom with a date.

## Summary
"Free MCP linter + GitHub Action + SARIF" is **table stakes**. At least 8 open-source tools offer it.
Differentiation has to come from **detection quality (precision/recall)**, **code-level data-flow**, and
**neutral, public measurement**.

## Big vendors
| Tool | What it does | Weakness / gap for us |
|---|---|---|
| **Snyk Agent Scan** (formerly Invariant Labs `mcp-scan`; repo redirects to `snyk/agent-scan`) | Broad auto-discovery of installed agent/MCP configs; tool-poisoning detection on descriptions; guardrail proxy heritage | Needs a Snyk account + `SNYK_TOKEN`; hosted analysis; focuses on descriptions/configs more than server source |
| **Cisco `mcp-scanner`** (+ `skill-scanner`) | YARA rules, optional LLM-as-judge, behavioural analyzers. Most feature-dense OSS option | Pattern-based. Reported low recall and high FP in third-party tests; LLM mode needs API keys |
| **Cisco × Galileo** (acquired; folded into Splunk) | Agent evals/observability | Runtime/eval, not source scanning |

## Open-source long tail (all launched 2026)
| Tool | Lang | Notes |
|---|---|---|
| `@syntrophy/mcp-scan` (Chris79OG) | TS | Source + live endpoint, SARIF, rule IDs MCP-xxx. Promises to stop if a major vendor ships equivalent |
| `mcplint-sec` | Py | Config-focused (Cursor/VS Code/Claude configs), CVE gates for LiteLLM, AIBOM. Claims "56% of 1,210 configs have a finding" |
| `valtik-mcp-security-scanner` (TreRB) | TS | Static, recognises SDK `server.tool()` / FastMCP decorators. Backed by **$3,500 fixed-price audits** (pricing signal) |
| `mcp-safeguard` | Py | Descriptions + credentials + endpoints; reports an SSRF CVE in Google's MCP Toolbox |
| `mcpguard` | Py | Config scanner, OWASP MCP Top 10 mapping, secret verification, auto-fix |
| `mcp-redteam` (m0rvayne) | Py | Deterministic + LLM behavioural; claims Cisco ~78% FP; Claude Code plugin |
| `agentgraph mcp-security-scan` | Py | Scans GitHub repos by name, score-based |
| `AgentShield` (aiconnai) | Rust | Offline, 12 detectors, VS Code extension |
| `bezoar` | Py | Agent supply chain (skills, plugins, MCP), offline by default |
| `mcp-guard` (windshock) | ? | Publishes a **recall/precision comparison** vs Cisco and Snyk (closest thing to a benchmark; small, self-run) |
| `agent-security-harness` | Py | **Dynamic** wire-protocol attack tests (MCP/A2A), not static |
| `sentinel-scan-cli` | ? | Narrow scope, OWASP tags |

## Adjacent
- **Generic SAST with taint**: Semgrep (Pro has cross-file taint), CodeQL, Snyk Code. These are powerful, but they don't model MCP
  tool handlers as sources out of the box. *Threat:* a Semgrep/CodeQL MCP rule pack could appear at any time.
  *Opportunity:* we could also publish CodeQL/Semgrep rule packs as a distribution channel.
- **Runtime/agent control**: Rein Security ($25M Series A, Oct 2026), Invariant guardrails. Enterprise-priced.
- **Manual audits**: Trail of Bits, Valtik ($3.5k/server), boutique firms.

## Our positioning
| Axis | Most tools | mcpsafe |
|---|---|---|
| Detection | Regex/YARA/LLM over text | Tree-sitter AST + intra/inter-procedural taint from tool args |
| Evidence | "Line 42 matches `exec`" | Full source→sink path with each hop |
| Measurement | Self-reported, private | Public labelled corpus + leaderboard incl. competitors |
| Network | Often needs API keys | Fully offline by default |

## Watchlist (check monthly)
Snyk Agent Scan changelog · Cisco mcp-scanner releases · Semgrep registry (search "mcp") · CodeQL packs ·
OWASP MCP Top 10 project · GitHub search `topic:mcp-security`.

## Added 2026-10-31 (see `12-readiness-review.md`)
| Tool / work | What it does | Relevance |
|---|---|---|
| **Ant Group MCPScan** ([repo](https://github.com/antgroup/MCPScan), 228★, Apache-2.0) | Semgrep taint scan of server source, then optional DeepSeek LLM stages (description check, flow verdict); JSON output | Closest to our approach; best recall (74%) in the Fudan study. **Add an adapter** (static stage only, LLM off) |
| **badchars/mcp-security-scanner** ([repo](https://github.com/badchars/mcp-security-scanner), 6★, MIT) | 55-tool MCP server + CLI; ts-morph taint from tool params to exec/fetch/fs/eval sinks (TS/JS); SARIF; offline | Another taint scanner; no published accuracy. Adapter candidate |
| **AgentAuditKit** ([Action](https://github.com/marketplace/actions/agentauditkit-mcp-security-scan), 12★, Apache-2.0) | 408 rules; Python `@tool` AST taint, regex sinks for TS/Rust; SARIF; offline | Adapter candidate |
| **Fudan MCPZoo study** ([arXiv 2607.11086](https://arxiv.org/html/2607.11086v1), July 2026) | 8 scanners on 37k servers; precision by manual sampling (avg 45.5%), recall on 10 CVEs (avg 24.2%) | Independent evidence that scanners are noisy; cite it. Not a reusable public benchmark (query interface only) |
| **MCP-BiFlow** ([arXiv 2605.07836](https://arxiv.org/abs/2605.07836v1), May 2026) | Academic bidirectional taint analysis for MCP servers; 30/32 confirmed cases; 118 vulnerable paths in 87 servers | Research competitor; release status unknown |
| **mcp-sec-bench** ([repo](https://github.com/falc0n007/mcp-sec-bench), MIT), **mcp-vulnlab** ([repo](https://github.com/mriver15/mcp-vulnlab)) | Small labelled corpora (11 + 4 benign Python servers; vulnlab similar) with scanner scoreboards, scored by server + class | "First public MCP scanner benchmark" is no longer true. Ours differs by real-CVE commits, location scoring and safe twins |
