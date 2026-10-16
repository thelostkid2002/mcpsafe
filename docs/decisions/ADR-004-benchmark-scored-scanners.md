# ADR-004: Only offline source-code scanners are scored

Status: Accepted · Date: 2026-10-16

## Context
MCP-Bench-Sec scores scanners on MCP server **source code**, offline and reproducibly (05, fairness rules: each tool's best
documented offline configuration). Some MCP security tools don't fit that:
- **Cisco mcp-scanner 4.8.6:** its offline YARA mode scans tool *descriptions* (live server or tool-definition JSON), not code.
  Its source-code "Behavioral Analyzer" uses LLM-powered alignment checking, which needs an API key and network and isn't deterministic.
- **Snyk Agent Scan:** needs a Snyk account and `SNYK_TOKEN` (hosted analysis).

## Options
1. Score them anyway (YARA on generated tool JSON, or the LLM mode with a key).
2. Leave them out of the scores and explain why in the write-up.

## Decision
Option 2 for Cisco mcp-scanner. A scanner is **scored only if it can scan source code offline and deterministically**. Tools built
for a different job (description/tool-poisoning scanning, hosted or LLM analysis) are listed with a one-line explanation instead of
a zero. Snyk Agent Scan is undecided (TASKS.md) and falls under the same rule unless a documented offline source mode exists.

## Consequences
- The scoreboard compares like with like, and nobody's tool is shown at 0 for a job it wasn't designed to do.
- Fewer scored competitors (currently mcp-redteam, valtik, Semgrep CE). Revisit if Cisco or Snyk ships an offline source-code mode,
  or if we add a separately labelled, non-offline track.
