# ADR-001: TypeScript + tree-sitter for the scanner

Status: Proposed (confirm in first Claude Code session) · Date: 2026-10-15

## Context
Most MCP servers are TypeScript (official SDK) or Python (FastMCP). Target users install dev tools via `npx` or `uvx`.
Builder is strongest in Java and comfortable with JS (React/Vue).

## Options
1. **TypeScript + tree-sitter.** `npx` distribution matches the MCP ecosystem; same language as most targets; tree-sitter covers TS and Python.
2. Python + tree-sitter/ast. Rich static-analysis libraries; competitors mostly Python; `uvx` distribution.
3. Java + tree-sitter/JavaParser. Builder's strongest language, but awkward distribution for this audience; JVM startup in CI.
4. Build on Semgrep/CodeQL rules only. Fastest, but no product moat and depends on others' engines.

## Decision
Option 1. Ship CodeQL/Semgrep rule packs later as an extra distribution channel (option 4 as a complement, not the core).

## Consequences
- Need to learn tree-sitter queries and write a small IR, which is valuable for the long-term formal-methods ladder.
- Native tree-sitter bindings can be painful to install; prefer `web-tree-sitter` (WASM) if native builds cause friction.
