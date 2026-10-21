# ADR-001: TypeScript + tree-sitter for the scanner

Status: Accepted · Date: 2026-10-15 · Accepted: 2026-10-16 (after the parser spike below)

## Context
Most MCP servers are TypeScript (official SDK) or Python (FastMCP). Target users install dev tools via `npx` or `uvx`.
The builder has no language preference, so the choice rests on technical and ecosystem fit only.

## Options
1. **TypeScript + tree-sitter.** `npx` distribution matches the MCP ecosystem; same language as most targets; tree-sitter covers TS and Python.
2. Python + tree-sitter/ast. Rich static-analysis libraries; competitors mostly Python; `uvx` distribution.
3. Java + tree-sitter/JavaParser. Mature tooling, but awkward distribution for this audience; JVM startup in CI.
4. Build on Semgrep/CodeQL rules only. Fastest, but no product moat and depends on others' engines.

## Decision
Option 1. Ship CodeQL/Semgrep rule packs later as an extra distribution channel (option 4 as a complement, not the core).

Bindings: **`web-tree-sitter` (WASM)**, not native `tree-sitter`. Grammars are **vendored as prebuilt `.wasm` files**
in `grammars/`, pinned by package version, ABI and SHA-256 in `grammars/manifest.json`.

## Spike results (2026-10-16)
- `web-tree-sitter@0.27.1` (pinned exactly) accepts grammar ABI 13–15. Vendored grammars:
  `tree-sitter-typescript@0.23.2` (typescript + tsx, ABI 14), `tree-sitter-javascript@0.25.0` (ABI 15),
  `tree-sitter-python@0.25.0` (ABI 15). All load and parse the fixtures in `test/fixtures/parse/` with no syntax errors,
  and function names come out as expected.
- The grammar npm packages run `node-gyp-build` on install, but their tarballs already ship the `.wasm` files.
  Vendoring them means users never run a native build, and we don't add those packages as dependencies.
  `web-tree-sitter` itself has no install script and no dependencies.
- Speed: a 9.1 MB / 201k-line JS file parses in ~1.2 s. This is far inside the <5 s budget for a typical (<5k LOC) server.
- Gotcha found: `new Parser()` throws until `Parser.init()` resolves. `src/parse/loader.ts` awaits it, and a
  cold-start test guards against regressions.
- `test/parse.test.ts` fails if a grammar's hash or ABI drifts from the manifest, or if `web-tree-sitter` changes version
  without the manifest being updated.

## Consequences
- Need to learn tree-sitter queries and write a small IR, which is valuable for the long-term formal-methods ladder.
- tree-sitter gives syntax only: no symbol or type resolution. Import/alias resolution and cross-file call
  following are ours to write. If that stalls in week 3, evaluate the TypeScript compiler API (ts-morph) as the TS
  front-end only, behind the same IR. That would be a new ADR, not an edit to this one.
- Updating a grammar is a manual, reviewed step (`grammars/README.md`), which suits reproducibility.
