# MCP-Bench-Sec corpus

Labelled MCP server cases for scoring scanners. Format and scoring rules: `docs/05-benchmark-spec.md`.

> **Every case here is deliberately vulnerable code. Never run it, never `npm install` / `pip install` inside it.**
> It is excluded from `tsc`, eslint, prettier, vitest and the npm package.

- `schema/`: JSON Schema for case metadata
- `dev/`: cases used during development
- `test/`: held-out split. **Never tune rules against it.**

Licence: CC-BY-4.0 (see ADR-003).
