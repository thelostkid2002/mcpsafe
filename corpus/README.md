# MCP-Bench-Sec corpus

Labelled MCP server cases for scoring scanners. Format and scoring rules: `docs/05-benchmark-spec.md`.

> **Every case here is deliberately vulnerable code. Never run it, never `npm install` / `pip install` inside it.**
> It is excluded from `tsc`, eslint, prettier, vitest and the npm package.

- `schema/`: JSON Schema for case metadata
- `dev/`: cases used during development
- `test/`: held-out split. **Never tune rules against it.**

## Labelling conventions
- `source.line`: the line where the tool argument enters the handler (parameter list or destructuring).
- `sink.line`: the line containing the dangerous call (`exec(...)`, `fs.readFile(...)`, ...).
- One label per distinct (tool, sink). If several arguments reach the same sink, label the one that is actually
  exploitable; mention the others in `notes`.
- Paths are relative to the case's `server/` directory.
- A safe twin is identical to its vulnerable case except for the fix (`-safe` suffix, same split, no labels).

`npm run corpus:check` validates all of this (schema, twins, label lines, syntax, no install scripts).

Licence: CC-BY-4.0 (see ADR-003).
