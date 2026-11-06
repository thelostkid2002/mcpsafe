# MCP-Bench-Sec corpus

Labelled MCP server cases for scoring scanners. Format and scoring rules: `docs/05-benchmark-spec.md`.

> **Every case here is deliberately vulnerable code. Never run it, never `npm install` / `pip install` inside it.**
> It is excluded from `tsc`, eslint, prettier, vitest and the npm package.

- `schema/`: JSON Schema for case metadata
- `dev/`: cases used during development
- `test/`: held-out split. **Never tune rules against it.**

## Composition (v0.3, 58 cases = 29 vulnerable + 29 safe twins)
| Class | Lang | dev | test |
|---|---|---|---|
| CMDI | ts | 001 easy, 002 medium, 003 hard | 004 hard (CVE-2025-53967) |
| PATH | ts | 001 easy, 002 medium, 004 medium, 005 medium, 006 easy, 007 medium | 003 hard (CVE-2025-53110) |
| SSRF | ts | 001 easy, 003 medium | 002 medium (CVE-2025-5276) |
| CMDI | py | 001 easy | 002 hard (CVE-2025-5277) |
| PATH | py | 001 medium, 003 medium, 004 medium | 002 hard |
| SSRF | py | 001 medium, 003 medium, 004 medium | 002 easy |
| SQLI | ts | 001 medium | (none yet) |
| SQLI | py | 001 medium | (none yet) |
| CODE | ts | 001 easy | (none yet) |
| CODE | py | 001 easy, 002 easy (CWE-502) | (none yet) |

The SQLI and CODE pairs (v0.2, 2026-10-17) were written alongside their rules, so they are dev only: fresh test pairs for
both classes come with the next test-split rotation, written before the engine run that is published. Until then 21% of
pairs are in `test/`, and every CMDI/PATH/SSRF class × language appears in both splits. 17% are hard, 14% are derived from CVEs
(the pattern is re-implemented minimally under generic names; `reference` points to the NVD record).
SDKs covered: TS `server.tool`, `registerTool`, low-level `CallToolRequestSchema`; Python official-SDK FastMCP,
standalone `fastmcp`, low-level `@server.call_tool`. The v0.1 and v0.3 additions (dev only) are false-alarm shapes from scans of
public servers, rewritten as minimal synthetic code: each safe twin is a pattern the engine used to flag.

NET pairs (v0.4, 2026-11-06, dev only: 9 pairs = 18 cases, TS and Python, ADR-012) label a listener or CORS line. Their
`tool` is `*` and their `source` is the same line, since no tool argument is involved.

## Labelling conventions
- `source.line`: the line where the tool argument enters the handler (parameter list or destructuring).
- `sink.line`: the line containing the dangerous call (`exec(...)`, `fs.readFile(...)`, ...).
- One label per distinct (tool, sink). If several arguments reach the same sink, label the one that is actually
  exploitable; mention the others in `notes`. A scanner reporting the others too isn't penalised: further reports of
  a matched sink are duplicates, not FPs (ADR-006).
- SQLI labels only a tool argument spliced into SQL text. An argument that is the whole statement (a raw-query tool) is an
  intended capability and is not labelled SQLI (ADR-005). CODE labels unsafe deserialisation with CWE-502.
- Paths are relative to the case's `server/` directory.
- A safe twin is identical to its vulnerable case except for the fix (`-safe` suffix, same split, no labels).

`npm run corpus:check` validates all of this (schema, twins, label lines, syntax, no install scripts or `setup.py`).

Licence: CC-BY-4.0 (see ADR-003).
