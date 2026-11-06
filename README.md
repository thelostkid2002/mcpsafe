# mcpsafe (working name)

**High-precision security scanning for MCP servers, plus an open benchmark that keeps every scanner honest.**

> Status: pre-MVP. Engine v0 scans TS/JS and Python MCP servers for command injection, path traversal, SSRF, SQL and code injection, and for HTTP transports open to the network or to web pages. Start with `CLAUDE.md`, then `docs/`.

## Development
```bash
npm install
npm run check    # typecheck + lint + format check + tests
npm run dev -- version
npm run build    # emits dist/
```
Requires Node >= 20.

## The one-line pitch
Most MCP security scanners grep tool descriptions and flag everything. `mcpsafe` follows the data:
it traces what an MCP tool's arguments can reach (shell, filesystem, network, SQL, eval) and reports
only real, reachable paths. It ships alongside **MCP-Bench-Sec**, a public, labelled corpus and leaderboard
that measures every scanner's precision and recall.

## Usage
```bash
npx mcpsafe scan ./my-mcp-server                 # human-readable
npx mcpsafe scan ./my-mcp-server --format sarif  # GitHub Code Scanning
npx mcpsafe scan ./my-mcp-server --fail-on high  # CI gate
```

## Testing a pre-release build
See [TESTING.md](TESTING.md): install from a tarball or the repo, what to test, known limitations, and how to report bugs.

## Repo map
```
CLAUDE.md              # instructions for Claude Code (read first)
TASKS.md               # living backlog
docs/                  # thesis, competition, spec, architecture, benchmark, roadmap, GTM, research
docs/decisions/        # ADRs
src/                   # scanner (CLI stub so far)
corpus/                # labelled benchmark cases (never execute these)
bench/                 # harness + competitor adapters (empty)
```

## Licence (proposed)
Scanner: Apache-2.0. Benchmark corpus: CC-BY-4.0. See `docs/decisions/ADR-003-open-source-strategy.md`.
