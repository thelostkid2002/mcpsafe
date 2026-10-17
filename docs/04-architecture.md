# 04 — Architecture

## Pipeline
```
  target dir
     │
     ▼
 [1] Discovery ──► list of source files + language + package metadata (no installs, no execution)
     │
     ▼
 [2] Parse (tree-sitter) ──► AST per file (TS, TSX, JS, Python)
     │
     ▼
 [3] Index ──► symbol table: functions, imports/exports, aliases (e.g. `const {exec} = require('child_process')`)
     │
     ▼
 [4] MCP model ──► find tool registrations → handler functions → source params (+ schema info from zod/JSON schema)
     │
     ▼
 [5] Taint engine ──► propagate from sources through assignments, destructuring, template strings,
     │                 concatenation, function calls (inter-procedural, bounded depth), returns
     │                 stop at sanitisers; record hops
     ▼
 [6] Sink matcher ──► language-specific sink specs (data-driven YAML/TS tables per class)
     │
     ▼
 [7] Findings ──► dedupe, severity/confidence, fix hint ──► reporters: text | json | sarif
```

## Status of engine v0 (2026-10-16)
v0 skips the shared IR-lite: `src/engine/typescript.ts` and `src/engine/python.ts` each walk tree-sitter trees directly over a
shared taint model (`src/engine/core.ts`). Sanitisers are guards (`if (!check) return/throw`) reasoned about via the negated
condition: anchored-regex tests, allowlist membership, `basename(x) === x`, and containment checks that include a path separator.
Bare `startsWith(root)` is deliberately *not* a sanitiser (CVE-2025-53110). Function calls are analysed per call site
(memoised by argument taint, depth <= 6).
**Validator summaries:** a user function is summarised as a *predicate* (facts that hold on every truthy return, used
in guards and via boolean locals) or an *assert* (facts that hold on every normal return, used after a bare call), with
facts mapped back to parameters through local derivations. Only parameters tainted at the call site count as attacker data.
In assert mode, branches whose condition has no attacker data (e.g. `if root is None: return`) are ignored, i.e. a validator
is assumed to be configured; an early return that depends on the input still disqualifies it. The same applies to
predicates, but only for genuine configuration switches: the condition's variables must be compared with attacker data
elsewhere in the validator (an empty allowlist qualifies, an unrelated `process.env.UNSAFE` flag does not).
**Taint flags:** `viaShell` (after a shell's `-c`), `urlPathOnly` (placed after "<origin>/", ignored by SSRF sinks),
`nonString` (returned from a function declared to return Buffer/number/..., ignored by all sinks) and `inSql` (spliced into
literal text that reads as SQL, outside a whole-statement slot; the only taint SQLI sinks report, ADR-005). Per-call-site
memo keys include the flags. Call depth limit: 12.
**SQLI and CODE (2026-10-17):** database calls are matched by method name (`query`, `execute`, `prepare`, `all`, `raw`,
`$queryRawUnsafe`, ...; Python `execute`, `fetch`, `read_sql`, ...) unless the method is user code, which is analysed instead,
or the receiver is a regex. Tagged templates (`sql\`...\``) clear `inSql`, and so does a reported SQL call (each splice
is reported once, e.g. at `text()` rather than again at `conn.execute()`). Python `%` and `str.format` place values at their
placeholders, adjacent literals are one string, and driver escapers (`conn.escape`, `escapeId`, psycopg `sql.Identifier`)
clean SQLI. Anchored-regex checks clean CMDI, PATH, SQLI and CODE (not SSRF). CODE-001: `eval`, `Function`/`new Function`,
`vm.*`, Python `eval`/`exec`, sympy `sympify`/`parse_expr`. CODE-002 (CWE-502): `pickle`/`marshal`/`dill`/`jsonpickle`
loads and YAML loaders that build arbitrary objects (`yaml.Loader`, `UnsafeLoader`, `unsafe_load`).
**Control flow:** if/else branches run from the same environment and fall-through environments are merged (an assignment
in one branch no longer erases the other path's taint). Container writes (`push`/`append`/`set`, `xs[i] = v`) taint the
container. Object literals are field-sensitive (`{ url }` then `.url`), and closed when there is no spread.
**Static resolution** (syntax only) follows identifiers, object literals, imports, namespace imports and `.parse()`/`freeze()`
wrappers to recover tool names and schemas passed by reference, including re-export barrels.
**Module resolution:** relative imports, tsconfig `paths`/`baseUrl` (nearest tsconfig.json, JSONC, local `extends`), Python
src-layout packages. **Instances:** `new Cls()`, parameters declared as a user class (`svc: Service`), and variables a
closure captures from enclosing functions (TS and, since 2026-10-17, Python: a low-level `@server.call_tool()` handler
nested in `main()` that uses `db = Db(path)`). Extract the IR when a third language or shared rule logic makes the duplication hurt.

## Key design choices
- **Data-driven specs.** Sources, sinks and sanitisers are declared in `src/specs/<lang>/<class>.ts` (or YAML),
  not hard-coded in the engine. Adding a sink is a one-line change plus corpus cases.
- **Language front-ends share one IR-lite.** Each front-end (TS/JS, Python) lowers the AST into a small common
  representation: `Assign`, `Call`, `Return`, `Param`, `Member`, `TemplateConcat`. The taint engine works on that IR,
  so most logic is written once.
- **Bounded inter-procedural analysis.** Follow calls within the repo up to depth N (default 5); summarise functions
  (param→return / param→sink) and cache summaries. Unknown external calls: taint passes through to the return value
  (conservative) *except* known sanitisers.
- **Confidence levels.** `high` = direct, fully resolved path; `medium` = passes through an unresolved call or dynamic property;
  `low` = heuristic. `--fail-on` uses severity; the leaderboard reports both all and high-confidence-only.
- **Explainability first.** Every finding carries its hop path (maps to SARIF `codeFlows`).

## Proposed repo layout
```
src/
  cli.ts                  # arg parsing, exit codes
  discover.ts             # file walk, ignore node_modules/.venv/dist, language detection
  parse/                  # tree-sitter loaders + queries
    ts.ts  python.ts
  ir/                     # common IR types + lowering per language
  mcp/                    # tool-registration detection per SDK
    ts-sdk.ts  python-fastmcp.ts
  taint/                  # engine, function summaries, sanitiser logic
  specs/                  # sources/sinks/sanitisers per language & class
    ts/{cmdi,path,ssrf,sqli,code}.ts
    python/{cmdi,path,ssrf,sqli,code}.ts
  report/                 # text.ts json.ts sarif.ts
  rules.ts                # rule metadata (id, CWE, OWASP, severity, helpUri)
test/                     # unit tests (vitest)
corpus/                   # MCP-Bench-Sec (see 05-benchmark-spec.md)
  schema/case.schema.json
  dev/<case-id>/...       # used for development
  test/<case-id>/...      # held out; never tune against it
bench/
  run.ts                  # run all adapters over corpus → results/*.sarif
  score.ts                # match findings to labels → precision/recall/F1 tables
  adapters/               # mcpsafe.ts, cisco.ts, snyk.ts, mcp-redteam.ts, valtik.ts ...
  results/                # generated; commit only the summary markdown
docs/
```

## Tech choices (see ADRs)
- TypeScript + Node 20, tree-sitter grammars: `tree-sitter-typescript`, `tree-sitter-javascript`, `tree-sitter-python`.
- Vitest, eslint, prettier. Packaging: npm (`npx mcpsafe`). Later: a GitHub Action wrapper and Docker image.
- Competitor adapters run competitor CLIs **inside Docker** with no network where possible, outputs normalised to SARIF.

## Safety of the dev environment
Corpus code is deliberately vulnerable and must never run. Add `corpus/**` to `.npmignore`, exclude it from `tsc` and eslint,
and never `npm install` inside a case directory. Competitor scanners that "connect to live servers" must only be pointed at
servers started in an isolated container, and only in phase 2.
