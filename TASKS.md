# TASKS — living backlog
Legend: [ ] todo · [~] in progress · [x] done. Keep the top section small; move finished items to "Done".

## Now (Week 1)
- [x] Validation target list: 30 targets + first messages + give-first scans in `docs/11-validation-targets.md` (2026-10-16)
- [ ] Validation (plan: `docs/10-validation-plan.md`): employer-conflict check on the list, send ~30 messages for 15 calls, log in `docs/09-interview-log.md`, tally the exit check

## Next (Week 2)
- [ ] Decide on Snyk Agent Scan (needs `SNYK_TOKEN`; scored only with an offline source-code mode, per ADR-004)
- [x] Run competitor adapters on the real-world CVE set (`npm run bench:realworld -- --offline --adapter <name>`). Blind batch: mcpsafe 13/35 CVEs (8 clean), mcp-redteam 14/35 (2 clean), Semgrep 4/35, valtik 0/35 (2026-10-17)
- [ ] Check the Semgrep Rules License v1.0 allows publishing benchmark results that use registry rules
- [ ] Optional adapter: Snyk Agent Scan (needs SNYK_TOKEN; document limitations)
- [ ] First scoreboard markdown (competitors only); blog draft: `docs/drafts/benchmark-writeup.md` (fill the TODOs, work the checklist)

## Week 3

## Week 4
- [x] SQLI + CODE classes (engine + corpus): see Done (2026-10-17)
- [ ] Fresh SQLI/CODE test pairs (TS + Python, written before the engine run that is published) with the test-split rotation
- [ ] Run on `corpus/test/`; publish numbers
- [~] Scan ~50 public MCP servers; triage; responsible disclosure. Scan and first-pass triage done 2026-10-17 (notes kept private, outside the repo)
- [ ] GitHub Action wrapper; npm publish; launch post + leaderboard

## Next (real-world recall, from private triage 2026-10-16)
- [x] Real-world set grown by a blind batch (35 CVEs, 51 sinks, ground truth committed first): **18/51 sinks, 13/35 CVEs**; root causes in `docs/05-benchmark-spec.md` (2026-10-17). Gaps found there, by missed CVEs:
  - [x] `this.method(args)` called from a `setRequestHandler` handler registered inside a class: 6 of 7 CVEs closed (package-docs, godot, maigret, semgrep, sublinear, notebooklm); see Done (2026-10-23)
  - [ ] Decide: Puppeteer `page.goto` / Playwright navigation as SSRF sinks (a11y). Browser-automation servers navigate anywhere by design; ADR-006 never downgrades SSRF, so this needs a policy (ADR) before the sink
  - [x] Instances from factory functions (TS `const u = getX()`, Python `f = await get_fetcher(ctx) -> Fetcher`) and methods inherited from mixin/base classes: all 4 CVEs closed (mcp-atlassian ×3, token-optimizer); see Done (2026-10-24)
  - [ ] Python: `self.method()` from a tool nested in a method; DB helpers outside `SQL_METHODS` (`execute_query(session, sql, None)`, `execute_sql_query(sql=...)`) (doris ×2)
  - [x] Registration shapes: trailing options object after the handler (adb-mcp), local registration wrappers (mobile-mcp), call form `mcp.tool()(fn)` (mcp-kubernetes-server), name-keyed handler maps (browse-mcp): all 4 CVEs closed; see Done (2026-10-24)
  - [ ] Decide: model framework registries that speak MCP without the SDK (PraisonAI `@register_tool` + own JSON-RPC dispatcher, 2 CVEs)
  - [ ] Sinks: pathlib `Path.mkdir` (PATH; TS `fs.mkdir` done 2026-10-23); decide on library sinks seen in real CVEs: GitPython `repo.index.add`, Playwright `download.saveAs`/`storageState({ path })`, Puppeteer `page.goto`, SDK options carrying a host (`contentful-export`), openpyxl `save`
  - [ ] Precision: user-defined shell quoting (`"'" + s.replace(/'/g, "'\\''") + "'"`) as a CMDI sanitiser (magento2-dev-mcp fixed commit still flagged)
  - [ ] Real-world "still flagged after fix" is per file; match the labelled sink's line (or its moved equivalent) so a different sink in the same file doesn't count
  - [ ] The 2026-10-17 batch becomes development data as soon as any gap above is fixed: the next unbiased number needs another fresh batch (query and screening rules in `cases.json` → `screening`)
  - [ ] Option/argument injection rule (CWE-88, e.g. `git diff --output=`) so CVE-2025-68144 (and gemini-mcp-tool CVE-2026-0755, mcp-ssh GHSA-p4h8) can be scored
- [ ] Browser-automation precision (browse-mcp): a Playwright `page.evaluate(fn, arg)` result is the page's data, not an echo of `arg`; `new Function(expr)` passed to `page.evaluate` runs in the page, not in Node (CODE). Decide together with the Puppeteer/Playwright sink policy above
- [ ] Handler maps read no schema: numeric JSON-schema params (`type: 'number'`) of map-dispatched tools are still treated as strings
- [ ] CODE precision: `eval(s.match(/\d+[+\-*/]\d+/)[0])` evaluates only the matched digits and operator (sublinear `mathematicalProtocol`); the match of a regex without wildcards is constrained
- [ ] SSRF precision: `${config.registry}/${name}` (a configured base, the argument only in the path) is still reported (package-docs `npm-docs-integration.ts`)
- [ ] Dynamic `import()` in general evaluation is handled like `require`; `const { X } = await import('./m')` destructuring outside `new X()` sites is not resolved
- [ ] Field-sensitive sanitisation: `o.f = validate(o.f)` should clean later reads of `o.f` (FP-6; DesktopCommander write_pdf)
- [ ] Re-run the private 50-server scan with G7/G9/G11 fixed: confirm those 50 false alarms are gone, triage the other 49
- [ ] Python dict field sensitivity (`{"url": CONFIG_URL, "prompt": x}`, `{**opts, "prompt": x}`): Python dicts have none yet, G9 is TS only
- [ ] G11 leftovers (ADR-007): an injected parameter annotated with an SDK type (`service: Resource`), keyword injection in the middle of a signature
- [ ] zod schemas defined as `z.object({...})` consts/shapes: numeric params (e.g. Figma `depth`) still treated as strings
- [ ] Correlated branch conditions (`if (isTemporary) unlink(p)` where isTemporary implies p is a temp file) (FP-7)
- [ ] Decide: private-IP helper libraries (`private-ip` etc.) as SSRF sanitisers? (hostname-string checks, bypassable via DNS)
- [ ] Decide: report "unrestricted by default" config (empty allowlist = allow all) as informational instead of SSRF/PATH
- [ ] Intended capability, known cost (ADR-006): 3 of 28 detected real-world sinks are informational only (CVE-2025-68143, CVE-2026-54561, CVE-2026-61560): a whole caller-named path, no check, where the server should have confined it (a configured root such as `--repository`, or remote/HTTP mode). Keep such flows at full severity when the server has a confinement setting or a remote transport
- [ ] Raw-query SQL tools as informational SQLI (ADR-005 deferred it): needs a corpus labelling decision first, since reporting them adds findings in cases that don't label them
- [ ] G2 for Python: results of methods on third-party client instances (`client = SdkClient(); job = client.submit(q)`) still carry argument taint (TS done; Python needs a class-vs-function test that excludes stdlib such as `pathlib.Path`)
- [ ] Decide: should LLM/SDK responses built from attacker text (prompt-injection output) count as tainted? G2 treats SDK client results as trusted
- [ ] Informational "intended capability" rule/severity (DesktopCommander start_process, firecrawl_parse local file read; raw-query SQL tools, ADR-005)
- [ ] Python low-level `call_tool`: name the tool from `if name == "x":` branches (findings in nested handlers say tool `*`; TS already maps `case`/`!==`)
- [ ] Resource handlers as sources: a resource-template URI variable reached `PRAGMA table_info("${tableName}")` in one public DB server (resources are not modelled)
- [ ] Name the source argument through zod safeParse().data (reported as 'data', should be 'command')
- [ ] spawn(cmd) with an attacker-chosen program (no shell) is not flagged yet; decide on a rule
- [ ] Narrow taint through instances of external classes (git.Repo(p).git_dir) (FP-2)

## Ideas / parking lot
- Before going public: flip repo visibility, enable private vulnerability reporting, add `corpus/LICENSE` (CC-BY-4.0)
- If cross-file resolution stalls in week 3: try the TypeScript compiler API (ts-morph) as the TS front-end
- Semgrep/CodeQL MCP rule packs as a distribution channel
- Registry monitoring and trust badges (phase 3)
- Cross-tool flows: untrusted tool output → another tool's sink (prompt-injection exfil chains)

## Done
- [x] Registration shapes: the handler of `server.tool()` is its last function argument (a trailing `{ description }` may follow); local wrappers whose name parameter reaches `registerTool`/`tool` are followed to their call sites; Python `mcp.tool()(fn)` / `mcp.tool(name=...)(fn)` on nested, module and imported functions; functions stored under a declared tool name are tool handlers when a CallTool handler dispatches by a computed key. Precision fixes for code that became reachable: `path.basename(p)` is PATH-clean, `createHash().update(x).digest()` is clean, a `fetch()` response carries only the taint of a caller-chosen origin. +4 dev pairs written before the engine (cmdi-ts-007 adb-mcp, path-ts-009 mobile-mcp, cmdi-py-003 mcp-kubernetes-server, path-ts-010 browse-mcp; main misses all four): dev 35/0/0 on 64 cases. Real-world 41/61 → 46/61 sinks; 2026-10-17 batch 23/35 → 27/35 CVEs (tuned); only the 4 target rows change, still flagged after fix stays 9 (2026-10-24)
- [x] Factories and mixins: TS factories keep the returned instance or their declared class (`: Cls`, `Promise<Cls>`); Python factories annotated `-> Cls` / `Optional[Cls]`, inherited methods in C3 MRO order (a `Protocol` stub no longer shadows the mixin that implements it), `**dict` → `**kwargs` / named parameters, `*args`, per-key dict literals, comprehensions bind their loop variables before the body. Fix for a false negative exposed by #28: a validator summary mapped a fact about `options.operation` onto all of `options` (now only identifiers whose whole value flows). +2 dev pairs (cmdi-ts-006 from token-optimizer, path-py-005 from mcp-atlassian; main misses both): dev 30/0/0 on 56 cases. Real-world 37/61 → 41/61 sinks; 2026-10-17 batch 19/35 → 23/35 CVEs; across all 44 vulnerable commits only the 4 target repos gain findings (token-optimizer: 77 CMDI on the vulnerable commit, 0 on the fixed one) and one existing sink changes info → high because a factory-built sanitiser is now analysed (2026-10-24)
- [x] Class-based servers: handlers registered inside a class method get the instance as `this`; instance field classes (typed fields, `= new C()`, TS parameter properties, constructor `this.f = new C()` / `this.f = param`, untyped params from `new Cls(this)` / `new Cls(new D())` sites, classes destructured from `await import()`); dynamic `import('fs')`; `fs.mkdir`/`mkdirSync` PATH sinks; validator methods on instances (`this.isAllowed(p)`, `server.paths.validate(p)`) summarised with their `this`. Precision fixes for code that became reachable: `xs.map(() => '?')` returns the callback's value, `Object.keys` of a spread-free object literal is clean, `s.replace(/[^a-z0-9_-]/g, '_')` sanitises CMDI/SQLI (+PATH without `.`). +3 dev pairs (cmdi-ts-005 from the maigret shape, path-ts-008, sqli-ts-002; main's engine misses all three vulnerable cases): dev 28/0/0 on 52 cases. Real-world 28/61 → 37/61 sinks; 2026-10-17 batch 18/51 → 27/51 sinks, 13/35 → 19/35 CVEs (now tuned); still flagged after fix 7 → 8 (notebooklm, expected: containment is opt-in). Other findings on vulnerable commits: xcode-mcp 111 → 84, mcp-memory-keeper 6 → 1 (2026-10-23)
- [x] Precision gaps G7, G9, G11 from the private 50-server scan (the shapes behind 50 of its 99 false alarms). G7 validators that report through a result dict/object (`{"valid": False, "error": ...}` on the reject path, the caller returns early when the key is falsy; `v["valid"]`, `v.get("ok")`, `v.valid`), TS + Python; Python validator summaries no longer read attribute names as variables (a parameter `path` next to `os.path.realpath(root)`). G9 TS field sensitivity through object spread (`{ ...opts, prompt }` taints only `prompt`, other keys come from the spread objects; memo keys include per-field taints). G11 Python parameters injected by a decorator below `@tool`: leading unannotated parameters of an otherwise annotated signature; a decorator in the scanned code must pass the function extra arguments (ADR-007). With ADR-006: a guard on a user validator's verdict counts as a check, so a flawed validator (exists-only) is not downgraded to info. +4 dev pairs written before the engine (dev 25/0/0, no duplicates; main's engine on the same corpus: 25/4/0 + 1 duplicate), real-world unchanged and identical to main row by row (2026-10-16 batch 10/10 sinks, 9/9 CVEs; blind 2026-10-17 batch 18/51 sinks, 13/35 CVEs; 7 still flagged after the fix); the private scan has not been re-run (2026-10-17)
- [x] Scoring and intended capability (ADR-006): locations are scored, a second argument at a matched sink is a duplicate (neither TP nor FP), severity is never scored. PATH/CMDI flows where the argument is the whole value and is never checked are severity `info` (SARIF note, `--fail-on info`); SSRF/CODE never downgraded. Dev 21/0/0 unchanged, guard test on all labelled dev sinks; real-world detection unchanged (28/61 sinks, 7 still flagged after fix), 3 detected sinks only informational (2026-10-17)
- [x] SQLI + CODE rules: MCPSAFE-SQLI-001 (CWE-89, only values spliced into SQL text; a whole-query tool is an intended capability, ADR-005), MCPSAFE-CODE-001 (eval, Function, vm, Python eval/exec, sympy) and MCPSAFE-CODE-002 (CWE-502: pickle/marshal/dill/jsonpickle, unsafe YAML loaders). DB calls matched by method name, tagged templates and bound parameters are safe, driver escapers and anchored-regex checks clean SQLI/CODE. Python `%`/`str.format`/implicit concatenation, captured instances in nested handlers; memo keys include taint flags. 5 dev pairs written before the engine (dev 16/0/5 → 21/0/0), real-world 10/10 unchanged, 8 public DB servers: 2 real splices, 0 false alarms (2 FP shapes found and fixed: `regex.exec(sql)`, edits of the caller's own query) (2026-10-17)
- [x] Precision gaps G1-G6 from the 18-repo outreach scan: 26 findings in 5 repos (all false alarms) → 0. G1 `.replace`/`.rename` only on known Path values; G2 SDK client instances (`new X()` from a package) return service data, not argument echoes; G3 path-shape checks (`path.relative` containment, separator + `..` checks, normalised relative paths); G4 `TABLE.get(key)` on trusted data; G5 `any(host.endswith(s) for s in SUFFIXES)` with dot-prefixed suffixes; G6 `z.array(z.number())` and `number[]` params. +5 dev pairs; dev 16/0/0 (main's engine on the same corpus: 16/18/0), real-world 10/10 unchanged (2026-10-16)
- [x] TESTING.md + GitHub bug-report issue form; builds stamp the git commit into `mcpsafe version`; `npm pack` rebuilds first (2026-10-16)
- [x] Employment agreement checked: no IP-assignment clause covering side projects. Keep mcpsafe off work devices, work time and employer knowledge (2026-10-16)
- [x] Cisco mcp-scanner kept out of the scores (no offline source-code mode); rule recorded in ADR-004 (2026-10-16)
- [x] Competitor adapters: mcp-redteam 0.5.2 and valtik 0.2.0 in pinned, offline Docker images (`npm run bench:setup:competitors`). Test split: redteam P0.36/R0.71, valtik R0.00 (2026-10-16)
- [x] Default-export tool handlers (`export default function/arrow/identifier`) and GitPython sinks (`Repo.init`, `clone_from`, keyword args); real-world 8/10 → 10/10 (tuned) (2026-10-16)
- [x] Real-world set grown to 9 CVEs / 10 sinks (6 new, ground truth committed before scanning); measured once: 8/10, new CVEs 4/6 (2026-10-16)
- [x] Real-world recall 2/3 → 3/3: tsconfig `paths`/`baseUrl` aliases (JSONC, `extends`), class instances from declared parameter types and captured `new Cls()`, `await this.m<T>()` callee unwrapping, tool names through re-export barrels (2026-10-16)
- [x] Real-world recall 0/3 → 2/3: non-literal tool names (static resolution through consts/objects/imports/namespaces/`.parse()`), static methods (TS+Py), Python src-layout imports, branch merging, list/array mutation, field-sensitive object literals, `?`/`#` path-only URLs, nested-call origins (2026-10-16)
- [x] Real-world regression set `bench/realworld/` + `npm run bench:realworld` (3 CVEs, pre/post-fix commits pinned). Baseline recall 0/3 (2026-10-16)
- [x] SSRF ignores URL-path-only taint (positional); config-switch rule for predicates (narrow); Promise-executor predicates; depth 6 → 12; non-string return types. Real-world: 11 → 3 findings (2 intended, 1 FP), dev 9/0/0 (2026-10-16)
- [x] Recall: FastMCP `addTool` source, `export *` / `export { } from` re-exports, evaluated `shell` options, explicit `sh -c` argv (TS + Py) (2026-10-16)
- [x] Sanitiser summaries for user-defined validators (TS + Python; predicate/assert; relative_to). Real-world FPs on modelcontextprotocol/servers 13 → 0; dev unchanged 9/0/0 (2026-10-16)
- [x] Engine v0 (`src/engine/`): MCP tool detection (TS `tool`/`registerTool`/`CallToolRequestSchema`; Py FastMCP/`call_tool`), inter-procedural taint across files/classes/callbacks, guard sanitisers, zod-aware params; SARIF/JSON/text; dev P 1.00 R 1.00 (2026-10-16)
- [x] Semgrep CE 1.181.0 baseline adapter, `p/default` pinned by hash, locked-down container; dev: 1 TP / 0 FP / 8 FN (2026-10-16)
- [x] Corpus v0: 30 cases (PATH + SSRF TS, first Python CMDI/PATH/SSRF), 12 in `corpus/test/`, 4 CVE-derived; `setup.py` hygiene check (2026-10-16)
- [x] Harness: `npm run bench` (adapter interface, CLI adapter w/ timeouts + exit-code handling, oracle sanity adapter, markdown scoreboard, crash ≠ no findings); 14 tests (2026-10-16)
- [x] `bench/score.ts`: SARIF → findings (CWE from tags/properties/taxa/relationships), strict ±2 / loose matching, per class×language metrics; 26 tests (2026-10-16)
- [x] Corpus schema, `npm run corpus:check` (schema, twins, label lines, syntax, hygiene), 6 CMDI-TS cases + validator tests (2026-10-16)
- [x] Parser spike: web-tree-sitter 0.27.1 + vendored TS/TSX/JS/Python grammars, hash/ABI tests; ADR-001 accepted (2026-10-16)
- [x] `git init`, .gitignore, SECURITY.md, LICENSE (Apache-2.0), TS scaffold (strict tsconfig, vitest, eslint+prettier, `src/cli.ts` stub), CI + Dependabot; private repo on GitHub (2026-10-16)
- [x] Ideation, competitive deep dive, re-scope to "taint scanner + public benchmark" (2026-10-15)
- [x] Project docs and CLAUDE.md (2026-10-15)
