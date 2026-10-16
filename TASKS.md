# TASKS — living backlog
Legend: [ ] todo · [~] in progress · [x] done. Keep the top section small; move finished items to "Done".

## Now (Week 1)
- [ ] Check employment agreement (moonlighting / IP assignment / conflict of interest) before publishing anything
- [ ] Validation: list 30 MCP server maintainers/security folks; message 15; log answers in `docs/09-interview-log.md`

## Next (Week 2)
- [ ] Adapters (pinned versions, Docker, no network): Cisco mcp-scanner (YARA), mcp-redteam --no-llm, valtik
- [ ] Check the Semgrep Rules License v1.0 allows publishing benchmark results that use registry rules
- [ ] Optional adapter: Snyk Agent Scan (needs SNYK_TOKEN; document limitations)
- [ ] First scoreboard markdown (competitors only); draft blog post outline

## Week 3
- [ ] tree-sitter TS front-end → IR lowering
- [ ] MCP tool detection: `server.tool`, `server.registerTool`, low-level `CallToolRequestSchema`
- [ ] Taint engine: intra-procedural → bounded inter-procedural with function summaries
- [ ] Specs: CMDI, PATH, SSRF sinks + sanitisers (TS/JS)
- [ ] Reporters: text, json, sarif (codeFlows)

## Week 4
- [ ] Python front-end (FastMCP / official SDK), SQLI + CODE classes
- [ ] Run on `corpus/test/`; publish numbers
- [ ] Scan ~50 public MCP servers; triage; responsible disclosure
- [ ] GitHub Action wrapper; npm publish; launch post + leaderboard

## Ideas / parking lot
- Before going public: flip repo visibility, enable private vulnerability reporting, add `corpus/LICENSE` (CC-BY-4.0)
- If cross-file resolution stalls in week 3: try the TypeScript compiler API (ts-morph) as the TS front-end
- Semgrep/CodeQL MCP rule packs as a distribution channel
- Registry monitoring and trust badges (phase 3)
- Cross-tool flows: untrusted tool output → another tool's sink (prompt-injection exfil chains)

## Done
- [x] Semgrep CE 1.181.0 baseline adapter, `p/default` pinned by hash, locked-down container; dev: 1 TP / 0 FP / 8 FN (2026-10-16)
- [x] Corpus v0: 30 cases (PATH + SSRF TS, first Python CMDI/PATH/SSRF), 12 in `corpus/test/`, 4 CVE-derived; `setup.py` hygiene check (2026-10-16)
- [x] Harness: `npm run bench` (adapter interface, CLI adapter w/ timeouts + exit-code handling, oracle sanity adapter, markdown scoreboard, crash ≠ no findings); 14 tests (2026-10-16)
- [x] `bench/score.ts`: SARIF → findings (CWE from tags/properties/taxa/relationships), strict ±2 / loose matching, per class×language metrics; 26 tests (2026-10-16)
- [x] Corpus schema, `npm run corpus:check` (schema, twins, label lines, syntax, hygiene), 6 CMDI-TS cases + validator tests (2026-10-16)
- [x] Parser spike: web-tree-sitter 0.27.1 + vendored TS/TSX/JS/Python grammars, hash/ABI tests; ADR-001 accepted (2026-10-16)
- [x] `git init`, .gitignore, SECURITY.md, LICENSE (Apache-2.0), TS scaffold (strict tsconfig, vitest, eslint+prettier, `src/cli.ts` stub), CI + Dependabot; private repo on GitHub (2026-10-16)
- [x] Ideation, competitive deep dive, re-scope to "taint scanner + public benchmark" (2026-10-15)
- [x] Project docs and CLAUDE.md (2026-10-15)
