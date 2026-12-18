# 03 — Product spec (MVP)

## MVP goal (4 weeks)
Ship (1) a CLI that finds the top-5 injection-class vulnerabilities in **TypeScript/JavaScript and Python** MCP servers
via taint analysis, and (2) **MCP-Bench-Sec v0**, a labelled corpus with a scoreboard comparing mcpsafe to ≥3 competitors.

## Users
- **Primary:** developers publishing MCP servers (OSS maintainers, dev-tool startups, API companies shipping official MCP servers).
- **Secondary:** security engineers at companies adopting MCP who want to vet third-party servers before allowing them.

## Sources (what counts as attacker input)
Arguments of MCP tool handlers registered via:
- TS/JS official SDK: `server.tool(name, schema, handler)`, `server.registerTool(name, config, handler)`,
  low-level `setRequestHandler(CallToolRequestSchema, handler)` → `request.params.arguments`.
- Python: `@mcp.tool()` / `@server.tool()` (FastMCP / official SDK), `@server.call_tool()` → `arguments` dict.
- Later: resource/prompt handlers, HTTP request bodies in streamable-HTTP transports, env/config (lower severity).

## MVP vulnerability classes (sinks)
| Class | ID prefix | CWE | Example sinks (TS/JS) | Example sinks (Python) |
|---|---|---|---|---|
| OS command injection | `CMDI` | CWE-78 | `child_process.exec/execSync`, `spawn(..., {shell:true})`, `execa` with shell | `subprocess.*(shell=True)`, `os.system`, `os.popen` |
| Path traversal | `PATH` | CWE-22 | `fs.readFile/writeFile/createReadStream/rm`, `fs/promises.*` | `open()`, `pathlib.Path.read_text/write_text`, `shutil.*`, `os.remove` |
| SSRF | `SSRF` | CWE-918 | `fetch`, `axios.*`, `http(s).request`, `got` | `requests.*`, `httpx.*`, `urllib.request.urlopen` |
| SQL injection | `SQLI` | CWE-89 | string-built queries into `pg`, `mysql2`, `better-sqlite3`, `knex.raw` | f-string/`%`/concat into `cursor.execute`, `sqlite3`, SQLAlchemy `text()` |
| Code injection | `CODE` | CWE-94/95 | `eval`, `new Function`, `vm.runIn*` | `eval`, `exec`, `pickle.loads`, `yaml.load` (unsafe loader) |

A tool annotated `readOnlyHint: true` whose argument chooses the path of a write (`writeFile`, `mkdir`, `rm`, `open(p, "w")`,
`Path.write_text`, a copy's destination, ...) is `MCPSAFE-PATH-002` (CWE-73, high) instead of PATH-001, even when the
path is confined: clients auto-approve read-only tools (ADR-014).

## Connection exposure (ADR-012)
Structural, no taint. Who can reach the server over HTTP?
| Rule | CWE | Reported when |
|---|---|---|
| `MCPSAFE-NET-001` | CWE-306 | Binds all interfaces with auth absent or fail-open (high); or loopback by default with a settable host and no effective auth (medium) |
| `MCPSAFE-NET-002` | CWE-346 | Loopback with no auth and no Host/Origin check (DNS rebinding) |
| `MCPSAFE-NET-003` | CWE-942 | Wildcard CORS with auth absent or off by default |

A high NET finding also raises that language's `info` findings to the rule's severity: an intended capability isn't one when
other people can use it.

## Sanitisers (cut the taint, which reduces FPs)
- PATH: `path.resolve` + `startsWith(allowedRoot)` check, `realpath` containment, allowlist lookup.
- SSRF: URL parsed + host allowlist check; private-IP blocking helper. A host check only covers the first URL: if the
  request then follows redirects (`requests` and `fetch` by default, httpx with `follow_redirects=True`, axios, got), the
  flow is reported as `MCPSAFE-SSRF-002` (medium) unless redirects are off, a hook checks every hop, or the final
  `response.url` is re-checked (ADR-013). Browser navigation behind an allowlist stays clean (ADR-009).
- SQLI: parameterised queries (placeholders + params array) are **not** sinks. A tool argument used as the *whole* statement
  (a raw-query tool) is an intended capability, not SQLI: only values spliced into SQL text are reported (ADR-005).
- CMDI: `execFile`/`spawn` **without** shell and with a fixed binary (args still checked for option injection → lower severity, phase 2).
- Generic: strict enum/regex validation in the zod/JSON schema (e.g. `z.enum([...])`, `pattern` that excludes `/..`), which counts as a sanitiser when provable.
- Regex checks (`RE.test(x)`, zod `.regex()`, Python `re.fullmatch`/`re.match`) clean only the classes the pattern leaves
  no characters for (`regexCleans` in `src/engine/core.ts`). Anchors alone prove nothing: `^.*$`, a negated class, the
  multiline flag and `^a|b$` clean nothing; `^[\w./-]+$` cleans CMDI but not PATH. A pattern the engine can't read (imported,
  built at run time) is still taken at its word.

## Phase-2 checks (not MVP)
Tool-poisoning text in descriptions · hardcoded secrets · over-broad filesystem roots ·
option/argument injection · prompt-injection-to-exfil paths (tool returns untrusted data that flows into another tool's sink) ·
dependency CVEs (e.g. vulnerable `mcp-remote`).

## CLI UX
```
mcpsafe scan <path> [--format text|json|sarif] [--fail-on info|low|medium|high|critical] [--strict]
                    [--lang ts,py] [--rules CMDI,PATH] [--baseline file.json] [--explain]
mcpsafe rules                # list rules with CWE / OWASP mapping
mcpsafe version
```
Exit codes: 0 = no findings at/above threshold, 1 = findings, 2 = scanner error. The default threshold is `low`.

**"No findings" never covers code that wasn't analysed.** A target with no source files (for example only `dist/`, which is
skipped) exits 2. A source file over 1 MB, an unreadable file or a file with syntax errors (tree-sitter drops what it can't
parse) is listed as a warning in text output, `errors` in JSON and `toolExecutionNotifications` in SARIF; `--strict` turns
any of them into exit 2. Not strict by default because the vendored TypeScript grammar still fails on some valid syntax
(about 1% of files on the public set, mostly tests; see TASKS.md).

**Severity `info` = intended capability (ADR-006).** A PATH or CMDI flow where the tool argument is the whole path or
command, with no server-chosen base and no check on the argument anywhere, is what a "save wherever you say" or "run
this command" tool does. It's reported, with the reason, at `info`: SARIF `note`, a separate section in text output, and
`--fail-on info` to gate on it. SSRF and CODE findings are never downgraded.

### Finding shape (JSON)
```json
{
  "ruleId": "MCPSAFE-CMDI-001",
  "severity": "critical",
  "cwe": "CWE-78",
  "owaspMcp": "MCP05",
  "message": "Tool 'run_git' argument 'branch' reaches child_process.exec without sanitisation",
  "tool": "run_git",
  "source": {"file": "src/index.ts", "line": 31, "param": "branch"},
  "sink":   {"file": "src/git.ts",  "line": 12, "call": "exec"},
  "path": [
    {"file": "src/index.ts", "line": 31, "note": "tool arg 'branch'"},
    {"file": "src/index.ts", "line": 34, "note": "passed to runGit(branch)"},
    {"file": "src/git.ts",   "line": 12, "note": "template string into exec()"}
  ],
  "confidence": "high",
  "fix": "Use execFile('git', ['checkout', branch]) and validate branch against /^[\\w./-]+$/"
}
```
An intended capability has `"severity": "info"` and an `"intendedCapability"` string saying why it reads as the tool's purpose:
```json
{ "ruleId": "MCPSAFE-PATH-001", "severity": "info", "intendedCapability": "The caller chooses the whole location: ..." }
```
SARIF: map `path` → `codeFlows`, rule metadata → `tool.driver.rules` with `helpUri` to docs.

## Non-functional requirements
- Offline, deterministic: same input gives the same output.
- Never executes target code; never installs target dependencies.
- Typical server (<5k LOC) scanned in <5 s on a laptop.
- Zero findings on all "safe twin" corpus cases is the precision bar for every rule.

## Out of scope for MVP
Go/Rust/Java/C# servers · IDE extension · hosted dashboard · auto-fix PRs · LLM triage.
