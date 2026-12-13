# Testing mcpsafe (pre-release)

Thanks for helping test **mcpsafe**, a static security scanner for **MCP servers**. It follows each MCP tool argument
through the code and reports when it can reach:

- a **shell command** (command injection, CWE-78)
- a **file path** (path traversal, CWE-22)
- an **outbound URL** (SSRF, CWE-918)

It understands TypeScript/JavaScript (official MCP SDK, FastMCP for TS) and Python (official SDK's FastMCP,
standalone `fastmcp`, low-level `Server`).

**It only reads code. It never runs, installs or connects to the server it scans**, and a scan needs no network.

## 1. Install

Requires **Node.js 20 or newer** (`node --version`). Tested on macOS and Linux; Windows is untested.

**A. You received a file `mcpsafe-<version>.tgz`:**

```bash
npm install -g ./mcpsafe-0.0.0.tgz
```

```bash
mcpsafe version
```

`mcpsafe version` prints something like `0.0.0 (d58528c)`. Include it in every report. To uninstall later:
`npm uninstall -g mcpsafe`.

**B. You have access to the GitHub repo:**

```bash
git clone https://github.com/thelostkid2002/mcpsafe.git && cd mcpsafe
```

```bash
npm install && npm run build
```

Then use `node dist/cli.js` wherever this guide says `mcpsafe`.

## 2. Run it

```bash
mcpsafe scan /path/to/an-mcp-server
```

Point it at the folder of a server's source code (the repo root is fine; `node_modules`, virtualenvs and build output are
skipped). Useful options:

| Option | What it does |
|---|---|
| `--format text` | Human-readable (default): each finding with its path from tool argument to sink, plus a fix |
| `--format json` | Machine-readable: **attach this to bug reports** |
| `--format sarif` | SARIF 2.1.0 for GitHub Code Scanning |
| `--fail-on high` | Exit 1 only for findings at or above this severity (`info`, `low`, `medium`, `high`, `critical`; default `low`) |

Exit codes: `0` = no findings at/above `--fail-on`, `1` = findings, `2` = scanner error.

## 3. What to test

The most useful thing you can do is **scan real MCP servers you know well**, such as your own, your company's (only where you're
allowed to), or popular open-source ones, and **judge every finding**:

- **Real bug?** Could an attacker who controls the tool's arguments (e.g. via prompt injection in content the agent reads) actually
  reach that sink? If yes, see section 5 before you share any details.
- **False alarm?** Is the input validated before it reaches the sink (allowlist, containment check, schema), or can it not reach the
  sink at all? These are the most valuable reports: precision is the whole point of this tool.
- **Intended behaviour?** Some servers run commands or read files on purpose (e.g. a terminal tool). mcpsafe reports a flow as
  informational (`INFO`, "intended capability") when the argument is the whole path or command and nothing checks it. Tell us when
  that call is wrong in either direction: a real bug shown as informational, or an obvious feature still reported as a vulnerability.

**Missed bugs** are valuable too: a server you *know* is vulnerable (e.g. a past CVE) that mcpsafe stays silent on.

## 4. Known limitations (no need to report these)

- Only three classes so far: command injection, path traversal and SSRF. No SQL injection, code injection (`eval`), secrets or
  tool-description checks yet.
- **Validation done by overwriting an object field in place** (`opts.path = validate(opts.path)`, then reading `opts.path`) isn't
  recognised yet, so it can cause false alarms.
- **Two conditions that only make sense together** (`if (isTemp) unlink(path)` where `isTemp` implies `path` is a temp file) can cause
  false alarms.
- **Sinks inside third-party libraries** are only modelled for Node/Python built-ins, HTTP clients and GitPython.
- **Private-IP checks done by string** (`private-ip`, `is-ip-private` on a hostname) aren't treated as SSRF protection (they don't resolve DNS).
- **Numeric parameters declared through a `z.object({...})` schema constant** may still be treated as attacker-controlled strings.
- Intended capabilities are recognised only for paths and commands, and conservatively: any check on the argument (even a format
  check) keeps the finding at full severity. A server that *means* to confine paths but never checks them is shown as informational.
- The source line in a finding's path sometimes shows the tool as `'*'` when the name is only resolved later; the finding's message has the real name.

## 5. Reporting a bug

**If you have access to the GitHub repo:** open an issue using the **Bug report** template.
**Otherwise:** send the same information to the person who sent you mcpsafe.

Please include:

1. **`mcpsafe version` output** (e.g. `0.0.0 (d58528c)`)
2. **The exact command** you ran
3. **What you scanned:** a public repo URL **and commit**, or a **minimal code snippet** that reproduces it
4. **The output**, ideally `--format json` (it contains the full source-to-sink path)
5. **What's wrong:**
   - *False alarm:* why the code is actually safe (which check protects it)
   - *Missed bug:* which line is vulnerable and how the tool argument reaches it
   - *Crash or error:* the full error message

### Two rules

- **Never post details of a real, unfixed vulnerability in someone else's server in an issue or public place.** Report it privately
  to the mcpsafe maintainer instead. We follow coordinated disclosure: the server's maintainer is told first, privately.
- **Don't share code you're not allowed to share** (e.g. your employer's private code). A minimal snippet that reproduces the
  behaviour is better anyway.

---

### For the maintainer: making a tester build

```bash
npm pack
```

`npm pack` rebuilds first and produces `mcpsafe-0.0.0.tgz` (about 0.5 MB), which records the git commit (shown by `mcpsafe version`).
Build from a clean checkout of `main`, or the version shows `-dirty`.
