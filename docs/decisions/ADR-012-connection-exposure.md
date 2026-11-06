# ADR-012: Connection exposure rules (NET), and an exposed server has no intended capabilities

Status: Accepted · Date: 2026-11-06

## Context
Every rule so far asks one question: can a tool argument reach a dangerous call? That assumes the caller is the user's
own agent. An MCP server that listens on HTTP has a second question: **who can call it at all?**

A run of 2026 advisories is about only that: no inbound auth on all interfaces (CVE-2026-49257, CVE-2026-42856,
CVE-2026-57207, CVE-2026-44895), auth middleware that lets requests through (CVE-2026-54446, CVE-2026-114123), and missing
Host/Origin checks or wildcard CORS, including in the official SDKs (CVE-2025-66414, CVE-2025-66416, CVE-2026-42559,
CVE-2026-63118, CVE-2026-34237). 30 of the 69 servers in our private public set ship an HTTP transport.

It also undercuts ADR-006. A "run this command" tool is `info` because it is the tool's job *for its user*. When any web
page can call it, it is remote code execution. ADR-006 already lists remote transport as its known cost.

## Decision
A new class `NET`, purely structural (no taint), reported once per listener or CORS line:

| Rule | CWE | Reported when |
|---|---|---|
| `MCPSAFE-NET-001` | CWE-306 | MCP over HTTP binds all interfaces and auth is absent or fails open (high). Medium when it only defaults to loopback, its host is settable, and there is no effective auth |
| `MCPSAFE-NET-002` | CWE-346 | MCP over HTTP binds loopback, has no auth, and no Host/Origin check applies |
| `MCPSAFE-NET-003` | CWE-942 | A wildcard CORS policy on an MCP HTTP endpoint with auth absent or off by default |

**Why a medium state.** CVE-2026-57207 and CVE-2026-54446 default to `127.0.0.1` and still got CVEs, because their HTTP mode
has no auth at all and the host is one setting away from public. A parameter, settings field, flag or environment variable
is settable; a local constant is not.

**Precision choices.** Anything that might be auth counts as auth, so an unresolved host, an imported middleware or an
external auth helper produces no finding. The exceptions come straight from CVEs: middleware in the project that can never
reject, and checks that pass when no key is configured (`if (!secret) return true`), do not count as auth. Refusing to start
exposed without auth does count: it is the fix for CVE-2026-49257. FastAPI `Depends` counts only in the MCP route's own
module, since CVE-2026-55786 had auth on other routes while `/mcp` stayed open.

**SDK defaults are modelled, not assumed.** Node's `listen(port)` binds all interfaces. `createMcpExpressApp()` adds a
Host check for loopback only (read from the TS SDK source). Python `FastMCP` defaults to `127.0.0.1` and creates
`TransportSecuritySettings` for loopback hosts only since 1.23.0 (read from the source). We don't read the installed SDK
version, so a Python loopback FastMCP counts as protected unless the code opts out.

**Escalation.** If a project has a high NET finding in a language, its `info` findings in that language go back to the rule's
severity, with the reason in the message. ADR-006's rule still decides what `info` means on servers that aren't exposed.
Severity stays unscored, so this can't move recall or precision.

## Not covered
Application-level auth logic (CVE-2026-54618, CVE-2026-77254) is not a transport shape. Reverse proxies and gateways are
invisible to a source scan, so a server meant to sit behind one reads as exposed: the finding says what to check.
Session-ID handling, TLS and Go/Rust/Java servers are out of scope.

## Measured (2026-11-06)
- Blind batch from the GitHub Advisory Database: **6/14 sinks, 6/13 advisories**; 14/14 after tuning. Details in `docs/05`.
- Public set, hand-read: 18 findings in 10 of 69 repos: 5 real (high), 13 true but by design (12 medium, 1 low-impact CORS), 0
  false alarms left. The first run had 3 false alarms in 19, all fixed in this change, so this figure is tuned, not blind.
  Repos with no non-info finding go from 54 to 45: this class is noisier for a first-time user, even when every finding is true.
- The escalation changed nothing on the public set: none of its exposed servers has an `info` finding. It rests on tests.

## Consequences
- `npm run bench:realworld` and the corpus gain a class; CWE-306/346/350/942/1327 now map to `NET` for every adapter.
- A remote server that is public on purpose, or always sits behind a gateway, reads as exposed. Declared intent (TASKS) is
  the way out; until then the message says what to check.
- The real-world "still flagged after fix" total rises from 21 to 27: 6 NET sinks, all true (`docs/05`).
