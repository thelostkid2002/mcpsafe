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
| `MCPSAFE-NET-001` | CWE-306 | MCP over HTTP binds all interfaces and auth is absent or fails open |
| `MCPSAFE-NET-002` | CWE-346 | MCP over HTTP binds loopback, has no auth, and no Host/Origin check applies |
| `MCPSAFE-NET-003` | CWE-942 | A wildcard CORS policy on an MCP HTTP endpoint with no auth |

**Precision choices.** Anything that might be auth counts as auth, so an unresolved host, an unknown middleware or an
unresolved auth function produces no finding. Two exceptions come straight from CVEs: middleware that can never reject,
and middleware that passes through when no key is configured, do not count as auth on all interfaces.

**SDK defaults are modelled, not assumed.** Node's `listen(port)` binds all interfaces. `createMcpExpressApp()` adds a
Host check for loopback only (read from the TS SDK source). Python `FastMCP` defaults to `127.0.0.1` and creates
`TransportSecuritySettings` for loopback hosts only since 1.23.0 (read from the source). We don't read the installed SDK
version, so a Python loopback FastMCP counts as protected unless the code opts out.

**Escalation.** If a project has a NET finding in a language, its `info` findings in that language go back to the rule's
severity, with the reason in the message. ADR-006's rule still decides what `info` means on servers that aren't exposed.
Severity stays unscored, so this can't move recall or precision.

## Not covered
Application-level auth logic (CVE-2026-54618, CVE-2026-77254) is not a transport shape. Reverse proxies and gateways are
invisible to a source scan, so a server meant to sit behind one reads as exposed: the finding says what to check.
Session-ID handling, TLS and Go/Rust/Java servers are out of scope.

## Consequences
- `npm run bench:realworld` and the corpus gain a class; CWE-306/346/350/942/1327 now map to `NET` for every adapter.
- New false-alarm risk: public-by-design remote servers. Measure on `bench:public` before quoting precision.
