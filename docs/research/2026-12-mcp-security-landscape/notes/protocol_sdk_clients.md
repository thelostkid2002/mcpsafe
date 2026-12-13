# MCP security outside individual servers: protocol, SDKs, clients, tooling (1 Oct to 13 Dec 2026)

Method and conventions
- Primary data comes from the GitHub security advisories of each repo (`gh api /repos/<repo>/security-advisories`) and the GitHub Advisory Database (`/advisories?affects=`), queried 2026-12-13. Two dates exist for many items: the repo advisory's publish date and the reviewed global GHSA date, which is often 1 to 3 weeks later. Both are given where they differ ("repo / GHSA").
- "NEW" means not in `docs/08-research-notes-and-sources.md` or ADR-012. Those files cite only CVE-2025-66414 (TS), CVE-2025-66416 (Python), CVE-2026-42559 (Rust), CVE-2026-63118 (Ruby) and CVE-2026-34237 (Java) for SDKs, plus CVE-2025-6514 (mcp-remote). Every item below dated Oct to Dec 2026 is NEW.
- Items before 1 Oct 2026 are labelled CONTEXT.
- Secondary sources (blogs, trackers) disagreed on CVE numbers and dates several times. Where a claim rests only on a secondary source, it says so.

## Q1. Which CVEs/advisories hit MCP SDKs, clients, inspectors and proxies (Oct to Dec 2026)?

### Takeaway
There were about 70 advisories in 10 weeks. The official SDKs (TS, Python, Java, C#, Rust, Go, PHP) and MCP Inspector had their biggest disclosure wave yet, and it was dominated by four classes:
1. OAuth trust: the server picks the authorization server or token endpoint, tokens are accepted for the wrong audience, and cross-origin redirects carry credentials.
2. Session and tenant isolation.
3. Unbounded resource use.
4. Inspector RCE through OAuth and MCP Apps.

Clients (VS Code, Cursor, Claude Code, OpenCode) were mostly hit by "malicious MCP server or prompt injection to code execution" chains. The OAuth authorization URL reaching a shell recurred (the CVE-2025-6514 pattern) in Inspector and OpenCode. No new mcp-remote advisory was found.

### Cited Findings

**Official TypeScript SDK (`@modelcontextprotocol/sdk` v1, split v2 packages `client`, `server`, `node`, `express`, `hono`)**
- CVE-2026-104850 / GHSA-6qxp-vccf-f47h, high 7.5 (CWE-345/522). The OAuth client could send credentials to an authorization server chosen by the MCP server. Affects sdk >=1.12.0 <1.31.0; fixed in 1.31.0 and client 2.2.0. Repo 2026-09-30 / GHSA 2026-10-06. [GHSA](https://github.com/advisories/GHSA-6qxp-vccf-f47h); [repo advisory](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-6qxp-vccf-f47h); [write-up: "The MCP Server Chose the Token Endpoint. Two Official SDKs Trusted It."](https://hackernoon.com/the-mcp-server-chose-the-token-endpoint-two-official-sdks-trusted-it)
- CVE-2026-111767 / GHSA-22jm-h49p-29qw, high 8.6 (CWE-639/862). Experimental tasks were not tied to the session that created them, so one client could access another's tasks. Affects sdk >=1.24.0 <1.32.0; fixed in 1.32.0. Repo 2026-10-02 / GHSA 2026-10-20. [GHSA](https://github.com/advisories/GHSA-22jm-h49p-29qw)
- CVE-2026-111770 / GHSA-jm63-cq47-j5jp, high 7.7 (CWE-362). Shared transport or server instances delivered one HTTP client's messages to another. Affects `@modelcontextprotocol/server` >=2.0.0 <2.3.0. A secondary source says stdio and sdk >=1.26.0 are not affected, and that 2.3.0 now refuses shared instances, so the fix needs a code change. Repo 2026-10-15 / GHSA 2026-10-20. [GHSA](https://github.com/advisories/GHSA-jm63-cq47-j5jp); [secondary summary](https://axis-intelligence.com/research/ai-model-vulnerability-tracker/mcp-sdk/)
- CVE-2026-111771 / GHSA-rvq5-wwqv-78pq, medium 6.8 (CWE-863). Server bearer authentication accepted tokens issued for another service (no audience/resource binding). Affects sdk >=1.6.0 <1.32.0, server <2.3.0 and express <2.0.2. Repo 2026-10-05 / GHSA 2026-10-20. [GHSA](https://github.com/advisories/GHSA-rvq5-wwqv-78pq)
- CVE-2026-111769 / GHSA-6prh-2h8m-c8cw, medium 6.5 (CWE-200). HTTP client transports and OAuth requests followed cross-origin redirects and re-sent custom headers and bodies. Affects sdk <1.32.0 and client <2.3.0. Repo 2026-10-02 / GHSA 2026-10-20. [GHSA](https://github.com/advisories/GHSA-6prh-2h8m-c8cw)
- CVE-2026-111768 / GHSA-46jr-4wx8-v453, high 7.5 (CWE-770). One request within the default size limit could exhaust memory during validation. Fixed in sdk 1.32.0 and server 2.3.0. GHSA 2026-10-20. [GHSA](https://github.com/advisories/GHSA-46jr-4wx8-v453)
- GHSA-f897-62hf-6gxq (no CVE), high 7.5. HTTP server transports did not limit body size or JSON-RPC batch length. Fixed in sdk 1.30.1, server and node 2.1.0, and hono 2.0.1. Repo 2026-10-15 / GHSA 2026-10-27. [GHSA](https://github.com/advisories/GHSA-f897-62hf-6gxq)

**Official Python SDK (`mcp`)**
- CVE-2026-115563 / GHSA-qx49-fqc8-xw99, high 7.5. The same server-chosen-authorization-server credential leak as in TS. Affects mcp >=1.9.1 <1.30.0 and 2.0.0a1 to <2.2.0. Repo 2026-09-28 / GHSA 2026-11-19. [GHSA](https://github.com/advisories/GHSA-qx49-fqc8-xw99); [upgrade note](https://agentbeam.com/blog/mcp-python-sdk-three-advisories-1-30-0-2-2-0)
- CVE-2026-116684 / GHSA-w4fh-qvv9-3v23, medium 6.8. Bearer auth accepted tokens issued for a different resource server. GHSA 2026-10-27. [GHSA](https://github.com/advisories/GHSA-w4fh-qvv9-3v23)
- CVE-2026-116685 / GHSA-5h93-6whr-6q8j, medium 5.9. Cross-origin redirects carried custom headers and bodies. GHSA 2026-10-27. [GHSA](https://github.com/advisories/GHSA-5h93-6whr-6q8j)
- CVE-2026-116686 / GHSA-rwrf-2pqf-9j8j, medium 6.5 (CWE-918). The client fetched server-chosen `$ref` URLs while validating tool results against output schemas, which is client-side SSRF. GHSA 2026-10-27. [GHSA](https://github.com/advisories/GHSA-rwrf-2pqf-9j8j)
- CVE-2026-59951 / GHSA-84m7-p3x7-pcfv, 7.5. Streamable HTTP sessions were never reclaimed by default. GHSA 2026-10-15. [GHSA](https://github.com/advisories/GHSA-84m7-p3x7-pcfv)
- All five above are fixed in mcp 1.30.0 and 2.2.0.
- CVE-2026-109527 / GHSA-fmmv-w9g8-j3gc, high 7.5. HTTP transports and OAuth endpoints read bodies with no size limit. Fixed in 1.29.1 and 2.1.0. Repo 2026-09-30 (CONTEXT/boundary). [repo advisory](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-fmmv-w9g8-j3gc)

**FastMCP (`fastmcp`, Python, de facto framework)**
- GHSA-vqqp-x5qm-5qp4, medium 5.9. Client wrappers built M2M OAuth providers without issuer binding, so the client secret could be redirected to an attacker-advertised authorization server. Fixed in 4.1.2. 2026-10-23. [GHSA](https://github.com/advisories/GHSA-vqqp-x5qm-5qp4)
- GHSA-7xgj-8392-5q4r, medium 6.8. Post-transform component authorization was skipped on direct calls. Fixed in 3.4.10 and 4.1.2. 2026-10-23. [GHSA](https://github.com/advisories/GHSA-7xgj-8392-5q4r)

**Java SDK (`io.modelcontextprotocol.sdk:mcp-core`)**, all repo 2026-10-20, fixed in 0.18.5 and 1.1.5
- GHSA-hp8w-r5wh-cw9q, high 7.1. The default stateless Servlet transport parsed JSON-RPC regardless of Content-Type, so a web page could send a `text/plain` `no-cors` `tools/call` without a CORS preflight and the server executed the tool (browser cross-origin tool calls). [repo advisory](https://github.com/modelcontextprotocol/java-sdk/security/advisories/GHSA-hp8w-r5wh-cw9q)
- GHSA-2hm9-qff2-hrpj, high. Unbounded session retention allowed an initialize-flood DoS. [repo advisory](https://github.com/modelcontextprotocol/java-sdk/security/advisories/GHSA-2hm9-qff2-hrpj)
- GHSA-w83x-jw8h-w4rj, medium 5.3. Raw handler exception messages and cause chains were returned to the peer. [repo advisory](https://github.com/modelcontextprotocol/java-sdk/security/advisories/GHSA-w83x-jw8h-w4rj)

**C# SDK (`ModelContextProtocol.AspNetCore`)**
- GHSA-x863-g495-4cjc, high 7.5. Session-to-user binding used only the NameIdentifier, `sub` or UPN claims. An authenticated principal with none of them collapsed to `null`, like an anonymous user, which allowed MCP session hijacking. Fixed in 1.4.2 and 2.3.1. 2026-11-03. [repo advisory](https://github.com/modelcontextprotocol/csharp-sdk/security/advisories/GHSA-x863-g495-4cjc)

**Rust SDK (`rmcp`)**
- GHSA-c9xm-49cp-xcr9, medium (CWE-918). The OAuth client fetched server-controlled `resource_metadata` URLs. Fixed in 2.0.0. GHSA 2026-10-02. [GHSA](https://github.com/advisories/GHSA-c9xm-49cp-xcr9)
- GHSA-5p52-q7pq-9fq2, medium. An incomplete fix of the above: the SSRF filter checked host strings, not resolved addresses. Fixed in 3.7.0. 2026-10-22. [repo advisory](https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-5p52-q7pq-9fq2)
- GHSA-4432-vg92-fqh6, high 7.5. Unauthenticated, unbounded `tool_schemas` cache growth gave remote DoS. Fixed in 3.6.0. 2026-10-20. [repo advisory](https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-4432-vg92-fqh6)
- GHSA-c9f9-cp8h-jcj5, medium 6.5. Unbounded response-body buffering in Streamable HTTP clients. Fixed in 3.9.0. 2026-11-05. [repo advisory](https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-c9f9-cp8h-jcj5)
- CONTEXT (Sept 2026): CVE-2026-63127 (missing resource-field validation in Protected Resource Metadata discovery, 8.2), CVE-2026-63128 (session-table leak DoS, 7.5) and CVE-2026-64684 (headers leaked on cross-origin redirect). [GHSA-33f5-2c5q-wgwj](https://github.com/advisories/GHSA-33f5-2c5q-wgwj); [GHSA-9pj6-vhgr-3mwh](https://github.com/advisories/GHSA-9pj6-vhgr-3mwh); [GHSA-9g45-5xwm-f3wc](https://github.com/advisories/GHSA-9g45-5xwm-f3wc)

**Go SDK**
- GHSA-gmc3-mcxv-gqgv, low. HTTP client transports and OAuth requests followed cross-origin redirects, forwarding headers and bodies. Fixed in 1.9.0. 2026-12-08. [repo advisory](https://github.com/modelcontextprotocol/go-sdk/security/advisories/GHSA-gmc3-mcxv-gqgv)

**PHP SDK (`mcp/sdk`)**
- GHSA-f4rf-6ghj-mhr6, low 3.7. OAuth middleware endpoints bypassed body limits, allowing unauthenticated memory exhaustion. Fixed in 0.9.0. 2026-11-10. [repo advisory](https://github.com/modelcontextprotocol/php-sdk/security/advisories/GHSA-f4rf-6ghj-mhr6)

**Other SDKs**
- The Ruby, Kotlin and Swift SDKs had no published advisories in the window (repo advisory lists checked 2026-12-13). [ruby-sdk advisories](https://github.com/modelcontextprotocol/ruby-sdk/security/advisories)

**FrontMCP (third-party TS SDK)**
- CVE-2026-67532 / GHSA-hvvp-67p3-j379, high. JWT issuer and audience validation bypass in `@frontmcp/auth` and `@frontmcp/sdk`. 2026-12-11. [GHSA](https://github.com/advisories/GHSA-hvvp-67p3-j379)

**MCP Inspector (`@modelcontextprotocol/inspector`, v1 line 1.0.x and v2 line 2.x)**: 24 advisories between 2026-10-21 and 2026-12-11. None has a CVE ID in the repo record.

Critical and high:
- GHSA-4fc4-wcmh-4g86, critical 9.6. A malicious MCP OAuth callback could append `transport=stdio` and command parameters to Inspector's callback URL, switching the transport and executing arbitrary local commands (RCE). Affects 0.13.0 to 1.0.2; fixed in 1.0.3. 2026-10-21. [repo advisory](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-4fc4-wcmh-4g86)
- GHSA-6x67-4w4w-9f3w, critical 9.6. A remote MCP App, running in a sandbox on the proxy's own origin, could steal the proxy auth token and execute local commands. The Origin check was bypassed because same-origin requests send no Origin header. Fixed in 1.0.3. 2026-10-21. [repo advisory](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-6x67-4w4w-9f3w)
- GHSA-q978-78c7-phqw, high 8.8. On Windows and WSL, a server-chosen OAuth authorization URL was placed inside a PowerShell double-quoted string, so `$(...)` subexpressions ran (RCE). Fixed in 2.12.0. 2026-10-21. [repo advisory](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-q978-78c7-phqw)
- GHSA-vcc9-3xgm-p9v4, high. An incomplete fix for CVE-2025-49596 (DNS rebinding): the Origin middleware trusted requests with no Origin header, so a rebinding site could steal the API token and stored OAuth tokens. Fixed in 2.12.0. 2026-10-21. [repo advisory](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-vcc9-3xgm-p9v4)
- GHSA-wmjf-2m46-2352, high 7.5. Missing authentication for a critical function. Fixed in 1.0.3. 2026-10-21. [repo advisory](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-wmjf-2m46-2352)

Medium and low (November to December), in four groups:
- MCP Apps sandbox escapes:
  - GHSA-h9j8-vj8g-v3gg (CSP escape via frame navigation, 2026-11-05)
  - GHSA-v2hc-926m-x3hr (frame navigated to an attacker origin, 2026-12-05)
  - GHSA-6977-jcvm-w66h (sandboxed views could call `visibility: ["model"]` tools, 2026-12-11)
- server.json import and elicitation:
  - GHSA-rwv7-mh2c-ff2p (unvalidated `runtimeArguments` in server.json import, and an unvalidated URL scheme in URL elicitation, 2026-11-05)
  - GHSA-pp85-586h-2m95 (env defaults such as NODE_OPTIONS change the reviewed command, 2026-11-12)
- SSRF, redirects and OAuth:
  - GHSA-f6mc-jg3x-vq53 (cross-origin redirect leaks Authorization and Cookie headers)
  - GHSA-fvg8-f358-w2c8 (SSRF in fetchGuard)
  - GHSA-v2gx-m79c-pvxj (NAT64 prefix bypass of the OAuth destination guard)
  - GHSA-29xf-gpc8-j9v3 (enterprise-auth redirect credential forwarding and plaintext HTTP)
  - GHSA-3jj9-6p6m-3m96 (token revocation skipped)
- Malicious-server DoS: GHSA-2fw8-7jmw-r937 (ReDoS), GHSA-9w48-x22j-rrm7, GHSA-3xgv-mvj6-g78r, GHSA-m5pj-3536-3xcp and GHSA-77rc-j3p4-jpf5.
- Other:
  - GHSA-2mr9-588x-f57x (terminal C1 control injection)
  - GHSA-2rq8-f55p-j2jp (proxy token leaked to a query-controlled origin)
  - GHSA-5572-x678-xmv8 (authorization bypass in paths.ts)

The latest fixed versions are 1.0.8 (v1 line) and 2.19.0 (v2 line). [Inspector advisory list](https://github.com/modelcontextprotocol/inspector/security/advisories)

**VS Code / Copilot (MCP-related subset)**
- Patch release 1.141.1, 2026-10-13:
  - CVE-2026-102851 / GHSA-qghm-w43w-vx8v, medium. Security feature bypass via shared MCP sandbox permission approvals. [advisory](https://github.com/microsoft/vscode/security/advisories/GHSA-qghm-w43w-vx8v)
  - CVE-2026-102232 / GHSA-fq62-m6f5-c7h9, high. RCE via custom hook edits in the Copilot harness. A secondary source says it needs prompt injection plus agent interaction plus a build. [advisory](https://github.com/microsoft/vscode/security/advisories/GHSA-fq62-m6f5-c7h9); [secondary](https://safeguard.sh/resources/blog/vs-code-1-141-1-copilot-agent-mcp-sandbox-workspace-trust)
  - The same release fixed CVE-2026-102238 (critical 9.6, path traversal and workspace trust bypass). [advisory](https://github.com/microsoft/vscode/security/advisories/GHSA-pc77-xwc5-p6jp)
- Patch release 1.145.3, 2026-11-10:
  - CVE-2026-120779 / GHSA-66hq-jw93-462h, high 8.3. RCE via MCP elicitation notifications: a malicious server's elicitation fallback notification rendered a command link. [advisory](https://github.com/microsoft/vscode/security/advisories/GHSA-66hq-jw93-462h)
  - CVE-2026-119983 / GHSA-4x35-6qr8-ww48, high 7.7. RCE via unvalidated MCP (legacy) SSE endpoints supplied by a remote server. [advisory](https://github.com/microsoft/vscode/security/advisories/GHSA-4x35-6qr8-ww48); [issue #347428](https://github.com/microsoft/vscode/issues/347428)
  - CVE-2026-114171 / GHSA-crhv-2887-p3xr, high 7.7. RCE via malicious MCP installation links. [advisory](https://github.com/microsoft/vscode/security/advisories/GHSA-crhv-2887-p3xr)
  - CVE-2026-120782, medium 6.8. Command execution via agent-originated local commands. [advisory](https://github.com/microsoft/vscode/security/advisories/GHSA-w9fm-7vcm-cvq4)
- Patch release 1.149.1, 2026-12-08:
  - CVE-2026-139932 / GHSA-79rc-jp25-34c5, high 8.2. Agent network policy bypass for reserved localhost subdomains. [advisory](https://github.com/microsoft/vscode/security/advisories/GHSA-79rc-jp25-34c5)
  - CVE-2026-139930, high. Task-label collision bypass in the agent's Create-and-Run-Task tool. [advisory](https://github.com/microsoft/vscode/security/advisories/GHSA-7qfr-jccp-vwq6)
- CONTEXT: CVE-2026-41613, an MCP install dialog that hid env and header fields, fixed in 1.119.1 per a secondary source. [lumichats summary](https://lumichats.com/blog/mcp-security-flaw-2026-cursor-vscode-claude-code-windsurf-all-affected-what-you-must-know)
- Copilot in Visual Studio (not VS Code), CVE-2026-103572, 8.8. A path-comparison quirk let writes to `.mcp.json` bypass Copilot's confirmation. Fixed in the 2026-10-13 Patch Tuesday. Secondary source only; I did not open MSRC. [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-launch-path-rce-opencode-copilot-20261/)

**OpenCode (Anomaly), no CVE**
- A malicious remote MCP server's OAuth authorization endpoint reached PowerShell through an old `open` package on Windows and WSL. It triggers on `opencode mcp auth` and gives RCE; Pillar proposed 9.8.
  - Affects 1.0.137 to 1.18.32; fixed silently in 1.18.33 on 2026-09-28.
  - Reported 2026-08-29, disclosed 2026-10-19, covered 2026-10-22.
  - Same pattern as CVE-2025-6514 (mcp-remote) and Inspector GHSA-q978-78c7-phqw.
  - [The Hacker News](https://thehackernews.com/2026/10/opencode-flaw-lets-malicious-mcp.html)

**Claude Code / Claude Desktop** (from the anthropics/claude-code advisories; none MCP-specific except where noted)
- CVE-2026-103435 / GHSA-5j29-h97v-84ch, high. Arbitrary file write via write-time symlink following. Fixed in 2.1.129. 2026-10-05. [advisory](https://github.com/anthropics/claude-code/security/advisories/GHSA-5j29-h97v-84ch)
- CVE-2026-86063 / GHSA-pq7j-f95f-qfcv, high. Plugin commit-SHA pin bypass installs attacker code (plugins can bundle MCP servers). Fixed in 2.1.179. 2026-10-09. [advisory](https://github.com/anthropics/claude-code/security/advisories/GHSA-pq7j-f95f-qfcv)
- CVE-2026-88066 / GHSA-4p2j-qj3c-6x84, high. Claude Desktop runs a malicious git executable through its search path. Fixed in 1.8089.0. 2026-10-13. [advisory](https://github.com/anthropics/claude-code/security/advisories/GHSA-4p2j-qj3c-6x84)
- CVE-2026-88968 / GHSA-5xjx-9qx6-jcrv, high. A TOCTOU race in the Edit tool writes outside the workspace. Fixed in 2.1.251. Repo 2026-10-26 / GHSA 2026-11-09. [GHSA](https://github.com/advisories/GHSA-5xjx-9qx6-jcrv)
- CONTEXT, secondary source only: Claude Agent SDK (Python), CVE-2026-96620, 9.2 (CVSS 4). Argument injection through the `resume` option could load an attacker MCP config. Fixed in 0.2.121; first published around 2026-09-12. Not verified against a primary advisory. [invadel](https://invadel.com/blog/claude-code-mcp-vulnerabilities-october-2026/)

**Cursor**
- GHSA-9c7f-cw7v-hw39, high 7.8. Extension signature verification was bypassed for off-marketplace installs. Fixed in 3.32.25. 2026-12-04. Not MCP-specific. [advisory](https://github.com/cursor/cursor/security/advisories/GHSA-9c7f-cw7v-hw39)
- CONTEXT: DuneSlide CVE-2026-50548/50549 (prompt injection through MCP to RCE, Cato AI Labs, disclosed 2026-07-01, 9.8). Sources disagree on whether Cursor 3.0 fixed them. [Hive Security](https://hivesecurity.gitlab.io/blog/duneslide-cursor-ide-prompt-injection-rce/); [SC World](https://www.scworld.com/news/cursor-vulnerability-enables-stealthy-rce-via-indirect-prompt-injection)

**Gateways and proxies**
- mcp-remote: no advisories on GHSA in the window. The only one is CVE-2025-6514 (2025-07-09, CONTEXT). [GHSA query](https://github.com/advisories?query=mcp-remote)
- LiteLLM (an LLM gateway with MCP gateway features): CVE-2026-114612 (9.9, privilege escalation to proxy admin via salt-key reuse) and GHSA-g5ff-637f-6q2m (8.1, local file read), both 2026-10-27. The advisories do not tie them to MCP. [GHSA-7hp6-4w63-5g45](https://github.com/advisories/GHSA-7hp6-4w63-5g45); [GHSA-g5ff-637f-6q2m](https://github.com/advisories/GHSA-g5ff-637f-6q2m)

### Inferences
- The SDK wave repeats one cross-SDK pattern. The same bug classes appear in several language SDKs within weeks:
  - The MCP server dictates where the client sends its OAuth credentials (TS, Python, FastMCP, Rust).
  - Bearer tokens are accepted without an audience check (TS, Python, FrontMCP).
  - Credentials are forwarded on cross-origin redirects (TS, Python, Go, Rust, Inspector).
  - Sessions are unbounded (Python, Java, Rust).

  This looks like a coordinated audit or a variant-hunt across `modelcontextprotocol/*`; the matching wording of the titles supports that. No primary source says so.
- Directly relevant to mcpsafe's NET rules (ADR-012):
  - Java's text/plain `no-cors` cross-origin tool call is a CORS/Origin class that ADR-012 lists as out of scope (Java servers).
  - TS CVE-2026-111770 (shared server or transport instance across HTTP clients) is a structural shape a static scan could detect in server code.
  - Audience-less bearer auth (CVE-2026-111771, CVE-2026-116684) means "auth present" under ADR-012 can still be broken auth on older SDK versions.
  - DNS-rebinding fixes keep coming back incomplete (Inspector GHSA-vcc9-3xgm-p9v4 trusts a missing Origin header). That supports judging Host/Origin checks by what they let through, not by their presence.
- Client RCE comes mostly from three surfaces: OAuth URL handling (open/PowerShell), UI rendering of server-controlled text (elicitation, MCP Apps iframes, install links), and config writes (`.mcp.json`, hooks). It is not tool-description poisoning as such.

### Gaps
- NVD records and CVSS for the Inspector advisories: none had a CVE ID in the repo records as of 2026-12-13.
- No primary source for the Gemini CLI, Windsurf, ChatGPT connectors or Codex in the window. The google-gemini/gemini-cli repo has no published GHSA, and openai/codex has one, outside the window. Their security disclosures may live elsewhere (Google VRP, vendor bulletins), which I did not search.
- I did not open MSRC for CVE-2026-103572 (Visual Studio Copilot); the claim rests on a CSA research note.
- I did not check Windsurf/Cognition, JetBrains, Zed, Cline or Continue advisories.

## Q2. Security-relevant changes in the MCP specification or official SDK defaults

### Takeaway
No new spec version shipped in the window. The current version is still 2026-07-28 (CONTEXT, shipped 2026-07-28), and the next is scheduled for 2027-03-30 under a new six-month release train (announced 2026-11-11). Security-relevant changes to SDK defaults arrived through the advisory fixes:
- body and batch limits
- refusing shared server or transport instances (TS 2.3.0)
- audience-checked bearer auth
- issuer binding in OAuth clients
- no header forwarding on cross-origin redirects
- Content-Type enforcement in Java

### Cited Findings
- CONTEXT, the 2026-07-28 spec (2026-07-28):
  - Stateless core: the `initialize` handshake and the `Mcp-Session-Id` header are removed.
  - Required `Mcp-Method` and `Mcp-Name` routing headers; servers reject requests where headers and body disagree.
  - Clients MUST validate RFC 9207 `iss` before redeeming a code (SEP-2468).
  - Client credentials are bound to the issuing authorization server (SEP-2352).
  - `application_type` in Dynamic Client Registration (SEP-837).
  - DCR deprecated in favour of Client ID Metadata Documents.
  - An Enterprise-Managed Authorization extension.
  - [MCP blog, 2026-07-28 spec](https://blog.modelcontextprotocol.io/posts/2026-07-28/); [4sysops summary](https://4sysops.com/archives/2026-07-28-model-context-protocol-mcp-stateless-multi-round-trip-routable-headers-authorization-hardening/); [Stacktree changelog](https://stacktr.ee/blog/mcp-2026-spec-changes)
- One analysis argues that 2026-07-28 "moves the security boundary to the server": with sessions gone, per-request auth and authorization fall to the server. [oktsec](https://www.oktsec.com/research/mcp-2026-07-28-security-boundary)
- The SDK OAuth advisories (CVE-2026-104850, CVE-2026-115563, FastMCP GHSA-vqqp-x5qm-5qp4) are the implementation side of SEP-2468/SEP-2352 issuer binding. SDKs released before the fixes let the server choose the authorization server or token endpoint. [GHSA-6qxp-vccf-f47h](https://github.com/advisories/GHSA-6qxp-vccf-f47h); [GHSA-vqqp-x5qm-5qp4](https://github.com/advisories/GHSA-vqqp-x5qm-5qp4)
- 2026-11-11, "A More Predictable Release Cycle for MCP":
  - Releases twice a year (last Tuesday of March and September), with eight-month cycles overlapping by two months.
  - Unfinished proposals slip to the next release rather than delaying it.
  - Next spec targeted for 2027-03-30.
  - The process is formalised in SEP-3398.
  - [MCP blog](https://blog.modelcontextprotocol.io/posts/mcp-release-cycle/); [SEP-3398](https://modelcontextprotocol.io/seps/3398-release-cycle-updates)
- 2026-11-10, "Exploring File Uploads and Downloads in MCP": an exploratory post. Its security content was not checked. [MCP blog index](https://blog.modelcontextprotocol.io/)
- 2026-10-30, the Ruby SDK reached Tier 1 under the SDK tiering scheme. [MCP blog index](https://blog.modelcontextprotocol.io/)
- CONTEXT: "Tool Annotations as Risk Vocabulary: What Hints Can and Can't Do" (2026-03-16) and "Enterprise-Managed Authorization" (2026-06-18) are the most recent security-tagged posts. No security-tagged post appeared between 1 Oct and 13 Dec 2026. [MCP blog index](https://blog.modelcontextprotocol.io/)
- Default changes visible in fix notes:
  - TS `@modelcontextprotocol/server` 2.3.0 refuses shared instances, a breaking change. [secondary](https://axis-intelligence.com/research/ai-model-vulnerability-tracker/mcp-sdk/)
  - Java mcp-core 0.18.5 and 1.1.5 stop parsing non-JSON Content-Types. [repo advisory](https://github.com/modelcontextprotocol/java-sdk/security/advisories/GHSA-hp8w-r5wh-cw9q)
  - Python 1.30.0 reclaims idle Streamable HTTP sessions by default. [GHSA-84m7-p3x7-pcfv](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-84m7-p3x7-pcfv)

### Inferences
- For a static scanner, pinned SDK versions now carry real meaning. A server on TS sdk <1.32.0 or Python mcp <1.30.0 has audience-less bearer auth and unbounded sessions, whatever its own code does. That argues for a dependency-version check alongside ADR-012's structural rules. ADR-012 currently says "we don't read the installed SDK version".
- Signing and provenance of servers or tool definitions is still absent from the spec. I found no SEP on it in the window.

### Gaps
- I did not read the full 2026-07-28 changelog page on modelcontextprotocol.io. The authorization details come from the blog and secondary summaries; some describe the release candidate rather than the final text.
- I could not confirm whether elicitation or MCP Apps security requirements changed in the window. The VS Code and Inspector bugs suggest client guidance on rendering server text may follow.
- No information found on any tool-definition signing, rug-pull or "tool pinning" SEP.

## Q3. MCP governance and official Registry security vetting

### Takeaway
No governance change in the window. MCP has been under the Agentic AI Foundation (Linux Foundation) since 2025-12-09 (CONTEXT). A secondary claim that the foundation was "established September 2026" conflicts with the official blog and looks wrong.

The official MCP Registry had a burst of 10 security advisories (2026-11-27 to 2026-12-06), all about publisher authentication and namespace ownership, not content vetting. The most serious let a third party publish under another publisher's name (fixed in v1.8.22). I found no evidence that the Registry scans or vets server code.

### Cited Findings
- "MCP joins the Agentic AI Foundation", 2025-12-09 (CONTEXT). [MCP blog index](https://blog.modelcontextprotocol.io/); [Windows Forum on AAIF](https://windowsforum.com/news/aaif-linux-foundation-governance-for-agentic-ai-with-mcp-goose-and-agents-md.396177/)
- Conflicting claim: one secondary page says the foundation was established in September 2026 and took over the registry from Anthropic. It contradicts the official 2025-12-09 post. [Daily AI World](https://dailyaiworld.com/blogs/agentic-ai-foundation-mcp-open-governance-reshapes-ai-protocols); contradicted by [MCP blog index](https://blog.modelcontextprotocol.io/)
- Governance-related in the window: the release-cycle change (2026-11-11) names release managers per cycle (Luca Chang joins David Soria Parra and Den Delimarsky). [MCP blog](https://blog.modelcontextprotocol.io/posts/mcp-release-cycle/)
- CONTEXT: AAIF published a 2026-07-28 migration guide. [AAIF blog](https://aaif.io/blog/mcp-2026-07-28-whats-changing-and-how-to-migrate)
- Registry advisories (repo `modelcontextprotocol/registry`):
  - GHSA-gffq-g4jm-4rph, high 7.1, 2026-12-06. An authentication weakness let a third party publish listings or versions, or change their status, under another publisher's name. Fixed in v1.8.22. Details withheld; "not aware of any abuse"; publishers are told to check their listings for versions they did not publish. [repo advisory](https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-gffq-g4jm-4rph)
  - GHSA-6whf-f7gm-x9cg, medium, 2026-11-27. Control of an org's GitHub Pages site was accepted as domain proof and granted registry publishing rights for the org's namespace. Fixed in v1.8.1. [repo advisory](https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-6whf-f7gm-x9cg)
  - GHSA-wqm4-g6j3-7272, medium. `mcp-publisher login` could leave credentials in the project directory. Fixed in 1.6.0. [repo advisory](https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-wqm4-g6j3-7272)
  - GHSA-hmqx-f27x-7xgw, medium 4.3. A listing could block another publisher from listing the same remote endpoint. [repo advisory](https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-hmqx-f27x-7xgw)
  - Six low-severity items: OIDC claim panics, duplicate ownership checks, metadata size, multiple "latest" versions. [Registry advisories](https://github.com/modelcontextprotocol/registry/security/advisories)
- Registry size, from one author's crawls: about 38,672 active servers in October 2026 and 61,146 latest records on 2026-11-10. Unverified single source. [AI Agents Info](https://www.aiagentsinfo.com/reports/mcp-next-6-months)
- The Inspector now imports `server.json` (the registry format). Two advisories show registry metadata as an attack surface: `runtimeArguments`, identifiers and env defaults such as NODE_OPTIONS change what a reviewed command runs. [GHSA-rwv7-mh2c-ff2p](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-rwv7-mh2c-ff2p); [GHSA-pp85-586h-2m95](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-pp85-586h-2m95)
- The CSA advises organisations to keep their own curated registry of security-reviewed servers, which implies the public registry does not vet. [CSA guide](https://labs.cloudsecurityalliance.org/agentic/agentic-mcp-security-best-practices-v1/)

### Inferences
- Registry trust is namespace and identity based (who may publish under `io.github.org/*` or a domain), and that layer just had a high-severity hole. Nothing scores what a server does. That gap is where a scanner or benchmark "referee" could plug in, for example as a registry-adjacent scan badge. This is my inference; no source proposes it.

### Gaps
- No primary statement found on whether the official Registry plans malware or security scanning. I did not search registry GitHub discussions or roadmap issues.
- I did not check whether anyone abused GHSA-gffq-g4jm-4rph; the advisory says no known abuse.

## Q4. New real-world incidents of client-side attack classes (tool poisoning, rug pulls, shadowing, confused deputy, token passthrough)

### Takeaway
I found no newly documented in-the-wild tool-poisoning, rug-pull or cross-server-shadowing incident dated Oct to Dec 2026. The reference in-the-wild case is still postmark-mcp (September 2025, CONTEXT).

The window's real-world items are vulnerabilities, not incidents:
- Confused-deputy and token-misdirection bugs in SDK OAuth clients.
- "Malicious server to client RCE" chains (OpenCode, Inspector, VS Code elicitation, SSE and install links).
- A registry impersonation hole with no known abuse.

### Cited Findings
- Confused deputy / token passthrough class:
  - SDK OAuth clients sent credentials to a server-chosen authorization server (TS CVE-2026-104850, Python CVE-2026-115563, FastMCP GHSA-vqqp-x5qm-5qp4).
  - SDK servers accepted tokens minted for other resources (CVE-2026-111771, CVE-2026-116684; FrontMCP CVE-2026-67532 on 2026-12-11).
  - [GHSA-qx49-fqc8-xw99](https://github.com/advisories/GHSA-qx49-fqc8-xw99); [GHSA-w4fh-qvv9-3v23](https://github.com/advisories/GHSA-w4fh-qvv9-3v23); [GHSA-hvvp-67p3-j379](https://github.com/advisories/GHSA-hvvp-67p3-j379)
- Rug-pull enabling (malicious or later-compromised remote server attacking the client):
  - OpenCode's OAuth RCE explicitly covers a server "later taken over, or whose domain changes hands". [The Hacker News, 2026-10-22](https://thehackernews.com/2026/10/opencode-flaw-lets-malicious-mcp.html)
  - VS Code CVE-2026-120779 (elicitation) and CVE-2026-119983 (SSE endpoint) are server-to-client RCE. [GHSA-66hq-jw93-462h](https://github.com/microsoft/vscode/security/advisories/GHSA-66hq-jw93-462h)
- Session hijack across users: the C# SDK (GHSA-x863-g495-4cjc, 2026-11-03), TS tasks not bound to the session (CVE-2026-111767) and TS shared instances (CVE-2026-111770). [GHSA-x863-g495-4cjc](https://github.com/modelcontextprotocol/csharp-sdk/security/advisories/GHSA-x863-g495-4cjc)
- Supply chain / impersonation: the Registry advisory allowing publishing under another publisher's name (2026-12-06); no known abuse. [GHSA-gffq-g4jm-4rph](https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-gffq-g4jm-4rph)
- CONTEXT incidents:
  - postmark-mcp backdoor (v1.0.16, 2025-09-17; removed 2025-09-25), BCC'd all emails to the attacker. [Snyk](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/)
  - Typosquatted npm packages that inject MCP servers into IDE configs, early 2026, secondary source. [Agenstry](https://agenstry.com/blog/agent-supply-chain-mcp-injection)

### Inferences
- Attacks in the window target the plumbing (OAuth flows, transports, client rendering), not prompt-level tool poisoning. For mcpsafe's positioning, "server-side taint plus connection exposure" covers only the server half. The client half (client OAuth, URL opening, rendering) is a separate product surface that competitors such as Snyk Agent Scan address through descriptions only.

### Gaps
- No vendor incident reports (Anthropic, Microsoft, Google, Cursor) of exploitation in the wild were found for any CVE above.
- I did not search security-vendor threat intel (Socket, Koi, Wiz, Unit 42) specifically for Oct to Dec 2026 malicious MCP packages. A targeted search there could still surface incidents.
- Cross-server tool shadowing: no new real-world case found.
