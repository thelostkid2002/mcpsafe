# 08 — Research notes and sources

> Figures are mostly vendor/aggregator-reported. Treat as directional; re-verify before quoting publicly.

## Ecosystem and risk stats
- Endor Labs: 2,614 MCP implementations; 82% path-traversal-prone file ops; 67% code-injection-related APIs.
- 30+ MCP CVEs filed Jan–Feb 2026; CVE-2025-6514 (`mcp-remote`) CVSS 9.6, 437k+ downloads.
- Only 8.5% of 3,012 registry servers use OAuth. 38% of 500+ scanned servers had no auth (cited in Wiz's MCP guide);
  Bloomberry ~1,400 servers, 38.7% unauthenticated.
- Censys: 12,520 exposed MCP services, ~40% unauthenticated.
- GitGuardian: 24,008 secrets in MCP configs on public GitHub; 2,117 valid.
- OX Security: STDIO command-execution behaviour in official SDKs, left unpatched (described as expected behaviour).
- arXiv 2601.17549 (cited by mcplint-sec): 78% attack success when one compromised server shares an agent with five others.
- mcplint-sec: "56% of 1,210 MCP configs on GitHub have a security finding".

## Competitor benchmark claims (to re-measure)
- windshock/mcpscan lab: Cisco mcp-scanner YARA mode 1/24 TP (4.2% recall), Snyk/Invariant 4/24 (16.7%), zero overlap.
- mcp-redteam: Cisco scanner ~78% false positives on 106 public servers; mcp-scan reads only descriptions.

## Market signals
- Valtik Studios: $3,500 fixed-price single MCP server audit.
- Rein Security: $25M Series A (Oct 2026) for agent control.
- Cisco acquired Galileo (agent evals → Splunk). Gartner's first AI Governance Platforms MQ (June 2026).
- Snyk absorbed Invariant Labs' mcp-scan → Snyk Agent Scan (requires SNYK_TOKEN).

## Sources
- Pipelab, State of MCP security 2026 — https://pipelab.org/blog/state-of-mcp-security-2026/
- Cycode, OWASP MCP Top 10 — https://cycode.com/blog/owasp-mcp-top-10/
- The SaaS Library, MCP security vulnerabilities — https://thesaaslibrary.com/mcp-security-vulnerabilities/
- OWASP MCP Top 10 — https://owasp.org/www-project-mcp-top-10/
- Snyk Agent Scan vs Cisco vs sentinel (dev.to) — https://dev.to/ventrova/sentinel-scan-cli-vs-cisco-mcp-scanner-vs-snyk-agent-scan-comparing-open-source-mcp-security-f5a
- windshock/mcpscan (recall table) — https://github.com/windshock/mcpscan
- mcp-redteam — https://pypi.org/project/redteam-mcp/
- @syntrophy/mcp-scan — https://github.com/Chris79OG/mcp-scan
- valtik-mcp-security-scanner — https://github.com/TreRB/mcp-security-scanner
- mcplint-sec — https://pypi.org/project/mcplint-sec/0.3.0/
- mcp-safeguard — https://pypi.org/project/mcp-safeguard/0.4.0/
- mcpguard — https://github.com/loplop-h/mcpguard
- agentgraph mcp-security-scan — https://pypi.org/project/mcp-security-scan
- AgentShield (aiconnai) — https://github.com/aiconnai
- bezoar — https://pypi.org/project/bezoar/
- agent-security-harness — https://pypi.org/project/agent-security-harness/4.2.0/
- Rein Security / funding roundup — https://techstartups.com/2026/09/28/venture-capital-startup-funding-roundup-september-28-2026-amplify-partners-fidelity-management-dell-technologies-capital-insight-partners-toyota-ventures-more/
- LayerLens, why agent projects don't reach production — https://layerlens.ai/blog/why-77-of-ai-agent-projects-never-reach-production

## Connection-layer advisories (read 2026-11-06, ADR-012)
SDK defaults, read from source: [TS `createMcpExpressApp`](https://github.com/modelcontextprotocol/typescript-sdk/blob/v1.26.0/src/server/express.ts),
[Python `FastMCP` 1.23.0](https://github.com/modelcontextprotocol/python-sdk/blob/v1.23.0/src/mcp/server/fastmcp/server.py),
[`TransportSecuritySettings`](https://github.com/modelcontextprotocol/python-sdk/blob/v1.23.0/src/mcp/server/transport_security.py).
SDK advisories: [CVE-2025-66414](https://www.sentinelone.com/vulnerability-database/cve-2025-66414/) (TS),
[CVE-2025-66416](https://github.com/advisories/GHSA-9h52-p55h-vw2f) (Python), [CVE-2026-42559](https://vuln.today/cve/CVE-2026-42559) (Rust),
[CVE-2026-63118](https://github.com/advisories/GHSA-rjr6-rcgv-9m7m) (Ruby), [CVE-2026-34237](https://www.sentinelone.com/vulnerability-database/cve-2026-34237/) (Java).
Server advisories are in `bench/realworld/cases.json`. The screen: GitHub Advisory Database API, `ecosystem` npm and pip, the CWEs in
`docs/05`, filtered to "MCP" in the summary or package name. Several aggregator pages disagreed on versions, so fix versions
come from the advisory database and the fix commits were read.

## Where this came from
This project was picked from an AI-opportunity ideation exercise (Claude Project "Ideation", October 2026): 40 short-term ideas,
8 long-term problems. This is idea #1 (MCP security), re-scoped after the competitive deep dive from "linter" to
"high-precision taint scanner + public benchmark". Long-term ladder: L3 (provably contained agent runtimes) and L1 (verified code).
