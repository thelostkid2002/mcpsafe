# MCP security market: vendors, money, benchmarks and taint scanners (Oct to 13 Dec 2026)

Scope: what changed between ~1 Oct 2026 and 13 Dec 2026, compared with the baseline in `docs/02-competitive-landscape.md`
(Oct 2026, + 2026-10-31 additions) and `docs/12-readiness-review.md` (2026-10-31). Labels: **NEW** = not in those docs;
**KNOWN** = already in them (update only); **CONTEXT** = before Oct 2026. About 18 searches/fetches; many hits were
aggregators, so confidence is flagged per item.

## 1. New vendors, products, scanners and gateways since Oct 2026

### Takeaway
No big vendor launched an MCP *source-code* scanner in the window. What shipped is research (SCAN-MCP, the first large-scale
hybrid static + LLM tool with a published precision figure and released code), small OSS scanners and Semgrep rule packs, and
more versions of the config/description-focused incumbents (Snyk Agent Scan 0.6.x to 0.7.x, Cisco mcp-scanner 4.8.x, NVIDIA
SkillSpector, Tencent A.I.G).

### Cited Findings
- **NEW, research tool with code: SCAN-MCP** ("Agent Smith in Action", arXiv 2611.36552, dated 26 Nov 2026; Indiana U., UCLA,
  NTU). It's a hybrid: LLM maps tool names to handlers, Tree-sitter slices each handler, an LLM proposes source-to-sink flows,
  an inter-tool dependency graph finds tool chains, and deterministic structural/type checks filter the proposals. It ran on
  10,121 servers / 90,200 tools from GitHub, MCP.so, Glama, Smithery and Pulse, giving 27,123 reports (31% tool-chain). Code
  is released at github.com/mmzha2013/scan-mcp — [arXiv 2611.36552](https://arxiv.org/html/2611.36552v1)
- **NEW, small OSS scanners and rule packs (no accuracy claims vetted):**
  - garag0l/semgrep-rules-mcp v0.1.0: 14 Semgrep rules (8 TS/JS, 6 Python) for tool poisoning, shell injection from tool
    args and SDK settings. Taint is intra-function only (CE), and the README says cross-file needs Semgrep Pro — [repo](https://github.com/garag0l/semgrep-rules-mcp), [release](https://github.com/garag0l/semgrep-rules-mcp/releases/tag/v0.1.0)
  - parvbajaj10/llm-security-semgrep: 17 Semgrep rules (12 taint), including MCP tool-argument flows into command, path and
    URL sinks — [repo](https://github.com/parvbajaj10/llm-security-semgrep)
  - toi-cyber/semgrep-llm-security: MCP rules treat tool params as taint sources, mapped to the OWASP MCP Top 10 (beta) — [repo](https://github.com/toi-cyber/semgrep-llm-security)
  - eltociear/skill-audit-mcp: 17 attack patterns / 60 regex signatures. It claims a 1% FP rate over 196 public MCP servers
    (self-reported), is listed in the official MCP Registry, and offers a pay-per-call x402 API — [repo](https://github.com/eltociear/skill-audit-mcp)
  - DSHCorrectover/mcp-security-scanner v1.0.0 (8 Nov): a 0–100 score over 5 categories (TLS, auth, credential exposure…).
    It's config/endpoint hygiene, not code flow — [release](https://github.com/DSHCorrectover/mcp-security-scanner/releases/tag/v1.0.0)
  - rithikagantla/mcp-scanner ("Fall 2026" student project): self-reports P 0.82 / R 1.00 on 9 test servers — [repo](https://github.com/rithikagantla/mcp-scanner)
  - sciensoft/mcp-connectors-scanner publishes periodic scan-result releases (e.g. 2026-12-07) — [release](https://github.com/sciensoft/mcp-connectors-scanner/releases/tag/scan-2026-12-07)
  - IBM mcp-context-forge issue #2237 *proposes* 20+ MCP-specific Semgrep/CodeQL rules. It's a feature request, not shipped — [issue](https://github.com/IBM/mcp-context-forge/issues/2237)
- **KNOWN vendor (update): Snyk Agent Scan** is now on the 0.6.x–0.7.x line. Changes: risk-scored MCP server/skill findings
  (0.6.0), Copilot support (0.6.4), consent prompts and link-local/metadata blocking before contacting remote servers (0.6.5),
  VS Code extension MCP discovery (0.6.9), backend-driven remote discovery (0.7.0), machine-identity scheduled scans (0.7.2),
  tool read/write capability display (0.7.3). The changelog never mentions source-code/taint analysis or SARIF. Entries are
  undated — [CHANGELOG](https://raw.githubusercontent.com/snyk/agent-scan/main/CHANGELOG.md). An aggregator gives v0.6.10 on
  30 Oct 2026 and says component data goes to Snyk's analysis API — [Agent Security Index](https://agentsecurityindex.com/compare/mcp-security-scanners/)
- **KNOWN vendor (update): Cisco MCP Scanner** 4.8.7 (20 Oct 2026): YARA, LLM analysis, the AI Defense inspect API, pip-audit
  and VirusTotal, plus a static mode over pre-generated JSON — [Agent Security Index](https://agentsecurityindex.com/compare/mcp-security-scanners/)
- **NEW to our docs: NVIDIA SkillSpector** v2.13.3 (2 Nov 2026): 71 static patterns in 17 categories, optional LLM, 0–100
  risk score — [Agent Security Index](https://agentsecurityindex.com/compare/mcp-security-scanners/)
- **NEW to our docs: Tencent A.I.G (AI-Infra-Guard)** v4.6.8 (29 Oct 2026). Its MCP scan audits server source or a running
  service, but the engine isn't stated. It was compared in the SCAN-MCP paper (36.65% precision, see section 3) — [Agent Security Index](https://agentsecurityindex.com/compare/mcp-security-scanners/), [arXiv 2611.36552](https://arxiv.org/html/2611.36552v1)
- The same comparison page (updated 2 Nov / 5 Dec 2026) says none of the five scanners it lists is described as using taint
  analysis, and it publishes no lab results ("a fact comparison, not a ranking") — [Agent Security Index](https://agentsecurityindex.com/compare/mcp-security-scanners/)
- **Smithery (unverified):** one secondary source says Smithery's proxy/managed-identity features shut down on 31 Oct 2026
  and the company is now part of Arcade. I couldn't confirm this from a primary source — [eSEOspace summary via search](https://eseospace.com/blog/best-mcp-directories/)

### Inferences
- A large-vendor *source-level taint* MCP scanner still hasn't appeared. Snyk and Cisco keep moving toward endpoint discovery,
  agent hooks and governance, not code flow. Assumption A4 in `docs/12` ("no big vendor ships source-level MCP taint") still
  holds as of 13 Dec 2026, based on what I could find.
- The long tail of Semgrep rule packs is the "Semgrep MCP rule pack could appear at any time" threat from `docs/02`. It has
  appeared in community form but is limited to intra-function taint in CE.

### Gaps
- I didn't confirm any Black Hat Europe 2026 (Dec) MCP scanner talks or releases. I didn't search that specifically.
- No release info for MCP-BiFlow (still paper-only) or a version tag for antgroup/MCPScan.
- I didn't check new MCP gateway product launches (Obot, Runlayer, MintMCP/Mintive, Composio, Docker MCP Gateway) in the
  window. Aggregator pages exist ([agentsecurityindex gateways](https://agentsecurityindex.com/compare/enterprise-mcp-gateways/))
  but I didn't read them.

## 2. Funding, acquisitions and partnerships (agent/MCP security, ~Sep–Dec 2026)

### Takeaway
Consolidation sped up: F5 signed a deal to buy Zenity for ~$700M (3 Dec), Palo Alto Networks was reported in talks for Clutch
($500M, 5 Nov), and Salesforce was reported in talks for Noma ($1.6–1.7B, Dec). The money goes to runtime/governance/identity
for agents, not to code scanners. None of this is in the baseline docs, which list only Rein Security's $25M Series A
(Oct 2026) and Cisco × Galileo.

### Cited Findings
- **NEW: F5 to acquire Zenity** (AI agent security, founded 2021), announced 3 Dec 2026. About $700M cash-free/debt-free,
  paid with cash and a new loan of up to $500M. Expected to close in F5's fiscal Q2 (Jan–Mar 2027), pending regulatory
  approval. It's F5's third AI-security buy in ~15 months, after CalypsoAI ($180M) and SurePath AI (~$50M). Zenity Labs
  co-leads the OWASP Agentic Top 10 with F5 Labs — [Business Wire via Morningstar](https://www.morningstar.com/news/business-wire/20261203699880/f5-to-acquire-ai-agent-security-leader-zenity), [F5](https://www.f5.com/zenity), [GeekWire](https://geekwire.com/2026/seattles-f5-to-buy-ai-agent-security-startup-zenity-for-700m-as-it-raises-revenue-outlook), [CyberScoop](https://cyberscoop.com/f5-to-acquire-zenity-ai-agent-security/). One outlet says ~$900M — [wearethefrontier](https://wearethefrontier.org/world/us/2026/12/04/f5-acquire-zenity-ai-agent-security). Primary sources say ~$700M.
- **NEW: Palo Alto Networks reportedly in talks to buy Clutch Security** for $500M cash plus milestone payouts (~50× its
  approaching $10M ARR). Clutch "secures AI agents' access to company systems". MCP isn't mentioned. Talks only, from an
  unnamed source; first reported by The Information. TechCrunch, 5 Nov 2026 — [TechCrunch](https://techcrunch.com/2026/11/05/palo-alto-networks-in-talks-to-buy-ai-agent-security-startup-clutch-for-500m/)
- **NEW: Salesforce reportedly in talks to buy Noma Security** for ~$1.6–1.7B (Calcalist/CTech). Unconfirmed, with no
  comment from either company as of ~11 Dec 2026. Noma had raised $132M, including a $100M Series B in July 2025 — [The Next Web](https://thenextweb.com/news/salesforce-noma-security-talks-1-7bn-ai-agents), [Calcalist](https://www.calcalistech.com/ctechnews/article/ankmtuatz)
- **NEW: Sentra $150M Series C** (early Nov 2026, reportedly led by Capital One Ventures). Focus: what AI agents can reach in
  corporate data. Sources put total funding at $250–260M+ — [agentunfolded](https://agentunfolded.com/sentra-series-c-150m/), [yelzkizi](https://yelzkizi.org/sentra-2026-150m-ai-agent-security-funding/). Secondary sources only.
- **NEW: Northstar Security $7M seed** (2 Nov 2026, led by Wing VC). It's an AI-agent risk platform that exposes its graph to
  agents over MCP — [FinTech Global](https://fintech.global/2026/11/02/northstar-security-raises-7m-to-put-ai-agents-on-risk-duty/)
- **NEW (aggregator only): Bay** $37M Series A + $13M seed (~10 Nov 2026; agent discovery, governance, runtime enforcement) and
  **Vero Security** $11M seed (18 Nov 2026; runtime controls for AI tools/agents). Both come from one funding tracker that
  says funding is shifting toward "identity, runtime enforcement, and MCP and tool access for agents" — [agentsecurity.com tracker](https://agentsecurity.com/news/ai-funding-news-november-2026). Not verified against primary releases.
- **CONTEXT (pre-window, for the trend):** OpenAI acquired Promptfoo (Mar 2026) — [Security Boulevard](https://securityboulevard.com/2026/03/openai-acquires-security-startup-promptfoo-to-fortify-ai-agents/). Cyera to acquire Oasis Security (~$1B, Jul 2026) and Vanta to acquire Pila Security (~$150M), per search summaries of [Digital Today](https://www.digitaltoday.co.kr/en/view/135421/global-security-giants-step-up-takeovers-of-israeli-ai-agent-security-startups). One source says Snyk acquired Invariant Labs in "April 2026", which conflicts with the generally reported 2025 date. Treat as unverified — [aicoolies](https://aicoolies.com/tools/mcp-scan).
- **CONTEXT, MCP-specific gateway funding:** Obot $35M seed (Sep 2025) — [Obot](https://obot.ai/blog/obot-ai-secures-35m-seed-to-build-enterprise-mcp-gateway/). Runlayer $11M seed (Nov 2025) — [venturecapital.com](https://venturecapital.com/news/startupsfounders/runlayer-launches-security-startup-with-11m-seed-funding-for-model-context-protocol-v1). A March 2026 roundup gives ~$40M total disclosed MCP-security funding across Operant AI, Runlayer, Helmet Security and Manufact — [softwarestrategiesblog](https://softwarestrategiesblog.com/2026/03/28/agentic-ai-security-startups-funding-mna-rsac-2026/). A claimed $30M Runlayer Series A (Jun 2026) has a single source and is unverified.

### Inferences
- The buyer pattern (network/app-security incumbents and CRM/platform vendors buying agent runtime/governance companies at
  $500M–$1.7B) shows enterprise budget for "agent control". MCP is one access channel inside those products, not a standalone
  category. A static MCP-server code scanner fits as a developer-side feature or OSS distribution play, not as a direct
  competitor to these runtime platforms.
- No funding found for any MCP *code-scanning* startup in the window.

### Gaps
- No primary sources for Bay, Vero or Sentra amounts. No Crunchbase check (paywalled).
- I didn't search for partnerships (e.g. MCP gateway + SAST vendor tie-ups).

## 3. Benchmarks, academic comparisons, precision/recall publishers

### Takeaway
Two new arXiv papers in the window publish scanner comparisons. SCAN-MCP (26 Nov) reports 82.67% precision for itself
against Semgrep 19.15%, A.I.G 36.65% and Cisco mcp-scanner 0%. A malicious-package study (10 Dec) reports recall/specificity
for Cisco, MCP Shield and Snyk. Neither is a reusable public real-CVE benchmark with fixed commits. The commercial comparison
sites still publish no lab numbers.

### Cited Findings
- **NEW: SCAN-MCP precision comparison** on a stratified 100-server sample, judged by manual validation in VMware sandboxes:
  SCAN-MCP 82.67% (124/150; 95% CI ~76.7–88.7%; single-tool 105/130, tool-chain 19/20). Semgrep 19.15% (27/141), A.I.G 36.65%
  (70/191), mcp-scanner 0% (0/2), pure-LLM baseline 50.79%. No recall figure against labelled ground truth — [arXiv 2611.36552](https://arxiv.org/html/2611.36552v1)
- **NEW: "Characterizing Malicious MCP Server Packages"** (arXiv 2612.16868, 10 Dec 2026; Vietnamese universities + Jiffy
  Labs; targeted at ACM CODASPY 2027). It uses 264 labelled Python packages (130 benign, 134 malicious, of which 114 are
  constructed PoCs). Results: Cisco metadata scope recall 25.40% / specificity 91.58%; Cisco source scope 100% / **0%**;
  MCP Shield 3.05% / 90.54%; Snyk Agent Scan 71.76% / 25.97%. The authors say alerts often matched generic capabilities rather
  than the attack mechanism. Data is at an anonymous review link (anonymous.4open.science/r/mcp-security-artifact-1512) — [arXiv 2612.16868](https://arxiv.org/html/2612.16868)
  - Relevance: this is about *malicious* packages, not *vulnerable* servers, but it adds independent evidence that capability
    matching gives near-zero specificity.
- **NEW (OSS, small):** adudley78/mcp-audit PR #179 measures POISON-* recall on MCPTox and precision on a top-100 corpus. It's
  a self-benchmark of description poisoning — [PR](https://github.com/adudley78/mcp-audit/pull/179)
- **CONTEXT:** arXiv 2609.10962 (Sep 2026) studies what a random draw from the MCP Registry contains vs tool-use benchmarks —
  [arXiv](https://arxiv.org/pdf/2609.10962). arXiv 2604.10534 (Apr 2026) gives YARA P 62.5% / R 20.8% for MCP attack
  detection — [arXiv](https://arxiv.org/html/2604.10534). The ACM "MCP-Scanner" paper (15 May 2026) — [ACM DL](https://dl.acm.org/doi/10.1145/3786160.3788471)
- **KNOWN:** Fudan arXiv 2607.11086 (avg precision 45.53%, worst 10.40%; MCPScan recall 74.29%; Cisco ~21%) — [arXiv](https://arxiv.org/html/2607.11086v1)
- **Commercial comparison sites still publish no lab numbers.** Agent Security Index: "No lab results yet" — [Agent Security Index](https://agentsecurityindex.com/compare/mcp-security-scanners/).
  Brandefense ran a "poisoned server test" comparison — [Brandefense](https://brandefense.io/blog/mcp-scanner-audit-mcp-servers/) (not read in full).
- getagentseal/awesome-mcp-security publishes daily security *scores* for 800+ servers from 9 analysers. That's a leaderboard
  of servers, not scanners — [repo](https://github.com/getagentseal/awesome-mcp-security)

### Inferences
- Precision is now a published, competitive number (SCAN-MCP 82.67% on its own sample). That's the bar a launch claim will be
  compared to, and it's the same order as mcpsafe's ≥0.85 target. It's also far above the ~5% real-bug rate in `docs/12`
  unseen-code triage, though "real" there is stricter (by-design findings are excluded).
- The differentiators in `docs/12` (real-CVE commits at vulnerable *and* fixed versions, location-level scoring, safe twins)
  still appear unique. No found benchmark scores "still flagged after the fix".
- SCAN-MCP's inter-tool chain graph, and MCP-BiFlow's return-side flows, are the academic frontier. Both now have published
  results; SCAN-MCP has released code.

### Gaps
- No recall figures for SCAN-MCP against CVE ground truth. Didn't check whether the SCAN-MCP repo is actually populated.
- Didn't read mcp-sec-bench / mcp-vulnlab for updates since Oct 2026.

## 4. Who does real data-flow/taint analysis of MCP server code

### Takeaway
Code-level flow analysis for MCP is now an academic and small-OSS norm (MCPScan, MCP-BiFlow, SCAN-MCP, badchars, AgentAuditKit,
Semgrep rule packs). Among the named big vendors I found none (Snyk, Cisco, Semgrep official, GitHub CodeQL, Socket, Endor,
Trail of Bits) that ships MCP-specific source taint.

### Cited Findings
- **Snyk Agent Scan:** the changelog through 0.7.4 shows no source-code/taint analysis and no SARIF; analysis is partly via
  Snyk's API — [CHANGELOG](https://raw.githubusercontent.com/snyk/agent-scan/main/CHANGELOG.md), [PyPI](https://pypi.org/project/snyk-agent-scan/0.6.9/)
- **Cisco mcp-scanner:** YARA + LLM + API, not taint — [Agent Security Index](https://agentsecurityindex.com/compare/mcp-security-scanners/). Its source-code scope flagged every package (0% specificity) — [arXiv 2612.16868](https://arxiv.org/html/2612.16868)
- **Semgrep:** I found no official MCP ruleset, only community packs (intra-function in CE). In SCAN-MCP's comparison,
  Semgrep got 19.15% precision — [garag0l](https://github.com/garag0l/semgrep-rules-mcp), [arXiv 2611.36552](https://arxiv.org/html/2611.36552v1)
- **GitHub CodeQL:** I found no public MCP-specific query pack — [search result summary; IBM issue](https://github.com/IBM/mcp-context-forge/issues/2237)
- **Ant Group MCPScan (KNOWN):** Semgrep taint + LLM stages. No new release tag found — [repo listing](https://www.besthub.dev/articles/how-to-secure-mcp-tools-risks-real-world-cases-and-the-open-source-mcpscan-framework-e918a4836644)
- **MCP-BiFlow (KNOWN):** compared against CodeQL, Semgrep, Snyk Code and MCPScan with 30/32 recall. Still no public repo
  found — [emergentmind](https://www.emergentmind.com/papers/2605.07836)
- **SCAN-MCP (NEW):** Tree-sitter slicing + LLM flow proposals + deterministic checks, code released — [arXiv 2611.36552](https://arxiv.org/html/2611.36552v1)
- **CONTEXT:** MCPGuard (arXiv 2510.23673, Oct 2025) automatically detects vulnerabilities in MCP servers — [arXiv](https://arxiv.org/html/2510.23673v1)

### Inferences
- SCAN-MCP is the most direct new competitor to mcpsafe's approach. It uses the same parser family (Tree-sitter) and adds LLM
  flow proposals, so it isn't offline/deterministic, while mcpsafe is fully offline. It's worth an adapter (static parts) or
  at least a citation in the launch write-up.

### Gaps
- Didn't search Socket, Endor Labs or Trail of Bits specifically for MCP features in the window. Absence is unconfirmed for them.

## 5. What big platforms now do to vet MCP servers

### Takeaway
The official MCP Registry started production malware scanning (OSV malware records, on publish and daily) on 22 Nov 2026, and
began rejecting private/loopback remote URLs (27 Nov). That is package-reputation checking, not code analysis. Docker's catalog
still relies on review plus signed, provenance-attested images. I found no new code-scanning programme from GitHub, Microsoft,
Cloudflare, AWS, Google or Anthropic.

### Cited Findings
- **NEW: official MCP Registry** release 1.8.12 (22 Nov 2026) added checks against OSV malware records on publish and daily.
  1.8.13 turned the sweep on in production with alerts. 1.8.17 (27 Nov) rejects remote URLs pointing to loopback, private or
  link-local hosts — [Machine Herald, 27 Nov 2026](https://machineherald.io/article/2026-11/27-mcps-official-registry-begins-malware-scanning-in-production-as-deprecated-server-recall-and-an-sdk-oauth-flaw-reveal-its-trust-gaps/), citing [modelcontextprotocol/registry](https://github.com/modelcontextprotocol/registry). The release numbers come from a secondary article and should be checked against the repo's releases.
- **NEW: MCPhantom** (Glow Labs, reported 3 Nov 2026). Agents suggest/install deprecated archived reference servers (17.3M+
  npm downloads since Jul 2025), and 4 high-severity vulns were found, including RCE in the archived Puppeteer server — [Help Net Security](https://www.helpnetsecurity.com/2026/11/03/mcphantom-deprecated-mcp-servers/) (via Machine Herald)
- **CONTEXT:** MCP Python SDK OAuth flaw GHSA-qx49-fqc8-xw99 / CVE-2026-115563 (28 Sep 2026, CVSS 7.5; fixed in 1.30.0 / 2.2.0) — [advisory](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-qx49-fqc8-xw99), [The Hacker News](https://thehackernews.com/2026/09/official-mcp-python-sdk-flaw-can-let.html)
- **Docker MCP Catalog:** PR-based review by Docker. Images Docker builds get signatures, provenance and SBOMs — [vaquill / eSEOspace summaries](https://www.vaquill.ai/blog/best-mcp-directories-and-registries) (secondary)
- **Smithery:** a third-party scan of its top 100 servers found 22 with findings, mostly description injection — [DEV](https://dev.to/saray_chak_/we-scanned-100-smithery-mcp-servers-and-22-came-back-with-security-findings-2lj8). GitGuardian research on a path traversal in hosted MCP build pipelines — [GitGuardian](https://blog.gitguardian.com/breaking-mcp-server-hosting/) (date not checked; likely pre-window)
- **CONTEXT, unverified:** a secondary blog says the official registry was used to distribute a Shai-Hulud payload in Aug 2026
  (clean package, malicious linked repo). No primary advisory found — [glasp](https://glasp.co/articles/mcp-security-tool-poisoning-supply-chain)

### Inferences
- Platform vetting is at the "known-malware + URL hygiene + provenance" layer. Nobody checks whether a server's *code* is
  injectable. That gap is still open for a CI-integrated static scanner, and a registry/catalog integration is a plausible
  distribution route.

### Gaps
- No primary-source check of GitHub's MCP registry, Microsoft (Azure API Center / Windows MCP), Cloudflare, AWS, Google or
  Anthropic (Claude connectors directory) vetting changes in the window. Searches surfaced none, but I didn't read their
  changelogs directly.
