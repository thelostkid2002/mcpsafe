# 11 — Validation targets and first messages (week 1)

Companion to `10-validation-plan.md`. **30 targets: projects, companies and channels, not people.** You pick the person
(maintainer, DevRel, speaker) when you send, from what they've published themselves. Built 2026-10-16 from public sources
(GitHub search: `topic:mcp-server`/`topic:mcp`, 80–3,000 stars, pushed after 2026-08-15; MCP Dev Summit Mumbai/Bengaluru
2026 schedules; `bench/realworld` CVE list; `02-competitive-landscape.md`).

> **Before sending:**
> - **Employer conflict check:** fill the **OK?** column. Skip anything that's your employer's customer, competitor or partner.
> - **Personal accounts only, outside work hours.**
> - **This file is internal.** Delete it or move it out of the repo before the repo goes public.

## Give-first scans (done 2026-10-16)
All 18 public repos in segments 1 and 3 were scanned with mcpsafe `0.0.0 (40d7670)`: shallow clone, static scan, nothing
installed or run. **26 findings in 5 repos, and all 26 are false alarms** (checked by hand). No real issues, so nothing to
disclose. The false alarms point to engine gaps G1–G6 (`TASKS.md`).

**Re-checked 2026-10-31** with engine `5982469` (main after #41), same pinned commits: the 18 repos have 1 finding in total,
a false alarm in #1 Figma-Context-MCP (`fileName` is already constrained by an anchored regex). The wording below still holds.
Re-scan at the repos' current commits right before sending, since they've moved on.

**Re-scanned 2026-11-06** with engine `b47ea61`, current commits, for the batch 1 repos (#1, 2, 3, 5, 6, 9, 21, 23, 25, plus
cyanheads/git-mcp-server): 2 findings in total. #6 gitlab-mcp has 1, our false alarm (a regex `pattern.exec()` read as SQL), so
message B's "12 spots" no longer holds. #1 Figma-Context-MCP has 1, a false alarm checked by hand at this commit (anchored `fileName` regex plus a throwing
containment check). #9 and #23 are now clean, so use message C/F wording without the "flagged" part. Re-scan again if a send slips.
**#6 gitlab-mcp, re-read 2026-12-18 against its advisories.** The hardening came from an outside contributor's PR #642
(merged 2026-08-16, v2.1.47). Since then the maintainer has published 35 advisories, most from October on, so security is
a live topic for them. Two advisories undercut our "all false alarms" verdict: GHSA-vhp9-2xfv-rrfv (writes contained to
the working directory still overwrote `.git/config` and agent config files, from a `readOnlyHint` tool) and
GHSA-2p72-j379-vmm3 (`download_job_artifacts` kept writing into the working directory until 2.3.10). We scanned v2.3.2,
which still had the second one. Re-scanned 2026-12-18: the engine before G3 gives the same 12 findings, and 4 of them are
that `download_job_artifacts` write, so it was real (low impact: fixed file name, dot folders refused). The other 8 are
false alarms on correct fixes. Main reports none of the 12. Don't repeat the claim that every flagged place is protected. If the Discussions thread (#991) gets a reply, the better question is now how they decided where downloads
may land.

Contact routes for batch 1: email from public GitHub profiles for #2, 5, 23, 25, 27, 29; Discussions for #1, 6, 9, 17, 18;
LinkedIn for #3, 13, 15, 21. The talk templates say "watched/read": only claim what you actually did.

**What this means for messages:** never send raw scanner output. Say what's true: *"nothing that needed reporting came up"*.
Where the scanner flagged validated code, name the validation that made it safe (a genuine, specific compliment). Never
say a repo is "secure"; a clean scan isn't proof.

## Segment 1: MCP server maintainers (12 messages → 6 calls)
Contact: **GitHub Discussions** where enabled, otherwise the email or site on the maintainer's profile. **Never the issue tracker.**

| # | Repo | Lang | ★ | Why them | Hook (specific to them) | Scan | Contact | OK? |
|---|---|---|---|---|---|---|---|---|
| 1 | [GLips/Figma-Context-MCP](https://github.com/GLips/Figma-Context-MCP) | TS | 16k | **Had a CVE** (CVE-2025-53967, command injection), so has real experience of an MCP security incident | How the CVE report arrived and what changed after it | 0 findings | Discussions | |
| 2 | [cyanheads/obsidian-mcp-server](https://github.com/cyanheads/obsidian-mcp-server) | TS | 695 | Also maintains git-mcp-server, which **had CVE-2025-53107**; this repo has folder allowlists and a read-only switch | Path policy (`OBSIDIAN_READ_PATHS`, read-only); lessons from the git-mcp-server CVE | 0 findings | Discussions | |
| 3 | [joshuayoes/ios-simulator-mcp](https://github.com/joshuayoes/ios-simulator-mcp) | JS | 2.2k | **Had a CVE** (CVE-2025-52573, command injection) | Same as #1 | 0 findings | profile / SECURITY.md contact | |
| 4 | [alexei-led/aws-mcp-server](https://github.com/alexei-led/aws-mcp-server) | Py | 186 | **Had a CVE** (CVE-2025-5277); less active since Feb 2026 | Same as #1 | 0 findings | profile / SECURITY.md contact | |
| 5 | [Flux159/mcp-server-kubernetes](https://github.com/Flux159/mcp-server-kubernetes) | TS | 1.6k | Runs `kubectl`/`helm`, so command injection is its core risk. Has a non-destructive mode and secrets masking | Non-destructive mode: what pushed them to build it | 0 findings | profile (SECURITY.md exists) | |
| 6 | [zereight/gitlab-mcp](https://github.com/zereight/gitlab-mcp) | TS | 2k | Very active; unusually careful file handling (containment checks, `O_NOFOLLOW`, no-symlink walks) | That hardening: what triggered it? (mcpsafe flagged 12 places, and every one is protected by it) | 12, judged all FP (G3); re-checked 2026-12-18: 4 real (low impact), 8 FP, see the note | Discussions | |
| 7 | [arabold/docs-mcp-server](https://github.com/arabold/docs-mcp-server) | TS | 1.8k | Fetches arbitrary docs URLs (SSRF-shaped); has a security doc with outbound access controls | Their trust-boundary doc | 0 findings | profile | |
| 8 | [doobidoo/mcp-memory-service](https://github.com/doobidoo/mcp-memory-service) | Py | 2k | Big user base; binds to localhost by default, SECURITY.md | Why the localhost default; any reports received | 0 findings | Discussions | |
| 9 | [cbcoutinho/nextcloud-mcp-server](https://github.com/cbcoutinho/nextcloud-mcp-server) | Py | 384 | Touches files, calendars and contacts; has a Security section | Data access scope decisions | 4, all FP (G1) | Discussions | |
| 10 | [datalayer/jupyter-mcp-server](https://github.com/datalayer/jupyter-mcp-server) | Py | 1.3k | Executes code **by design**: how do they think about "intended capability" vs a bug? | Sandboxes + OAuth 2.1: who asked for it | 0 findings | org site / profile | |
| 11 | [domdomegg/airtable-mcp-server](https://github.com/domdomegg/airtable-mcp-server) | TS | 455 | Prolific MCP author (several servers, incl. computer-use-mcp); README warns that localhost isn't a security boundary | Their localhost warning | 0 findings | profile | |
| 12 | [pab1it0/prometheus-mcp-server](https://github.com/pab1it0/prometheus-mcp-server) | Py | 519 | Infra/ops server used inside companies (ops teams install it) | Who asks them security questions (users' security teams?) | 0 findings | Discussions | |

Skipped on purpose: `zcaceres/markdownify-mcp` (you're already in a public thread there), big-vendor repos (Microsoft,
AWS, Google: low reply odds), and anything not TS/Python (no scan to offer).

## Segment 2: security / platform teams deciding which MCP servers to allow (8 messages → 4 calls)
These people feel the "which servers may we install?" pain. Find the speaker or maintainer from the linked page.

| # | Target | Why them | Hook | Contact | OK? |
|---|---|---|---|---|---|
| 13 | MCP Dev Summit Mumbai 2026 talk, **Optum/UnitedHealth**: "Building an MCP Marketplace: Lessons in Discovery, Versioning, and Trust" | Runs internal MCP vetting at a large enterprise | Their trust process for marketplace entries | [Schedule](https://mcpmumbai26.sched.com/) → speaker's LinkedIn | |
| 14 | Same summit, **Motorola Solutions**: "Building an Enterprise MCP Registry: Secure Discovery, Governance, and Reuse at Scale" | Same pain, registry angle | What a server must pass to get in | Schedule → LinkedIn | |
| 15 | Same summit, **StackGen & SentinelOne**: "From Shadow MCP To Sanctioned MCP: Building an Enterprise Agent Governance Program" | Literally the allowlisting process | How "sanctioned" is decided | Schedule → LinkedIn | |
| 16 | Same summit, **KLOUDLE**: "Your MCP Server Is an Attacker's Dream: A Security Playbook From Real-World Assessments" | Does MCP assessments for clients (also an audit-pricing signal, A3) | What their assessments find most; tools used | Schedule → LinkedIn | |
| 17 | [agentic-community/mcp-gateway-registry](https://github.com/agentic-community/mcp-gateway-registry) | Enterprise MCP gateway + registry (985★); its users decide what to register | Does the registry vet server code? Would a scan gate help? | Discussions | |
| 18 | [TheLunarCompany/lunar](https://github.com/TheLunarCompany/lunar) (lunar.dev) | "MCP gateway for governance and security" | How customers pick allowed servers | Discussions | |
| 19 | [Obot AI](https://github.com/obot-platform/obot) (MCP catalog; spoke at both Indian summits on enterprise governance) | Curates an MCP catalog: needs to vet servers | How catalog entries are reviewed | Their Discord / Discussions | |
| 20 | [docker/mcp-registry](https://github.com/docker/mcp-registry) (Docker MCP Catalog) | Reviews submitted servers before listing | What review a submission gets today | Repo contributors / Docker community Slack | |

**Channels (not counted as targets; useful for warm intros later):**
- [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/): the project lead and contributors are on its page; OWASP Slack.
- null / OWASP Bengaluru combined meets ([null events](https://null.community/)): attend, and offer a lightning talk on the
  benchmark once numbers are final.
- MCP Dev Summit [Bengaluru](https://events.linuxfoundation.org/mcp-dev-summit-bengaluru/) recordings (AAIF YouTube) and
  speakers from SailPoint, Arcade and Eka Care.
- Global AI Bengaluru (ran MCP Community Connect, Sept 2026): watch for the next edition.

## Segment 3: companies shipping an official MCP server, India-reachable (6 messages → 3 calls)
A3 (would anyone pay?) lives here. Contact DevRel or the engineers who commit to the repo (from their public profiles).

| # | Company / repo | Lang | Why them | Hook | Scan | OK? |
|---|---|---|---|---|---|---|
| 21 | **BrowserStack**: [browserstack/mcp-server](https://github.com/browserstack/mcp-server) | TS | Mumbai; gave the talk "Rethinking Testing for MCP Servers" at MCP Dev Summit Mumbai | Their talk: is security part of their MCP testing? | 2, all FP (G6) | |
| 22 | **Postman**: [postmanlabs/postman-mcp-server](https://github.com/postmanlabs/postman-mcp-server) | TS | Large Bengaluru engineering team; very active repo | Release review process for the server | 0 findings | |
| 23 | **Juspay**: [juspay/juspay-mcp](https://github.com/juspay/juspay-mcp) | Py | Bengaluru payments; has a proper domain allowlist on its docs fetcher | Their allowlist design (mcpsafe flagged 2 places, and both are protected) | 2, all FP (G4, G5) | |
| 24 | **Zoho**: [zoho/analytics-mcp-server](https://github.com/zoho/analytics-mcp-server) (+ apptics, billing) | Py/TS | Chennai; several MCP servers, so likely a shared review process | Who reviews MCP servers across products | 6, all FP (G2) | |
| 25 | **Yugabyte**: [yugabyte/yugabytedb-mcp-server](https://github.com/yugabyte/yugabytedb-mcp-server) | Py | Talk "What a Database Team Discovers Building an MCP Server" (Mumbai summit) | What they discovered about security | 0 findings | |
| 26 | **Eka Care**: [eka-care/eka_mcp_server](https://github.com/eka-care/eka_mcp_server) (+ ABDM MCP) | Py | Bengaluru health-tech (sensitive data); spoke at MCP Dev Summit Bengaluru | Health data + MCP: how they review tool access | 0 findings | |

Alternates: Razorpay ([razorpay-mcp-server](https://github.com/razorpay/razorpay-mcp-server), Go, so no scan to offer),
Cashfree (TS, inactive since April), PayU (Python repo, 0★), Exotel (Java), SigNoz (Go).

## Segment 4: MCP security tool builders / researchers (4 messages → 2 calls)
**Be upfront:** MCP-Bench-Sec scores their tools. The give-first here is **an early look at their own results before
publication, and a chance to correct our setup** (best documented offline configuration, per `05` fairness rules).

| # | Tool | Why them | Hook | OK? |
|---|---|---|---|---|
| 27 | [m0rvayne/mcp-redteam](https://github.com/m0rvayne/mcp-redteam) | Scored in our benchmark; claims about 78% FP for Cisco, so cares about precision | Share their scores + adapter config for review | |
| 28 | [TreRB/mcp-security-scanner](https://github.com/TreRB/mcp-security-scanner) (valtik) | Scored; sells **$3,500 fixed-price audits**, a direct A3 signal | Same, and ask what audit buyers want | |
| 29 | [windshock/mcpscan](https://github.com/windshock/mcpscan) | Published the only other recall comparison (Cisco 1/24, Snyk 4/24) | Compare methods; would they contribute cases? | |
| 30 | [Chris79OG/mcp-scan](https://github.com/Chris79OG/mcp-scan) (`@syntrophy/mcp-scan`) | Source + live scanner with SARIF; candidate for the next adapter | Ask for their best offline config before we add an adapter | |

## Batches
- **Batch 1 (day 2, 15 messages):** #1, 2, 3, 5, 6, 9 · #13, 15, 17, 18 · #21, 23, 25 · #27, 29.
- **Batch 2 (day 3, 15 messages):** the rest. Swap in alternates for any target where the OK? check fails.

## First messages (edit before sending; keep them short)

**A. Maintainer who had a CVE (#1, 3, 4; for #2 mention git-mcp-server):**
> Hi {name}, I'm building an open benchmark and a static analyser for MCP servers (traces tool arguments to `exec`, file
> paths and outbound URLs). {repo}'s fixed CVE ({CVE}) is in my regression set: the scanner catches the old version, and the
> current version comes up clean. Would you have 15 minutes this week? I'd love to hear
> how that report reached you, what you changed afterwards, and whether you check new tools for this now. Happy to share the
> benchmark early in return.

**B. Maintainer, scan flagged validated code (#6, 9, and similar):**
> Hi {name}, I'm building a static analyser for MCP servers that traces tool arguments to `exec`, file paths and URLs. I ran it
> on {repo} while testing. It flagged {N} spots, and on checking by hand every one was handled by your {validation, e.g.
> containment + O_NOFOLLOW checks}, which is more careful than most servers I've looked at. (So: my false alarms, not your bugs.)
> Would you have 15 minutes? I'm trying to learn how maintainers think about security for MCP tools: what prompted that
> hardening, what's bitten you, what tools you've tried.

**C. Maintainer, clean scan (#5, 7, 8, 10, 11, 12):**
> Hi {name}, I'm building a static analyser for MCP servers (traces tool arguments to `exec`, file paths and outbound URLs).
> I ran it on {repo} as part of testing, and nothing that needed reporting came up. I noticed {hook, e.g. the non-destructive
> mode}. Would you have 15 minutes this week? I'm trying to learn how maintainers think about security for MCP tools: what
> you check, what's bitten you, what tools you've tried.

**D. Security / platform (#13–16, talk speakers):**
> Hi {name}, I watched/read your MCP Dev Summit talk "{title}". I'm researching how teams decide which MCP servers are safe to
> allow, and I'm building an open benchmark of MCP security scanners. Not selling anything; I'm trying to understand the real
> process. Could I ask you 4–5 questions in a 15-minute call?

**E. Gateway / registry / catalog projects (#17–20):**
> Hi, I'm building an open benchmark of MCP server security scanners (static analysis of tool code: command injection,
> path traversal, SSRF). {project} sits exactly where teams decide which servers to allow. Could I ask someone on the team 15
> minutes about how servers get reviewed today, and whether an automated code check would help or just add noise?

**F. Company shipping an MCP server (#21–26):**
> Hi {name}, congrats on the {product} MCP server{; I enjoyed the "{talk}" talk}. I'm researching how teams secure MCP servers
> before release (tool-argument validation, path/command/URL handling). I ran my static analyser on the public repo, and
> nothing that needed reporting came up{, and your {allowlist} held up}. Would you share 15 minutes on how you reviewed it
> before launch? I can send a short written summary of the scan as thanks.

**G. Tool builder (#27–30):**
> Hi {name}, I'm building MCP-Bench-Sec, an open, labelled benchmark that scores MCP security scanners (precision and
> recall on vulnerable cases and safe twins), and {tool} is in it. Before anything is published, I'd like you to see your
> results and check I've run {tool} in its best offline configuration. Would you have 15 minutes? I'd also value your view
> on what a fair benchmark should include.

## Tracker
Log calls in `09-interview-log.md` the same day. Track sends here (no-replies are data too).

| # | Sent (date, channel) | Reply? | Call date | Signal (09 scoring) |
|---|---|---|---|---|
| 2 | 2026-11-06, email | | | |
| 5 | 2026-11-06, email | | | |
| 23 | 2026-11-06, email | Yes, 2026-11-09: "Sure, please share" (the scan summary). Summary sent the same day (0 findings at `31d0e65`, plus 2 hand-read hardening notes: redirects past the docs allowlist, fail-open `ALLOWED_BASE_URL_HOSTS`); call asked again; no answer yet | | Agreed to receive results; no call yet |
| 25 | 2026-11-06, email | | | |
| 27 | 2026-11-06, email | Yes, 2026-11-06: agreed to chat. Results PDF sent the same day. The 9 and 10 Nov slots passed unanswered; new slots (16 or 17 Nov, 15:00 UTC) offered 2026-11-14 | Not confirmed | Benchmark review, a competitor's view, not demand evidence |
| 29 | 2026-11-06, email | | | |
| 1 | 2026-11-07, [Discussions](https://github.com/GLips/Figma-Context-MCP/discussions/437) | | | |
| 6 | 2026-11-07, [Discussions](https://github.com/zereight/gitlab-mcp/discussions/991) | | | |
| 9 | 2026-11-07, [Discussions](https://github.com/cbcoutinho/nextcloud-mcp-server/discussions/1790) | Yes, 2026-11-07: offered a call by email or LinkedIn. Emailed 2026-11-14 with 18 or 19 Nov, 15:00 UTC; brief in `docs/briefs/09-nextcloud-call-brief.md` | Not confirmed | Offered a call (not yet scheduled) |
| 17 | 2026-11-07, [Discussions](https://github.com/agentic-community/mcp-gateway-registry/discussions/2003) | | | |
| 18 | 2026-11-07, email (info@lunar.dev, a general inbox) | | | |
| 13 | 2026-11-14, LinkedIn connection request with a note (Saurabh Mishra, the talk's speaker) | | | |
| 15 | 2026-11-14, LinkedIn connection request with a note, to the co-speaker Navin Pai (StackGen); no confident match for Archana Rajkumar (SentinelOne) | | | |
| 21 | 2026-11-14, LinkedIn connection request with a note (Puja Jagani) | | | |

Batch 1 left to send: #3 (Joshua Yoes, ios-simulator-mcp). Only a likely LinkedIn profile with no Connect button was found, so it needs a different route. LinkedIn free accounts allow only a few personalised invitations a month; 1 was left after the 14 Nov sends. Owner cleared the employer check for all of batch 1 on 2026-11-07.
Re-scanned 2026-11-07 with engine `dc6a2ec` (after the NET rules), current commits: #3, 9, 21 have 0 findings; #1 and #6 have 1 each, the false alarms noted above.

Replies checked in Gmail on 2026-11-14 only for #9, #23 and #27 (the three above have replied); the other threads were not individually checked. GitHub Discussions and LinkedIn not checked.
