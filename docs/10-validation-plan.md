# 10 — Week-1 validation plan (15 conversations)

**Goal:** test the riskiest assumptions before more engine work:
- **A1:** MCP server teams care enough about security to put a scanner in CI.
- **A3:** someone will eventually pay (audits, private tier, monitoring).

**Exit check (from 06):** at least 5 of 15 people say "I'd try this in CI" **or** name a concrete, recent pain.
"Interesting idea!" doesn't count; see the scoring below.

> **Employment-agreement check: done (2026-10-16, see TASKS.md).** Still skip companies that are your employer's customers or
> competitors, and keep all outreach on personal accounts and outside work hours.

## Who (15 conversations)

| Segment | # | Why them | Where to find them |
|---|---|---|---|
| **MCP server maintainers** (OSS, active in the last 3 months) | 6 | They'd install the CLI/Action; closest to the code | GitHub `topic:mcp-server` sorted by recently updated; official MCP registry / awesome-mcp lists; repos with a `server.tool(`/`@mcp.tool` and >50 stars |
| **Security engineers at companies adopting MCP** (allowlisting third-party servers) | 4 | They feel the "which servers may we install?" pain, and own a budget line | OWASP MCP Top 10 contributors; security people who post about MCP on LinkedIn/X; null/OWASP Bangalore meetups |
| **Companies shipping an official MCP server for their API** (fintech, SaaS, dev tools; India-reachable) | 3 | Audit / private-tier buyers (A3) | Product docs announcing "our MCP server"; their DevRel or platform engineers |
| **MCP security tool builders / researchers** | 2 | Calibrate: what they see, what they'd trust in a benchmark | Authors of scanners listed in 02 and of public MCP CVE write-ups |

**Target list and per-segment first messages: `11-validation-targets.md`.** Aim for ~30 messages to get 15 calls (a ~50% reply rate is optimistic for cold outreach). Track every message, including no-replies.

## How to approach (give first)
- **Lead with something useful to them, not the product.** Offer a free, private scan of *their* public server with a short
  written result. Only offer this for public repos, and share results privately. If the scan finds a real issue, follow
  `07#responsible-disclosure`; never mention it in public threads.
- **Ask for 15 minutes about how they handle security today**, not "feedback on my tool". Past behaviour beats opinions about the future.
- **Keep it personal and short.** No mass DMs, no tagging people in public issues to pitch.

### Message templates (edit per person; keep them short)

**Maintainer (GitHub Discussions / email listed on the profile, never an issue tracker):**
> Hi {name}, I'm building a static analyser for MCP servers that traces tool arguments to things like `exec`, file paths
> and outbound URLs. I ran it on {repo} as part of testing (nothing concerning came up / I have a couple of notes I can share
> privately). Would you have 15 minutes this week? I'm trying to learn how maintainers think about security for MCP tools:
> what you check, what's bitten you, what tools you've tried. Happy to send the scan notes either way.

**Security engineer / platform team:**
> Hi {name}, saw your {post/talk} on MCP. I'm researching how teams decide which MCP servers are safe to allow. I'm not
> selling anything yet, just trying to understand the real process and pain. Could I ask you 4–5 questions in a 15-minute call?

**Company shipping an MCP server:**
> Hi {name}, congrats on shipping the {product} MCP server. I'm researching how teams secure MCP servers before release
> (tool-argument validation, path/command/URL handling). Would you share 15 minutes on how you reviewed yours? I can share
> a private static-analysis pass of the public repo as thanks.

## Interview script (15 min, past-behaviour first)
Don't pitch until the last 3 minutes. Write down exact quotes.
1. **Context:** What MCP servers do you build or use? Who decides which ones get installed or released?
2. **Current process:** Walk me through the last time you checked an MCP server for security. What did you actually do?
3. **Pain:** Has anything gone wrong, or nearly gone wrong? (prompt injection → tool misuse, file access, leaked keys, a CVE)
4. **Tools tried:** Have you tried any MCP scanner or SAST on MCP code? What made you keep or drop it? (false positives, setup,
   tokens or API keys, speed, noise in CI)
5. **CI test:** If a scanner showed the exact path from a tool argument to `exec`/file/URL, with zero findings on safe code,
   would you add it to CI this week? What would stop you?
6. **Money (only for segments 2–3):** If you needed a server reviewed before release or allowlisting, what would you do today?
   Who would pay, and from which budget?
7. **Referral:** Who else should I talk to?

## Scoring each conversation (fill in 09-interview-log.md the same day)
| Signal | Counts toward the exit check? |
|---|---|
| Describes a **specific** past incident or near miss | Yes, strong |
| Has **already tried** a scanner and can say why it failed | Yes, strong |
| Agrees to **try mcpsafe in CI** (a date, or a repo) | Yes, strongest |
| Asks about pricing / audits unprompted | Yes, and an A3 signal |
| "Sounds useful", "would be nice" | **No**: polite, not evidence |
| "Security is handled by X" / "we don't use MCP in prod" | No, but record the reason (maybe the wrong segment) |

Log no-replies and declines too: they're data about the segment and the channel.

## Week schedule (~10 hrs)
| Day | Work |
|---|---|
| 1 | Build the target list (30 names) from the sources above; check employer conflicts; run mcpsafe privately on the maintainers' public repos |
| 2 | Send the first 15 messages (mix of segments) |
| 3–5 | Calls; log each the same day; send the second batch of 15 on day 3 |
| 6 | Tally against the exit check; update 01 (A1/A3 status) and 06 |
| 7 | Decide: continue engine/benchmark, adjust segment, or pivot (06 kill/pivot criteria) |

## What would change the plan
- **Maintainers don't care, security buyers do** → shift towards the allowlisting/registry-scanning use case (phase 3 in 06) earlier.
- **Everyone has tried a scanner and hates the noise** → precision is the wedge; lead the launch with the benchmark's FP numbers.
- **Nobody vets MCP servers at all** → a market-timing problem; publish the benchmark for credibility, keep the engine small, revisit in 2–3 months.
