# Call brief: Chris Coutinho, nextcloud-mcp-server (target #9)

Internal prep for a 15-minute validation call. Segment 1 (MCP server maintainer). Script: `docs/10-validation-plan.md`.
Log the call in `docs/09-interview-log.md` the same day.

## Status
- 2026-11-07: Chris replied on [Discussion #1790](https://github.com/cbcoutinho/nextcloud-mcp-server/discussions/1790):
  "connect with me via email chris@astrolabecloud.com or LinkedIn and we can setup a call".
- 2026-11-09: reply email drafted in Gmail (not sent). Before sending, fill in 3 IST slots (his timezone is unknown;
  Astrolabe Cloud may be in Europe, so late-afternoon or evening IST is safest) and re-scan on the day.

## Who he is and what the project is
- Maintainer of `cbcoutinho/nextcloud-mcp-server` (Python, AGPL-3.0); company **Astrolabe Cloud** (astrolabecloud.com,
  `security@astrolabecloud.com`). A commercial angle may exist: ask, don't assume.
- Very broad data access: notes, calendar, contacts, Deck, files (WebDAV), mail, tables, plus a semantic-search /
  vector-sync layer that indexes users' documents. About 217 `@mcp.tool` registrations in the tree (commit `5af8c97`,
  2026-11-08).
- Mature security process for a solo-ish OSS project:
  - `SECURITY.md` with GitHub private vulnerability reporting, a 5-business-day acknowledgement target and coordinated disclosure.
  - **Two published advisories already fixed**: GHSA-x88r-fhx7-52h6 (credential validation on user-management endpoints,
    v0.126.4, 2026-06-28) and GHSA-84qv-22q6-x82r (verify the Login Flow granter is the caller, v0.185.1, 2026-09-08).
  - Changelog mentions SonarCloud security-gate findings and "close the Sonar BLOCKER/MAJOR findings" (v0.156.1), and a
    `claude-code-review.yml` workflow: **he already uses automated review tools**. MseeP.ai badge in the README.
  - 40+ ADRs, several on auth: ADR-005 token audience validation (RFC 8707/9728), ADR-006 progressive consent,
    ADR-009 `semantic.read` scope (was unreachable in one mode until 0.167.0), ADR-019 verify-on-read for search results
    (closed a gap where files removed from the index tag stayed readable), ADR-023 OAuth AS proxy, ADR-033 per-user paths
    for shared documents.
  - `docs/MCP-1.23-DNS-REBINDING-FIX.md`: SDK 1.23 auto-enabled DNS-rebinding protection broke container deploys;
    the changelog (v0.151.0) then added configurable transport security and CORS origins.

Takeaway: his risk is **authorization and multi-tenant data access** (who can read which user's data), not the
injection classes mcpsafe finds today. That is useful evidence either way. Listen for it; don't steer away from it.

## Our scan (the give-first)
- mcpsafe at `d855c02` on his commit `5af8c97`: **0 findings in 670 files**. The first outreach scan (October) had 4
  findings, all false alarms (G1: `.replace`/`.rename` on non-path values); fixed since.
- Say it plainly: "nothing to report on the code paths we check (command, file path, SQL, eval, outbound URL, HTTP
  exposure)". Don't imply we checked authorization logic: we don't.
- Offer to show a trace on another repo if he asks how it works. Don't run a demo on his code that shows nothing.

## Goals for the call (in order)
1. Past behaviour: how he actually found and fixed the two GHSAs (reported by whom, how long, what changed in process).
2. Tools tried: what SonarCloud, the Claude review workflow and MseeP catch or miss for him; what's noise.
3. CI test: would he add a zero-noise MCP-specific check to CI? What would stop him?
4. Whether users or their security teams ask him security questions before adopting (segment-2 signal).
5. A referral.

## Questions (15 min, past behaviour first; pitch only in the last 3 minutes)
1. **Context (1 min):** Who uses the server today: self-hosters, companies, Astrolabe customers? Who decides what gets
   released?
2. **Last check (3 min):** "Walk me through the last time you checked a release for security. What did you actually do?"
3. **The advisories (3 min):** "GHSA-84qv-22q6-x82r: how did it reach you, and what changed afterwards?" Same for the
   user-management one if there's time. Listen for: reporter (researcher? scanner? user?), time to fix, a new test or rule.
4. **Tools (3 min):** "You run SonarCloud and a Claude review workflow. What has each caught that mattered? What do you
   ignore?" Probe false positives, setup, cost.
5. **Scope decisions (2 min):** "With this much data access, how do you decide what a tool may touch?" (ADR-009 scopes,
   ADR-019 verify-on-read). Then: "Do users' security teams ever ask you to prove anything before they install?"
6. **CI test (2 min):** "If a scanner showed the exact path from a tool argument to a file, URL or `exec`, with zero
   findings on safe code, would you add it to CI this week? What would stop you?"
7. **Referral (1 min):** "Who else should I talk to?" (other Nextcloud/self-hosting MCP maintainers, his users' security people)

Skip question 6 in docs/10 ("money"): segment 1. Only follow up if he raises Astrolabe's commercial side himself.

## What counts as signal (docs/10 scoring)
- Strong: a specific past incident (the GHSAs qualify if he tells the story), a scanner he tried and why it failed.
- Strongest: agrees to try mcpsafe in CI (a date or a repo).
- Not evidence: "sounds useful". Write exact quotes.
- If he says his real worry is authorization, not injection: record it as a scope signal for the roadmap (docs/06).

## Don'ts
- Don't pitch before minute 12. Don't claim we audit auth or tenancy.
- Don't discuss other maintainers' undisclosed findings (the 2026-11-07 private disclosures).
- Don't promise features or dates.

## After the call (same day)
- Row in `docs/09-interview-log.md`; update the #9 tracker row in `docs/11-validation-targets.md`.
- Send the thank-you plus anything promised.
