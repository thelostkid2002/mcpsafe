# ADR-013: A host check followed by a redirect-following request is SSRF, at medium severity

Status: Accepted · Date: 2026-11-12 · Extends ADR-009 to fetch-style sinks (ADR-009's navigation decision is unchanged)

## Context
Until now a URL whose host had been checked (an allowlist, an exact hostname, dot-prefixed suffixes) was clean for SSRF
at every sink. The check runs once, on the URL the caller sent. Most HTTP clients then follow redirects: `requests`
and `aiohttp` by default, `fetch` (`redirect: 'follow'`), axios (`maxRedirects: 5` in Node), got, and httpx when the
client is built with `follow_redirects=True`. An open redirect, or any page an attacker controls, on an allowed host (or
anywhere under an allowed suffix) sends the request on to `http://169.254.169.254/` or an intranet host. When the tool
returns the body, the caller reads the reply.

A hand review of a public MCP server (reported to its maintainer privately on 2026-11-09, not named here) found exactly
this: a docs tool checked scheme, exact hosts and suffixes, then fetched with a shared
`httpx.AsyncClient(follow_redirects=True)` and returned the body. mcpsafe reported nothing.

ADR-009 already counts "a check that redirects bypass" against browser navigation, but only for checks that aren't an
allowlist (a scheme test, a DNS private-range block). It treats an allowlisted hostname as clean, for navigation too.

## Options
1. Leave it: a host check is clean everywhere. Misses this shape.
2. A host check before a redirect-following request keeps the existing high finding. That puts it level with an
   unchecked fetch, which it isn't: the attacker needs a redirect or attacker-controlled content on an allowed host.
3. **A separate rule at medium**, only when a host check actually sanitised the URL and the request provably follows
   redirects. An unchecked URL stays high (MCPSAFE-SSRF-001); a fixed origin and a whole-URL match stay clean.

## Decision
Option 3 (decided 2026-11-12). New rule **MCPSAFE-SSRF-002** (CWE-918, medium): *Host-checked URL fetched with a client
that follows redirects*.

- **Which checks.** A guard fact that cleans SSRF and no other class: a hostname/host/netloc/origin allowlist
  membership, `hostname == "literal"`, dot-prefixed `endswith` suffixes, and user validators built from them. The taint
  carries `hostChecked`. A fixed origin (`urlPathOnly`), a whole-value match (`url in ALLOWED_URLS`, which cleans every
  class) and `pathToFileURL` don't set it. A later non-host SSRF sanitiser clears it.
- **Which sinks follow redirects.** Python: `requests.*` and `requests.Session` except `head`, unless
  `allow_redirects=False`; `aiohttp` sessions except `head`, the same; `urllib.request.urlopen`; httpx only on a client
  built with `follow_redirects=True` (top-level `httpx.get` and default clients don't follow), unless
  `follow_redirects=False` on the call. TS: `fetch`/`node-fetch`/`undici.fetch` unless `redirect` is set to anything
  other than `'follow'`; axios unless `maxRedirects` is set to anything but a positive literal or a `beforeRedirect` hook
  is given; got unless `followRedirect: false` or a `beforeRedirect` hook. `http(s).get/request` and `undici.request`
  never follow.
- **Unknown counts as not following.** Options we can't read (a variable from elsewhere, a spread, `allow_redirects=flag`)
  are treated as redirects off. Precision first.
- **What makes it clean.** Redirects off as above; a hook that sees every hop (httpx `event_hooks={"request": [...]}` on
  the client, requests `hooks={"response": ...}` on the call, axios/got `beforeRedirect`); or a re-check of where the
  response ended up: the call's result is assigned to a name and the enclosing function reads `r.url`/`r.history`
  (Python) or `res.url`/`res.redirected`/`res.request` (TS). That last test is syntactic: reading `r.url` only to log it
  also counts. We accept that.
- **Severity medium.** Below an unchecked fetch (high): exploiting it needs a redirect or attacker content on a host
  the server chose to trust. It is never `info`, because SSRF is never an intended capability (ADR-006, ADR-009).
- **Browser navigation is unchanged.** `page.goto` behind an allowlist stays clean, as ADR-009 decided. A browser
  can't turn redirects off without request interception, and a page can navigate itself by script, so a redirect
  finding there would fire on every allowlisted browser tool. Revisit if a CVE needs it.
- **Same sink, both rules.** When one flow at a call is unchecked and another is host-checked, the higher severity wins
  in the per-(sink, argument) dedup, as before.

## Consequences
- 4 dev pairs (ssrf-py-007/008, ssrf-ts-007/008), each safe twin using a different clean form (httpx request hook,
  `response.history` re-check, `redirect: 'manual'` with a re-checked Location, axios `beforeRedirect`). Dev 63/0/0 on
  112 cases → 67/0/0 on 120.
- Real-world set: no change (recall 104/112, still flagged after the fix 27). All 1,752 findings across both commits of
  every cached real-world repo are identical before and after, so no SSRF-002 fires there. The redirect shape isn't in
  the CVE set yet, so there is no blind recall figure.
- The private public set (`npm run bench:public`) has to be re-run before relying on the noise figure. Redirect-following
  clients are everywhere, but this rule fires only where a host check already cleaned the flow, which was 0 findings
  before.
- Known gaps: client instances from `axios.create(...)`/`got.extend(...)` aren't modelled as sinks at all;
  `requests.Session().max_redirects = 0` and a session-level `hooks` assignment aren't read; an inline check
  (`urlparse(url).hostname in ALLOWED` without naming the parsed URL) isn't recognised as a host check, which is an
  existing SSRF-001 precision gap.
