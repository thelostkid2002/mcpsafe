# ADR-009: Browser navigation is SSRF, informational when the URL is unchecked

Status: Accepted · Date: 2026-10-25 · Amends ADR-006 (SSRF was never downgraded)

## Context
Browser-automation MCP servers (Puppeteer, Playwright) open whatever URL the caller gives: `page.goto(args.url)`.
That is the product, but the browser runs on the server's network, so the same call reaches cloud metadata
(`169.254.169.254`), localhost admin panels and intranet hosts. CVE-2026-5323 (a11y-mcp) is exactly this, and the
engine did not model navigation at all (2 missed sinks).

ADR-006 reports PATH/CMDI flows where the caller supplies the whole value and nothing checks it as *informational*
(intended capability), and never downgrades SSRF, because a fetch tool reaching internal addresses is the
vulnerability (CVE-2025-5276). Applied unchanged to navigation, every browser server would get high findings by design:
8 of the 68 servers in the public set call `goto`.

## Options
1. Don't model navigation (browsers navigate by design): a11y stays missed.
2. Navigation is SSRF, always high: catches a11y, floods browser servers.
3. Navigation is SSRF; **informational when the caller chooses the whole URL and nothing checks it**, high otherwise.

## Decision
Option 3 (decided 2026-10-24).

- `x.goto(url)` on a receiver that isn't our own code (Puppeteer and Playwright, TS and Python) is an SSRF sink
  (MCPSAFE-SSRF-001) for its first argument (`url=` in Python).
- Severity follows ADR-006's intended-capability test: `info` when the argument is the whole URL and no check was
  applied to it; the rule's severity otherwise.
- What already makes SSRF clean applies unchanged: a fixed origin (`` `https://docs.example.com/${path}` ``) or an
  allowlisted hostname (`ALLOWED.has(new URL(u).hostname)`).
- A check that is not one of those (a scheme test, a private-IP block on a DNS lookup before navigating) keeps the
  finding **high**. Such a check runs once, before `goto`; the browser then follows redirects and re-resolves the host,
  so a public URL that redirects to `http://169.254.169.254/` passes it. Blocking that needs per-request checks inside
  the browser (request interception), which we don't model.

## Consequences
- a11y-mcp's 2 sinks are detected (info) on the vulnerable commit. Its fix (`validateUrl`: http/https only, DNS lookup,
  private ranges blocked) is reported high at the same 2 calls: the redirect bypass above. "Still flagged after the fix"
  counts it, and that is deliberate.
- CDP `Page.navigate`, `window.open`/`location` assignments inside `page.evaluate`, and Selenium `driver.get` are not
  modelled yet.
- Unchanged: fetch-style SSRF sinks are never downgraded.
