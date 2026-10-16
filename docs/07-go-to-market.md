# 07 — Go-to-market

## Launch narrative
"We built the first public benchmark for MCP security scanners. Here's how every tool scores, including ours."
Lead with the data, not the product. Neutral tone. Credit competitors where they win.

## Channels (in order)
1. **Blog post + leaderboard page** (artifact/GitHub Pages), cross-posted to dev.to and Hashnode.
2. **Hacker News** (Show HN), r/netsec, r/mcp, r/LocalLLaMA, MCP Discord servers, OWASP MCP Top 10 project.
3. **Helpful PRs**: for confirmed bugs in OSS servers (after disclosure), open fix PRs that mention the scanner once.
4. **X/LinkedIn** thread with the scoreboard chart. Tag maintainers of tools that did well.
5. **Bengaluru security/AI meetups** (null Bangalore, OWASP Bangalore, AI meetups): 10-minute talk.

## Monetisation hypotheses (validate, don't assume)
| Offer | Buyer | Price hypothesis | Evidence |
|---|---|---|---|
| Free CLI + Action (OSS) | Everyone | Free | Distribution |
| Private-repo / org tier (baselines, dashboards, policy, Slack alerts) | Startups shipping MCP servers | $29–99/repo/mo | Typical dev-security SaaS |
| MCP security audit (tool + human review, report) | API companies, fintechs shipping official MCP servers | $1.5k–3.5k/server | Valtik sells $3.5k fixed-price audits |
| Registry trust scores / badge API | MCP registries/marketplaces, enterprise allowlists | Usage-based | Phase 3 |

India angle: Indian fintech and SaaS companies shipping MCP servers (payments, CRM, martech APIs) are a reachable design-partner
pool. Avoid any conflict with your employer's products and customers.

## Responsible disclosure
1. Confirm the finding manually (read the code; never exploit live systems).
2. Report privately via SECURITY.md / GitHub private vulnerability reporting / maintainer email.
3. Give 90 days (or until fixed), offer a patch, coordinate CVE via GitHub Security Advisories if the maintainer agrees.
4. Publish only after a fix or the deadline. Credit maintainers. Never publish exploit code for unfixed bugs.
Add a `SECURITY.md` to this repo too.

## Employment and IP hygiene
Before publishing anything, check your employment agreement's moonlighting, IP-assignment and conflict-of-interest clauses.
**Status: checked 2026-10-16, no blocking clause (TASKS.md).** The hygiene rules below still apply.
Build on personal devices and accounts, outside work hours, with no employer code or data.
