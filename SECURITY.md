# Security policy

## Reporting a vulnerability in mcpsafe
Please use GitHub's private vulnerability reporting (Security tab → "Report a vulnerability") with details and a
reproduction. Do not open a public issue.
Expect an acknowledgement within 72 hours.

## Vulnerabilities mcpsafe finds in other MCP servers
We follow coordinated disclosure: maintainers are contacted privately first and given time to fix before
any details are published. See `docs/07-go-to-market.md#responsible-disclosure`.

## Note on the corpus
`corpus/` contains intentionally vulnerable code for benchmarking. Those are not vulnerabilities in mcpsafe.
Never run corpus code.
