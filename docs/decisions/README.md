# Architecture Decision Records
One file per significant decision: `ADR-NNN-short-title.md` with Status, Date, Context, Options, Decision, Consequences.
Never edit an accepted ADR's decision; supersede it with a new ADR.

| ADR | Decision | Status |
|---|---|---|
| [001](ADR-001-language-and-parser.md) | TypeScript + tree-sitter for the scanner | Accepted |
| [002](ADR-002-benchmark-first.md) | Build the benchmark before the engine | Accepted |
| [003](ADR-003-open-source-strategy.md) | Open-source core, paid services and private tiers | Proposed |
| [004](ADR-004-benchmark-scored-scanners.md) | Only offline source-code scanners are scored | Accepted |
| [005](ADR-005-sqli-spliced-text-only.md) | SQLI means a tool argument spliced into SQL text | Accepted |
| [006](ADR-006-scoring-and-intended-capability.md) | Score sink locations; report intended capabilities as informational | Accepted |
| [007](ADR-007-decorator-injected-params.md) | Parameters injected by a decorator are not tool arguments | Accepted |
| [008](ADR-008-framework-tool-registries.md) | Framework tool registries count when the project serves MCP itself | Accepted |
| [009](ADR-009-browser-navigation-ssrf.md) | Browser navigation is SSRF, informational when the URL is unchecked (amends 006) | Accepted |
| [010](ADR-010-descriptor-tools-and-closed-schemas.md) | Descriptor-registered tools; a fully known zod schema closes the arguments | Accepted |
| [011](ADR-011-no-sibling-argument-downgrade.md) | Don't downgrade an argument because a sibling argument is an intended capability | Rejected |
| [012](ADR-012-connection-exposure.md) | Connection exposure rules (NET); an exposed server has no intended capabilities | Accepted |
| [013](ADR-013-redirects-after-host-checks.md) | A host check followed by a redirect-following request is SSRF-002 (medium); navigation unchanged | Accepted |
| [014](ADR-014-read-only-tools-that-write.md) | A tool marked read-only that writes to a caller-chosen path is PATH-002 (high), confined or not | Accepted |
