# ADR-003: Open-source core, paid services and private tiers

Status: Proposed · Date: 2026-10-15

## Decision
- Scanner engine and CLI: Apache-2.0. Benchmark corpus: CC-BY-4.0. Scorer: Apache-2.0.
- Paid later: private-repo/org tier (baselines, dashboards, alerts), audits, registry monitoring/trust-score API.

## Rationale
Dev-security distribution is bottom-up and trust-driven; competitors are free; the benchmark only works if it's open.
Revenue comes from what teams need *around* the scanner, not the scanner itself.

## Revisit when
A design partner asks for features that only make sense closed (e.g. proprietary rule packs for a customer's internal SDK).
