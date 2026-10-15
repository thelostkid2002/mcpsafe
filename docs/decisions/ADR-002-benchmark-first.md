# ADR-002: Build the benchmark before the engine

Status: Accepted · Date: 2026-10-15

## Context
The MCP scanner category is crowded. Claims about accuracy are unverifiable because nobody publishes ground truth.

## Decision
Build MCP-Bench-Sec (corpus + scorer + competitor adapters) in weeks 1–2, before the taint engine.

## Consequences
- Gives an objective target for engine development (test-driven against labels).
- Publishable on its own even if the engine underperforms (pivot path in 06-roadmap).
- Must stay scrupulously fair (fairness rules in 05-benchmark-spec), or credibility is lost.
