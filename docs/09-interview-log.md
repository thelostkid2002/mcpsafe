# 09 — Validation interview log

| Date | Who (role, company type) | Channel | How they vet MCP servers today | Pain / quote | Would use in CI? | Would pay? | Follow-up |
|---|---|---|---|---|---|---|---|
| 2026-12-14 | #29 Windshock (Hyeongkwan Lee), author of windshock/mcpscan and mcp-guard; tool builder | Email (written answers, no call) | Built an 11-server Docker lab (3 benign, 8 vulnerable; 20 finding categories, 24 expected findings scored per (server, category)); later a blind check on real Flowise and Upsonic releases | "Published recall numbers should not be interpreted as an overall ranking": the scanners read different inputs (source, YARA, tool descriptions, runtime). mcp-guard was tuned on his lab (~54% → 100%). Recommends: separate vulnerable from malicious servers; score source, config, tool metadata and runtime as separate categories; count "unsupported" apart from false negatives; one taxonomy with clear matching; realistic benign servers; finding-level recall plus category-level coverage; an independent holdout; record versions, analysers, API dependencies | n/a (tool builder) | n/a | Thanked 2026-12-18; asked to credit him and for a review of the methodology section before publishing. Adds an "unsupported vs miss" scoring task (TASKS.md) |

## Script (15 min)
1. What MCP servers do you build or use? Who decides which ones are allowed?
2. How do you check them for security today? Last time something went wrong?
3. Have you tried any MCP scanner? What annoyed you? (false positives, setup, tokens, speed)
4. If a scanner showed the exact path from tool argument to `exec`, would you put it in CI? What would stop you?
5. Who would pay for an audit or a team tier? What budget line would it come from?
