# ADR-005: SQLI means a tool argument spliced into SQL text

Status: Accepted · Date: 2026-10-17

## Context
Database MCP servers exist to run SQL: the official SQLite and Postgres reference servers, and most MySQL, BigQuery and
DuckDB servers, expose a `query(sql)` tool that runs whatever statement the agent sends. A rule of the form "tool argument
reaches `cursor.execute()`" flags every one of them, often several times per server. That is technically true and practically
noise, and the precision bar (rule 3 in CLAUDE.md) says a noisy rule gets the scanner uninstalled. Some of these servers then
edit the caller's own statement (wrap it in `SELECT * FROM (...) LIMIT 100`, `EXPLAIN ...`, or rewrite table names with
`sql.replace(re, m => ...)`), which a naive splice check would also flag.

Injection in the CWE-89 sense is different: the server writes the statement and a tool argument is placed *inside* it
(`WHERE name = '${name}'`, `PRAGMA table_info(${table})`), so quotes or keywords in the argument change a query the
server meant to control.

## Options
1. Report any tool argument that reaches a database call (CMDI's rule shape).
2. Report only arguments spliced into literal SQL text, and treat an argument used as a whole statement as an intended
   capability (to become an informational finding with the rest of "intended capability", TASKS.md).

## Decision
Option 2. A value is SQLI-relevant only when string building (template literal, f-string, `+`, `%`, `str.format`) places
it in literal text that reads as SQL, outside a whole-statement slot (start of the string, after `;`, `EXPLAIN `, `FROM (`,
`AS (`). If the same argument is also present unspliced in the value reaching the sink, the caller wrote the whole statement
and it is not reported. Bound parameters and tagged templates (`sql\`...${x}\``) are never SQLI.

**Benchmark labelling follows the same rule:** a corpus case labels SQLI only for spliced values; a raw-query tool is not
labelled SQLI (corpus/README.md).

## Consequences
- On 8 public database MCP servers the rule reports 2 findings, both real splices (`PRAGMA table_info({table_name})`) and
  0 false alarms. Before this rule shape, a whole-query check would have flagged every server's query tool.
- Raw-query tools go unreported until the informational "intended capability" category exists. A raw-query tool behind a
  bypassable read-only check (e.g. a `SELECT`-prefix test) is not caught by this rule; that is a different weakness.
- Project SQL helpers (2026-10-24, doris): a call to `execute_query`/`execute_sql`/`execute_sql_query`/`run_query`/...
  is reported at that call, not inside the helper, when spliced text reaches its `sql`/`query`-named parameter (our own
  helper) or its SQL-like argument (an unresolved one: a `sql=` keyword, an argument named like SQL or built as a string).
  A wrapper of our own named like a driver method (`DorisConnection.execute(sql)`) is treated the same way. The text is
  then marked handed over, so the driver call inside the helper doesn't report it again (like `text(sql)`).
- CMDI and CODE keep the "any argument reaches the sink" shape: a calculator's whole `expression` reaching `eval` is the
  bug, not a feature. Revisit CMDI if intended-capability noise from command-runner servers becomes the top complaint.
