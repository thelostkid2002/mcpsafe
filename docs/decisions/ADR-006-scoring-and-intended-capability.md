# ADR-006: Score sink locations; report intended capabilities as informational

Status: Accepted · Date: 2026-10-17

## Context
Two decisions blocked final benchmark numbers (pre-publication checklist in `docs/drafts/benchmark-writeup.md`):

1. **A second argument at a labelled sink counted as a false positive.** The corpus labels one sink per (tool, sink).
   A scanner that reports per argument (mcpsafe dedupes per sink *and* argument) or per path was penalised for
   reporting the same sink twice, though there is one bug and one fix.
2. **Intended capability.** Some tools read or write wherever the caller says, or run the command the caller gives, by
   design. In a scan of 50 public MCP servers on 2026-10-17, manual triage put 64 of 172 findings in that group and 99
   in false alarms; the confirmed issues are under responsible disclosure and not described here. The 64 were 62 PATH
   flows (save/output directories, local input files the user names) and 2 SSRF flows (a tool fetching a URL it is
   given). ADR-005 already left raw-query SQL tools unreported and promised an informational category.

The real-world CVE set limits what a rule can do. CVE-2025-68143 (mcp-server-git `git_init`) passes a whole tool argument
to a path sink with no check at all, which is structurally the same as a by-design "save to this directory" tool; the
CVE exists because the server's `--repository` option implied a confinement that this tool never applied.
CVE-2025-5276 (markdownify) fetches a whole-URL argument with no check. CVE-2025-53110 (a `startsWith(root)` containment
check) and CVE-2025-5277 (a prefix allowlist on a whole shell command) are whole-argument flows *with* a flawed check.
No structural rule separates intended capability from vulnerability in every case.

## Options
- Scoring: (a) per report (status quo); (b) per location: further reports of a matched sink are duplicates, neither TP
  nor FP; (c) label every argument that reaches a sink.
- Severity in scoring: (i) ignore severity; (ii) leave SARIF `note`/`none` results out of TP/FP.
- Intended capability: (1) report as now; (2) drop those findings; (3) report them at an informational severity, using
  a conservative structural rule.

## Decision
**Scoring (b).** Sink locations are scored, not reports. A report with the same class and file as a matched label, within
the line tolerance (or line-less, for a loose match), is a duplicate. Unmatched reports count once per
(class, file, line). The rule applies to every adapter, and duplicates are listed on the scoreboard.

**Severity is not scored (i).** Scanners' severity scales are their own and aren't comparable. A scanner must not gain
recall or precision by labelling its own findings informational. And since no rule separates the two cases above every
time, the benchmark keeps measuring detection. Severity is prioritisation: reported, not scored.

**Intended capability (3), for PATH and CMDI only.** A finding becomes severity `info`, with an `intendedCapability`
reason, when both hold:
- **The argument is the whole value.** No server-chosen text or directory precedes it: not `git log ${x}`, not
  `join(BASE, x)`, not `Path(BASE) / x`, not an argv item after `cmd /c tool.bat`. A value counts as server-chosen
  when it is clean, sanitised for PATH, or an argument that was checked. Bare separators and spaces don't count. Only
  the first item after a shell's `-c` flag can be a whole command; later items and spread lists are spliced into it.
- **No check was ever applied to that argument**, anywhere in the analysis and whether or not the engine accepts it as
  a sanitiser. Checks are prefix, membership, pattern, relative-position and character-class tests: TS `startsWith`,
  `includes`, `has`, `test`, `match`, `search`, `path.relative`; Python `startswith`, `in`/`not in`, `is_relative_to`,
  `relative_to`, `relpath`, `commonpath`, `re.match`/`fullmatch`/`search`, `fnmatch` and `str.isalnum()`-style tests.
  `endsWith` doesn't count: an extension test says nothing about where a path points.

When one path to a (sink, argument) is informational and another isn't, the higher rank wins.

Not SSRF: CVE-2025-5276 shows that a fetch tool reaching internal addresses is a vulnerability, so URL fetchers should
block them. Not CODE: evaluating a calculator's input is the bug (ADR-005). SQLI is unchanged: raw-query tools stay
unreported. Reporting them at `info` would *add* findings, and the corpus deliberately leaves raw-query tools unlabelled
(ADR-005), so those would count as FPs. That needs a labelling decision first.

## Consequences
- The downgrade only re-ranks existing findings; it never adds or removes one. Benchmark numbers can't move because of it.
- Measured (all before publication; the held-out test split was not run, CLAUDE.md rule 4):
  - Dev split: unchanged at 21/0/0. A guard test (`test/severity.test.ts`) requires every labelled dev sink to have a
    finding above `info`.
  - Real-world CVE set (44 CVEs, 61 sinks): detection unchanged at 28/61, still flagged after the fix unchanged at 7.
    **3 of the 28 detected sinks are reported only as informational**, all PATH flows where a tool reads or creates at a
    whole caller-named path with no check: CVE-2025-68143 (mcp-server-git `git_init`), CVE-2026-54561 (mcp-memory-keeper
    `context_import`, fixed by confining imports to a directory) and CVE-2026-61560 (gitlab-mcp `upload_markdown`, fixed
    by refusing `file_path` in remote mode; local mode still reads it by design).
  - Public scan (the 50 servers plus 19 re-scanned outreach repos): the same 172 findings. **No confirmed issue was
    downgraded**; 28 of the 64 by-design findings became informational, and 1 of the 99 false alarms. The 36 by-design findings that stay high have a
    server-chosen base on at least one path (a relative-path branch joined to a default directory, a filename prefix
    such as `t2a_`), a check on the argument (format regex, extension or audio-type allowlist), or are SSRF.
- **Known cost:** a bug whose only flaw is that a caller-chosen path should have been confined (by a configured root, or
  because the server runs remotely) is reported only as informational, and the default CI gate (`--fail-on low`) won't
  fail on it. That is 3 of 28 detected real-world sinks. The reason text names that case, and `--fail-on info` makes such
  findings fail the build.
- The bias is conservative: any check blocks the downgrade, including format checks unrelated to location. Loosen it only
  with corpus or real-world evidence.
- Open: raw-query SQL tools as informational SQLI (ADR-005); servers that advertise confinement in config but don't
  enforce it (TASKS.md).
- Output: SARIF `level: note` with an `intended-capability` tag and the reason appended to the message; text output lists
  informational findings in their own section; JSON carries `severity: "info"` and `intendedCapability`.
