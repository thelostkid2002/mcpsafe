# ADR-011: Don't downgrade an argument because a sibling argument is an intended capability

Status: Rejected · Date: 2026-10-31

## Context
On the private public set (`npm run bench:public`), 60 of 129 non-info findings are by design (the tool's documented
job) but still report as high. About a third are a second argument landing inside a location the caller already
chooses through another argument of the same tool: `paper_id` in a file name under `save_path`, `text`/`format`/`prompt`
in a file name under `output_directory`. The proposal: when the same tool has another argument reaching the same sink as
an intended capability (ADR-006: the whole value, never checked), report the other arguments at that severity too,
with "no extra reach" as the reason.

## Evidence
Implemented and measured on 2026-10-31 (engine `6c02072`):
- Public set: non-info findings 129 → 106. 19 by-design and 4 false alarms downgraded, **0 real findings** touched.
- Dev guard (`test/severity.test.ts`): **path-ts-010 fails.** Its labelled `notes_save`/`notes_load` flows are the
  browse-mcp CVE-2026-55557 shape: an explicit `path` override passed through whole, plus a `name` joined under
  `~/.notes` without a check. The server meant to confine `name` (and `path`); the downgrade hides it.
- Real-world set: detected sinks reported only as informational 17 → **19**: two more labelled CVE sinks fall below the
  default CI gate (`--fail-on low`).

## Decision
**Rejected.** "A default directory, plus an argument that overrides it with any path, plus a name joined under either"
is structurally the same in MiniMax (documented: save anywhere) and in browse-mcp (a CVE: should stay inside its
folder). The difference is the author's intent, which the code doesn't state. ADR-006's bias stands: re-rank only when
no labelled vulnerability moves below the default gate.

## Consequences
- The by-design findings stay high. The product answer is to let a project **declare** intent once (a reviewed
  `mcpsafe` config entry or inline annotation naming the tool and argument), together with CI suppressions and a
  baseline (`TASKS.md`), instead of the engine guessing.
- Revisit only with a signal that separates the two cases on the corpus and the real-world set (for example a tool
  description that promises confinement), and with the guard test and the real-world info count unchanged.
