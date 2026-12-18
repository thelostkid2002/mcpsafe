# ADR-014: A tool marked read-only that writes to a caller-chosen path

Status: Accepted · Date: 2026-12-18 · New rule MCPSAFE-PATH-002; ADR-006 and the G3 path-shape facts are unchanged

## Context
MCP tool annotations (`readOnlyHint`, `destructiveHint`) tell a client what a tool does. Clients use `readOnlyHint: true`
to auto-approve calls, and servers keep read-only tools available in their read-only modes. When such a tool writes a
file whose location a tool argument chooses, a prompt injection the agent reads can make it write there without
anyone being asked.

GHSA-vhp9-2xfv-rrfv (zereight/gitlab-mcp, high, fixed in 2.3.0) is this case. `download_attachment` sat in the
server's `readOnlyTools` and was advertised with `readOnlyHint: true`. It wrote upload names under a caller-chosen
`local_path` inside the working directory, the user's checkout, and replaced existing files (`.git/config`,
`.vscode/tasks.json`, `CLAUDE.md`). The path was already confined: no `..`, no absolute paths, no symlinks. mcpsafe's
G3 path-shape facts correctly treat that confinement as sanitising PATH, so MCPSAFE-PATH-001 said nothing.

On 2026-12-18 we measured the other way to catch it: turning G3 off for writes (TASKS.md, "Decide G3 for writes").
That brought back 72 findings in 3 of the 69 public-set repos, with one real low-impact flow among them. Not built.
The annotation is better evidence: the code itself says the tool shouldn't write, so nobody has to guess the intent
(ADR-011).

## Options
1. Nothing: confined writes stay clean. Misses GHSA-vhp9.
2. Any write sink inside a read-only tool, whatever the path. Also fires on caches and logs at fixed paths, which are
   common and mostly harmless.
3. **A tool argument reaches the path of a write sink in a tool annotated read-only**, whether or not the path is
   sanitised.

## Decision
Option 3. New rule **MCPSAFE-PATH-002** (CWE-73, high): *Tool marked read-only writes to a caller-chosen path*.

- **Read-only.** The registration sets `readOnlyHint` to `true`/`True`, in the code we can read statically:
  - TS: in an object argument of `server.tool(...)`, or in `registerTool`'s config (`annotations: { readOnlyHint: true }`),
    literal or a module constant they name;
  - Python: in the tool decorator's call (`@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))`,
    `annotations={"readOnlyHint": True}`).

  Annotations computed at run time are not read: gitlab-mcp's own shape, a `readOnlyTools` set consulted in the
  list handler, is a known miss.
- **Write sinks.** Any path operation that creates, changes or removes something:
  - TS `fs`: `writeFile`, `appendFile`, `createWriteStream`, `rm`, `rmdir`, `unlink`, `truncate`, `mkdir`, `rename`,
    `copyFile`/`cp` (destination), `symlink` (link path), and `open`/`openSync` with a write flag (a string containing
    `w`, `a` or `+`, or `O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`);
  - Python: `open`/`io.open`/`aiofiles.open` with a write mode (`w`, `a`, `x` or `+`), `os.open` with write flags,
    `os.remove`/`unlink`/`rmdir`/`mkdir`/`makedirs`/`rename`/`replace`, `shutil.rmtree`, `shutil.copy*`/`copytree`
    (destination) and `move`, and `Path.write_text`/`write_bytes`/`touch`/`mkdir`/`unlink`/`rmdir`/`rename`/`replace`,
    plus `Path.open` with a write mode.

  An argument that is only the content, not the location, doesn't count.
- **Sanitising doesn't clear it.** The harm is the write nobody approves, not an escape. A confined or checked path still
  fires; only `nonString` values (numbers, buffers) are skipped.
- **One finding per sink.** For a read-only tool, PATH-002 replaces PATH-001 at a write sink: there is one bug, and the
  fix is to drop the hint or stop writing. It is never `info`: a tool that declares itself read-only can't have writing
  as its intended capability (ADR-006).
- **Severity high.** It matches the vendor's rating of GHSA-vhp9. It still needs a prompt injection, but auto-approval
  takes the human out of the loop.

## Consequences
- 2 dev pairs (path-ts-015, path-py-012). Each vulnerable case writes a confined, caller-chosen path from a tool marked
  read-only; each safe twin is the same code with the annotation set to `false`.
- A tool whose writes are its point (a download tool) and that is still marked read-only gets a high finding. That is
  the intent: the annotation is wrong, and clients act on it.
- Annotations are found where they are written: the registration call (`registerTool`, `server.tool`, `@mcp.tool(...)`),
  a constant it names, and, matched by tool name, any object literal with a `name` and read-only `annotations` (TS
  descriptor objects and `ListTools` replies) or a Python `types.Tool(name=..., annotations=...)`.
- Numbers (2026-12-19): dev 74/0/0 on 132 cases (was 71/0/0 on 128). Real-world recall unchanged at 104/112; info-only
  15 → 14, because CVE-2026-27825 (mcp-atlassian `download_attachment`, `readOnlyHint=True`) is now high through
  PATH-002 (tuned set, not blind). Public set unchanged (non-info 128, false alarms 39), 0 PATH-002 findings: many of the
  69 repos mark tools read-only, and none of those tools writes a caller-chosen path.
- Open: `destructiveHint: false` on a tool that deletes; annotations computed at runtime (registries, sets of tool
  names, conditional hints).
