# ADR-010: Descriptor-registered tools, and a fully known zod schema closes the arguments

Status: Accepted · Date: 2026-10-29

## Context
contentful-mcp-server (CVE-2026-53957, 2 sinks) was the last missed real-world CVE. Nothing about its tools was found
(0 findings in the repository): a server package imports a sibling workspace package and registers the descriptors it
returns, `Object.values(collection).forEach((t) => server.registerTool(t.title, { inputSchema: t.inputParams },
t.tool))`. Each `tool` comes from a factory, `const exportSpace = createExportSpaceTool(config)`, which returns
`withErrorHandling(tool, '...')`. Registration discovery is syntactic and needs a name and a function at the call.

Once the tools ran, the fix commit (which removed `host` from the tool schemas) was still reported: `{ ...args }` was
an open object, so any key read from it, `host` included, counted as caller-controlled.

## Options
1. Resolve workspace packages by `package.json` name and evaluate the registration loops (values flowing through
   `Object.values`, `forEach`, `map`, class getters). General, but a large evaluator change.
2. **Descriptor keys:** when a registration takes name and handler as two fields of one variable (`t.title`, `t.tool`),
   every object literal with a static string under the name key and a function under the handler key is a tool.
   Handlers are followed through local factories and pass-through wrappers. No module resolution needed.
3. For the schema: keep tool arguments open (current), or close them when the whole zod shape is known.

## Decision
Option 2, plus closing known shapes.

- The descriptor keys come only from a registration call in the project (`registerTool`/`tool` whose name and handler
  are fields of the same identifier); an object needs both keys, the name a static string. The schema field, if the
  registration passes one (`inputSchema: t.inputParams`), gives the shape (`Params.shape`, `z.object({...})`,
  `Base.extend({...})`, base first).
- A handler value is a function, a local or imported name for one, a call whose function argument is what runs
  (`withErrorHandling(tool)`: the wrapper's own closure is skipped), or a factory call followed into what it returns.
- The SDK parses arguments with `z.object(shape)`, which strips undeclared keys. When every part of a tool's shape is
  an object literal without spreads or computed keys, the arguments object is closed: a key outside the shape reads
  as undefined. Shapes with a spread (`{ ...Base.shape }`), unresolved parts or no schema stay open, as before.

## Consequences
- contentful: 64 of 66 descriptors were found at first, then all 66. Both sinks are detected, and the fix commit is
  clean. Real-world recall is 61/61 sinks (35/35 CVEs on the tuned 2026-10-17 batch).
- No other change on the real-world set or the public 68-server set. Closing shapes is a precision change: an
  undeclared key would only be reachable through `.passthrough()` schemas, which are calls, so they stay open.
- Workspace packages are still not resolved by name. Flows that cross a package boundary through an import (not
  through registration) are still missed.
