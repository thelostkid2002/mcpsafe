# ADR-008: Tools registered with a framework's own registry, when the project serves MCP itself

Status: Accepted · Date: 2026-10-24

## Context
Some projects speak MCP without the SDK. PraisonAI (CVE-2026-44336, CVE-2026-47394) registers tools with its own
decorator and answers JSON-RPC itself:

```python
@register_tool("praisonai.rules.show")
def rules_show(rule_name: str) -> str: ...

# server.py
self._methods = {"tools/call": self._handle_tools_call, ...}
...
result = tool.handler(**arguments)
```

Every parameter of a registered function is an MCP tool argument, exactly as with `@mcp.tool()`. The engine only knew
SDK registration shapes, so both CVEs (6 sinks) were missed. Agent frameworks also have tool registries that are *not*
exposed over MCP (LangChain-style `@tool`, function-calling helpers). Reporting those would be noise: their callers are
the developer's own model loop, not an MCP client.

## Options
1. SDK shapes only; record such projects as out of scope.
2. Any decorator named like `register_tool` / `tool` counts.
3. A decorator defined in the scanned code whose name contains `tool` counts, but only when the same project also has
   its own MCP dispatcher: a `"tools/call"` method string.
4. Model the registry precisely (follow `fn` into the registry object, then from `"tools/call"` to `handler(**args)`).

## Decision
Option 3. A function is an MCP tool when it is decorated with `X(...)` or `X`, where:

1. `X` resolves to a function in the scanned code (not a library) whose name contains `tool` (case-insensitive), and
2. some scanned module contains the string literal `"tools/call"`, the MCP method name, so the project dispatches
   MCP tool calls itself.

Its parameters are tool arguments, with the same rules as FastMCP tools (annotated `int`/`bool`/... are clean,
ADR-007 injection rules apply). The tool name is the first positional string or `name=`, else the function name.

Option 4 is precise but the registry and dispatch code take many forms (dicts, classes, entry points); the gate in
option 3 is cheap and rules out the common false-positive case (a non-MCP agent framework has no `"tools/call"`).

## Consequences
- PraisonAI's 6 labelled sinks become reachable.
- A project that serves MCP through the SDK *and* keeps a separate non-MCP tool registry with a `tool`-named decorator
  would have that registry's functions treated as tools. Not seen in the corpus or the 68-server public set; revisit if
  it shows up.
- A framework whose `register_tool` lives in an installed package (not scanned) is still missed, by design: without the
  source we can't tell a registry from any other decorator.
