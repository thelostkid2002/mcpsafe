# ADR-007: Parameters injected by a decorator are not tool arguments

Status: Accepted · Date: 2026-10-17

## Context
FastMCP (official SDK and standalone) builds a tool's input schema from the signature of the function it is given. A
decorator listed *below* `@mcp.tool()` runs first, so FastMCP registers its wrapper, not the original function. Servers
that talk to an authenticated API use this to hand every tool a ready-made client:

```python
@mcp.tool()
@require_service("documents", "read")
async def export_document(service, user_email: str, document_id: str) -> str: ...
```

The wrapper calls `func(client, *args, **kwargs)` and removes `service` from `__signature__`, so the MCP caller cannot
supply it. The engine treated every parameter as attacker-controlled, so `service.api_root` reaching an HTTP call, or
`service` reaching a path, was reported. In a private scan of 50 public MCP servers this was 12 of the 99 false alarms,
all of this shape.

We cannot run the decorator (rule 1), and its source is often in a package outside the scan.

## Options
1. Keep treating every parameter as a tool argument (status quo: misses nothing, but noisy).
2. A name list (`service`, `client`, `ctx`, `context`, `session`): simple, but a tool whose real argument is called
   `client` or `session` would be silenced, decorator or not.
3. Parameter shape plus a visible decorator: a parameter is injected only if a decorator sits below the tool decorator
   and the parameter looks unlike a schema field (no type hint in an otherwise annotated signature). When the decorator's
   source is in the scan, require it to pass the wrapped function more than it received.
4. Model `__signature__` rewriting (`sig.replace(parameters=...[1:])`) exactly: precise when visible, but most
   decorators of this kind live in a library, and the rewrite takes many forms.

## Decision
Option 3. For an `@*.tool` function, a parameter is not a tool argument when all of these hold:

1. at least one decorator is listed below the tool decorator (a decorator above it wraps the registered tool and does
   not change the schema);
2. the parameter has no type annotation and comes before every annotated parameter (decorators inject positionally:
   `func(client, *args, **kwargs)`), and at least one other parameter is annotated;
3. if every such decorator resolves to a function in the scanned code, at least one of them passes the wrapped function
   extra arguments: a positional argument before `*args`, a keyword argument next to `**kwargs`, or a write to
   `kwargs` (`kwargs["session"] = ...`, `kwargs.update(...)`). A decorator from a package we cannot read counts as
   possibly injecting.

Parameters typed as a `Context` stay clean as before; `self`/`cls` are not considered.

## Consequences
- Removes the shape behind those 12 false alarms (the private scan itself has not been re-run). Dev pair `ssrf-py-004`
  keeps the decorator and still reports a string argument that reaches the request URL. Dev 25/1/0 -> 25/0/0.
- Recall risk: if the decorator comes from a package outside the scan, a leading real argument without a type hint
  (next to annotated ones) is missed. FastMCP needs annotations to build a useful schema, so such signatures are rare;
  a logging or error-handling decorator in the scanned code (`func(*args, **kwargs)`) does not trigger the rule.
- Not covered: an injected parameter that *is* annotated with an SDK type (`service: Resource`), keyword-only injection
  of a parameter in the middle of the signature, and docstrings that document injection. Revisit if triage finds them.

## Amendment 2026-11-14
Triage found both shapes in one server (google_workspace_mcp, 22 false alarms). Two additions, with the same decorator
conditions as above:

- A leading parameter hinted `Any` (or `typing.Any`) counts like an unannotated one: an injected client has no useful
  type, and `Any` in a tool schema means "anything". Recall risk: a real first argument hinted `Any` under a decorator
  that injects is missed; none seen.
- A decorator that names the parameter it injects (`"param_name": "drive_service"` in a dict or `param_name="..."` as a
  keyword) makes that parameter injected, whatever its position or hint. This needs no other evidence.

Injected parameters are the framework's client: what its methods return is the service's data, not an echo of the tool
arguments (PR #59), so `service.files().get(fileId=x).execute()["link"]` stays clean down a call chain. Dev pair ssrf-py-010.
