from typing import Any, Callable

_TOOLS: dict[str, Callable[..., Any]] = {}


def register_tool(name: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        _TOOLS[name] = fn
        return fn

    return decorator


def get_tool(name: str) -> Callable[..., Any]:
    return _TOOLS[name]
