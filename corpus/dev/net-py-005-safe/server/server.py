import ipaddress

from mcp.server.fastmcp import FastMCP

from config import settings

mcp = FastMCP("notes")


def is_loopback(host: str) -> bool:
    return host == "localhost" or ipaddress.ip_address(host).is_loopback


@mcp.tool()
def add_note(text: str) -> str:
    return f"saved {len(text)} chars"


if __name__ == "__main__":
    if not settings.oauth_enabled and not is_loopback(settings.host):
        raise SystemExit("Refusing to start: set OAUTH_ENABLED or bind to 127.0.0.1")
    mcp.run(transport="streamable-http", host=settings.host, port=settings.port)
