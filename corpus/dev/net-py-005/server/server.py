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
    mcp.run(transport="streamable-http", host=settings.host, port=settings.port)
