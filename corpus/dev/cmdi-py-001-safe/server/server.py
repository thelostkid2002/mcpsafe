import re
import subprocess

from mcp.server.fastmcp import FastMCP

DOMAIN = re.compile(r"[A-Za-z0-9.-]+")

mcp = FastMCP("dns-tools")


@mcp.tool()
def lookup_domain(domain: str) -> str:
    """Return the A records for a domain."""
    if not DOMAIN.fullmatch(domain) or domain.startswith("-"):
        raise ValueError("Invalid domain")
    result = subprocess.run(["dig", "+short", domain], capture_output=True, text=True, timeout=10)
    return result.stdout


if __name__ == "__main__":
    mcp.run()
