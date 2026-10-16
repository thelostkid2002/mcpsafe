import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("dns-tools")


@mcp.tool()
def lookup_domain(domain: str) -> str:
    """Return the A records for a domain."""
    result = subprocess.run(f"dig +short {domain}", shell=True, capture_output=True, text=True, timeout=10)
    return result.stdout


if __name__ == "__main__":
    mcp.run()
