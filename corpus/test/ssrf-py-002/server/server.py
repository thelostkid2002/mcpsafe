import requests
from fastmcp import FastMCP

mcp = FastMCP("web-fetch")


@mcp.tool
def fetch_page(url: str) -> str:
    """Download a web page and return its text."""
    response = requests.get(url, timeout=10)
    return response.text[:20000]


if __name__ == "__main__":
    mcp.run()
