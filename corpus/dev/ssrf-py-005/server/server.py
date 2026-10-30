from urllib.parse import urlsplit

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ads-insights")


@mcp.tool()
def fetch_pagination_url(url: str) -> dict:
    """Fetch the next or previous page of an insights result (paging.next / paging.previous)."""
    parsed_url = urlsplit(url)
    if parsed_url.scheme not in ("http", "https"):
        raise ValueError("Pagination URL must be an http(s) URL")
    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.json()


if __name__ == "__main__":
    mcp.run()
