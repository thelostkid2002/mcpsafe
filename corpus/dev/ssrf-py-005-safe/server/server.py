from urllib.parse import urlsplit

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ads-insights")


@mcp.tool()
def fetch_pagination_url(url: str) -> dict:
    """Fetch the next or previous page of an insights result (paging.next / paging.previous)."""
    try:
        parsed_url = urlsplit(url)
        port = parsed_url.port
    except ValueError as exc:
        raise ValueError("Invalid pagination URL") from exc
    if (
        parsed_url.scheme.lower() != "https"
        or parsed_url.hostname != "graph.facebook.com"
        or port not in (None, 443)
        or parsed_url.username is not None
    ):
        raise ValueError("Pagination URL must use HTTPS and target graph.facebook.com")
    response = requests.get(url, allow_redirects=False, timeout=30)
    response.raise_for_status()
    return response.json()


if __name__ == "__main__":
    mcp.run()
