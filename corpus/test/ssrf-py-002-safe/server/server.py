from urllib.parse import urlparse

import requests
from fastmcp import FastMCP

ALLOWED_HOSTS = {"docs.example.com", "blog.example.com"}

mcp = FastMCP("web-fetch")


@mcp.tool
def fetch_page(url: str) -> str:
    """Download a web page and return its text."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("URL host is not allowed")
    response = requests.get(url, timeout=10, allow_redirects=False)
    return response.text[:20000]


if __name__ == "__main__":
    mcp.run()
