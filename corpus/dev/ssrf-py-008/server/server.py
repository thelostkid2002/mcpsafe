from urllib.parse import urlparse

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("wiki-reader")

WIKI_HOSTS = frozenset({"wiki.example.com", "kb.example.com"})


@mcp.tool()
def read_wiki_page(page_url: str) -> str:
    """Return the HTML of an internal-knowledge-base page by its link."""
    parsed = urlparse(page_url)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in WIKI_HOSTS:
        raise ValueError("Only wiki.example.com and kb.example.com links are supported")
    resp = requests.get(page_url, timeout=20)
    resp.raise_for_status()
    return resp.text
