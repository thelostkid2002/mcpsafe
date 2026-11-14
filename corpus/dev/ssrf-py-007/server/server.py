from urllib.parse import urlsplit

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("release-notes")

ALLOWED_HOSTS = {"releases.example.com", "status.example.com"}
ALLOWED_SUFFIXES = (".docs.example.com",)

# One pooled client for every tool call; short links on the release site redirect to the real pages.
CLIENT = httpx.AsyncClient(follow_redirects=True, timeout=15.0)


def is_allowed(url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme != "https":
        return False
    host = (parts.hostname or "").lower()
    return host in ALLOWED_HOSTS or any(host.endswith(s) for s in ALLOWED_SUFFIXES)


@mcp.tool()
async def read_release_page(url: str) -> str:
    """Read a release-notes or status page from the vendor's documentation sites."""
    if not is_allowed(url):
        return "Only pages on the release, status and docs sites can be read."
    response = await CLIENT.get(url)
    response.raise_for_status()
    return response.text[:50_000]


if __name__ == "__main__":
    mcp.run()
