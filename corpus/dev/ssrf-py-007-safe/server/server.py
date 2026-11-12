from urllib.parse import urlsplit

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("release-notes")

ALLOWED_HOSTS = {"releases.example.com", "status.example.com"}
ALLOWED_SUFFIXES = (".docs.example.com",)



def is_allowed(url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme != "https":
        return False
    host = (parts.hostname or "").lower()
    return host in ALLOWED_HOSTS or any(host.endswith(s) for s in ALLOWED_SUFFIXES)


async def check_each_hop(request: httpx.Request) -> None:
    # Runs before every request the client sends, including each redirect it follows.
    if not is_allowed(str(request.url)):
        raise httpx.RequestError(f"redirect to a host that is not allowed: {request.url.host}")


# One pooled client for every tool call; short links on the release site redirect to the real pages.
CLIENT = httpx.AsyncClient(
    follow_redirects=True,
    timeout=15.0,
    event_hooks={"request": [check_each_hop]},
)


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
