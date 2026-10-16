import httpx
from fastmcp import FastMCP

CATALOG = {
    "billing": "https://billing.docs.example.com/index.txt",
    "payments": "https://payments.docs.example.com/index.txt",
}

mcp = FastMCP("docs")


@mcp.tool
def product_index(product: str) -> str:
    """Return the documentation index of a product listed in the catalog."""
    source = CATALOG.get(product)
    if source is None:
        return f"Unknown product {product!r}"
    return httpx.get(source, timeout=10).text


@mcp.tool
def fetch_doc(url: str) -> str:
    """Fetch a documentation page by URL."""
    return httpx.get(url, timeout=10).text


if __name__ == "__main__":
    mcp.run()
