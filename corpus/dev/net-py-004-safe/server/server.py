from mcp.server.fastmcp import FastMCP
import uvicorn
from starlette.middleware.cors import CORSMiddleware

mcp = FastMCP("notes")


@mcp.tool()
def add_note(text: str) -> str:
    return f"saved {len(text)} chars"

if __name__ == "__main__":
    app = mcp.sse_app()
    app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_methods=["*"])
    uvicorn.run(app, host="127.0.0.1", port=8000)
