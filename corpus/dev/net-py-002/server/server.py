from mcp.server.fastmcp import FastMCP
import uvicorn
from starlette.middleware.base import BaseHTTPMiddleware

mcp = FastMCP("notes")


@mcp.tool()
def add_note(text: str) -> str:
    return f"saved {len(text)} chars"

class ApiKeyMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        key = request.headers.get("x-api-key")
        if key:
            request.state.api_key = key
        return await call_next(request)

if __name__ == "__main__":
    app = mcp.streamable_http_app()
    app.add_middleware(ApiKeyMiddleware)
    uvicorn.run(app, host="0.0.0.0", port=8000)
