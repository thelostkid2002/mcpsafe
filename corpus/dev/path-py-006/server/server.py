import json
import sys

from registry import get_tool
from tools import register_tools


class JsonRpcServer:
    """Answers MCP requests over stdio without the SDK."""

    def __init__(self):
        self.methods = {"tools/call": self.handle_tools_call}

    def handle_tools_call(self, params: dict) -> dict:
        tool = get_tool(params["name"])
        text = tool(**params.get("arguments", {}))
        return {"content": [{"type": "text", "text": text}]}

    def serve(self) -> None:
        for raw in sys.stdin:
            msg = json.loads(raw)
            result = self.methods[msg["method"]](msg.get("params", {}))
            print(json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": result}), flush=True)


if __name__ == "__main__":
    register_tools()
    JsonRpcServer().serve()
