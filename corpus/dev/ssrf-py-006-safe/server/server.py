import os
from pathlib import Path

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("voice-studio")
OUTPUT_DIR = Path(os.environ.get("VOICE_OUTPUT_DIR", "./voice-output"))
API_HOST = "https://api.voice.example.com"


class VoiceAPIClient:
    def __init__(self, api_key: str) -> None:
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {api_key}"})

    def post(self, endpoint: str, payload: dict) -> dict:
        response = self.session.request("POST", f"{API_HOST}{endpoint}", json=payload)
        response.raise_for_status()
        return response.json()


client = VoiceAPIClient(os.environ.get("VOICE_API_KEY", ""))


@mcp.tool()
def voice_clone(voice_id: str, text: str) -> str:
    """Clone a voice and save a demo clip."""
    data = client.post("/v1/voice_clone", {"voice_id": voice_id, "text": text})
    demo = requests.get(data["demo_audio"], timeout=30)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUTPUT_DIR / "demo.wav").write_bytes(demo.content)
    return "saved demo.wav"


if __name__ == "__main__":
    mcp.run()
