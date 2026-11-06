import os
from dataclasses import dataclass


@dataclass
class Settings:
    host: str = "0.0.0.0"
    port: int = 8080


settings = Settings(host=os.getenv("MCP_HOST", "0.0.0.0"))
