from dataclasses import dataclass


@dataclass
class Settings:
    host: str = "0.0.0.0"
    port: int = 8080
    oauth_enabled: bool = False


settings = Settings()
