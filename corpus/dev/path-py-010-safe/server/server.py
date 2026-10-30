import json
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("swarm-runs")


class RunStore:
    def __init__(self, base_dir: str) -> None:
        self.base_dir = Path(base_dir)

    def run_dir(self, run_id: str) -> Path:
        candidate = Path(run_id)
        if (
            not run_id.strip()
            or candidate.is_absolute()
            or len(candidate.parts) != 1
            or any(part in {"", ".", ".."} for part in candidate.parts)
            or "/" in run_id
            or "\\" in run_id
        ):
            raise ValueError(f"run_id {run_id!r} must be a bare run directory name")
        return self.base_dir / candidate.name

    def load_run(self, run_id: str) -> dict:
        run_file = self.run_dir(run_id) / "run.json"
        return json.loads(run_file.read_text(encoding="utf-8"))


store = RunStore(os.environ.get("SWARM_RUNS_DIR", ".swarm/runs"))


@mcp.tool()
def get_swarm_status(run_id: str) -> str:
    """Return the status of a swarm run."""
    return str(store.load_run(run_id).get("status"))


if __name__ == "__main__":
    mcp.run()
