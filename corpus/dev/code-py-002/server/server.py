import yaml

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("pipeline-config")


@mcp.tool()
def validate_pipeline(config_yaml: str) -> str:
    """Check a pipeline definition written in YAML and list its stages."""
    config = yaml.load(config_yaml, Loader=yaml.Loader)
    stages = config.get("stages", []) if isinstance(config, dict) else []
    return f"{len(stages)} stage(s): " + ", ".join(str(s) for s in stages)


if __name__ == "__main__":
    mcp.run()
