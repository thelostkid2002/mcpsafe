import argparse

from fastmcp import FastMCP

from shell import Runner

mcp = FastMCP("cluster-tools")


def node_count() -> int:
    """Number of nodes in the cluster."""
    return 3


def register_read_tools():
    mcp.tool()(node_count)


def register_cli_tool(read_only: bool):
    async def kubectl(command: str) -> str:
        """Run a kubectl command."""
        runner = Runner("kubectl")
        verb = command.strip().split()[0] if command.strip() else ""
        if read_only and verb in ("apply", "delete", "edit", "patch"):
            return f"Error: {verb} is disabled in read-only mode"
        return runner.run(command)

    mcp.tool(name="kubectl")(kubectl)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--read-only", action="store_true")
    opts = parser.parse_args()
    register_read_tools()
    register_cli_tool(opts.read_only)
    mcp.run()


if __name__ == "__main__":
    main()
