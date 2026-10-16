from mcp.server.fastmcp import FastMCP

from aws_tools.executor import run_aws_command

mcp = FastMCP("aws-cli")


@mcp.tool()
async def execute_aws_command(command: str, timeout: int = 60) -> str:
    """Run an AWS CLI command, e.g. 'aws s3 ls'."""
    return await run_aws_command(command, timeout)


if __name__ == "__main__":
    mcp.run()
