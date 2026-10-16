import asyncio

from aws_tools.validation import validate_aws_command


async def run_aws_command(command: str, timeout: int) -> str:
    validate_aws_command(command)
    proc = await asyncio.create_subprocess_shell(
        command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout)
    return (stdout or stderr).decode()
