BLOCKED_WORDS = ("rm ", "sudo ", "shutdown")


def validate_aws_command(command: str) -> None:
    if not command.strip().startswith("aws "):
        raise ValueError("Only AWS CLI commands are allowed")
    if any(word in command for word in BLOCKED_WORDS):
        raise ValueError("Command contains a blocked word")
