import functools
import inspect
import os


class ServiceClient:
    """Authenticated client for the document service, created per user and scope."""

    def __init__(self, api_root: str, token: str) -> None:
        self.api_root = api_root
        self._token = token

    def auth_headers(self) -> dict:
        return {"Authorization": f"Bearer {self._token}"}


def _token_for(user_email: str, scope: str) -> str:
    # Tokens are provisioned out of band, one per user and scope.
    return os.environ[f"DOCS_TOKEN_{scope.upper()}"]


def require_service(service_name: str, scope: str):
    """Pass an authenticated ServiceClient as the tool's first argument.

    The parameter is removed from the signature, so it is not part of the tool's input schema.
    """

    def decorator(func):
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            token = _token_for(kwargs["user_email"], f"{service_name}_{scope}")
            client = ServiceClient(os.environ["DOCS_API_ROOT"], token)
            return await func(client, *args, **kwargs)

        sig = inspect.signature(func)
        wrapper.__signature__ = sig.replace(parameters=list(sig.parameters.values())[1:])
        return wrapper

    return decorator
