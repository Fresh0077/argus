"""浏览器写操作的来源检查与本机服务的 Host 边界。"""

from urllib.parse import urlsplit

from fastapi import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.config import settings
from app.core.errors import ApiError
from app.schemas.enums import ErrorCode


def _origin(value: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(value)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
                or any(char.isspace() or char == "\\" for char in value)):
            return None
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        return parsed.scheme, parsed.hostname.lower(), port
    except ValueError:
        return None


def _request_origin(request: Request) -> tuple[str, str, int] | None:
    hosts = request.headers.getlist("host")
    if len(hosts) != 1 or any(char in hosts[0] for char in "/?#@"):
        return None
    return _origin(f"{request.scope['scheme']}://{hosts[0]}")


class TrustedHostGuard:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            target = _request_origin(Request(scope))
            if target is None or target[1] not in settings.trusted_host_names:
                response = JSONResponse(
                    {"error": {"code": "forbidden", "message": "请求 Host 不被允许。", "details": []}},
                    status_code=403,
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def enforce_origin(request: Request) -> None:
    values = request.headers.getlist("origin")
    if not values:
        return
    origin = _origin(values[0]) if len(values) == 1 else None
    if origin and (origin == _request_origin(request) or
                   origin in {_origin(item) for item in settings.cors_origins}):
        return
    raise ApiError(403, ErrorCode.FORBIDDEN, "请求来源不被允许。")
