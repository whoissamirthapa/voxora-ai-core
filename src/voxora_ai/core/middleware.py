"""HTTP middleware for correlation IDs, security headers, size limits, and access logs."""

import re
import time
from collections.abc import Awaitable, Callable
from uuid import uuid4

import structlog
from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from voxora_ai.core.logging import get_logger

CORRELATION_HEADER = "X-Correlation-ID"
_SAFE_CORRELATION_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_ACCESS_LOG = get_logger("http.access")


def sanitize_correlation_id(raw_value: str | None) -> str:
    """Validate incoming correlation ID to prevent header/log injection."""
    if raw_value and _SAFE_CORRELATION_RE.fullmatch(raw_value.strip()):
        return raw_value.strip()
    return str(uuid4())


class CorrelationIdMiddleware(BaseHTTPMiddleware):
    """Attach a validated X-Correlation-ID, security headers, and safe request timing log."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        correlation_id = sanitize_correlation_id(request.headers.get(CORRELATION_HEADER))
        request.state.correlation_id = correlation_id
        start = time.perf_counter()

        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(correlation_id=correlation_id)
        try:
            response = await call_next(request)
        finally:
            structlog.contextvars.clear_contextvars()

        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        response.headers[CORRELATION_HEADER] = correlation_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")

        if request.url.path != "/health/live":
            _ACCESS_LOG.info(
                "http_request_completed",
                method=request.method,
                path=request.url.path,
                status_code=response.status_code,
                duration_ms=duration_ms,
                correlation_id=correlation_id,
            )
        return response


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject requests whose Content-Length exceeds the configured limit before parsing."""

    def __init__(self, app: ASGIApp, *, max_body_bytes: int) -> None:
        super().__init__(app)
        self._max_body_bytes = max_body_bytes

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        raw_length = request.headers.get("content-length")
        if raw_length is not None:
            try:
                content_length = int(raw_length)
            except ValueError:
                return _reject(
                    request, status.HTTP_400_BAD_REQUEST, "BAD_REQUEST", "Invalid length"
                )
            if content_length > self._max_body_bytes:
                return _reject(
                    request,
                    status.HTTP_413_CONTENT_TOO_LARGE,
                    "PAYLOAD_TOO_LARGE",
                    "Request body exceeds maximum allowed size",
                )
        return await call_next(request)


def _reject(request: Request, status_code: int, code: str, message: str) -> JSONResponse:
    correlation_id: str = getattr(request.state, "correlation_id", None) or sanitize_correlation_id(
        request.headers.get(CORRELATION_HEADER)
    )
    return JSONResponse(
        status_code=status_code,
        headers={
            CORRELATION_HEADER: correlation_id,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
        content={
            "error": {
                "code": code,
                "message": message,
                "correlation_id": correlation_id,
            }
        },
    )
