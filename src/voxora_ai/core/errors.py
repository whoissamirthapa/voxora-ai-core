"""Standard error envelope and FastAPI exception handlers."""

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from voxora_ai.core.logging import get_logger
from voxora_ai.core.middleware import CORRELATION_HEADER, sanitize_correlation_id

logger = get_logger(__name__)


class AppError(Exception):
    """Base application error serialized into the standard error envelope."""

    def __init__(
        self,
        *,
        code: str,
        message: str,
        status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class AuthenticationError(AppError):
    """Raised when an internal service token is missing, invalid, expired, or replayed."""

    def __init__(self, message: str = "Authentication failed") -> None:
        super().__init__(
            code="UNAUTHORIZED",
            message=message,
            status_code=status.HTTP_401_UNAUTHORIZED,
        )


class AuthorizationError(AppError):
    """Raised when a service token lacks required scope."""

    def __init__(self, message: str = "Forbidden") -> None:
        super().__init__(
            code="FORBIDDEN",
            message=message,
            status_code=status.HTTP_403_FORBIDDEN,
        )


class TenantMismatchError(AppError):
    """Raised when request tenant identifier disagrees with signed token context."""

    def __init__(self, message: str = "Tenant context mismatch") -> None:
        super().__init__(
            code="TENANT_MISMATCH",
            message=message,
            status_code=status.HTTP_403_FORBIDDEN,
        )


class PayloadTooLargeError(AppError):
    """Raised when a request exceeds the configured body size cap."""

    def __init__(self, message: str = "Request body exceeds maximum allowed size") -> None:
        super().__init__(
            code="PAYLOAD_TOO_LARGE",
            message=message,
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
        )


class ServiceUnavailableError(AppError):
    """Raised when a required downstream dependency is unavailable."""

    def __init__(self, message: str = "Service unavailable") -> None:
        super().__init__(
            code="SERVICE_UNAVAILABLE",
            message=message,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


def _correlation_id(request: Request) -> str:
    value: str | None = getattr(request.state, "correlation_id", None)
    if value:
        return value
    return sanitize_correlation_id(request.headers.get(CORRELATION_HEADER))


def error_json_response(
    *,
    request: Request,
    status_code: int,
    code: str,
    message: str,
) -> JSONResponse:
    """Build a standard error JSONResponse including X-Correlation-ID and security headers."""
    correlation_id = _correlation_id(request)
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


def register_exception_handlers(app: FastAPI) -> None:
    """Register consistent JSON error handlers that never leak stack traces."""

    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        return error_json_response(
            request=request,
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else "Request failed"
        return error_json_response(
            request=request,
            status_code=exc.status_code,
            code=f"HTTP_{exc.status_code}",
            message=detail,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        _exc: RequestValidationError,
    ) -> JSONResponse:
        return error_json_response(
            request=request,
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="VALIDATION_ERROR",
            message="Invalid request payload",
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.error("unhandled_exception", error_type=type(exc).__name__)
        return error_json_response(
            request=request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_ERROR",
            message="Internal server error",
        )
