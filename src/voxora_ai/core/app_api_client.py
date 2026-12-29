"""Production-grade outbound signed HTTP client for calling voxora-backend."""

import asyncio
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt

from voxora_ai.core.config import MIN_HS256_SECRET_BYTES, Settings
from voxora_ai.core.errors import AuthenticationError
from voxora_ai.core.middleware import CORRELATION_HEADER
from voxora_ai.ports.auth import TokenSignerPort

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({502, 503, 504})


class InternalTokenSigner:
    """Mint short-lived signed service tokens (`kid` + `jti`) for ai-service -> voxora-backend."""

    def __init__(
        self,
        *,
        algorithm: str,
        issuer: str,
        audience: str,
        signing_key: str | bytes,
        key_id: str | None = None,
        ttl_seconds: int = 60,
    ) -> None:
        self._algorithm = algorithm
        self._issuer = issuer
        self._audience = audience
        self._signing_key = signing_key
        self._key_id = key_id
        self._ttl_seconds = ttl_seconds

    @classmethod
    def from_settings(cls, settings: Settings) -> "InternalTokenSigner":
        if settings.internal_auth_algorithm == "HS256":
            if settings.app_env == "production":
                raise AuthenticationError("HS256 internal auth is forbidden in production")
            if settings.internal_auth_shared_secret is None:
                raise AuthenticationError("Internal auth shared secret is not configured")
            secret = settings.internal_auth_shared_secret.get_secret_value()
            if len(secret.encode("utf-8")) < MIN_HS256_SECRET_BYTES:
                raise AuthenticationError("HS256 internal auth secret is too short")
            signing_key: str | bytes = secret
        else:
            if not settings.internal_service_private_key_path:
                raise AuthenticationError("Internal service private key path is not configured")
            key_path = Path(settings.internal_service_private_key_path)
            if not key_path.is_file():
                raise AuthenticationError("Internal service private key file not found")
            signing_key = key_path.read_bytes()

        return cls(
            algorithm=settings.internal_auth_algorithm,
            issuer=settings.internal_service_client_id,
            audience="app-api",
            signing_key=signing_key,
            key_id=settings.internal_service_key_id,
        )

    def sign(
        self,
        *,
        organization_id: UUID,
        scopes: list[str],
        actor_id: str | None = None,
        call_id: UUID | None = None,
    ) -> str:
        now = datetime.now(UTC)
        claims: dict[str, Any] = {
            "iss": self._issuer,
            "aud": self._audience,
            "sub": self._issuer,
            "jti": str(uuid4()),
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=self._ttl_seconds)).timestamp()),
            "organization_id": str(organization_id),
            "scopes": scopes,
        }
        if actor_id is not None:
            claims["actor_id"] = actor_id
        if call_id is not None:
            claims["call_id"] = str(call_id)
        headers = {"kid": self._key_id} if self._key_id else None
        return jwt.encode(claims, self._signing_key, algorithm=self._algorithm, headers=headers)


class AppApiClient:
    """Pooled async client with bounded retries (only when idempotency_key is provided)."""

    def __init__(
        self,
        *,
        base_url: str,
        signer: TokenSignerPort,
        timeout_seconds: float = 10.0,
        max_retries: int = 2,
        retry_base_delay_seconds: float = 0.2,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._signer = signer
        self._max_retries = max_retries
        self._retry_base_delay_seconds = retry_base_delay_seconds
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            timeout=httpx.Timeout(timeout_seconds, connect=min(timeout_seconds, 3.0)),
            limits=httpx.Limits(max_connections=50, max_keepalive_connections=20),
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def post_internal(
        self,
        path: str,
        *,
        organization_id: UUID,
        scopes: list[str],
        json_body: dict[str, Any],
        correlation_id: str | None = None,
        actor_id: str | None = None,
        call_id: UUID | None = None,
        idempotency_key: str | None = None,
    ) -> httpx.Response:
        # Never retry non-idempotent POST requests automatically.
        attempts = (self._max_retries + 1) if idempotency_key else 1
        target = f"/{path.lstrip('/')}"
        last_exc: httpx.TransportError | None = None

        for attempt in range(attempts):
            token = self._signer.sign(
                organization_id=organization_id,
                scopes=scopes,
                actor_id=actor_id,
                call_id=call_id,
            )
            headers: dict[str, str] = {"Authorization": f"Bearer {token}"}
            if correlation_id:
                headers[CORRELATION_HEADER] = correlation_id
            if idempotency_key:
                headers["Idempotency-Key"] = idempotency_key

            try:
                response = await self._client.post(target, json=json_body, headers=headers)
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt + 1 >= attempts:
                    raise
            else:
                if response.status_code not in _RETRYABLE_STATUS_CODES or attempt + 1 >= attempts:
                    return response

            delay = self._retry_base_delay_seconds * (2**attempt) + random.uniform(0.0, 0.1)  # noqa: S311
            await asyncio.sleep(delay)

        assert last_exc is not None
        raise last_exc
