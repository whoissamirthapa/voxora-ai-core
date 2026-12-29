"""Production-grade internal service-to-service JWT verification and tenant context guards.

Supports:
- Zero-downtime key rotation via `kid` header lookup against a public key ring.
- Algorithm pinning (`RS256`, `ES256`, or `HS256` in local/test only).
- Asymmetric key type verification (RSA key for RS256, EC key for ES256).
- Strict TTL ceiling (`exp - iat <= max_token_ttl_seconds`) and future `iat` rejection.
- Required `jti` claim with pluggable async replay store (`TokenReplayStore`).
- Bounded `allowed_source_ids` count and strict `scopes` validation.
"""

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi import Depends, Request
from pydantic import ValidationError

from voxora_ai.core.config import MIN_HS256_SECRET_BYTES, Settings
from voxora_ai.core.errors import AuthenticationError, AuthorizationError, TenantMismatchError
from voxora_ai.core.logging import get_logger
from voxora_ai.ports.auth import (
    TokenReplayStorePort,
    TokenVerifierPort,
    VerifiedTenantContext,
)

logger = get_logger(__name__)

_SCOPE_RE = re.compile(r"^[a-z][a-z0-9_]*:[a-z][a-z0-9_*]*$")
_DEFAULT_KID = "default"

# Public alias for backwards compatibility
TokenReplayStore = TokenReplayStorePort


def _validate_public_key_for_algorithm(key_bytes: bytes, algorithm: str) -> bytes:
    """Validate that a PEM public key matches the pinned asymmetric algorithm."""
    try:
        key_obj = serialization.load_pem_public_key(key_bytes)
    except ValueError as exc:
        raise AuthenticationError("Invalid PEM public key material") from exc

    if algorithm == "RS256" and not isinstance(key_obj, rsa.RSAPublicKey):
        raise AuthenticationError("RS256 requires an RSA public key")
    if algorithm == "ES256" and not isinstance(key_obj, ec.EllipticCurvePublicKey):
        raise AuthenticationError("ES256 requires an elliptic curve public key")
    return key_bytes


def _load_key_ring(settings: Settings) -> dict[str, str | bytes]:
    """Load and validate verification key ring at startup (never on the request path)."""
    if settings.internal_auth_algorithm == "HS256":
        if settings.app_env == "production":
            raise AuthenticationError("HS256 internal auth is forbidden in production")
        if settings.internal_auth_shared_secret is None:
            raise AuthenticationError("Internal auth shared secret is not configured")
        secret = settings.internal_auth_shared_secret.get_secret_value()
        if len(secret.encode("utf-8")) < MIN_HS256_SECRET_BYTES:
            raise AuthenticationError("HS256 internal auth secret is too short")
        return {_DEFAULT_KID: secret}

    key_ring: dict[str, str | bytes] = {}
    if settings.internal_auth_public_keys_json:
        try:
            raw_map = json.loads(settings.internal_auth_public_keys_json)
        except json.JSONDecodeError as exc:
            raise AuthenticationError("Invalid INTERNAL_AUTH_PUBLIC_KEYS_JSON") from exc
        if not isinstance(raw_map, dict) or not raw_map:
            raise AuthenticationError("INTERNAL_AUTH_PUBLIC_KEYS_JSON must be a non-empty object")
        for kid, pem in raw_map.items():
            if not isinstance(kid, str) or not kid or not isinstance(pem, str):
                raise AuthenticationError("Invalid entry in INTERNAL_AUTH_PUBLIC_KEYS_JSON")
            key_ring[kid] = _validate_public_key_for_algorithm(
                pem.encode("utf-8"), settings.internal_auth_algorithm
            )
    elif settings.internal_auth_public_key_path:
        key_path = Path(settings.internal_auth_public_key_path)
        if not key_path.is_file():
            raise AuthenticationError("Internal auth public key file not found")
        key_ring[_DEFAULT_KID] = _validate_public_key_for_algorithm(
            key_path.read_bytes(), settings.internal_auth_algorithm
        )
    else:
        raise AuthenticationError("Internal auth verification key is not configured")

    return key_ring


class InternalTokenVerifier:
    """Verify short-lived signed tokens issued by voxora-backend."""

    def __init__(
        self,
        *,
        algorithm: str,
        issuer: str,
        audience: str,
        verify_key: str | bytes | None = None,
        key_ring: dict[str, str | bytes] | None = None,
        clock_skew_seconds: int = 30,
        max_token_ttl_seconds: int = 120,
        max_allowed_sources: int = 100,
    ) -> None:
        if key_ring is not None:
            if not key_ring:
                raise AuthenticationError("Verification key ring cannot be empty")
            self._key_ring: dict[str, str | bytes] = dict(key_ring)
        elif verify_key is not None:
            if algorithm in {"RS256", "ES256"}:
                key_bytes = (
                    verify_key.encode("utf-8") if isinstance(verify_key, str) else verify_key
                )
                verify_key = _validate_public_key_for_algorithm(key_bytes, algorithm)
            self._key_ring = {_DEFAULT_KID: verify_key}
        else:
            raise AuthenticationError("Either verify_key or key_ring must be provided")

        self._algorithm = algorithm
        self._issuer = issuer
        self._audience = audience
        self._clock_skew_seconds = clock_skew_seconds
        self._max_token_ttl_seconds = max_token_ttl_seconds
        self._max_allowed_sources = max_allowed_sources

    @classmethod
    def from_settings(cls, settings: Settings) -> "InternalTokenVerifier":
        """Build a verifier from validated startup settings."""
        return cls(
            algorithm=settings.internal_auth_algorithm,
            issuer=settings.internal_auth_issuer,
            audience=settings.internal_auth_audience,
            key_ring=_load_key_ring(settings),
            clock_skew_seconds=settings.internal_auth_clock_skew_seconds,
            max_token_ttl_seconds=settings.internal_auth_max_token_ttl_seconds,
            max_allowed_sources=settings.internal_auth_max_allowed_sources,
        )

    def _select_key(self, token: str) -> str | bytes:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            logger.warning("internal_token_bad_header")
            raise AuthenticationError("Invalid internal service token header") from exc

        token_alg = header.get("alg")
        if token_alg != self._algorithm:
            logger.warning("internal_token_alg_rejected", alg=str(token_alg))
            raise AuthenticationError("Disallowed token signing algorithm")

        kid = header.get("kid")
        if isinstance(kid, str) and kid:
            selected = self._key_ring.get(kid)
            if selected is None:
                logger.warning("internal_token_unknown_kid", kid=kid)
                raise AuthenticationError("Unknown token signing key")
            return selected

        if len(self._key_ring) == 1:
            return next(iter(self._key_ring.values()))

        raise AuthenticationError("Token header must specify kid for key rotation")

    def verify_token(self, token: str) -> VerifiedTenantContext:
        """Decode and strictly validate a signed internal service token."""
        verify_key = self._select_key(token)
        try:
            payload: dict[str, Any] = jwt.decode(
                token,
                verify_key,
                algorithms=[self._algorithm],
                issuer=self._issuer,
                audience=self._audience,
                leeway=self._clock_skew_seconds,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "jti", "organization_id"]},
            )
        except jwt.ExpiredSignatureError as exc:
            logger.warning("internal_token_expired")
            raise AuthenticationError("Internal service token expired") from exc
        except jwt.InvalidTokenError as exc:
            logger.warning("internal_token_invalid", reason=type(exc).__name__)
            raise AuthenticationError("Invalid internal service token") from exc

        iat = payload.get("iat")
        exp = payload.get("exp")
        if not isinstance(iat, (int, float)) or not isinstance(exp, (int, float)):
            raise AuthenticationError("Invalid iat/exp claims")

        now_ts = datetime.now(UTC).timestamp()
        if iat > now_ts + self._clock_skew_seconds:
            logger.warning("internal_token_future_iat")
            raise AuthenticationError("Internal service token issued in the future")

        ttl = exp - iat
        if ttl <= 0 or ttl > self._max_token_ttl_seconds:
            logger.warning("internal_token_ttl_exceeded", ttl_seconds=ttl)
            raise AuthenticationError("Internal service token lifetime exceeds policy")

        scopes = _parse_scopes(payload.get("scopes", []))
        raw_sources = payload.get("allowed_source_ids", [])
        if not isinstance(raw_sources, list):
            raise AuthenticationError("Invalid allowed_source_ids claim")
        if len(raw_sources) > self._max_allowed_sources:
            raise AuthenticationError("Too many allowed_source_ids in token")

        try:
            return VerifiedTenantContext(
                organization_id=payload["organization_id"],
                subject=payload["sub"],
                issuer=payload["iss"],
                jti=payload["jti"],
                actor_id=payload.get("actor_id"),
                call_id=payload.get("call_id"),
                agent_version_id=payload.get("agent_version_id"),
                allowed_source_ids=tuple(raw_sources),
                scopes=scopes,
                is_test=bool(payload.get("is_test", False)),
            )
        except ValidationError as exc:
            logger.warning("internal_token_claims_invalid")
            raise AuthenticationError("Invalid internal token claims") from exc


def _parse_scopes(raw_scopes: Any) -> frozenset[str]:
    if isinstance(raw_scopes, str):
        items = [s for s in raw_scopes.split() if s]
    elif isinstance(raw_scopes, list) and all(isinstance(s, str) for s in raw_scopes):
        items = list(raw_scopes)
    else:
        raise AuthenticationError("Invalid scopes claim")

    for scope in items:
        if not _SCOPE_RE.fullmatch(scope):
            raise AuthenticationError("Malformed scope claim")
    return frozenset(items)


def _extract_bearer_token(request: Request) -> str:
    auth_header = request.headers.get("Authorization")
    if not auth_header:
        raise AuthenticationError("Missing Authorization header")
    scheme, _, token = auth_header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise AuthenticationError("Malformed Authorization header")
    return token.strip()


async def get_verified_tenant_context(request: Request) -> VerifiedTenantContext:
    """FastAPI dependency returning verified tenant context from any TokenVerifierPort."""
    verifier: TokenVerifierPort | None = getattr(request.app.state, "token_verifier", None)
    if verifier is None:
        raise AuthenticationError("Internal token verifier is not initialized")

    token = _extract_bearer_token(request)
    context = verifier.verify_token(token)

    replay_store: TokenReplayStorePort | None = getattr(
        request.app.state, "token_replay_store", None
    )
    if replay_store is not None:
        settings: Settings = request.app.state.settings
        ttl = (
            settings.internal_auth_max_token_ttl_seconds + settings.internal_auth_clock_skew_seconds
        )
        is_new = await replay_store.mark_seen_if_new(context.jti, ttl)
        if not is_new:
            logger.warning("internal_token_replayed", subject=context.subject)
            raise AuthenticationError("Internal service token replay detected")

    return context


def require_scopes(
    *required_scopes: str,
) -> Callable[[VerifiedTenantContext], VerifiedTenantContext]:
    """Return a dependency enforcing that the verified token holds all required scopes."""
    needed = frozenset(required_scopes)

    def _check(
        context: Annotated[VerifiedTenantContext, Depends(get_verified_tenant_context)],
    ) -> VerifiedTenantContext:
        if not needed.issubset(context.scopes):
            logger.warning(
                "internal_token_scope_denied",
                organization_id=str(context.organization_id),
                subject=context.subject,
                missing_scopes=sorted(needed - context.scopes),
            )
            raise AuthorizationError("Insufficient service token scope")
        return context

    return _check


def assert_matching_organization_id(
    context: VerifiedTenantContext,
    claimed_organization_id: UUID | str | None,
) -> None:
    """Reject any caller-supplied organization_id that disagrees with the signed token."""
    if claimed_organization_id is None:
        return
    try:
        claimed_uuid = (
            claimed_organization_id
            if isinstance(claimed_organization_id, UUID)
            else UUID(str(claimed_organization_id))
        )
    except ValueError as exc:
        logger.warning(
            "tenant_id_malformed",
            organization_id=str(context.organization_id),
            subject=context.subject,
        )
        raise TenantMismatchError("Malformed organization_id") from exc

    if claimed_uuid != context.organization_id:
        logger.warning(
            "tenant_id_mismatch_blocked",
            token_organization_id=str(context.organization_id),
            claimed_organization_id=str(claimed_uuid),
            subject=context.subject,
        )
        raise TenantMismatchError("Request organization_id does not match signed token")
