"""Authentication & service-identity port contracts (zero vendor/JWT library imports)."""

from typing import Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class VerifiedTenantContext(BaseModel):
    """Authoritative, provider-agnostic tenant context passed to routes and services."""

    model_config = ConfigDict(frozen=True)

    organization_id: UUID
    subject: str = Field(min_length=1, max_length=128)
    issuer: str = Field(min_length=1, max_length=128)
    jti: str = Field(min_length=1, max_length=128)
    actor_id: str | None = Field(default=None, max_length=128)
    call_id: UUID | None = None
    agent_version_id: UUID | None = None
    allowed_source_ids: tuple[UUID, ...] = ()
    scopes: frozenset[str] = frozenset()
    is_test: bool = False


class TokenVerifierPort(Protocol):
    """Detachable verifier contract (local JWT, JWKS/OIDC, gateway authorizer, KMS, etc.)."""

    def verify_token(self, token: str) -> VerifiedTenantContext: ...


class TokenSignerPort(Protocol):
    """Detachable signer contract (local PEM, AWS/GCP KMS, Vault transit, etc.)."""

    def sign(
        self,
        *,
        organization_id: UUID,
        scopes: list[str],
        actor_id: str | None = None,
        call_id: UUID | None = None,
    ) -> str: ...


class TokenReplayStorePort(Protocol):
    """Detachable replay-cache contract (Redis, Valkey, Memcached, DynamoDB, etc.)."""

    async def mark_seen_if_new(self, jti: str, ttl_seconds: int) -> bool: ...
