"""Security tests for key rotation, TTL/jti/replay checks, scopes, and outbound retries."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from voxora_ai.core.app_api_client import AppApiClient, InternalTokenSigner
from voxora_ai.core.config import Settings
from voxora_ai.core.errors import register_exception_handlers
from voxora_ai.core.middleware import CORRELATION_HEADER, CorrelationIdMiddleware
from voxora_ai.core.security import (
    InternalTokenVerifier,
    VerifiedTenantContext,
    assert_matching_organization_id,
    require_scopes,
)


def _rsa_keypair() -> tuple[bytes, bytes]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def _sign_token(
    private_key: bytes | str,
    *,
    algorithm: str = "RS256",
    organization_id: str,
    issuer: str = "app-api",
    audience: str = "ai-service",
    scopes: list[str] | None = None,
    allowed_source_ids: list[str] | None = None,
    iat_delta: timedelta = timedelta(0),
    exp_delta: timedelta = timedelta(minutes=2),
    jti: str | None = "default",
    kid: str | None = None,
) -> str:
    now = datetime.now(UTC)
    claims: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": "voxora-backend",
        "iat": int((now + iat_delta).timestamp()),
        "exp": int((now + exp_delta).timestamp()),
        "organization_id": organization_id,
        "scopes": scopes if scopes is not None else ["rag:retrieve"],
        "allowed_source_ids": allowed_source_ids or [],
    }
    if jti == "default":
        claims["jti"] = str(uuid4())
    elif jti is not None:
        claims["jti"] = jti
    headers = {"kid": kid} if kid else None
    return jwt.encode(claims, private_key, algorithm=algorithm, headers=headers)


class _InMemoryReplayStore:
    def __init__(self) -> None:
        self._seen: set[str] = set()

    async def mark_seen_if_new(self, jti: str, _ttl_seconds: int) -> bool:
        if jti in self._seen:
            return False
        self._seen.add(jti)
        return True


def _build_protected_app(
    verifier: InternalTokenVerifier,
    *,
    replay_store: _InMemoryReplayStore | None = None,
) -> FastAPI:
    app = FastAPI()
    app.state.settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="test",
        ai_database_url="postgresql+asyncpg://ai_app_user:test@localhost:5433/ai_vector_db",
        redis_url="redis://localhost:6380/1",
        malware_scan_provider="mock",
    )
    app.state.token_verifier = verifier
    if replay_store is not None:
        app.state.token_replay_store = replay_store
    app.add_middleware(CorrelationIdMiddleware)
    register_exception_handlers(app)

    @app.post("/internal/v1/protected")
    async def protected(
        body: dict[str, Any],
        ctx: Annotated[VerifiedTenantContext, Depends(require_scopes("rag:retrieve"))],
    ) -> dict[str, str]:
        assert_matching_organization_id(ctx, body.get("organization_id"))
        return {"organization_id": str(ctx.organization_id)}

    return app


def test_valid_rs256_token_and_matching_tenant_succeeds() -> None:
    priv, pub = _rsa_keypair()
    org_id = str(uuid4())
    source_id = str(uuid4())
    verifier = InternalTokenVerifier(
        algorithm="RS256",
        issuer="app-api",
        audience="ai-service",
        verify_key=pub,
    )
    client = TestClient(_build_protected_app(verifier))
    token = _sign_token(priv, organization_id=org_id, allowed_source_ids=[source_id])

    res = client.post(
        "/internal/v1/protected",
        json={"organization_id": org_id},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 200
    assert res.json() == {"organization_id": org_id}


def test_key_rotation_selects_kid_and_rejects_unknown_kid() -> None:
    priv1, pub1 = _rsa_keypair()
    priv2, pub2 = _rsa_keypair()
    org_id = str(uuid4())
    verifier = InternalTokenVerifier(
        algorithm="RS256",
        issuer="app-api",
        audience="ai-service",
        key_ring={"k1": pub1, "k2": pub2},
    )
    client = TestClient(_build_protected_app(verifier))

    tok1 = _sign_token(priv1, organization_id=org_id, kid="k1")
    tok2 = _sign_token(priv2, organization_id=org_id, kid="k2")
    tok_unknown = _sign_token(priv2, organization_id=org_id, kid="k99")
    tok_no_kid = _sign_token(priv2, organization_id=org_id, kid=None)

    assert (
        client.post(
            "/internal/v1/protected", json={}, headers={"Authorization": f"Bearer {tok1}"}
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/internal/v1/protected", json={}, headers={"Authorization": f"Bearer {tok2}"}
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/internal/v1/protected", json={}, headers={"Authorization": f"Bearer {tok_unknown}"}
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/internal/v1/protected", json={}, headers={"Authorization": f"Bearer {tok_no_kid}"}
        ).status_code
        == 401
    )


def test_ttl_ceiling_future_iat_and_missing_jti_rejected() -> None:
    priv, pub = _rsa_keypair()
    org_id = str(uuid4())
    verifier = InternalTokenVerifier(
        algorithm="RS256",
        issuer="app-api",
        audience="ai-service",
        verify_key=pub,
        clock_skew_seconds=5,
        max_token_ttl_seconds=120,
    )
    client = TestClient(_build_protected_app(verifier))

    long_lived = _sign_token(priv, organization_id=org_id, exp_delta=timedelta(hours=1))
    future_iat = _sign_token(
        priv,
        organization_id=org_id,
        iat_delta=timedelta(minutes=2),
        exp_delta=timedelta(minutes=3),
    )
    missing_jti = _sign_token(priv, organization_id=org_id, jti=None)

    for tok in (long_lived, future_iat, missing_jti):
        res = client.post(
            "/internal/v1/protected", json={}, headers={"Authorization": f"Bearer {tok}"}
        )
        assert res.status_code == 401


def test_replayed_jti_is_blocked_when_replay_store_is_enabled() -> None:
    priv, pub = _rsa_keypair()
    org_id = str(uuid4())
    verifier = InternalTokenVerifier(
        algorithm="RS256",
        issuer="app-api",
        audience="ai-service",
        verify_key=pub,
    )
    client = TestClient(_build_protected_app(verifier, replay_store=_InMemoryReplayStore()))
    token = _sign_token(priv, organization_id=org_id, jti="unique-jti-1")

    first = client.post(
        "/internal/v1/protected", json={}, headers={"Authorization": f"Bearer {token}"}
    )
    second = client.post(
        "/internal/v1/protected", json={}, headers={"Authorization": f"Bearer {token}"}
    )
    assert first.status_code == 200
    assert second.status_code == 401
    assert second.json()["error"]["code"] == "UNAUTHORIZED"


def test_missing_scope_and_mismatched_tenant_return_403() -> None:
    priv, pub = _rsa_keypair()
    token_org = str(uuid4())
    forged_org = str(uuid4())
    verifier = InternalTokenVerifier(
        algorithm="RS256",
        issuer="app-api",
        audience="ai-service",
        verify_key=pub,
    )
    client = TestClient(_build_protected_app(verifier))

    bad_scope = _sign_token(priv, organization_id=token_org, scopes=["prompts:preview"])
    assert (
        client.post(
            "/internal/v1/protected", json={}, headers={"Authorization": f"Bearer {bad_scope}"}
        ).status_code
        == 403
    )

    good_scope = _sign_token(priv, organization_id=token_org)
    res_mismatch = client.post(
        "/internal/v1/protected",
        json={"organization_id": forged_org},
        headers={"Authorization": f"Bearer {good_scope}"},
    )
    assert res_mismatch.status_code == 403
    assert res_mismatch.json()["error"]["code"] == "TENANT_MISMATCH"


def test_too_many_sources_and_malformed_scopes_rejected() -> None:
    priv, pub = _rsa_keypair()
    org_id = str(uuid4())
    verifier = InternalTokenVerifier(
        algorithm="RS256",
        issuer="app-api",
        audience="ai-service",
        verify_key=pub,
        max_allowed_sources=2,
    )
    client = TestClient(_build_protected_app(verifier))

    too_many = _sign_token(
        priv,
        organization_id=org_id,
        allowed_source_ids=[str(uuid4()) for _ in range(3)],
    )
    bad_scope = _sign_token(priv, organization_id=org_id, scopes=["INVALID SCOPE!"])

    assert (
        client.post(
            "/internal/v1/protected", json={}, headers={"Authorization": f"Bearer {too_many}"}
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/internal/v1/protected", json={}, headers={"Authorization": f"Bearer {bad_scope}"}
        ).status_code
        == 401
    )


@pytest.mark.asyncio
async def test_outbound_client_retries_only_with_idempotency_key() -> None:
    priv, pub = _rsa_keypair()
    org_id = uuid4()
    calls: list[httpx.Request] = []

    def flaky_handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(503, json={"error": "temporary"})
        return httpx.Response(200, json={"ok": True})

    signer = InternalTokenSigner(
        algorithm="RS256",
        issuer="ai-service",
        audience="app-api",
        signing_key=priv,
        key_id="ai-k1",
    )
    client = AppApiClient(
        base_url="http://app-api.internal/internal/v1",
        signer=signer,
        max_retries=2,
        retry_base_delay_seconds=0.001,
        transport=httpx.MockTransport(flaky_handler),
    )
    try:
        # Without idempotency_key -> NO retry (single attempt returns 503).
        res_no_idem = await client.post_internal(
            "tools/execute",
            organization_id=org_id,
            scopes=["tools:execute"],
            json_body={"tool": "create_support_ticket"},
        )
        assert res_no_idem.status_code == 503
        assert len(calls) == 1

        # With idempotency_key -> retries and succeeds with fresh jti + kid.
        calls.clear()
        res_with_idem = await client.post_internal(
            "tools/execute",
            organization_id=org_id,
            scopes=["tools:execute"],
            json_body={"tool": "create_support_ticket"},
            correlation_id="corr-xyz",
            idempotency_key="idem-123",
        )
        assert res_with_idem.status_code == 200
        assert len(calls) == 2
        header = jwt.get_unverified_header(
            calls[1].headers["Authorization"].removeprefix("Bearer ")
        )
        assert header["kid"] == "ai-k1"
        decoded = jwt.decode(
            calls[1].headers["Authorization"].removeprefix("Bearer "),
            pub,
            algorithms=["RS256"],
            issuer="ai-service",
            audience="app-api",
        )
        assert decoded["organization_id"] == str(org_id)
        assert "jti" in decoded
        assert calls[1].headers[CORRELATION_HEADER] == "corr-xyz"
        assert calls[1].headers["Idempotency-Key"] == "idem-123"
    finally:
        await client.aclose()


def test_detachable_third_party_verifier_port_swaps_cleanly() -> None:
    org_id = uuid4()

    class ThirdPartyGatewayVerifier:
        def verify_token(self, token: str) -> VerifiedTenantContext:
            assert token == "opaque-gateway-token"
            return VerifiedTenantContext(
                organization_id=org_id,
                subject="api-gateway",
                issuer="external-idp",
                jti="ext-jti-1",
                scopes=frozenset({"rag:retrieve"}),
            )

    app = _build_protected_app(ThirdPartyGatewayVerifier())  # type: ignore[arg-type]
    client = TestClient(app)
    res = client.post(
        "/internal/v1/protected",
        json={"organization_id": str(org_id)},
        headers={"Authorization": "Bearer opaque-gateway-token"},
    )
    assert res.status_code == 200
    assert res.json() == {"organization_id": str(org_id)}
