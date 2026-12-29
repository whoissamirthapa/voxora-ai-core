"""Unit tests for logging redaction, correlation IDs, security headers, and size limits."""

from fastapi import APIRouter
from fastapi.testclient import TestClient

from voxora_ai.core.config import Settings
from voxora_ai.core.logging import REDACTED, build_redaction_processor
from voxora_ai.core.middleware import CORRELATION_HEADER, sanitize_correlation_id
from voxora_ai.main import create_app


def _test_settings(*, max_body_bytes: int = 1_048_576) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="test",
        ai_database_url="postgresql+asyncpg://ai_app_user:test@localhost:5433/ai_vector_db",
        redis_url="redis://localhost:6380/1",
        malware_scan_provider="mock",
        request_max_body_bytes=max_body_bytes,
    )


def test_redaction_processor_masks_secrets_prompts_and_transcripts() -> None:
    processor = build_redaction_processor(redact_prompts=True, redact_transcripts=True)
    event = {
        "event": "turn_processed",
        "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.secret",
        "note": "forwarded Bearer abc.def.ghi",
        "system_prompt": "secret agent instructions",
        "transcript": "caller private message",
        "nested": {"api_key": "sk-123", "safe": "ok"},
        "items": [{"password": "pw", "count": 2}],
    }

    result = processor(None, "info", event)
    assert result["authorization"] == REDACTED
    assert result["note"] == f"forwarded Bearer {REDACTED}"
    assert result["system_prompt"] == REDACTED
    assert result["transcript"] == REDACTED
    assert result["nested"] == {"api_key": REDACTED, "safe": "ok"}
    assert result["items"] == [{"password": REDACTED, "count": 2}]


def test_sanitize_correlation_id_rejects_injection() -> None:
    assert sanitize_correlation_id("req-123_abc:42") == "req-123_abc:42"
    malicious = "ok\r\nInjected-Header: evil"
    sanitized = sanitize_correlation_id(malicious)
    assert sanitized != malicious
    assert "\r" not in sanitized and "\n" not in sanitized


def test_security_headers_and_standard_500_envelope() -> None:
    app = create_app(_test_settings())
    router = APIRouter()

    @router.get("/boom")
    async def boom() -> None:
        raise RuntimeError("sensitive internal trace detail")

    app.include_router(router)
    client = TestClient(app, raise_server_exceptions=False)

    ok_res = client.get("/health/live")
    assert ok_res.headers["X-Content-Type-Options"] == "nosniff"
    assert ok_res.headers["X-Frame-Options"] == "DENY"
    assert ok_res.headers["Referrer-Policy"] == "no-referrer"
    assert ok_res.headers["Cache-Control"] == "no-store"

    err_res = client.get("/boom", headers={CORRELATION_HEADER: "trace-abc-99"})
    assert err_res.status_code == 500
    assert err_res.headers[CORRELATION_HEADER] == "trace-abc-99"
    assert err_res.json() == {
        "error": {
            "code": "INTERNAL_ERROR",
            "message": "Internal server error",
            "correlation_id": "trace-abc-99",
        }
    }
    assert "sensitive internal trace detail" not in err_res.text


def test_request_body_size_limit_returns_413() -> None:
    app = create_app(_test_settings(max_body_bytes=1024))
    client = TestClient(app)

    res = client.post(
        "/health/live",
        content=b"x" * 2048,
        headers={CORRELATION_HEADER: "too-big-1"},
    )
    assert res.status_code == 413
    assert res.json() == {
        "error": {
            "code": "PAYLOAD_TOO_LARGE",
            "message": "Request body exceeds maximum allowed size",
            "correlation_id": "too-big-1",
        }
    }
