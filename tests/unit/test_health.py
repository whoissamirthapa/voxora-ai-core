"""Smoke tests for liveness and port-based readiness endpoints."""

from fastapi.testclient import TestClient

from voxora_ai.core.config import Settings
from voxora_ai.core.middleware import CORRELATION_HEADER
from voxora_ai.main import create_app


def _test_settings() -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="test",
        ai_database_url="postgresql+asyncpg://ai_app_user:test@localhost:5433/ai_vector_db",
        redis_url="redis://localhost:6380/1",
        malware_scan_provider="mock",
    )


class _StaticProbe:
    def __init__(self, healthy: bool) -> None:
        self._healthy = healthy

    async def check(self) -> bool:
        return self._healthy


def test_health_live_returns_service_metadata() -> None:
    app = create_app(_test_settings())
    client = TestClient(app)

    response = client.get("/health/live")
    assert response.status_code == 200
    assert CORRELATION_HEADER in response.headers
    assert response.json() == {
        "status": "ok",
        "service": "ai-service",
        "env": "test",
    }


def test_health_ready_returns_200_when_all_probes_pass() -> None:
    app = create_app(_test_settings())
    app.state.readiness_probes = {
        "ai_vector_db": _StaticProbe(True),
        "redis": _StaticProbe(True),
    }
    client = TestClient(app)

    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "service": "ai-service",
        "checks": {"ai_vector_db": "ok", "redis": "ok"},
    }


def test_health_ready_returns_503_when_any_probe_fails() -> None:
    app = create_app(_test_settings())
    app.state.readiness_probes = {
        "ai_vector_db": _StaticProbe(False),
        "redis": _StaticProbe(True),
    }
    client = TestClient(app)

    response = client.get("/health/ready", headers={CORRELATION_HEADER: "ready-check-1"})
    assert response.status_code == 503
    assert response.json() == {
        "error": {
            "code": "SERVICE_UNAVAILABLE",
            "message": "One or more required dependencies are unavailable",
            "correlation_id": "ready-check-1",
        }
    }
