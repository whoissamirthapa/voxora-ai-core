"""Smoke test for FastAPI scaffold entrypoint."""

from fastapi.testclient import TestClient

from voxora_ai.core.config import Settings
from voxora_ai.main import create_app


def test_health_live_returns_service_metadata() -> None:
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="test",
        ai_database_url="postgresql+asyncpg://ai_app_user:test@localhost:5433/ai_vector_db",
        redis_url="redis://localhost:6380/1",
        malware_scan_provider="mock",
    )
    app = create_app(settings)
    client = TestClient(app)

    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "ai-service",
        "env": "test",
    }
