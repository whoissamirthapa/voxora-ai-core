"""Unit tests for startup configuration validation."""

import pytest
from pydantic import ValidationError

from voxora_ai.core.config import Settings


def test_missing_required_env_vars_fails_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AI_DATABASE_URL", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)

    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None)  # type: ignore[call-arg]

    fields = {err["loc"][0] for err in exc_info.value.errors()}
    assert "ai_database_url" in fields
    assert "redis_url" in fields


def test_local_defaults_allow_mock_and_keep_recording_off() -> None:
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="local",
        ai_database_url="postgresql+asyncpg://ai_app_user:local@localhost:5433/ai_vector_db",
        redis_url="redis://localhost:6379/1",
        malware_scan_provider="mock",
    )
    assert settings.llm_provider == "mock"
    assert settings.default_recording_enabled is False
    assert settings.default_transcription_enabled is False


def test_production_rejects_mock_providers() -> None:
    with pytest.raises(ValidationError, match="Mock providers are forbidden in production"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            app_env="production",
            ai_database_url="postgresql+asyncpg://ai_app_user:secret@db:5432/ai_vector_db",
            redis_url="redis://redis:6379/1",
        )


def test_production_rejects_hs256_internal_auth() -> None:
    with pytest.raises(ValidationError, match="Asymmetric internal auth"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            app_env="production",
            ai_database_url="postgresql+asyncpg://ai_app_user:secret@db:5432/ai_vector_db",
            redis_url="redis://redis:6379/1",
            llm_provider="approved-vendor",
            embedding_provider="approved-vendor",
            stt_provider="approved-vendor",
            tts_provider="approved-vendor",
            malware_scan_provider="clamav",
            internal_auth_algorithm="HS256",
        )


def test_staging_rejects_mock_malware_scanner() -> None:
    with pytest.raises(ValidationError, match="MALWARE_SCAN_PROVIDER=mock"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            app_env="staging",
            ai_database_url="postgresql+asyncpg://ai_app_user:secret@db:5432/ai_vector_db",
            redis_url="redis://redis:6379/1",
            malware_scan_provider="mock",
        )
