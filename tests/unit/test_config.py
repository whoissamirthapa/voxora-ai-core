"""Unit tests for startup configuration validation and production invariants."""

import pytest
from pydantic import ValidationError

from voxora_ai.core.config import Settings


def _prod_base() -> dict[str, object]:
    return {
        "_env_file": None,
        "app_env": "production",
        "ai_database_url": "postgresql+asyncpg://ai_app_user:secret@db:5432/ai_vector_db",
        "ai_db_migration_url": "postgresql+psycopg://ai_migrator:secret@db:5432/ai_vector_db",
        "redis_url": "redis://redis:6379/1",
        "app_api_internal_base_url": "https://app-api.internal/internal/v1",
        "internal_auth_public_key_path": "/run/secrets/app_api_pub.pem",
        "internal_service_private_key_path": "/run/secrets/ai_service_priv.pem",
        "s3_use_ssl": True,
        "llm_provider": "approved-vendor",
        "embedding_provider": "approved-vendor",
        "stt_provider": "approved-vendor",
        "tts_provider": "approved-vendor",
        "malware_scan_provider": "clamav",
    }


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
        redis_url="redis://localhost:6380/1",
        malware_scan_provider="mock",
    )
    assert settings.llm_provider == "mock"
    assert settings.default_recording_enabled is False
    assert settings.default_transcription_enabled is False


def test_valid_production_config_passes() -> None:
    settings = Settings(**_prod_base())  # type: ignore[arg-type]
    assert settings.app_env == "production"
    assert settings.s3_use_ssl is True


def test_runtime_url_must_not_match_migration_url() -> None:
    same_url = "postgresql+asyncpg://ai_migrator:secret@localhost:5433/ai_vector_db"
    with pytest.raises(ValidationError, match="AI_DATABASE_URL must not match AI_DB_MIGRATION_URL"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            ai_database_url=same_url,
            ai_db_migration_url=same_url,
            redis_url="redis://localhost:6380/1",
        )


def test_short_hs256_secret_is_rejected() -> None:
    with pytest.raises(ValidationError, match="at least 32 bytes"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            app_env="local",
            ai_database_url="postgresql+asyncpg://ai_app_user:local@localhost:5433/ai_vector_db",
            redis_url="redis://localhost:6380/1",
            internal_auth_algorithm="HS256",
            internal_auth_shared_secret="too-short",
        )


def test_production_rejects_mock_providers() -> None:
    cfg = _prod_base()
    cfg["llm_provider"] = "mock"
    with pytest.raises(ValidationError, match="Mock providers are forbidden in production"):
        Settings(**cfg)  # type: ignore[arg-type]


def test_production_rejects_hs256_internal_auth() -> None:
    cfg = _prod_base()
    cfg["internal_auth_algorithm"] = "HS256"
    with pytest.raises(ValidationError, match="Asymmetric internal auth"):
        Settings(**cfg)  # type: ignore[arg-type]


def test_production_requires_https_internal_url_and_s3_ssl() -> None:
    cfg = _prod_base()
    cfg["app_api_internal_base_url"] = "http://app-api.internal/internal/v1"
    with pytest.raises(ValidationError, match="https://"):
        Settings(**cfg)  # type: ignore[arg-type]

    cfg = _prod_base()
    cfg["s3_use_ssl"] = False
    with pytest.raises(ValidationError, match="S3_USE_SSL must be true"):
        Settings(**cfg)  # type: ignore[arg-type]


def test_production_requires_key_paths() -> None:
    cfg = _prod_base()
    cfg["internal_auth_public_key_path"] = None
    with pytest.raises(ValidationError, match="INTERNAL_AUTH_PUBLIC_KEY_PATH"):
        Settings(**cfg)  # type: ignore[arg-type]

    cfg = _prod_base()
    cfg["internal_service_private_key_path"] = None
    with pytest.raises(ValidationError, match="INTERNAL_SERVICE_PRIVATE_KEY_PATH"):
        Settings(**cfg)  # type: ignore[arg-type]


def test_staging_rejects_mock_malware_scanner() -> None:
    with pytest.raises(ValidationError, match="MALWARE_SCAN_PROVIDER=mock"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            app_env="staging",
            ai_database_url="postgresql+asyncpg://ai_app_user:secret@db:5432/ai_vector_db",
            app_api_internal_base_url="https://staging-app-api.internal/internal/v1",
            redis_url="redis://redis:6379/1",
            malware_scan_provider="mock",
        )
