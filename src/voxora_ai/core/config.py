"""Validated environment configuration for voxora-ai-core."""

from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

AppEnv = Literal["local", "test", "staging", "production"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class Settings(BaseSettings):
    """Startup-validated service settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=(".env", ".env.local"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Service identity & runtime
    service_name: str = "ai-service"
    app_env: AppEnv = "local"
    log_level: LogLevel = "INFO"
    api_host: str = "0.0.0.0"  # noqa: S104
    api_port: int = Field(default=8001, ge=1, le=65535)

    # Separate AI / Vector DB (runtime role MUST be non-superuser, NOBYPASSRLS)
    ai_database_url: str
    ai_db_migration_url: str | None = None
    ai_db_pool_size: int = Field(default=10, ge=1, le=100)
    ai_db_max_overflow: int = Field(default=5, ge=0, le=100)

    # Event bus / queue
    redis_url: str
    event_stream_prefix: str = "ai_call_assistant"

    # Internal service-to-service auth (app-api <-> ai-service)
    internal_auth_algorithm: Literal["RS256", "ES256", "HS256"] = "RS256"
    internal_auth_issuer: str = "app-api"
    internal_auth_audience: str = "ai-service"
    internal_auth_public_key_path: str | None = None
    internal_auth_clock_skew_seconds: int = Field(default=30, ge=0, le=120)
    app_api_internal_base_url: str = "http://localhost:3000/internal/v1"
    internal_service_client_id: str = "ai-service"
    internal_service_private_key_path: str | None = None

    # Private tenant-prefixed S3-compatible object storage
    s3_endpoint_url: str | None = None
    s3_region: str = "ap-south-1"
    s3_bucket_kb: str = "ai-call-kb-private"
    s3_access_key_id: str | None = None
    s3_secret_access_key: SecretStr | None = None
    s3_use_ssl: bool = False

    # Malware scanning (FR-061)
    malware_scan_provider: Literal["clamav", "managed", "mock"] = "clamav"
    clamav_host: str = "localhost"
    clamav_port: int = Field(default=3310, ge=1, le=65535)

    # Replaceable AI provider adapters (no hard-coded vendor)
    llm_provider: str = "mock"
    llm_model_primary: str | None = None
    llm_model_fallback: str | None = None
    llm_api_key: SecretStr | None = None
    llm_timeout_seconds: int = Field(default=20, ge=1, le=120)

    embedding_provider: str = "mock"
    embedding_model: str | None = None
    embedding_dimension: int = Field(default=1536, ge=64, le=4096)
    embedding_api_key: SecretStr | None = None

    stt_provider: str = "mock"
    stt_api_key: SecretStr | None = None
    tts_provider: str = "mock"
    tts_api_key: SecretStr | None = None

    # Guardrails & safety defaults (recording/transcription OFF by default)
    kb_max_file_size_mb: int = Field(default=20, ge=1, le=200)
    kb_max_chunks_per_query: int = Field(default=6, ge=1, le=25)
    kb_min_relevance_score: float = Field(default=0.35, ge=0.0, le=1.0)
    kb_max_context_tokens: int = Field(default=3000, ge=128, le=32000)
    sandbox_allow_external_tools: bool = False
    default_recording_enabled: bool = False
    default_transcription_enabled: bool = False

    # Observability
    otel_exporter_otlp_endpoint: str | None = None
    redact_prompts_in_logs: bool = True
    redact_transcripts_in_logs: bool = True

    @model_validator(mode="after")
    def validate_production_safety(self) -> "Settings":
        """Block mock providers and unsafe auth algorithms in production."""
        if self.app_env == "production":
            mock_fields = {
                "llm_provider": self.llm_provider,
                "embedding_provider": self.embedding_provider,
                "stt_provider": self.stt_provider,
                "tts_provider": self.tts_provider,
                "malware_scan_provider": self.malware_scan_provider,
            }
            enabled_mocks = [name for name, value in mock_fields.items() if value == "mock"]
            if enabled_mocks:
                joined = ", ".join(enabled_mocks)
                raise ValueError(f"Mock providers are forbidden in production: {joined}")

            if self.internal_auth_algorithm == "HS256":
                raise ValueError("Asymmetric internal auth (RS256/ES256) required in production")

            if self.sandbox_allow_external_tools:
                raise ValueError("SANDBOX_ALLOW_EXTERNAL_TOOLS must be false in production")

        if self.app_env in {"staging", "production"} and self.malware_scan_provider == "mock":
            raise ValueError("MALWARE_SCAN_PROVIDER=mock is only allowed in local/test")

        return self


def load_settings() -> Settings:
    """Load and validate settings at process startup."""
    return Settings()  # type: ignore[call-arg]
