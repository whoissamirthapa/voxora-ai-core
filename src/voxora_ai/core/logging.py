"""Structured JSON logging with automatic redaction of secrets, prompts, and transcripts."""

import logging
import re
from collections.abc import Mapping, MutableMapping
from typing import Any

import structlog

REDACTED = "[REDACTED]"

ALWAYS_REDACTED_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "secret",
        "password",
        "private_key",
        "client_secret",
        "llm_api_key",
        "embedding_api_key",
        "stt_api_key",
        "tts_api_key",
        "s3_secret_access_key",
        "internal_auth_shared_secret",
    }
)

PROMPT_KEYS: frozenset[str] = frozenset({"prompt", "system_prompt", "instructions", "messages"})
TRANSCRIPT_KEYS: frozenset[str] = frozenset({"transcript", "utterance", "caller_text", "audio"})

_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")


def _sanitize_value(value: Any, *, redacted_keys: frozenset[str]) -> Any:
    if isinstance(value, str):
        return _BEARER_RE.sub(f"Bearer {REDACTED}", value)
    if isinstance(value, Mapping):
        return {
            k: REDACTED
            if isinstance(k, str) and k.lower() in redacted_keys
            else _sanitize_value(v, redacted_keys=redacted_keys)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_value(item, redacted_keys=redacted_keys) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_value(item, redacted_keys=redacted_keys) for item in value)
    return value


def build_redaction_processor(
    *,
    redact_prompts: bool = True,
    redact_transcripts: bool = True,
) -> structlog.typing.Processor:
    """Create a structlog processor that redacts sensitive fields recursively."""
    redacted_keys = set(ALWAYS_REDACTED_KEYS)
    if redact_prompts:
        redacted_keys.update(PROMPT_KEYS)
    if redact_transcripts:
        redacted_keys.update(TRANSCRIPT_KEYS)
    frozen_keys = frozenset(redacted_keys)

    def _redact(
        _logger: Any,
        _method_name: str,
        event_dict: MutableMapping[str, Any],
    ) -> MutableMapping[str, Any]:
        for key in list(event_dict.keys()):
            if key.lower() in frozen_keys:
                event_dict[key] = REDACTED
            else:
                event_dict[key] = _sanitize_value(event_dict[key], redacted_keys=frozen_keys)
        return event_dict

    return _redact


def configure_logging(
    *,
    log_level: str = "INFO",
    service_name: str = "ai-service",
    redact_prompts: bool = True,
    redact_transcripts: bool = True,
) -> None:
    """Configure structlog JSON output with contextvars and redaction."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(level=level, format="%(message)s")

    def _add_service(
        _logger: Any,
        _method_name: str,
        event_dict: MutableMapping[str, Any],
    ) -> MutableMapping[str, Any]:
        event_dict.setdefault("service", service_name)
        return event_dict

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            _add_service,
            build_redaction_processor(
                redact_prompts=redact_prompts,
                redact_transcripts=redact_transcripts,
            ),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=False,
    )


def get_logger(name: str) -> structlog.typing.FilteringBoundLogger:
    """Return a structured logger bound to a module name."""
    logger: structlog.typing.FilteringBoundLogger = structlog.get_logger(name)
    return logger
