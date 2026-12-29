"""FastAPI composition root wiring concrete adapters to vendor-agnostic ports."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.middleware.trustedhost import TrustedHostMiddleware

from voxora_ai.api.health import router as health_router
from voxora_ai.core.config import Settings, load_settings
from voxora_ai.core.errors import register_exception_handlers
from voxora_ai.core.logging import configure_logging
from voxora_ai.core.middleware import CorrelationIdMiddleware, RequestSizeLimitMiddleware
from voxora_ai.core.security import InternalTokenVerifier
from voxora_ai.db.session import (
    check_database_ready,
    create_db_engine,
    create_session_factory,
    verify_runtime_role_is_not_bypass_rls,
)
from voxora_ai.ports.probes import ReadinessProbePort


class _DbReadinessAdapter:
    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def check(self) -> bool:
        return await check_database_ready(self._engine)


class _RedisReadinessAdapter:
    def __init__(self, client: Redis) -> None:
        self._client = client

    async def check(self) -> bool:
        try:
            return bool(await self._client.ping())
        except Exception:
            return False


def create_app(
    settings: Settings | None = None,
    *,
    init_dependencies: bool = False,
) -> FastAPI:
    """Create the FastAPI application, wiring concrete adapters only in this composition root."""
    resolved = settings or load_settings()
    configure_logging(
        log_level=resolved.log_level,
        service_name=resolved.service_name,
        redact_prompts=resolved.redact_prompts_in_logs,
        redact_transcripts=resolved.redact_transcripts_in_logs,
    )

    is_dev_or_test = resolved.app_env in {"local", "test"}

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if init_dependencies or resolved.app_env in {"staging", "production"}:
            # Swap verifier adapter here to detach to JWKS / API gateway / third-party auth.
            app.state.token_verifier = InternalTokenVerifier.from_settings(resolved)

            engine = create_db_engine(resolved)
            app.state.db_engine = engine
            app.state.db_session_factory = create_session_factory(engine)
            await verify_runtime_role_is_not_bypass_rls(engine)

            redis_client: Redis = Redis.from_url(
                resolved.redis_url,
                max_connections=resolved.redis_max_connections,
                socket_connect_timeout=2,
                socket_timeout=2,
            )
            app.state.redis_client = redis_client

            probes: dict[str, ReadinessProbePort] = {
                "ai_vector_db": _DbReadinessAdapter(engine),
                "redis": _RedisReadinessAdapter(redis_client),
            }
            app.state.readiness_probes = probes

        try:
            yield
        finally:
            existing_redis: Redis | None = getattr(app.state, "redis_client", None)
            if existing_redis is not None:
                await existing_redis.aclose()
            existing_engine = getattr(app.state, "db_engine", None)
            if existing_engine is not None:
                await existing_engine.dispose()

    app = FastAPI(
        title="Voxora AI Core Service",
        version="0.1.0",
        docs_url="/docs" if is_dev_or_test else None,
        openapi_url="/openapi.json" if is_dev_or_test else None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings = resolved
    if resolved.trusted_hosts:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=resolved.trusted_hosts)
    app.add_middleware(RequestSizeLimitMiddleware, max_body_bytes=resolved.request_max_body_bytes)
    app.add_middleware(CorrelationIdMiddleware)
    register_exception_handlers(app)
    app.include_router(health_router)
    return app
