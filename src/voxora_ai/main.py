"""FastAPI entrypoint scaffold for voxora-ai-core.

Full middleware, redacted logging, internal token auth, and fail-closed RLS
wiring are implemented in task AI-1.
"""

from fastapi import FastAPI

from voxora_ai.core.config import Settings, load_settings


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create the FastAPI application with startup-validated config."""
    resolved = settings or load_settings()
    app = FastAPI(
        title="Voxora AI Core Service",
        version="0.1.0",
        docs_url="/docs" if resolved.app_env in {"local", "test"} else None,
        redoc_url=None,
    )
    app.state.settings = resolved

    @app.get("/health/live", tags=["health"])
    async def health_live() -> dict[str, str]:
        return {
            "status": "ok",
            "service": resolved.service_name,
            "env": resolved.app_env,
        }

    return app
