"""Liveness and readiness endpoints decoupled from concrete DB/cache SDKs via ports."""

import asyncio

from fastapi import APIRouter, Request

from voxora_ai.core.config import Settings
from voxora_ai.core.errors import ServiceUnavailableError
from voxora_ai.ports.probes import ReadinessProbePort

router = APIRouter(prefix="/health", tags=["health"])


async def _run_probe(probe: ReadinessProbePort, timeout_seconds: float) -> bool:
    try:
        return bool(await asyncio.wait_for(probe.check(), timeout=timeout_seconds))
    except Exception:
        return False


@router.get("/live")
async def health_live(request: Request) -> dict[str, str]:
    """Process liveness probe (does not hit external dependencies)."""
    settings: Settings = request.app.state.settings
    return {
        "status": "ok",
        "service": settings.service_name,
        "env": settings.app_env,
    }


@router.get("/ready")
async def health_ready(request: Request) -> dict[str, object]:
    """Readiness probe evaluating all registered ReadinessProbePort adapters."""
    settings: Settings = request.app.state.settings
    timeout = settings.readiness_timeout_seconds
    probes: dict[str, ReadinessProbePort] = getattr(request.app.state, "readiness_probes", {})

    if not probes:
        raise ServiceUnavailableError("One or more required dependencies are unavailable")

    results: dict[str, str] = {}
    all_ok = True
    for name, probe in probes.items():
        ok = await _run_probe(probe, timeout)
        results[name] = "ok" if ok else "unavailable"
        if not ok:
            all_ok = False

    if not all_ok:
        raise ServiceUnavailableError("One or more required dependencies are unavailable")

    return {
        "status": "ready",
        "service": settings.service_name,
        "checks": results,
    }
