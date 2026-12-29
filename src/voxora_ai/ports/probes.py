"""Readiness probe port contract so health routes never depend on concrete DB/cache SDKs."""

from typing import Protocol


class ReadinessProbePort(Protocol):
    """Async dependency check returning True when healthy, False otherwise."""

    async def check(self) -> bool: ...
