"""Security tests for fail-closed RLS SQL helpers, tenant tx scoping, and role guard."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

import pytest

from voxora_ai.db.rls import drop_tenant_rls_statements, tenant_rls_statements
from voxora_ai.db.session import tenant_scoped_db_tx, verify_runtime_role_is_not_bypass_rls


def test_rls_statements_enforce_forced_fail_closed_policy() -> None:
    stmts = tenant_rls_statements("knowledge_chunks")
    joined = "\n".join(stmts)
    assert "ENABLE ROW LEVEL SECURITY;" in joined
    assert "FORCE ROW LEVEL SECURITY;" in joined
    assert "NULLIF(current_setting('app.tenant_id', true), '')::uuid" in joined
    assert "USING (" in joined and "WITH CHECK (" in joined


def test_rls_helpers_reject_unsafe_identifiers() -> None:
    with pytest.raises(ValueError, match="Unsafe SQL identifier"):
        tenant_rls_statements("knowledge_chunks; DROP TABLE users;--")
    with pytest.raises(ValueError, match="Unsafe SQL identifier"):
        drop_tenant_rls_statements("Bad-Name")


@pytest.mark.asyncio
async def test_tenant_scoped_db_tx_sets_transaction_local_guc() -> None:
    executed: list[tuple[str, dict[str, Any] | None]] = []
    org_id = uuid4()

    class FakeSession:
        @asynccontextmanager
        async def begin(self) -> AsyncIterator[None]:
            yield

        async def execute(self, stmt: Any, params: dict[str, Any] | None = None) -> None:
            executed.append((str(stmt), params))

    @asynccontextmanager
    async def fake_factory() -> AsyncIterator[FakeSession]:
        yield FakeSession()

    async with tenant_scoped_db_tx(fake_factory, org_id) as _session:  # type: ignore[arg-type]
        pass

    assert len(executed) == 1
    sql_text, params = executed[0]
    assert "set_config(:setting_name, :org_id, true)" in sql_text
    assert params == {"setting_name": "app.tenant_id", "org_id": str(org_id)}


@pytest.mark.asyncio
@pytest.mark.parametrize(("rolsuper", "rolbypassrls"), [(True, False), (False, True), (True, True)])
async def test_verify_runtime_role_fails_closed_for_privileged_roles(
    rolsuper: bool,
    rolbypassrls: bool,
) -> None:
    class FakeResult:
        def one_or_none(self) -> tuple[bool, bool]:
            return (rolsuper, rolbypassrls)

    class FakeConn:
        async def execute(self, _stmt: Any) -> FakeResult:
            return FakeResult()

    class FakeEngine:
        @asynccontextmanager
        async def connect(self) -> AsyncIterator[FakeConn]:
            yield FakeConn()

    with pytest.raises(RuntimeError, match="Unsafe AI / Vector DB runtime role"):
        await verify_runtime_role_is_not_bypass_rls(FakeEngine())  # type: ignore[arg-type]
