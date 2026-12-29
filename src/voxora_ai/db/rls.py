"""Fail-closed PostgreSQL Row-Level Security (RLS) SQL helpers."""

import re

_SAFE_IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")

TENANT_ID_SETTING = "app.tenant_id"


def _validate_identifier(name: str) -> str:
    if not _SAFE_IDENTIFIER_RE.fullmatch(name):
        raise ValueError(f"Unsafe SQL identifier: {name!r}")
    return name


def tenant_rls_statements(
    table_name: str,
    *,
    tenant_column: str = "organization_id",
) -> list[str]:
    """Return SQL statements enabling fail-closed FORCE ROW LEVEL SECURITY on a table.

    When `app.tenant_id` is unset or empty, `NULLIF(current_setting(...), '')::uuid`
    evaluates to NULL, so SELECT returns 0 rows and INSERT/UPDATE/DELETE fail closed.
    """
    table = _validate_identifier(table_name)
    column = _validate_identifier(tenant_column)
    policy = f"tenant_isolation_{table}"
    expr = f"{column} = NULLIF(current_setting('{TENANT_ID_SETTING}', true), '')::uuid"
    return [
        f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;",
        f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;",
        f"DROP POLICY IF EXISTS {policy} ON {table};",
        f"CREATE POLICY {policy} ON {table} USING ({expr}) WITH CHECK ({expr});",
    ]


def drop_tenant_rls_statements(table_name: str) -> list[str]:
    """Return SQL statements removing tenant RLS policy from a table (for downgrades)."""
    table = _validate_identifier(table_name)
    policy = f"tenant_isolation_{table}"
    return [
        f"DROP POLICY IF EXISTS {policy} ON {table};",
        f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;",
        f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;",
    ]
