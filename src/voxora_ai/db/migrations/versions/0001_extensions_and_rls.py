"""Enable pgvector/pgcrypto and install reusable fail-closed RLS helper function.

Revision ID: 0001_extensions_and_rls
Revises:
Create Date: 2026-12-29
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0001_extensions_and_rls"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector;")
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto;")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION current_tenant_id()
        RETURNS uuid
        LANGUAGE sql
        STABLE
        AS $$
            SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid;
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS current_tenant_id();")
