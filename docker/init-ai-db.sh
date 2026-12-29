#!/usr/bin/env bash
set -euo pipefail

# Initializes the separate AI / Vector DB with strict least-privilege roles:
# - ai_migrator: schema/Alembic migrations only (never used by the running API)
# - ai_app_user: runtime role (NOSUPERUSER, NOBYPASSRLS, NOCREATEDB, NOCREATEROLE)

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${POSTGRES_DB}" \
  -v migrator_password="${AI_MIGRATOR_PASSWORD}" \
  -v app_user_password="${AI_APP_USER_PASSWORD}" <<'EOSQL'
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

SELECT format(
  'CREATE ROLE ai_migrator LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
  :'migrator_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'ai_migrator')\gexec

SELECT format(
  'CREATE ROLE ai_app_user LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT',
  :'app_user_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'ai_app_user')\gexec

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO ai_migrator;
GRANT USAGE ON SCHEMA public TO ai_app_user;

ALTER DEFAULT PRIVILEGES FOR ROLE ai_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ai_app_user;
ALTER DEFAULT PRIVILEGES FOR ROLE ai_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO ai_app_user;
EOSQL
