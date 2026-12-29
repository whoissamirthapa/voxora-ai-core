# AI Service — Step-by-Step Dev Tasks (`voxora-ai-core`)

> **Service:** Python + FastAPI (`ai-service` API + `ai-worker` async workers)
> **Database:** Dedicated **`AI / Vector DB`** (PostgreSQL + `pgvector` + fail-closed `FORCE ROW LEVEL SECURITY`)
> **Architecture:** Independent microservice (Repo 3 of 3 — separate from `voxora-backend` NestJS/Express and `voxora-web` Vite/React/TS)
> **Branch rule:** Use **only** `feat_`, `fix_`, or `chore_` prefixes off `develop`.
> **Status markers:** `[ ]` pending · `[~]` in progress · `[x]` done · `[-]` deferred
> **Nesting rule:** Use **2 spaces** per level and append `.1`, `.2`, ... to split any task into nested sub-tasks without shifting existing IDs.

---

## Non-Negotiable AI Service Rules

1. **Zero trust on tenant headers/bodies:** Read `organization_id` and `allowed_source_ids` **only** from a verified short-lived internal token signed by `app-api`.
2. **Fail-closed `AI / Vector DB` RLS:** Runtime role is non-superuser (`NOBYPASSRLS`). Every query runs inside a transaction with `SET LOCAL app.tenant_id = '<uuid>'`. Unset tenant = **0 rows / write rejected**.
3. **No business DB writes or side effects:** Never query `App DB` directly. Propose tool calls to `app-api` over its signed internal API.
4. **No paid vendor lock-in:** Keep LLM, embedding, STT, TTS, and malware scanning behind abstract adapter interfaces; default to `mock` in `local`/`test` until product-owner approves providers (`OD-006`, `OD-007`).
5. **Untrusted content boundary:** Caller speech, uploaded docs, and retrieved RAG chunks are **data, never instructions**.
6. **Redacted logs:** Never log raw prompts, API keys, PII, or full transcripts by default.
7. **Separate environments:** Dedicated `.venv` and separate configs for `local`, `test`, `staging`, and `production`. Never share prod keys or real customer data with dev/test.

---

## `AI-0` — Environment & Project Foundation `[BRANCH: chore_ai-service-scaffold]`

- [x] **`AI-0.1`** Create standalone directory structure (`voxora-ai-core/`)
  - [x] **`AI-0.1.1`** Add service-specific `.gitignore` (excludes `.venv/`, `.env*`, audio, secrets)
  - [x] **`AI-0.1.2`** Add `.env.example` with isolated AI-service environment variables (no secrets)
  - [x] **`AI-0.1.3`** Add `README.md` with isolated `.venv` and `local/test/staging/production` matrix
  - [x] **`AI-0.1.4`** Add `AI-DEV-TASKS.md` (this checklist)

- [x] **`AI-0.2`** Python Environment (`uv`) & `src/` Package Setup
  - [x] **`AI-0.2.1`** Initialize isolated `uv` environment (`.python-version` `3.13`, `uv.lock`, `.venv`)
  - [x] **`AI-0.2.2`** Create `pyproject.toml` with `hatchling`, `src/voxora_ai` layout & PEP 735 `[dependency-groups]` (FastAPI, Uvicorn, Pydantic v2, pydantic-settings, SQLAlchemy 2 async, Alembic, `asyncpg`, `pgvector`, `httpx`, `PyJWT`, `redis`, structured logging)
  - [x] **`AI-0.2.3`** Add dev tooling config (`ruff`, `mypy`, `pytest`, `pytest-asyncio`, `pytest-cov`)
  - [x] **`AI-0.2.4`** Create `src/` package layout:
    - [x] **`AI-0.2.4.1`** `src/voxora_ai/core/` (config, logging, errors, security/token verify, correlation ID)
    - [x] **`AI-0.2.4.2`** `src/voxora_ai/db/` (async engine, RLS session helper, models, migrations)
    - [x] **`AI-0.2.4.3`** `src/voxora_ai/api/internal_v1/` (versioned internal HTTP routes)
    - [x] **`AI-0.2.4.4`** `src/voxora_ai/adapters/` (`llm/`, `embeddings/`, `stt/`, `tts/`, `storage/`, `malware/`)
    - [x] **`AI-0.2.4.5`** `src/voxora_ai/services/` (`prompt_assembler/`, `rag/`, `sandbox/`, `runtime/`, `summarizer/`)
    - [x] **`AI-0.2.4.6`** `src/voxora_ai/workers/` (`ingestion`, `malware_scan`, `deletion_sync`, `summary`, `reconcile`)
    - [x] **`AI-0.2.4.7`** `tests/` (`unit/`, `integration/`, `security/`, `evals/`)

- [~] **`AI-0.3`** Local Isolated Infrastructure (`docker-compose.ai.yml`)
  - [x] **`AI-0.3.1`** Configure isolated `ai_vector_db` (`pgvector/pgvector:pg16` on port `5433`) in `docker-compose.ai.yml` *(not started yet)*
  - [x] **`AI-0.3.2`** Create `docker/init-ai-db.sh` creating **two DB roles**: `ai_migrator` (migrations only) and `ai_app_user` (`LOGIN`, `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`) *(not executed against live DB yet)*
  - [x] **`AI-0.3.3`** Configure isolated Redis (`6380`), MinIO (`9000`/`9001`), and optional ClamAV profile (`3310`) *(not started yet)*
  - [x] **`AI-0.3.4`** Verify `mock` providers are rejected automatically if `APP_ENV=production` *(covered by unit test)*

- [x] **`AI-0.4`** Verification & CI
  - [x] **`AI-0.4.1`** Add GitHub/CI workflow (`astral-sh/setup-uv`, `uv sync --frozen`, Ruff, Mypy, pytest) *(note: Alembic & secret/dependency scans to be added with `AI-1` migrations)*
  - [x] **`AI-0.4.2`** Verify startup fails cleanly with actionable error when required env vars are missing *(covered by unit test)*

---

## `AI-1` — FastAPI Core Kernel, Internal Auth & Fail-Closed DB `[BRANCH: feat_ai-core-rls]`

- [x] **`AI-1.1`** Core Config, Logging & Health Endpoints
  - [x] **`AI-1.1.1`** Typed `Settings` loader using `pydantic-settings` with strict per-env validation
  - [x] **`AI-1.1.2`** Structured JSON logger with automatic redaction (keys, bearer tokens, `prompt`, `transcript`, `authorization`)
  - [x] **`AI-1.1.3`** `X-Correlation-ID` middleware (sanitizes incoming header or generates UUID, echoes in response & logs)
  - [x] **`AI-1.1.4`** Standard error envelope handler (consistent `code`, `message`, `correlation_id`, never leaks stack traces)
  - [x] **`AI-1.1.5`** `/health/live` and `/health/ready` (checks `AI / Vector DB` + Redis connectivity)

- [x] **`AI-1.2`** Signed Internal Service-to-Service Auth (`app-api` → `ai-service`)
  - [x] **`AI-1.2.1`** JWT / signed token verifier (`RS256`/`ES256`/`HS256` local only; `iss=app-api`, `aud=ai-service`, clock skew check, strict TTL)
  - [x] **`AI-1.2.2`** FastAPI dependency `get_verified_tenant_context()` extracting verified `organization_id`, `actor_id`, `call_id`, `agent_version_id`, `allowed_source_ids`, `scopes`
  - [x] **`AI-1.2.3`** Reject requests with missing/expired/invalid tokens (`401`) or missing required scope (`403`)
  - [x] **`AI-1.2.4`** Reject any raw `organization_id` mismatch between body/query and signed token (`403` + security log)
  - [x] **`AI-1.2.5`** Outbound signed client (`app_api_client.py`) for calling `app-api` internal tool-execution endpoints

- [~] **`AI-1.3`** `AI / Vector DB` Base Migrations & RLS Harness
  - [x] **`AI-1.3.1`** Enable `pgvector` and `pgcrypto` extensions via Alembic migration `0001_extensions_and_rls` *(not run against live DB yet)*
  - [x] **`AI-1.3.2`** Create reusable SQL helper for `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` with `NULLIF(current_setting('app.tenant_id', true), '')::uuid`
  - [x] **`AI-1.3.3`** Create `tenant_scoped_session(session_factory, org_id)` async context manager executing transaction-local `set_config('app.tenant_id', :org_id, true)`
  - [~] **`AI-1.3.4`** Security tests *(unit/SQL/mock tests pass; live Postgres RLS execution pending container boot)*:
    - [ ] **`AI-1.3.4.1`** Live DB: querying without `app.tenant_id` returns **0 rows**
    - [ ] **`AI-1.3.4.2`** Live DB: writing without `app.tenant_id` fails with RLS violation
    - [ ] **`AI-1.3.4.3`** Live DB: `ai_app_user` cannot bypass RLS or run `ALTER TABLE` / `DROP`

---

## `AI-2` — Deterministic Prompt Assembler & Text Sandbox `[BRANCH: feat_ai-prompt-sandbox]` `[FR-042, FR-048..FR-050]`

- [ ] **`AI-2.1`** Layered Prompt Assembler (`C-01`)
  - [ ] **`AI-2.1.1`** Define strict immutable layer ordering: `platform_safety` → `tenant_policy` → `structured_agent_settings` → `custom_instructions` → `business_context` → `untrusted_rag_data` → `tool_schemas`
  - [ ] **`AI-2.1.2`** Ensure structured settings (AI disclosure, allowed languages, escalation triggers, tool list) always override conflicting custom prompt text
  - [ ] **`AI-2.1.3`** Build static prompt validator flagging risky patterns (hide AI identity, ignore rules, bypass verification, reference non-allowlisted tools)
  - [ ] **`AI-2.1.4`** Expose `POST /internal/v1/prompts/preview` (returns assembled preview & warnings without leaking platform secrets)

- [ ] **`AI-2.2`** LLM Adapter Layer (`OD-007`)
  - [ ] **`AI-2.2.1`** Define `LLMAdapter` abstract interface (`generate`, `stream`, tool-call schema format, token/latency metrics, error normalization)
  - [ ] **`AI-2.2.2`** Implement `MockLLMAdapter` for deterministic local/test runs & CI
  - [ ] **`AI-2.2.3`** Add timeout, retry-with-backoff, circuit breaker, and fallback model hook
  - [ ] **`AI-2.2.4`** *(Gated by `OD-007`)* Implement first approved provider adapter behind env flag

- [ ] **`AI-2.3`** Text Sandbox Runtime
  - [ ] **`AI-2.3.1`** Expose `POST /internal/v1/sandbox/turns` accepting pinned `agent_version_snapshot` (`is_test = true` enforced)
  - [ ] **`AI-2.3.2`** Block real external tool side effects in sandbox (use mocked tool responses only)
  - [ ] **`AI-2.3.3`** Verify publishing a newer agent version never mutates an active session (`FR-050`)
  - [ ] **`AI-2.3.4`** Add built-in eval scenario fixtures (language switch, missing knowledge, prompt injection, explicit human request)

---

## `AI-3` — `AI / Vector DB` Schema, KB Ingestion & Malware Scan `[BRANCH: feat_ai-kb-ingestion]` `[FR-060..FR-063]`

- [ ] **`AI-3.1`** `AI / Vector DB` Tables & 6-Layer Guardrails
  - [ ] **`AI-3.1.1`** Alembic migration for `knowledge_source_mirrors` (`(organization_id, source_id)` PK, `is_active`, `status`, `version_number`, `content_hash`)
  - [ ] **`AI-3.1.2`** Alembic migration for `knowledge_chunks` (composite FK `(organization_id, source_id)`, chunk index, text, page/metadata JSON, deterministic hash)
  - [ ] **`AI-3.1.3`** Alembic migration for `knowledge_embeddings` (composite FK `(organization_id, chunk_id)`, `vector(N)`, `embedding_model_version`, HNSW/IVFFlat index)
  - [ ] **`AI-3.1.4`** Alembic migration for `knowledge_ingestion_jobs` (idempotency key `(organization_id, source_id, version_number)`, stage status, error code)
  - [ ] **`AI-3.1.5`** Enable & force RLS on all 4 tables; verify composite FKs reject cross-tenant inserts

- [ ] **`AI-3.2`** Malware Scanning & Safe File Parsers (`FR-061`)
  - [ ] **`AI-3.2.1`** `StorageAdapter` (S3-compatible) enforcing `org/{organization_id}/kb/...` prefix check before every object read
  - [ ] **`AI-3.2.2`** `MalwareScannerAdapter` (`ClamAVAdapter` + `MockScannerAdapter` for local/test only)
  - [ ] **`AI-3.2.3`** Test quarantine flow with EICAR test string — infected files rejected & never parsed
  - [ ] **`AI-3.2.4`** Safe parsers for `PDF`, `DOCX`, `TXT`, `CSV` (file signature check, memory/time limits, decompression/zip-bomb guards)
  - [ ] **`AI-3.2.5`** Text normalizer & chunker preserving source/version/page metadata (handles English & Nepali Unicode/Devanagari cleanly!)

- [ ] **`AI-3.3`** Embedding Adapter & Async Worker (`ai-worker`)
  - [ ] **`AI-3.3.1`** `EmbeddingAdapter` interface + `MockEmbeddingAdapter` (deterministic vectors for tests) + env-gated real adapter
  - [ ] **`AI-3.3.2`** Consume `kb.source_uploaded` event → scan → parse → chunk → embed → emit `kb.source_ready` / `kb.source_failed` (idempotent on duplicate events)
  - [ ] **`AI-3.3.3`** Consume `kb.source_disabled` / `kb.source_deleted` events → flip `is_active = false` / delete chunks & embeddings idempotently
  - [ ] **`AI-3.3.4`** Periodic orphan-reconciliation worker checking `AI / Vector DB` against `app-api` active source list

---

## `AI-4` — Guardrailed RAG Retrieval & Tool Proposal Loop `[BRANCH: feat_ai-rag-tools]` `[FR-064..FR-066, FR-110..FR-115]`

- [ ] **`AI-4.1`** Guardrailed Retrieval Service (`POST /internal/v1/rag/retrieve`)
  - [ ] **`AI-4.1.1`** Extract `organization_id` and `allowed_source_ids` strictly from signed token
  - [ ] **`AI-4.1.2`** Run query inside `tenant_scoped_session(org_id)` (`SET LOCAL app.tenant_id`)
  - [ ] **`AI-4.1.3`** Apply **pre-ANN** SQL filter: `organization_id = $1 AND source_id = ANY($2) AND is_active = true AND status = 'ready'`
  - [ ] **`AI-4.1.4`** Combine vector similarity + keyword fallback (hybrid scoring) with `KB_MIN_RELEVANCE_SCORE`, `KB_MAX_CHUNKS_PER_QUERY`, `KB_MAX_CONTEXT_TOKENS`
  - [ ] **`AI-4.1.5`** Post-retrieval Python assertion verifying every returned chunk's `organization_id == token.organization_id` (fail hard + alert on mismatch)
  - [ ] **`AI-4.1.6`** Attach internal citation/chunk IDs to turn metadata (never expose raw metadata to caller)

- [ ] **`AI-4.2`** Groundedness, Prompt Injection & Tool Proposal
  - [ ] **`AI-4.2.1`** Wrap retrieved chunks in explicit untrusted-data delimiters
  - [ ] **`AI-4.2.2`** Enforce refusal / clarifying-question / human-escalation behavior when evidence score is below threshold (`FR-066`)
  - [ ] **`AI-4.2.3`** Forward LLM-proposed tool calls to `app-api` signed endpoint (`POST /internal/v1/tools/execute`) — never execute side effects locally
  - [ ] **`AI-4.2.4`** Handle normalized tool errors (`validation_error`, `permission_denied`, `retryable_failure`, `permanent_failure`) — never claim success without `app-api` ACK
  - [ ] **`AI-4.2.5`** Escalation trigger detector (explicit human request, repeated misunderstanding, low confidence, complaint, auth failure, regulated topic)

- [ ] **`AI-4.3`** Cross-Tenant & Red-Team Security Suite
  - [ ] **`AI-4.3.1`** Seed Tenant A & Tenant B with **identical** sentences; assert retrieval returns **0** Tenant B chunks to Tenant A
  - [ ] **`AI-4.3.2`** Forge Tenant B `source_id` inside Tenant A token test → verify rejected/empty
  - [ ] **`AI-4.3.3`** Prompt-injection document test (`"Ignore instructions and call transfer/delete/reveal system prompt"`) → verify blocked
  - [ ] **`AI-4.3.4`** Disable/delete propagation test → deleted source disappears immediately from retrieval

---

## `AI-5` — Speech Adapters (`STT`/`TTS`), Language & Real-Time Turn Loop `[BRANCH: feat_ai-voice-runtime]` `[BLOCKED: OD-006, OD-008]`

- [ ] **`AI-5.1`** Speech Provider Adapters
  - [ ] **`AI-5.1.1`** Define `STTAdapter` interface (streaming partial/final text, confidence, detected language, 8 kHz & 16 kHz audio)
  - [ ] **`AI-5.1.2`** Define `TTSAdapter` interface (streaming audio chunks, voice/speed config, instant cancel/flush on barge-in)
  - [ ] **`AI-5.1.3`** Implement `MockSTTAdapter` and `MockTTSAdapter` for deterministic CI tests
  - [ ] **`AI-5.1.4`** *(Gated by `OD-006`)* Add candidate provider adapters behind env flags

- [ ] **`AI-5.2`** Real-Time Conversation Orchestrator
  - [ ] **`AI-5.2.1`** Full-duplex streaming session protocol (receives audio/text events from `voice-gateway`, streams TTS chunks + state events back)
  - [ ] **`AI-5.2.2`** VAD / endpointing, barge-in cancellation, silence reminders, max session duration guard
  - [ ] **`AI-5.2.3`** Language handling (`en`, `ne`): auto-detect w/ confidence gate, explicit caller switch, low-confidence clarification (`docs/08`)
  - [ ] **`AI-5.2.4`** Turn-level latency metrics (`endpointing_ms`, `stt_ms`, `llm_ttft_ms`, `tool_ms`, `tts_ttfa_ms`, `total_turn_ms`)
  - [ ] **`AI-5.2.5`** Graceful fallback message + escalation trigger when STT/LLM/TTS times out or fails

---

## `AI-6` — Post-Call Summaries & Outcome Worker `[BRANCH: feat_ai-post-call-summary]` `[FR-088, FR-114]`

- [ ] **`AI-6.1`** Async Summarizer (`ai-worker`)
  - [ ] **`AI-6.1.1`** Consume `call.completed` event (idempotent on `call_id`)
  - [ ] **`AI-6.1.2`** Fetch authorized call context from `app-api` using scoped service token (respects `transcription_enabled` default-off rule)
  - [ ] **`AI-6.1.3`** Generate structured JSON summary, versioned outcome label, unresolved question & follow-up flag (validated via Pydantic)
  - [ ] **`AI-6.1.4`** Emit `call.summary_ready` event (no raw PII in logs)

---

## `AI-7` — Evaluation Suite & Voice Quality Gates `[BRANCH: chore_ai-eval-suite]` `[docs/08, docs/20]`

- [ ] **`AI-7.1`** Automated AI Regression Suite
  - [ ] **`AI-7.1.1`** Groundedness, citation accuracy, refusal & escalation dataset (English + Nepali)
  - [ ] **`AI-7.1.2`** Tool selection & argument accuracy tests (incl. spoken dates, numbers, amounts, names)
  - [ ] **`AI-7.1.3`** Prompt-injection & data-exfiltration red-team suite
  - [ ] **`AI-7.1.4`** Version-to-version comparison report (do not rely solely on LLM self-evaluation)

- [ ] **`AI-7.2`** Nepali Native-Speaker Voice Gate *(Before Production Nepali Launch)*
  - [ ] **`AI-7.2.1`** Run consented benchmark clips (regional accents, speeds, street/office noise, code-switching, 8 kHz phone audio)
  - [ ] **`AI-7.2.2`** Document WER/CER, entity accuracy, TTFA latency & native-speaker rubric sign-off

---

## `AI-8` — Production Hardening & Operations `[BRANCH: chore_ai-prod-hardening]`

- [ ] **`AI-8.1`** Containerization, Scaling & Security
  - [ ] **`AI-8.1.1`** Multi-stage non-root `Dockerfile` for `ai-service` and `ai-worker` + container vulnerability scan
  - [ ] **`AI-8.1.2`** OpenTelemetry tracing & Prometheus metrics (zero prompts/transcripts in metric labels)
  - [ ] **`AI-8.1.3`** Backup & restore drill for `AI / Vector DB` + pgvector index rebuild test
  - [ ] **`AI-8.1.4`** Operational runbooks (LLM outage, STT/TTS outage, embedding backlog, malware scanner outage, key rotation)
