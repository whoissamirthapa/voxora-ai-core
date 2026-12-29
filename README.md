# `voxora-ai-core` (AI / LLM & Agents Service)

Independent **Python + FastAPI** microservice (Repo 3 of 3 in our polyrepo architecture).

## Responsibilities
- **Owns:** Prompt assembler, agent conversation runtime, LLM / STT / TTS / embedding adapters, KB parsing/malware-scan/chunking/embedding workers (`ai-worker`), RAG retrieval, post-call summaries, sandbox evals, and initial `voice-gateway` placeholder.
- **Owns Database:** Separate **`AI / Vector DB`** (PostgreSQL + `pgvector` + fail-closed `FORCE ROW LEVEL SECURITY` with `NOBYPASSRLS` runtime role) — **chunks, embeddings, ingestion jobs, and optional AI eval runs only**.
- **Does NOT own:** Tenants, users, passwords, RBAC, agent configs/versions, billing, calls records, or business tool side effects (those live in `voxora-backend`, NestJS + Express.js).

## Isolated Environment Setup (`uv`)

Keep this service in its **own `uv`-managed virtual environment** and **separate `.env` files** per environment (`local`, `test`, `staging`, `production`):

```powershell
# From inside voxora-ai-core/
uv sync --group dev
Copy-Item .env.example .env.local

# Quality checks
uv run ruff check src tests
uv run mypy src/voxora_ai
uv run pytest tests/unit --cov=voxora_ai

# Run local API server
uv run uvicorn voxora_ai.main:create_app --factory --reload --port 8001
```

| Environment | Env File / Source | Providers | Malware Scanner | DB Role |
| --- | --- | --- | --- | --- |
| `local` | `.env.local` (gitignored) | `mock` by default | ClamAV local or `mock` | Local `ai_app_user` (`NOBYPASSRLS`) |
| `test` | `.env.test` / CI secrets | `mock` + fixtures | ClamAV test container / EICAR | Ephemeral CI `ai_vector_db_test` |
| `staging` | Secrets Manager | Approved sandbox keys | Real scanner | Staging `ai_app_user` (`NOBYPASSRLS`) |
| `production` | Secrets Manager | Approved prod keys | Real scanner | Prod `ai_app_user` (`NOBYPASSRLS`) |

> Note: Ready to be initialized as its own Git repository (`git init`) when splitting into the 3-repo setup. Branch naming rule: **`feat_`**, **`fix_`**, or **`chore_`** off `develop`.

## Task Tracker
See [AI-DEV-TASKS.md](AI-DEV-TASKS.md) for the complete step-by-step build checklist (with nested sub-tasks).
