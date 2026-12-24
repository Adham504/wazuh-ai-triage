# PROJECT_RULES.md — AI Coding Agent Constraints

## 1. Project Identity
- **What this is:** A lightweight, CLI-first, modular monolithic Python tool for deterministic Wazuh alert triage with optional single-pass AI-assisted analysis (via OpenRouter).
- **Environment:** Linux host, limited CPU/RAM, Wazuh in a VM (home lab), free OpenRouter models.
- **Developer profile:** Beginner-level Python developer. Code must be simple, readable, explicit, and easy to debug.

## 2. Strict Tech Stack (Allowlist Only)
**Allowed:**
- Python 3.11+ standard library (`argparse`, `sqlite3`, `json`, `hashlib`, `logging`, `pathlib`, `os`, `re`, `datetime`)
- `pydantic` (v2) — data contracts & schema validation
- `httpx` — synchronous HTTP client with explicit timeouts
- `pytest` — unit testing (offline/mocked only)

**Strictly Forbidden (Do NOT install or import):**
- Agent/LLM frameworks (`langchain`, `langgraph`, `crewai`, `autogen`, `llamaindex`)
- Web frameworks (`fastapi`, `flask`, `django`, `streamlit`)
- ORMs or heavy DB layers (`sqlalchemy`, `alembic`, `redis`, vector DBs)
- Asynchronous complexity (`asyncio`, `async/await`, `aiohttp`, threads, background daemons) in the MVP
- Any new third-party package without explicit user approval first.

## 3. Architecture & Code Style
- **Flat Modular Monolith:** Keep the structure flat and limited to: `config.py`, `ingest.py`, `triage.py`, `storage.py`, `ai_client.py`, `validator.py`, `report.py`, `cli.py`, and `tests/`.
- **No Overengineering:** Prefer plain functions and Pydantic models over complex class hierarchies. Do NOT introduce Factory, Repository, Dependency Injection, or Strategy patterns.
- **No Duplicate SIEM Logic:** Wazuh handles decoding and rule detection. This tool only handles post-alert triage, compression, deduplication/caching, optional AI reasoning, and reporting.
- **Readability First:** Use type hints, clear variable names, small single-purpose functions, and explicit error handling. Never swallow exceptions silently.

## 4. AI, Verification & Efficiency Rules
- **Deterministic First:** The tool MUST produce a complete deterministic report even if OpenRouter is unreachable, rate-limited (`429`), or disabled.
- **Single-Pass Only:** Maximum 1 LLM call per unique alert fingerprint (plus at most 1 retry on malformed JSON). No multi-step agent loops or tool-calling loops.
- **Token Minimization:** Never send raw Wazuh JSON to OpenRouter. Send only the compressed, essential alert summary.
- **Strict Grounding:** AI output must pass (1) Pydantic schema validation and (2) deterministic post-validation checking that cited evidence exists in the input. Flag or reject ungrounded outputs; never treat AI output as confirmed fact.
- **Privacy Hygiene:** Strip obvious secrets/tokens before any external API call, even in a lab environment.

## 5. Agent Workflow Rules
- **One Phase at a Time:** Implement ONLY the specific file or phase requested. Do NOT refactor, rename, or touch unrelated files.
- **Plan Before Coding:** Briefly explain the logic and any trade-offs in simple terms before generating code. If requirements are ambiguous, ask instead of guessing.
- **Tests Are Mandatory:** Every new capability must include `pytest` unit tests using local fixtures/mocks. Tests must NEVER call live OpenRouter or Wazuh APIs.
- **No Unsolicited Features:** Do not add Web UIs, Dockerfiles, CI pipelines, external threat-intel APIs, or auto-remediation unless explicitly requested.