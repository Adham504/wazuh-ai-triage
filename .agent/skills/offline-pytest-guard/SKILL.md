---
name: offline-pytest-guard
description: Use when creating or updating files in tests/ to enforce fast, offline, mocked pytest unit tests without external dependencies.
---

# Offline Pytest Guardrails

## Hard Rules
- Tests MUST run 100% offline. NEVER make live requests to OpenRouter or Wazuh.
- Use ONLY `pytest`, Python standard library, and `httpx.MockTransport` or `monkeypatch` for HTTP mocking. Do NOT add mocking packages (`respx`, `responses`, `pytest-mock`).
- Use pytest's `tmp_path` fixture for all SQLite DB and file I/O tests. Never write to the real project DB.

## Fixture Design
- Keep minimal, realistic Wazuh alert dicts in `tests/conftest.py` (high-severity, low-severity, and sparse/missing-fields alerts).

## Mandatory Edge-Case Coverage
Every relevant module must test:
- **Ingest/Triage:** missing optional fields (`data`, `agent`, `full_log`), secret redaction, stable fingerprint despite different `timestamp`/`id`, different fingerprint when `srcip` or `agent.name` changes.
- **Storage:** cache hit returns stored result, expired TTL triggers cache miss, usage log records tokens.
- **AI Client:** markdown-wrapped JSON parsing, `429` triggers fallback model, total failure returns `ai_status = "unavailable"` without raising unhandled exceptions.
- **Validator:** valid grounded output passes (`"ok"`), fabricated IP/quote triggers `"flagged"` with warning, broken schema triggers `"rejected"`.