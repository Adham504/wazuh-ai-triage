# ai-soc — Deterministic Wazuh Alert Triage CLI

A lightweight, CLI-first Python tool for post-alert Wazuh triage with local deterministic enrichment, SQLite TTL caching, and optional single-pass AI analysis via OpenRouter.

## 1. What It Does

Wazuh handles log decoding and rule detection; `ai-soc` handles post-alert triage:

1. **Ingest** alerts from a local `.json` file (single object or list) or directly from the Wazuh Indexer OpenSearch `_search` API (`--wazuh`).
2. **Triage deterministically**: safely extract core fields, drop noisy Wazuh envelope keys, redact inline secrets (`password=`, `passwd=`, `token=`, `api_key=`, `Authorization: Bearer ...`), truncate `full_log`, extract IOCs, and compute a stable SHA-256 fingerprint from `(rule.id, agent.name, primary_indicator)`.
3. **Enrich locally**: classify IPs (`private`, `public`, `loopback`, `link_local`, `unknown`), infer network direction, map well-known destination ports, and flag privileged accounts with zero network calls by default.
4. **Cache & audit in SQLite**: reuse valid AI output by fingerprint within a UTC TTL (preserving each new alert's deterministic metadata, payload, and enrichment), log every run to `investigations`, and track token usage in `usage_log`.
5. **Analyze with single-pass AI (optional)**: for alerts meeting `MIN_RULE_LEVEL`, send only the compressed, redacted payload to OpenRouter with model fallback and validate the 5-field JSON response with Pydantic v2 + deterministic substring evidence grounding.
6. **Report**: output clearly separated Deterministic Findings and advisory AI output in Markdown (default) or JSON (`--json`).

---

## 2. Architecture Overview

Flat modular monolith (Python 3.11+, synchronous `httpx`, `pydantic` v2, built-in `sqlite3`, `pytest`):

- `config.py` — Loads and validates runtime settings from environment variables into a Pydantic `Config` model.
- `ingest.py` — Loads Wazuh alerts from local JSON files (`load_alerts`) or the Wazuh Indexer `_search` endpoint (`fetch_wazuh_alerts`).
- `triage.py` — Extracts allowlisted fields safely, redacts secrets, truncates `full_log`, extracts IOCs, computes SHA-256 fingerprints, and gates AI eligibility.
- `enrich.py` — Performs local-only IP classification (`ipaddress`), direction/port/privileged-user context enrichment, and a gated offline external stub.
- `storage.py` — Manages SQLite `cache`, `investigations`, and `usage_log` tables, UTC TTL expiry, and AI-only cache hydration (`apply_cached_ai`).
- `ai_client.py` — Calls OpenRouter synchronously in a single pass with ordered model fallback, max 1 malformed-JSON retry per model, and safe error/usage extraction.
- `validator.py` — Strips markdown code fences, validates the strict 5-field `AIAnalysis` Pydantic contract, and checks that every `evidence_quote` appears verbatim in `compressed_fields`.
- `report.py` — Renders `TriageResult` models into Markdown (separating verified deterministic facts from advisory AI output) or JSON.
- `cli.py` — `argparse` entry point orchestrating ingest, triage, enrichment, SQLite cache lookup/hygiene, optional AI analysis, audit logging, and reporting.

---

## 3. Setup & Quickstart

### Install Dependencies (Python 3.11+)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install pydantic httpx pytest
```

### Local JSON File Triage

```bash
# Deterministic triage only (no API calls, no OpenRouter key required)
python cli.py sample_alerts.json --no-ai

# With OpenRouter AI analysis (uses SQLite cache by default)
export OPENROUTER_API_KEY="<your-openrouter-api-key>"
python cli.py sample_alerts.json

# Bypass SQLite cache lookup/storage for a fresh run
python cli.py sample_alerts.json --no-cache

# Output JSON instead of Markdown, with a custom rule level threshold
python cli.py sample_alerts.json --min-level 10 --json
```

### Live Wazuh Indexer Mode (via SSH Tunnel to `127.0.0.1:9200`)

Forward the Wazuh Indexer port from your lab VM to localhost in a separate terminal:

```bash
ssh -N -L 9200:127.0.0.1:9200 <vm-user>@<wazuh-vm-ip>
```

Then run `cli.py --wazuh`:

```bash
export WAZUH_INDEXER_URL="https://127.0.0.1:9200"
export WAZUH_INDEXER_USER="admin"
export WAZUH_INDEXER_PASSWORD="<your-wazuh-indexer-password>"
export WAZUH_VERIFY_SSL="false"
export OPENROUTER_API_KEY="<your-openrouter-api-key>"

# Fetch up to 10 alerts from the last 60 minutes with rule.level >= 7
python cli.py --wazuh --minutes 60 --limit 10 --min-level 7

# Deterministic-only live check (zero OpenRouter calls)
python cli.py --wazuh --minutes 30 --limit 5 --no-ai
```

---

## 4. Environment Variables

| Variable | Default | Secret? | Description |
| --- | --- | --- | --- |
| `MIN_RULE_LEVEL` | `7` | No | Minimum `rule.level` eligible for AI triage (overridden by `--min-level`). |
| `MAX_LOG_CHARS` | `400` | No | Maximum character length kept for `full_log` after secret redaction. |
| `DB_PATH` | `soc_triage.db` | No | SQLite database path (overridden by `--db`). |
| `CACHE_TTL_SECONDS` | `3600` | No | Cache entry TTL in seconds (`>= 0`). |
| `OPENROUTER_API_KEY` | *(unset)* | **Yes** | OpenRouter API bearer token (`<your-openrouter-api-key>`). Required unless `--no-ai`. |
| `OPENROUTER_MODELS` | `openrouter/free` | No | Comma-separated ordered fallback list of OpenRouter model IDs. |
| `OPENROUTER_TIMEOUT` | `25.0` | No | HTTP timeout in seconds for OpenRouter requests (`> 0`). |
| `WAZUH_INDEXER_URL` | *(unset)* | No | Base URL of Wazuh Indexer (e.g., `https://127.0.0.1:9200`). Required with `--wazuh`. |
| `WAZUH_INDEXER_USER` | `admin` | No | HTTP Basic Auth username for Wazuh Indexer. |
| `WAZUH_INDEXER_PASSWORD` | *(unset)* | **Yes** | HTTP Basic Auth password (`<your-wazuh-indexer-password>`). Required with `--wazuh`. |
| `WAZUH_VERIFY_SSL` | `false` | No | Verify TLS certs for Wazuh Indexer (`true`/`1`/`yes` or `false`/`0`/`no`). |
| `ENABLE_EXTERNAL_ENRICH` | `false` | No | Enables the gated offline external enrichment stub (`true`/`1`/`yes` or `false`/`0`/`no`). |
| `ENRICH_TIMEOUT` | `5.0` | No | Timeout in seconds passed to external enrichment hooks (`> 0`). |

---

## 5. Testing

All tests are 100% offline (mocked with `httpx.MockTransport` and isolated with pytest's `tmp_path`—never calling live OpenRouter/Wazuh APIs or writing to `soc_triage.db`):

```bash
pytest -v
```

---

## 6. Known Limitations

- **AI output is advisory only:** Deterministic findings are separated from AI output. Never treat AI summaries, hypotheses, or MITRE suggestions as confirmed facts or trigger automated containment from them.
- **Substring grounding is not semantic verification:** `validator.py` verifies that every `evidence_quote` appears verbatim (case-insensitively) in `compressed_fields`, catching fabricated IPs/strings, but it cannot detect logically flawed conclusions drawn from real substrings.
- **Free model variance & rate limits:** Free OpenRouter endpoints (including `openrouter/free`) vary in output quality, latency, and `429` throttling. Transient failures (`unavailable`) and schema failures (`rejected`) are never cached, and the tool always produces a complete deterministic report regardless of API availability.
- **Lab-only TLS default (`WAZUH_VERIFY_SSL=false`):** Disabling SSL certificate verification is intended only for self-signed home-lab Wazuh Indexer instances (especially over an SSH tunnel). Set `WAZUH_VERIFY_SSL=true` with trusted certificates in any non-lab environment.
- **Synchronous, single-pass MVP scope:** No background polling daemons, async workers, web UI, or live third-party threat-intel lookups are included.
