---
name: openrouter-resilience
description: Use when editing ai_client.py or validator.py to call OpenRouter free models, handle rate limits/fallbacks, and ground AI output against alert evidence.
---

# OpenRouter Resilience & Output Grounding

## HTTP Client Rules
- Endpoint: `https://openrouter.ai/api/v1/chat/completions`
- Use synchronous `httpx.Client` with explicit timeout (default `25.0`s).
- Required headers: `Authorization: Bearer <OPENROUTER_API_KEY>`, `Content-Type: application/json`.
- Always return a structured result object; NEVER crash the CLI on API failure.

## Model Fallback & Retry Policy
- Iterate through configured `fallback_models` list in order.
- On `429` (rate limit), `502`/`503`/`504`, or timeout: log warning and try the next model (max 1 call per model).
- On malformed JSON: strip markdown code fences (` ```json ... ``` `) first. If still invalid, allow max 1 retry asking for valid JSON only; otherwise move to next model or fail gracefully (`ai_status = "unavailable"`).
- Track token usage safely from `response["usage"]` (default to `0` if absent).

## Strict Output Contract (5 Fields Only)
Keep schema minimal for free models:
1. `summary` (str, max 2 sentences)
2. `hypotheses` (list of `{statement, evidence_quotes: list[str], confidence: "low"|"medium"|"high"}`)
3. `mitre_techniques` (list[str], only if supported by input; empty list allowed)
4. `missing_evidence` (list[str])
5. `next_checks` (list[str], manual analyst steps only)

## Deterministic Post-Validation (Evidence Grounding)
1. Validate structure with Pydantic v2.
2. Flatten the compressed input alert into a lowercase reference string.
3. Verify every item in `evidence_quotes` exists as a substring in the reference string (case-insensitive, stripped).
4. If any quote is ungrounded or missing -> set `ai_status = "flagged"` and record the unverified quotes in `validation_warnings`. Never present AI output as confirmed fact.