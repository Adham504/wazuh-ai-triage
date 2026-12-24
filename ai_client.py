"""Synchronous single-pass OpenRouter client with model fallback and JSON retry."""

import json
import logging
from typing import Any

import httpx
from pydantic import BaseModel

from validator import extract_json_text

logger = logging.getLogger(__name__)

OPENROUTER_ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
RETRYABLE_STATUS_CODES = frozenset({429, 502, 503, 504})

SYSTEM_PROMPT = (
    "You are a SOC triage assistant analyzing a single compressed Wazuh alert. "
    "Return ONLY raw JSON (no markdown fences, no extra prose) with exactly these 5 keys:\n"
    '1. "summary": string (max 2 sentences)\n'
    '2. "hypotheses": list of {"statement": string, "evidence_quotes": [string], "confidence": "low"|"medium"|"high"}\n'
    '3. "mitre_techniques": list of strings (only if supported by the input; empty list allowed)\n'
    '4. "missing_evidence": list of strings\n'
    '5. "next_checks": list of strings (manual analyst checks only)\n'
    "Every item in evidence_quotes MUST be an exact verbatim substring copied from the input alert values. "
    "Never invent IPs, users, commands, or facts not present in the input."
)

JSON_RETRY_PROMPT = (
    "Your previous reply was not valid JSON. "
    "Return ONLY a single valid raw JSON object matching the 5 required keys "
    "(summary, hypotheses, mitre_techniques, missing_evidence, next_checks) "
    "with no markdown fences or commentary."
)


class AICallResult(BaseModel):
    """Structured outcome from a single-pass OpenRouter triage call."""

    raw_text: str | None = None
    model: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    status: str
    error: str | None = None


def _extract_usage(data: Any) -> tuple[int, int]:
    """Safely extract (prompt_tokens, completion_tokens) from OpenRouter response."""
    if not isinstance(data, dict):
        return (0, 0)
    usage = data.get("usage")
    if not isinstance(usage, dict):
        return (0, 0)

    def _safe_int(val: Any) -> int:
        if isinstance(val, bool) or val is None:
            return 0
        try:
            return max(0, int(val))
        except (TypeError, ValueError):
            return 0

    return (
        _safe_int(usage.get("prompt_tokens")),
        _safe_int(usage.get("completion_tokens")),
    )


def _extract_content(data: Any) -> str | None:
    """Safely extract choices[0].message.content from an OpenRouter response."""
    if not isinstance(data, dict):
        return None
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        return None
    first = choices[0]
    if not isinstance(first, dict):
        return None
    message = first.get("message")
    if not isinstance(message, dict):
        return None
    content = message.get("content")
    return content if isinstance(content, str) and content.strip() else None


def _extract_model_name(data: Any, requested_model: str) -> str:
    """Extract the actual model ID returned by OpenRouter, falling back to requested."""
    if isinstance(data, dict):
        returned = data.get("model")
        if isinstance(returned, str) and returned.strip():
            return returned.strip()
    return requested_model


def _extract_error_message(response: httpx.Response) -> str | None:
    """Safely parse error.message from an OpenRouter JSON error response."""
    try:
        body = response.json()
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    error_obj = body.get("error")
    if isinstance(error_obj, dict):
        message = error_obj.get("message")
        if isinstance(message, str) and message.strip():
            return message.strip()
    elif isinstance(error_obj, str) and error_obj.strip():
        return error_obj.strip()
    return None


def _is_valid_json(raw_text: str) -> bool:
    """Return True if raw_text parses as JSON after stripping markdown fences."""
    try:
        json.loads(extract_json_text(raw_text))
        return True
    except json.JSONDecodeError:
        return False


def _post_chat_completion(
    client: httpx.Client,
    model: str,
    messages: list[dict[str, str]],
) -> tuple[str | None, str, int, int, str | None]:
    """Execute one HTTP POST to OpenRouter.

    Returns (content, actual_model, prompt_tokens, completion_tokens, error).
    """
    payload = {
        "model": model,
        "messages": messages,
        "temperature": 0.1,
    }
    try:
        response = client.post(OPENROUTER_ENDPOINT, json=payload)
    except httpx.TimeoutException as exc:
        return (None, model, 0, 0, f"Timeout calling {model}: {exc}")
    except httpx.RequestError as exc:
        return (None, model, 0, 0, f"Network error calling {model}: {exc}")

    if response.status_code != 200:
        detail = _extract_error_message(response)
        error_msg = (
            f"HTTP {response.status_code} from {model}: {detail}"
            if detail
            else f"HTTP {response.status_code} from {model}"
        )
        return (None, model, 0, 0, error_msg)

    try:
        body = response.json()
    except ValueError as exc:
        return (None, model, 0, 0, f"Invalid HTTP JSON body from {model}: {exc}")

    actual_model = _extract_model_name(body, model)
    prompt_tokens, completion_tokens = _extract_usage(body)
    content = _extract_content(body)
    if content is None:
        return (
            None,
            actual_model,
            prompt_tokens,
            completion_tokens,
            f"Missing message content in response from {actual_model}",
        )

    return (content, actual_model, prompt_tokens, completion_tokens, None)


def analyze_alert(
    compressed_fields: dict[str, Any],
    api_key: str,
    models: list[str],
    timeout: float = 25.0,
    transport: httpx.BaseTransport | None = None,
) -> AICallResult:
    """Run single-pass OpenRouter analysis over the ordered fallback model list.

    Never raises unhandled exceptions; returns AICallResult with status="ok" or
    status="unavailable".
    """
    if not api_key or not api_key.strip():
        return AICallResult(
            status="unavailable",
            error="OPENROUTER_API_KEY not set",
        )

    if not models:
        return AICallResult(
            status="unavailable",
            error="No OpenRouter models configured.",
        )

    headers = {
        "Authorization": f"Bearer {api_key.strip()}",
        "Content-Type": "application/json",
    }
    alert_json = json.dumps(compressed_fields, separators=(",", ":"))
    base_messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": f"Analyze this compressed Wazuh alert JSON:\n{alert_json}",
        },
    ]

    last_error = "All OpenRouter models failed."
    last_model: str | None = None
    total_prompt_tokens = 0
    total_completion_tokens = 0

    try:
        with httpx.Client(
            timeout=timeout, headers=headers, transport=transport
        ) as client:
            for model in models:
                last_model = model
                content, actual_model, p_tokens, c_tokens, error = (
                    _post_chat_completion(client, model, base_messages)
                )
                last_model = actual_model
                model_prompt_tokens = p_tokens
                model_completion_tokens = c_tokens
                total_prompt_tokens += p_tokens
                total_completion_tokens += c_tokens

                if error is not None or content is None:
                    last_error = error or f"Empty response from {actual_model}"
                    logger.warning(
                        "OpenRouter fallback (%s): %s", actual_model, last_error
                    )
                    continue

                if _is_valid_json(content):
                    return AICallResult(
                        raw_text=content,
                        model=actual_model,
                        prompt_tokens=model_prompt_tokens,
                        completion_tokens=model_completion_tokens,
                        status="ok",
                    )

                # Malformed JSON: allow at most 1 retry on the same model.
                logger.warning(
                    "OpenRouter model %s returned malformed JSON; retrying once.",
                    actual_model,
                )
                retry_messages = [
                    *base_messages,
                    {"role": "assistant", "content": content},
                    {"role": "user", "content": JSON_RETRY_PROMPT},
                ]
                (
                    retry_content,
                    retry_model,
                    retry_p_tokens,
                    retry_c_tokens,
                    retry_error,
                ) = _post_chat_completion(client, model, retry_messages)
                last_model = retry_model
                model_prompt_tokens += retry_p_tokens
                model_completion_tokens += retry_c_tokens
                total_prompt_tokens += retry_p_tokens
                total_completion_tokens += retry_c_tokens

                if retry_error is not None or retry_content is None:
                    last_error = retry_error or f"Retry failed for {retry_model}"
                    logger.warning(
                        "OpenRouter retry failed (%s): %s", retry_model, last_error
                    )
                    continue

                if _is_valid_json(retry_content):
                    return AICallResult(
                        raw_text=retry_content,
                        model=retry_model,
                        prompt_tokens=model_prompt_tokens,
                        completion_tokens=model_completion_tokens,
                        status="ok",
                    )

                last_error = f"Model {retry_model} returned malformed JSON after retry."
                logger.warning(
                    "OpenRouter fallback (%s): %s", retry_model, last_error
                )
    except Exception as exc:  # noqa: BLE001 — guarantee CLI never crashes on client failure
        last_error = f"Unexpected AI client error: {exc}"
        logger.warning("%s", last_error)

    return AICallResult(
        raw_text=None,
        model=last_model,
        prompt_tokens=total_prompt_tokens,
        completion_tokens=total_completion_tokens,
        status="unavailable",
        error=last_error,
    )
