"""Strict Pydantic validation and deterministic evidence grounding for AI output."""

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

_CODE_FENCE_RE = re.compile(
    r"```(?:json)?\s*\n?(.*?)\n?```", re.DOTALL | re.IGNORECASE
)


class Hypothesis(BaseModel):
    """A single AI-generated triage hypothesis backed by verbatim alert quotes."""

    model_config = ConfigDict(extra="forbid")

    statement: str = Field(min_length=1)
    evidence_quotes: list[str]
    confidence: Literal["low", "medium", "high"]


class AIAnalysis(BaseModel):
    """Strict 5-field AI triage output contract."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1)
    hypotheses: list[Hypothesis]
    mitre_techniques: list[str]
    missing_evidence: list[str]
    next_checks: list[str]


def extract_json_text(raw: str) -> str:
    """Strip markdown code fences from raw model output to isolate JSON text."""
    text = raw.strip()
    match = _CODE_FENCE_RE.search(text)
    if match:
        return match.group(1).strip()
    return text


def _flatten_values(value: Any, parts: list[str]) -> None:
    """Collect all non-empty scalar values from a nested structure."""
    if value is None:
        return
    if isinstance(value, dict):
        for item in value.values():
            _flatten_values(item, parts)
    elif isinstance(value, list):
        for item in value:
            _flatten_values(item, parts)
    else:
        text = str(value).strip()
        if text:
            parts.append(text)


def build_reference_text(compressed_fields: dict[str, Any]) -> str:
    """Build a lowercase reference string from all values in compressed_fields."""
    parts: list[str] = []
    _flatten_values(compressed_fields, parts)
    return "\n".join(parts).lower()


def validate_and_ground(
    raw_text: str, compressed_fields: dict[str, Any]
) -> tuple[str, AIAnalysis | None, list[str]]:
    """Validate AI JSON against AIAnalysis and verify evidence quote grounding.

    Returns (status, analysis, warnings) where status is:
    - "rejected": invalid JSON or schema mismatch
    - "flagged": valid schema, but one or more hypotheses lack verified quotes
    - "ok": valid schema and all evidence quotes exist in compressed_fields
    """
    cleaned = extract_json_text(raw_text)

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        return ("rejected", None, [f"Malformed JSON from AI: {exc.msg}"])

    if not isinstance(parsed, dict):
        return ("rejected", None, ["AI response must be a JSON object."])

    try:
        analysis = AIAnalysis.model_validate(parsed)
    except ValidationError as exc:
        errors = [
            f"{'.'.join(str(part) for part in err['loc']) or 'root'}: {err['msg']}"
            for err in exc.errors()
        ]
        return ("rejected", None, [f"Schema validation failed: {'; '.join(errors)}"])

    reference = build_reference_text(compressed_fields)
    warnings: list[str] = []

    for index, hypothesis in enumerate(analysis.hypotheses, start=1):
        if not hypothesis.evidence_quotes:
            warnings.append(
                f"Hypothesis {index} has no evidence_quotes."
            )
            continue

        for quote in hypothesis.evidence_quotes:
            normalized_quote = quote.strip().lower()
            if not normalized_quote:
                warnings.append(
                    f"Hypothesis {index} contains an empty evidence quote."
                )
            elif normalized_quote not in reference:
                warnings.append(
                    f"Unverified evidence quote in hypothesis {index}: {quote!r}"
                )

    if warnings:
        return ("flagged", analysis, warnings)

    return ("ok", analysis, [])
