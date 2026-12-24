"""Deterministic Wazuh alert parsing, compression, redaction, and fingerprinting."""

import hashlib
import json
import re
from typing import Any

from pydantic import BaseModel, Field

from config import (
    DEFAULT_ENABLE_EXTERNAL_ENRICH,
    DEFAULT_ENRICH_TIMEOUT,
    DEFAULT_MAX_LOG_CHARS,
    DEFAULT_MIN_RULE_LEVEL,
)
from enrich import enrich_alert

NOISY_TOP_LEVEL_KEYS = frozenset(
    {"manager", "cluster", "decoder", "input", "predecoder"}
)

_KEY_VALUE_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|token|api_key)\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s;,&]+)"
)
_BEARER_SECRET_RE = re.compile(
    r"(?i)(Authorization\s*:\s*Bearer\s+)[^\s\"',;]+"
)


class TriageResult(BaseModel):
    """Compact deterministic triage output for a single Wazuh alert."""

    alert_id: str | None = None
    timestamp: str | None = None
    rule_id: str = "unknown"
    rule_level: int = 0
    rule_description: str = "No description"
    rule_groups: list[str] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)
    agent_id: str | None = None
    agent_name: str = "unknown"
    agent_ip: str | None = None
    primary_indicator: str = "none"
    iocs: dict[str, str] = Field(default_factory=dict)
    enrichment: dict[str, Any] = Field(default_factory=dict)
    compressed_fields: dict[str, Any] = Field(default_factory=dict)
    fingerprint: str
    ai_eligible: bool
    ai_status: str
    cache_hit: bool = False
    ai_analysis: dict[str, Any] | None = None
    ai_model: str | None = None
    validation_warnings: list[str] = Field(default_factory=list)


def _safe_get(data: Any, *keys: str, default: Any = None) -> Any:
    """Safely traverse nested dicts using .get() without assuming keys exist."""
    current = data
    for key in keys:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
        if current is None:
            return default
    return current


def _as_clean_str(value: Any) -> str | None:
    """Convert scalar values to a stripped non-empty string, or None."""
    if value is None or isinstance(value, (dict, list, bool)):
        return None
    text = str(value).strip()
    return text if text else None


def _as_str_list(value: Any) -> list[str]:
    """Convert a string or list of scalars into a list of non-empty strings."""
    if isinstance(value, list):
        items: list[str] = []
        for entry in value:
            cleaned = _as_clean_str(entry)
            if cleaned is not None:
                items.append(cleaned)
        return items
    single = _as_clean_str(value)
    return [single] if single is not None else []


def _parse_rule_level(value: Any) -> int:
    """Safely parse rule.level into an integer, defaulting to 0."""
    if isinstance(value, bool) or value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def redact_secrets(text: str) -> str:
    """Mask obvious inline credentials and bearer tokens with [REDACTED]."""
    masked = _BEARER_SECRET_RE.sub(r"\1[REDACTED]", text)
    masked = _KEY_VALUE_SECRET_RE.sub(r"\1=[REDACTED]", masked)
    return masked


def truncate_log(text: str, max_chars: int = DEFAULT_MAX_LOG_CHARS) -> str:
    """Truncate raw log text to at most max_chars characters."""
    if max_chars <= 0:
        raise ValueError("max_chars must be greater than 0.")
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[:max_chars]
    return text[: max_chars - 3] + "..."


def compute_fingerprint(
    rule_id: str,
    agent_name: str,
    primary_indicator: str,
) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplication/caching.

    Uses only normalized (rule_id, agent_name, primary_indicator).
    Never includes alert id or timestamp.
    """
    normalized = [
        (rule_id or "unknown").strip().lower(),
        (agent_name or "unknown").strip().lower(),
        (primary_indicator or "none").strip().lower(),
    ]
    payload = json.dumps(normalized, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def triage_alert(
    raw_alert: dict[str, Any],
    min_rule_level: int = DEFAULT_MIN_RULE_LEVEL,
    max_log_chars: int = DEFAULT_MAX_LOG_CHARS,
    enable_external_enrich: bool = DEFAULT_ENABLE_EXTERNAL_ENRICH,
    enrich_timeout: float = DEFAULT_ENRICH_TIMEOUT,
) -> TriageResult:
    """Run deterministic triage on a single raw Wazuh alert dictionary."""
    if not isinstance(raw_alert, dict):
        raise ValueError("raw_alert must be a dictionary.")

    # Explicitly ignore noisy Wazuh envelope keys even if accessed downstream.
    alert = {
        key: value
        for key, value in raw_alert.items()
        if key not in NOISY_TOP_LEVEL_KEYS
    }

    alert_id = _as_clean_str(alert.get("id"))
    timestamp = _as_clean_str(alert.get("timestamp"))

    rule_id = _as_clean_str(_safe_get(alert, "rule", "id")) or "unknown"
    rule_level = _parse_rule_level(_safe_get(alert, "rule", "level"))
    rule_description = (
        _as_clean_str(_safe_get(alert, "rule", "description")) or "No description"
    )
    rule_groups = _as_str_list(_safe_get(alert, "rule", "groups"))
    mitre_ids = _as_str_list(_safe_get(alert, "rule", "mitre", "id"))

    agent_id = _as_clean_str(_safe_get(alert, "agent", "id"))
    agent_name = _as_clean_str(_safe_get(alert, "agent", "name")) or "unknown"
    agent_ip = _as_clean_str(_safe_get(alert, "agent", "ip"))

    srcip = _as_clean_str(_safe_get(alert, "data", "srcip"))
    dstip = _as_clean_str(_safe_get(alert, "data", "dstip"))
    srcport = _as_clean_str(_safe_get(alert, "data", "srcport"))
    dstport = _as_clean_str(_safe_get(alert, "data", "dstport"))
    srcuser = _as_clean_str(_safe_get(alert, "data", "srcuser"))
    dstuser = _as_clean_str(_safe_get(alert, "data", "dstuser"))

    win_command_line_raw = _as_clean_str(
        _safe_get(alert, "data", "win", "eventdata", "commandLine")
    )
    win_command_line = (
        redact_secrets(win_command_line_raw) if win_command_line_raw else None
    )
    win_image = _as_clean_str(_safe_get(alert, "data", "win", "eventdata", "image"))

    command_raw = _as_clean_str(_safe_get(alert, "data", "command"))
    command = redact_secrets(command_raw) if command_raw else None

    syscheck_path = _as_clean_str(_safe_get(alert, "syscheck", "path"))
    syscheck_sha256 = _as_clean_str(_safe_get(alert, "syscheck", "sha256_after"))

    full_log_raw = _as_clean_str(alert.get("full_log"))
    full_log = (
        truncate_log(redact_secrets(full_log_raw), max_chars=max_log_chars)
        if full_log_raw
        else None
    )

    candidate_fields: dict[str, Any] = {
        "id": alert_id,
        "timestamp": timestamp,
        "rule.id": _as_clean_str(_safe_get(alert, "rule", "id")),
        "rule.level": rule_level if _safe_get(alert, "rule", "level") is not None else None,
        "rule.description": _as_clean_str(_safe_get(alert, "rule", "description")),
        "rule.groups": rule_groups,
        "rule.mitre.id": mitre_ids,
        "agent.id": agent_id,
        "agent.name": _as_clean_str(_safe_get(alert, "agent", "name")),
        "agent.ip": agent_ip,
        "data.srcip": srcip,
        "data.dstip": dstip,
        "data.srcport": srcport,
        "data.dstport": dstport,
        "data.srcuser": srcuser,
        "data.dstuser": dstuser,
        "data.win.eventdata.commandLine": win_command_line,
        "data.win.eventdata.image": win_image,
        "data.command": command,
        "syscheck.path": syscheck_path,
        "syscheck.sha256_after": syscheck_sha256,
        "full_log": full_log,
    }

    compressed_fields = {
        key: value
        for key, value in candidate_fields.items()
        if value is not None and value != "" and value != []
    }

    command_indicator = command or win_command_line
    ioc_candidates = {
        "srcip": srcip,
        "dstip": dstip,
        "srcuser": srcuser,
        "dstuser": dstuser,
        "command": command_indicator,
        "image": win_image,
        "file_path": syscheck_path,
        "sha256": syscheck_sha256,
    }
    iocs = {key: value for key, value in ioc_candidates.items() if value}

    primary_indicator = next(
        (
            candidate
            for candidate in (
                srcip,
                command_indicator,
                syscheck_path,
                srcuser,
                dstuser,
            )
            if candidate
        ),
        "none",
    )

    fingerprint = compute_fingerprint(rule_id, agent_name, primary_indicator)
    enrichment = enrich_alert(
        iocs,
        compressed_fields,
        enable_external=enable_external_enrich,
        timeout=enrich_timeout,
    )

    ai_eligible = rule_level >= min_rule_level
    ai_status = "pending" if ai_eligible else "skipped"

    return TriageResult(
        alert_id=alert_id,
        timestamp=timestamp,
        rule_id=rule_id,
        rule_level=rule_level,
        rule_description=rule_description,
        rule_groups=rule_groups,
        mitre_ids=mitre_ids,
        agent_id=agent_id,
        agent_name=agent_name,
        agent_ip=agent_ip,
        primary_indicator=primary_indicator,
        iocs=iocs,
        enrichment=enrichment,
        compressed_fields=compressed_fields,
        fingerprint=fingerprint,
        ai_eligible=ai_eligible,
        ai_status=ai_status,
    )
