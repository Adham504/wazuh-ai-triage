"""Configuration loader for the Wazuh triage pipeline."""

import os
from pydantic import BaseModel, Field

DEFAULT_MIN_RULE_LEVEL = 7
DEFAULT_MAX_LOG_CHARS = 400
DEFAULT_DB_PATH = "soc_triage.db"
DEFAULT_CACHE_TTL_SECONDS = 3600
DEFAULT_OPENROUTER_MODELS = "openrouter/free"
DEFAULT_OPENROUTER_TIMEOUT = 25.0
DEFAULT_WAZUH_INDEXER_USER = "admin"
DEFAULT_WAZUH_VERIFY_SSL = False
DEFAULT_ENABLE_EXTERNAL_ENRICH = False
DEFAULT_ENRICH_TIMEOUT = 5.0


def _default_models_list() -> list[str]:
    """Return the default ordered list of OpenRouter fallback models."""
    return [m.strip() for m in DEFAULT_OPENROUTER_MODELS.split(",") if m.strip()]


class Config(BaseModel):
    """Runtime settings for deterministic triage, SQLite caching, OpenRouter AI, and Wazuh."""

    min_rule_level: int = Field(default=DEFAULT_MIN_RULE_LEVEL, ge=0)
    max_log_chars: int = Field(default=DEFAULT_MAX_LOG_CHARS, gt=0)
    db_path: str = Field(default=DEFAULT_DB_PATH, min_length=1)
    cache_ttl_seconds: int = Field(default=DEFAULT_CACHE_TTL_SECONDS, ge=0)
    openrouter_api_key: str | None = None
    openrouter_models: list[str] = Field(default_factory=_default_models_list)
    openrouter_timeout: float = Field(default=DEFAULT_OPENROUTER_TIMEOUT, gt=0)
    wazuh_indexer_url: str | None = None
    wazuh_indexer_user: str | None = DEFAULT_WAZUH_INDEXER_USER
    wazuh_indexer_password: str | None = None
    wazuh_verify_ssl: bool = DEFAULT_WAZUH_VERIFY_SSL
    enable_external_enrich: bool = DEFAULT_ENABLE_EXTERNAL_ENRICH
    enrich_timeout: float = Field(default=DEFAULT_ENRICH_TIMEOUT, gt=0)


def _parse_int_env(name: str, default: int) -> int:
    """Read an integer environment variable or return the default."""
    raw_value = os.getenv(name)
    if raw_value is None or raw_value.strip() == "":
        return default
    try:
        return int(raw_value.strip())
    except ValueError as exc:
        raise ValueError(
            f"Invalid integer for environment variable {name}: {raw_value!r}"
        ) from exc


def _parse_float_env(name: str, default: float) -> float:
    """Read a float environment variable or return the default."""
    raw_value = os.getenv(name)
    if raw_value is None or raw_value.strip() == "":
        return default
    try:
        return float(raw_value.strip())
    except ValueError as exc:
        raise ValueError(
            f"Invalid float for environment variable {name}: {raw_value!r}"
        ) from exc


def _parse_bool_env(name: str, default: bool) -> bool:
    """Read a boolean environment variable (true/1/yes or false/0/no)."""
    raw_value = os.getenv(name)
    if raw_value is None or raw_value.strip() == "":
        return default
    normalized = raw_value.strip().lower()
    if normalized in ("true", "1", "yes"):
        return True
    if normalized in ("false", "0", "no"):
        return False
    raise ValueError(
        f"Invalid boolean for environment variable {name}: {raw_value!r} "
        "(expected true/1/yes or false/0/no)."
    )


def _parse_str_env(name: str, default: str) -> str:
    """Read a non-empty string environment variable or return the default."""
    raw_value = os.getenv(name)
    if raw_value is None or raw_value.strip() == "":
        return default
    return raw_value.strip()


def _parse_optional_str_env(name: str) -> str | None:
    """Read an optional string environment variable, returning None if unset/blank."""
    raw_value = os.getenv(name)
    if raw_value is None or raw_value.strip() == "":
        return None
    return raw_value.strip()


def _parse_models_env(name: str, default: str) -> list[str]:
    """Read a comma-separated list of model IDs from an environment variable."""
    raw_value = os.getenv(name)
    source = default if raw_value is None or raw_value.strip() == "" else raw_value
    models = [item.strip() for item in source.split(",") if item.strip()]
    if not models:
        raise ValueError(f"Environment variable {name} must contain at least one model.")
    return models


def load_config() -> Config:
    """Load validated triage configuration from environment variables."""
    min_rule_level = _parse_int_env("MIN_RULE_LEVEL", DEFAULT_MIN_RULE_LEVEL)
    max_log_chars = _parse_int_env("MAX_LOG_CHARS", DEFAULT_MAX_LOG_CHARS)
    db_path = _parse_str_env("DB_PATH", DEFAULT_DB_PATH)
    cache_ttl_seconds = _parse_int_env(
        "CACHE_TTL_SECONDS", DEFAULT_CACHE_TTL_SECONDS
    )
    openrouter_api_key = _parse_optional_str_env("OPENROUTER_API_KEY")
    openrouter_models = _parse_models_env(
        "OPENROUTER_MODELS", DEFAULT_OPENROUTER_MODELS
    )
    openrouter_timeout = _parse_float_env(
        "OPENROUTER_TIMEOUT", DEFAULT_OPENROUTER_TIMEOUT
    )
    wazuh_indexer_url = _parse_optional_str_env("WAZUH_INDEXER_URL")
    wazuh_indexer_user = _parse_str_env(
        "WAZUH_INDEXER_USER", DEFAULT_WAZUH_INDEXER_USER
    )
    wazuh_indexer_password = _parse_optional_str_env("WAZUH_INDEXER_PASSWORD")
    wazuh_verify_ssl = _parse_bool_env(
        "WAZUH_VERIFY_SSL", DEFAULT_WAZUH_VERIFY_SSL
    )
    enable_external_enrich = _parse_bool_env(
        "ENABLE_EXTERNAL_ENRICH", DEFAULT_ENABLE_EXTERNAL_ENRICH
    )
    enrich_timeout = _parse_float_env(
        "ENRICH_TIMEOUT", DEFAULT_ENRICH_TIMEOUT
    )

    if min_rule_level < 0:
        raise ValueError("MIN_RULE_LEVEL must be 0 or greater.")
    if max_log_chars <= 0:
        raise ValueError("MAX_LOG_CHARS must be greater than 0.")
    if cache_ttl_seconds < 0:
        raise ValueError("CACHE_TTL_SECONDS must be 0 or greater.")
    if openrouter_timeout <= 0:
        raise ValueError("OPENROUTER_TIMEOUT must be greater than 0.")
    if enrich_timeout <= 0:
        raise ValueError("ENRICH_TIMEOUT must be greater than 0.")

    return Config(
        min_rule_level=min_rule_level,
        max_log_chars=max_log_chars,
        db_path=db_path,
        cache_ttl_seconds=cache_ttl_seconds,
        openrouter_api_key=openrouter_api_key,
        openrouter_models=openrouter_models,
        openrouter_timeout=openrouter_timeout,
        wazuh_indexer_url=wazuh_indexer_url,
        wazuh_indexer_user=wazuh_indexer_user,
        wazuh_indexer_password=wazuh_indexer_password,
        wazuh_verify_ssl=wazuh_verify_ssl,
        enable_external_enrich=enable_external_enrich,
        enrich_timeout=enrich_timeout,
    )
