"""SQLite storage and TTL cache for deterministic Wazuh alert triage."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

from triage import TriageResult


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def _parse_utc_timestamp(value: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _connect(db_path: str | Path) -> sqlite3.Connection:
    """Open a SQLite connection with Row access, creating parent dirs if needed."""
    path_str = str(db_path)
    if path_str != ":memory:":
        path = Path(db_path)
        if path.parent and str(path.parent) != ".":
            path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path_str)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | Path) -> None:
    """Create the cache, investigations, and usage_log tables if missing."""
    with closing(_connect(db_path)) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache (
                    fingerprint TEXT PRIMARY KEY,
                    result_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT,
                    fingerprint TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    rule_level INTEGER NOT NULL,
                    ai_status TEXT NOT NULL,
                    cache_hit INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS usage_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL,
                    model TEXT NOT NULL,
                    prompt_tokens INTEGER NOT NULL,
                    completion_tokens INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )


def get_cached_result(
    db_path: str | Path, fingerprint: str
) -> TriageResult | None:
    """Return a cached TriageResult if present and unexpired, else None.

    Expired entries are deleted on lookup.
    """
    with closing(_connect(db_path)) as conn:
        row = conn.execute(
            "SELECT result_json, expires_at FROM cache WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()

        if row is None:
            return None

        expires_at = _parse_utc_timestamp(row["expires_at"])
        if expires_at <= _utc_now():
            with conn:
                conn.execute(
                    "DELETE FROM cache WHERE fingerprint = ?", (fingerprint,)
                )
            return None

        return TriageResult.model_validate_json(row["result_json"])


def apply_cached_ai(
    current: TriageResult, cached: TriageResult
) -> TriageResult:
    """Merge only reusable AI fields from a cached record onto the current alert.

    Preserves all per-alert deterministic identity, metadata, IOCs, enrichment,
    and payload fields.
    """
    return current.model_copy(
        update={
            "enrichment": dict(current.enrichment),
            "ai_status": cached.ai_status,
            "ai_analysis": cached.ai_analysis,
            "ai_model": cached.ai_model,
            "validation_warnings": list(cached.validation_warnings),
            "cache_hit": True,
        }
    )


def set_cached_result(
    db_path: str | Path,
    fingerprint: str,
    result_json: str | TriageResult,
    ttl_seconds: int,
) -> None:
    """Insert or update a cached triage result with a UTC TTL."""
    if ttl_seconds < 0:
        raise ValueError("ttl_seconds must be 0 or greater.")

    serialized = (
        result_json.model_dump_json()
        if isinstance(result_json, TriageResult)
        else result_json
    )
    now = _utc_now()
    expires_at = now + timedelta(seconds=ttl_seconds)

    with closing(_connect(db_path)) as conn:
        with conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO cache (
                    fingerprint, result_json, created_at, expires_at
                )
                VALUES (?, ?, ?, ?)
                """,
                (fingerprint, serialized, now.isoformat(), expires_at.isoformat()),
            )


def save_investigation(
    db_path: str | Path, triage_result: TriageResult
) -> int:
    """Persist a triage run into the investigations audit table."""
    created_at = _utc_now().isoformat()

    with closing(_connect(db_path)) as conn:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO investigations (
                    alert_id,
                    fingerprint,
                    rule_id,
                    rule_level,
                    ai_status,
                    cache_hit,
                    created_at,
                    report_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    triage_result.alert_id,
                    triage_result.fingerprint,
                    triage_result.rule_id,
                    triage_result.rule_level,
                    triage_result.ai_status,
                    1 if triage_result.cache_hit else 0,
                    created_at,
                    triage_result.model_dump_json(),
                ),
            )
            return int(cursor.lastrowid)


def log_usage(
    db_path: str | Path,
    fingerprint: str,
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    status: str,
) -> int:
    """Record an AI model usage entry for cost/rate-limit auditing."""
    created_at = _utc_now().isoformat()

    with closing(_connect(db_path)) as conn:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO usage_log (
                    fingerprint,
                    model,
                    prompt_tokens,
                    completion_tokens,
                    status,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    fingerprint,
                    model,
                    prompt_tokens,
                    completion_tokens,
                    status,
                    created_at,
                ),
            )
            return int(cursor.lastrowid)
