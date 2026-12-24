"""Load Wazuh alert JSON payloads from local files or the Wazuh Indexer API."""

import json
from pathlib import Path
from typing import Any

import httpx


def load_alerts(file_path: str | Path) -> list[dict[str, Any]]:
    """Load one or more Wazuh alert dicts from a local JSON file.

    Accepts either a single JSON object (dict) or a list of JSON objects.
    Raises FileNotFoundError for missing files and ValueError for malformed
    JSON or unsupported root structures.
    """
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Alert file not found: {path}")
    if not path.is_file():
        raise ValueError(f"Alert path is not a file: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Could not read alert file {path}: {exc}") from exc

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Malformed JSON in {path}: {exc.msg} (line {exc.lineno}, column {exc.colno})"
        ) from exc

    if isinstance(parsed, dict):
        return [parsed]

    if isinstance(parsed, list):
        if not parsed:
            raise ValueError(f"Alert file contains an empty list: {path}")
        if not all(isinstance(item, dict) for item in parsed):
            raise ValueError(
                f"Invalid alert list in {path}: every entry must be a JSON object."
            )
        return parsed

    raise ValueError(
        f"Unsupported JSON structure in {path}: expected a JSON object or list of objects."
    )


def fetch_wazuh_alerts(
    url: str,
    user: str,
    password: str,
    min_level: int,
    minutes: int = 60,
    limit: int = 10,
    verify_ssl: bool = False,
    timeout: float = 15.0,
    transport: httpx.BaseTransport | None = None,
) -> list[dict[str, Any]]:
    """Fetch recent Wazuh alerts from the Wazuh Indexer OpenSearch _search API.

    Raises RuntimeError with user-friendly messages on auth, connection, timeout,
    or invalid JSON failures without ever exposing credentials.
    """
    if not url or not url.strip():
        raise ValueError("Wazuh Indexer URL must not be empty.")
    if min_level < 0:
        raise ValueError("min_level must be 0 or greater.")
    if minutes <= 0:
        raise ValueError("minutes must be greater than 0.")
    if limit <= 0:
        raise ValueError("limit must be greater than 0.")
    if timeout <= 0:
        raise ValueError("timeout must be greater than 0.")

    endpoint = f"{url.strip().rstrip('/')}/wazuh-alerts-*/_search"
    query = {
        "size": limit,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"timestamp": {"gte": f"now-{minutes}m"}}},
                    {"range": {"rule.level": {"gte": min_level}}},
                ]
            }
        },
    }

    try:
        with httpx.Client(
            verify=verify_ssl, timeout=timeout, transport=transport
        ) as client:
            response = client.post(
                endpoint,
                json=query,
                auth=(user, password),
            )
    except httpx.TimeoutException as exc:
        raise RuntimeError(
            f"Timed out connecting to Wazuh Indexer at {endpoint} after {timeout}s."
        ) from exc
    except httpx.RequestError as exc:
        raise RuntimeError(
            f"Could not connect to Wazuh Indexer at {endpoint}: {type(exc).__name__}"
        ) from exc

    if response.status_code in (401, 403):
        raise RuntimeError(
            f"Wazuh Indexer authentication failed (HTTP {response.status_code}). "
            "Check WAZUH_INDEXER_USER and WAZUH_INDEXER_PASSWORD."
        )

    if response.status_code != 200:
        raise RuntimeError(
            f"Wazuh Indexer search failed with HTTP {response.status_code}."
        )

    try:
        body = response.json()
    except ValueError as exc:
        raise RuntimeError(
            "Wazuh Indexer returned an invalid JSON response."
        ) from exc

    if not isinstance(body, dict):
        raise RuntimeError("Wazuh Indexer response must be a JSON object.")

    hits_container = body.get("hits")
    if not isinstance(hits_container, dict):
        return []
    hits = hits_container.get("hits")
    if not isinstance(hits, list):
        return []

    return [
        hit["_source"]
        for hit in hits
        if isinstance(hit, dict) and isinstance(hit.get("_source"), dict)
    ]
