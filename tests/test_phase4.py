"""Offline unit tests for Phase 4 Wazuh Indexer ingestion and Phase 3 micro-fixes."""

import base64
import json
from pathlib import Path
import sqlite3
from typing import Any

import httpx
import pytest

from ai_client import analyze_alert
from cli import main as cli_main
from config import load_config
from ingest import fetch_wazuh_alerts
from triage import triage_alert


def _grounded_ai_json() -> str:
    """Return a valid grounded 5-field AI JSON string for high_severity_alert."""
    return json.dumps(
        {
            "summary": "SSH brute force attempts targeting admin on web-01 from 203.0.113.42.",
            "hypotheses": [
                {
                    "statement": "Host 203.0.113.42 is brute-forcing SSH credentials for admin.",
                    "evidence_quotes": ["203.0.113.42", "Failed password for admin"],
                    "confidence": "high",
                }
            ],
            "mitre_techniques": ["T1110"],
            "missing_evidence": ["Whether any login succeeded."],
            "next_checks": ["Inspect /var/log/auth.log on web-01."],
        }
    )


class TestPhase4Config:
    def test_wazuh_and_openrouter_defaults(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for var in (
            "OPENROUTER_MODELS",
            "WAZUH_INDEXER_URL",
            "WAZUH_INDEXER_USER",
            "WAZUH_INDEXER_PASSWORD",
            "WAZUH_VERIFY_SSL",
        ):
            monkeypatch.delenv(var, raising=False)

        cfg = load_config()
        assert cfg.openrouter_models == ["openrouter/free"]
        assert cfg.wazuh_indexer_url is None
        assert cfg.wazuh_indexer_user == "admin"
        assert cfg.wazuh_indexer_password is None
        assert cfg.wazuh_verify_ssl is False

    @pytest.mark.parametrize(
        ("raw_val", "expected"),
        [
            ("true", True),
            ("1", True),
            ("YES", True),
            ("false", False),
            ("0", False),
            ("No", False),
        ],
    )
    def test_wazuh_verify_ssl_parsing(
        self, monkeypatch: pytest.MonkeyPatch, raw_val: str, expected: bool
    ) -> None:
        monkeypatch.setenv("WAZUH_VERIFY_SSL", raw_val)
        assert load_config().wazuh_verify_ssl is expected

    def test_wazuh_verify_ssl_invalid_raises(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("WAZUH_VERIFY_SSL", "maybe")
        with pytest.raises(ValueError, match="WAZUH_VERIFY_SSL"):
            load_config()


class TestPhase3MicroFixes:
    def test_captures_actual_returned_model_id_from_openrouter(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        triage = triage_alert(high_severity_alert)

        def handler(request: httpx.Request) -> httpx.Response:
            req_body = json.loads(request.content.decode("utf-8"))
            assert req_body["model"] == "openrouter/free"
            return httpx.Response(
                200,
                json={
                    "model": "google/gemma-3-27b-it:free",
                    "choices": [
                        {"message": {"role": "assistant", "content": _grounded_ai_json()}}
                    ],
                    "usage": {"prompt_tokens": 180, "completion_tokens": 75},
                },
            )

        result = analyze_alert(
            compressed_fields=triage.compressed_fields,
            api_key="sk-or-test",
            models=["openrouter/free"],
            transport=httpx.MockTransport(handler),
        )

        assert result.status == "ok"
        assert result.model == "google/gemma-3-27b-it:free"

    def test_http_error_includes_openrouter_error_message(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        triage = triage_alert(high_severity_alert)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                429,
                json={
                    "error": {
                        "code": 429,
                        "message": "Rate limit exceeded for free-models-per-min",
                    }
                },
            )

        result = analyze_alert(
            compressed_fields=triage.compressed_fields,
            api_key="sk-or-test",
            models=["openrouter/free"],
            transport=httpx.MockTransport(handler),
        )

        assert result.status == "unavailable"
        assert result.error is not None
        assert "HTTP 429" in result.error
        assert "Rate limit exceeded for free-models-per-min" in result.error


class TestWazuhIndexerFetch:
    def test_fetch_extracts_sources_and_verifies_query_and_auth(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["auth"] = request.headers.get("Authorization")
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "hits": {
                        "total": {"value": 1},
                        "hits": [{"_id": "1", "_source": high_severity_alert}],
                    }
                },
            )

        alerts = fetch_wazuh_alerts(
            url="https://192.168.56.20:9200/",
            user="admin",
            password="LabSecretPassword!",
            min_level=8,
            minutes=30,
            limit=5,
            verify_ssl=False,
            transport=httpx.MockTransport(handler),
        )

        assert len(alerts) == 1
        assert alerts[0]["rule"]["id"] == "5763"
        assert captured["url"] == "https://192.168.56.20:9200/wazuh-alerts-*/_search"

        expected_auth = "Basic " + base64.b64encode(
            b"admin:LabSecretPassword!"
        ).decode("ascii")
        assert captured["auth"] == expected_auth

        assert captured["body"]["size"] == 5
        assert captured["body"]["sort"] == [{"timestamp": {"order": "desc"}}]
        filters = captured["body"]["query"]["bool"]["filter"]
        assert {"range": {"timestamp": {"gte": "now-30m"}}} in filters
        assert {"range": {"rule.level": {"gte": 8}}} in filters

    def test_fetch_empty_hits_returns_empty_list(self) -> None:
        transport = httpx.MockTransport(
            lambda request: httpx.Response(200, json={"hits": {"hits": []}})
        )

        alerts = fetch_wazuh_alerts(
            url="https://192.168.56.20:9200",
            user="admin",
            password="LabSecretPassword!",
            min_level=7,
            transport=transport,
        )
        assert alerts == []

    def test_fetch_401_and_timeout_raise_clean_errors_without_leaking_password(
        self,
    ) -> None:
        secret = "SuperSecretWazuhPass99!"

        auth_fail = httpx.MockTransport(
            lambda request: httpx.Response(401, json={"error": "Unauthorized"})
        )
        with pytest.raises(RuntimeError, match="authentication failed") as exc_auth:
            fetch_wazuh_alerts(
                url="https://192.168.56.20:9200",
                user="admin",
                password=secret,
                min_level=7,
                transport=auth_fail,
            )
        assert secret not in str(exc_auth.value)

        def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out reading socket")

        with pytest.raises(RuntimeError, match="Timed out") as exc_timeout:
            fetch_wazuh_alerts(
                url="https://192.168.56.20:9200",
                user="admin",
                password=secret,
                min_level=7,
                transport=httpx.MockTransport(timeout_handler),
            )
        assert secret not in str(exc_timeout.value)


class TestCliWazuhMode:
    def test_cli_rejects_both_file_and_wazuh_or_neither(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        alert_file = tmp_path / "alert.json"
        alert_file.write_text("{}", encoding="utf-8")

        rc_both = cli_main([str(alert_file), "--wazuh"])
        err_both = capsys.readouterr().err
        assert rc_both == 1
        assert "not both" in err_both

        rc_neither = cli_main([])
        err_neither = capsys.readouterr().err
        assert rc_neither == 1
        assert "--wazuh" in err_neither

    def test_cli_rejects_wazuh_without_required_env_vars(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
        monkeypatch.delenv("WAZUH_INDEXER_PASSWORD", raising=False)

        rc = cli_main(["--wazuh"])
        err = capsys.readouterr().err
        assert rc == 1
        assert "WAZUH_INDEXER_URL" in err
        assert "WAZUH_INDEXER_PASSWORD" in err

    def test_cli_wazuh_zero_matches_exits_cleanly(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("WAZUH_INDEXER_URL", "https://192.168.56.20:9200")
        monkeypatch.setenv("WAZUH_INDEXER_PASSWORD", "testpass")

        wazuh_mock = httpx.MockTransport(
            lambda request: httpx.Response(200, json={"hits": {"hits": []}})
        )

        rc = cli_main(
            ["--wazuh", "--minutes", "15", "--min-level", "10", "--db", str(tmp_path / "w.db")],
            wazuh_transport=wazuh_mock,
        )
        out = capsys.readouterr().out
        assert rc == 0
        assert "No Wazuh alerts matched" in out

    def test_cli_wazuh_end_to_end_logs_actual_openrouter_model(
        self,
        tmp_path: Path,
        high_severity_alert: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        db_path = tmp_path / "live_e2e.db"
        monkeypatch.setenv("WAZUH_INDEXER_URL", "https://192.168.56.20:9200")
        monkeypatch.setenv("WAZUH_INDEXER_PASSWORD", "testpass")
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
        monkeypatch.delenv("OPENROUTER_MODELS", raising=False)

        wazuh_mock = httpx.MockTransport(
            lambda request: httpx.Response(
                200,
                json={"hits": {"hits": [{"_source": high_severity_alert}]}},
            )
        )
        openrouter_mock = httpx.MockTransport(
            lambda request: httpx.Response(
                200,
                json={
                    "model": "meta-llama/llama-3.3-70b-instruct:free",
                    "choices": [
                        {"message": {"role": "assistant", "content": _grounded_ai_json()}}
                    ],
                    "usage": {"prompt_tokens": 220, "completion_tokens": 88},
                },
            )
        )

        rc = cli_main(
            ["--wazuh", "--limit", "3", "--minutes", "45", "--db", str(db_path), "--json"],
            http_transport=openrouter_mock,
            wazuh_transport=wazuh_mock,
        )
        parsed = json.loads(capsys.readouterr().out)
        assert rc == 0
        assert parsed["ai_status"] == "ok"
        assert parsed["ai_model"] == "meta-llama/llama-3.3-70b-instruct:free"

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        try:
            usage_row = conn.execute("SELECT * FROM usage_log").fetchone()
        finally:
            conn.close()

        assert usage_row is not None
        assert usage_row["model"] == "meta-llama/llama-3.3-70b-instruct:free"
        assert usage_row["prompt_tokens"] == 220
        assert usage_row["completion_tokens"] == 88
