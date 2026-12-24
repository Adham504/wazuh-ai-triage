"""Offline unit tests for Phase 3 OpenRouter client, grounding validator, and CLI."""

from copy import deepcopy
import json
from pathlib import Path
import sqlite3
from typing import Any

import httpx
import pytest

from ai_client import analyze_alert
from cli import main as cli_main
from config import load_config
from triage import triage_alert
from validator import extract_json_text, validate_and_ground


def _valid_ai_payload() -> dict[str, Any]:
    """Return a strictly grounded 5-field AI response for high_severity_alert."""
    return {
        "summary": "Repeated SSH login failures targeting admin on web-01 from 203.0.113.42.",
        "hypotheses": [
            {
                "statement": "External source 203.0.113.42 is performing SSH brute force against admin.",
                "evidence_quotes": [
                    "203.0.113.42",
                    "Failed password for admin",
                    "web-01",
                ],
                "confidence": "high",
            }
        ],
        "mitre_techniques": ["T1110"],
        "missing_evidence": ["Whether any subsequent login from 203.0.113.42 succeeded."],
        "next_checks": [
            "Review /var/log/auth.log on web-01 for successful logins from 203.0.113.42.",
            "Verify whether SSH password authentication is disabled on web-01.",
        ],
    }


def _openrouter_ok_response(
    content: str, prompt_tokens: int = 210, completion_tokens: int = 95
) -> httpx.Response:
    """Build a mock HTTP 200 OpenRouter chat completion response."""
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"role": "assistant", "content": content}}],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
            },
        },
    )


class TestPhase3Config:
    def test_openrouter_defaults(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
        monkeypatch.delenv("OPENROUTER_MODELS", raising=False)
        monkeypatch.delenv("OPENROUTER_TIMEOUT", raising=False)

        cfg = load_config()
        assert cfg.openrouter_api_key is None
        assert cfg.openrouter_models == ["openrouter/free"]
        assert cfg.openrouter_timeout == 25.0

    def test_openrouter_env_overrides_and_validation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-key")
        monkeypatch.setenv("OPENROUTER_MODELS", "model/a:free, model/b:free ")
        monkeypatch.setenv("OPENROUTER_TIMEOUT", "12.5")

        cfg = load_config()
        assert cfg.openrouter_api_key == "sk-or-test-key"
        assert cfg.openrouter_models == ["model/a:free", "model/b:free"]
        assert cfg.openrouter_timeout == 12.5

        monkeypatch.setenv("OPENROUTER_TIMEOUT", "0")
        with pytest.raises(ValueError, match="OPENROUTER_TIMEOUT"):
            load_config()


class TestValidatorAndGrounding:
    def test_valid_grounded_output_returns_ok(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        triage = triage_alert(high_severity_alert)
        raw = json.dumps(_valid_ai_payload())

        status, analysis, warnings = validate_and_ground(raw, triage.compressed_fields)

        assert status == "ok"
        assert analysis is not None
        assert analysis.mitre_techniques == ["T1110"]
        assert warnings == []

    def test_markdown_fenced_json_parses_cleanly(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        triage = triage_alert(high_severity_alert)
        fenced = f"```json\n{json.dumps(_valid_ai_payload(), indent=2)}\n```"

        extracted = extract_json_text(fenced)
        assert extracted.startswith("{")
        assert extracted.endswith("}")

        status, analysis, warnings = validate_and_ground(
            fenced, triage.compressed_fields
        )
        assert status == "ok"
        assert analysis is not None
        assert warnings == []

    def test_fabricated_quote_triggers_flagged_with_warning(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        triage = triage_alert(high_severity_alert)
        payload = _valid_ai_payload()
        payload["hypotheses"][0]["evidence_quotes"].append("198.51.100.250")

        status, analysis, warnings = validate_and_ground(
            json.dumps(payload), triage.compressed_fields
        )

        assert status == "flagged"
        assert analysis is not None
        assert len(warnings) == 1
        assert "198.51.100.250" in warnings[0]

    def test_empty_evidence_quotes_triggers_flagged(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        triage = triage_alert(high_severity_alert)
        payload = _valid_ai_payload()
        payload["hypotheses"][0]["evidence_quotes"] = []

        status, analysis, warnings = validate_and_ground(
            json.dumps(payload), triage.compressed_fields
        )

        assert status == "flagged"
        assert analysis is not None
        assert any("no evidence_quotes" in w for w in warnings)

    def test_broken_schema_returns_rejected(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        triage = triage_alert(high_severity_alert)
        broken = json.dumps({"summary": "Missing required fields"})

        status, analysis, warnings = validate_and_ground(
            broken, triage.compressed_fields
        )

        assert status == "rejected"
        assert analysis is None
        assert len(warnings) == 1
        assert "Schema validation failed" in warnings[0]


class TestAIClient:
    def test_malformed_json_triggers_one_retry_and_succeeds(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        triage = triage_alert(high_severity_alert)
        calls: list[dict[str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            calls.append(body)
            assert request.headers["Authorization"] == "Bearer test-key"
            # Verify raw noisy Wazuh envelope keys are never sent
            user_content = body["messages"][1]["content"]
            assert "wazuh-manager-01" not in user_content
            assert "lab-cluster" not in user_content

            if len(calls) == 1:
                return _openrouter_ok_response(
                    "Sure! Here is my analysis: not valid json",
                    prompt_tokens=100,
                    completion_tokens=20,
                )
            return _openrouter_ok_response(
                json.dumps(_valid_ai_payload()),
                prompt_tokens=150,
                completion_tokens=80,
            )

        res = analyze_alert(
            compressed_fields=triage.compressed_fields,
            api_key="test-key",
            models=["model/primary:free", "model/backup:free"],
            transport=httpx.MockTransport(handler),
        )

        assert res.status == "ok"
        assert res.model == "model/primary:free"
        assert len(calls) == 2
        assert res.prompt_tokens == 250
        assert res.completion_tokens == 100

    def test_429_triggers_fallback_to_next_model(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        triage = triage_alert(high_severity_alert)
        seen_models: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            model = body["model"]
            seen_models.append(model)
            if model == "model/one:free":
                return httpx.Response(429, json={"error": "rate limited"})
            return _openrouter_ok_response(
                f"```json\n{json.dumps(_valid_ai_payload())}\n```",
                prompt_tokens=180,
                completion_tokens=70,
            )

        res = analyze_alert(
            compressed_fields=triage.compressed_fields,
            api_key="test-key",
            models=["model/one:free", "model/two:free"],
            transport=httpx.MockTransport(handler),
        )

        assert seen_models == ["model/one:free", "model/two:free"]
        assert res.status == "ok"
        assert res.model == "model/two:free"
        assert res.prompt_tokens == 180
        assert res.completion_tokens == 70

    def test_all_models_failing_returns_unavailable_without_raising(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        triage = triage_alert(high_severity_alert)
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise httpx.ReadTimeout("timed out")
            return httpx.Response(503, json={"error": "service unavailable"})

        res = analyze_alert(
            compressed_fields=triage.compressed_fields,
            api_key="test-key",
            models=["model/one:free", "model/two:free"],
            transport=httpx.MockTransport(handler),
        )

        assert attempts == 2
        assert res.status == "unavailable"
        assert res.raw_text is None
        assert res.error is not None


class TestPhase3CliIntegration:
    def test_cli_grounded_ai_usage_log_and_zero_http_cache_hit(
        self,
        tmp_path: Path,
        high_severity_alert: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        db_path = tmp_path / "phase3.db"
        alert_file = tmp_path / "alert.json"
        alert_file.write_text(json.dumps(high_severity_alert), encoding="utf-8")

        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-mock")
        monkeypatch.setenv("OPENROUTER_MODELS", "model/primary:free,model/fallback:free")

        http_calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal http_calls
            http_calls += 1
            return _openrouter_ok_response(
                json.dumps(_valid_ai_payload()),
                prompt_tokens=310,
                completion_tokens=125,
            )

        transport = httpx.MockTransport(handler)

        # First run: calls OpenRouter once, validates as ok, caches result, logs usage
        rc1 = cli_main([str(alert_file), "--db", str(db_path)], http_transport=transport)
        md_out = capsys.readouterr().out
        assert rc1 == 0
        assert http_calls == 1
        assert "**AI Status:** `ok`" in md_out
        assert "**AI Model:** `model/primary:free`" in md_out
        assert "AI Triage Assessment (Advisory — Verify Against Evidence)" in md_out
        assert "`203.0.113.42`" in md_out

        # Second run: hits SQLite cache -> ZERO HTTP calls
        rc2 = cli_main(
            [str(alert_file), "--db", str(db_path), "--json"],
            http_transport=transport,
        )
        json_out = json.loads(capsys.readouterr().out)
        assert rc2 == 0
        assert http_calls == 1
        assert json_out["cache_hit"] is True
        assert json_out["ai_status"] == "ok"
        assert json_out["ai_model"] == "model/primary:free"
        assert json_out["ai_analysis"]["mitre_techniques"] == ["T1110"]

        # Verify usage_log recorded model and token counts accurately
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        try:
            usage_rows = conn.execute("SELECT * FROM usage_log").fetchall()
            cache_count = conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
        finally:
            conn.close()

        assert cache_count == 1
        assert len(usage_rows) == 1
        assert usage_rows[0]["model"] == "model/primary:free"
        assert usage_rows[0]["prompt_tokens"] == 310
        assert usage_rows[0]["completion_tokens"] == 125
        assert usage_rows[0]["status"] == "ok"

    def test_cli_unavailable_and_rejected_are_never_cached(
        self,
        tmp_path: Path,
        high_severity_alert: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        db_path = tmp_path / "hygiene.db"
        alert_file = tmp_path / "alert.json"
        alert_file.write_text(json.dumps(high_severity_alert), encoding="utf-8")

        # Case 1: missing OPENROUTER_API_KEY -> unavailable, not cached
        monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
        rc_missing = cli_main([str(alert_file), "--db", str(db_path), "--json"])
        out_missing = json.loads(capsys.readouterr().out)
        assert rc_missing == 0
        assert out_missing["ai_status"] == "unavailable"
        assert "OPENROUTER_API_KEY not set" in out_missing["validation_warnings"]

        # Case 2: all models fail -> unavailable, not cached, CLI still exits 0
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-mock")
        monkeypatch.setenv("OPENROUTER_MODELS", "m1:free,m2:free")
        fail_transport = httpx.MockTransport(
            lambda request: httpx.Response(429, json={"error": "rate limit"})
        )
        rc_fail = cli_main(
            [str(alert_file), "--db", str(db_path), "--json"],
            http_transport=fail_transport,
        )
        out_fail = json.loads(capsys.readouterr().out)
        assert rc_fail == 0
        assert out_fail["ai_status"] == "unavailable"

        # Case 3: broken schema -> rejected, not cached
        rejected_transport = httpx.MockTransport(
            lambda request: _openrouter_ok_response(json.dumps({"summary": "only summary"}))
        )
        rc_rej = cli_main(
            [str(alert_file), "--db", str(db_path), "--json"],
            http_transport=rejected_transport,
        )
        out_rej = json.loads(capsys.readouterr().out)
        assert rc_rej == 0
        assert out_rej["ai_status"] == "rejected"
        assert out_rej["ai_analysis"] is None

        conn = sqlite3.connect(db_path)
        try:
            cache_count = conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
            inv_count = conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
        finally:
            conn.close()

        assert cache_count == 0
        assert inv_count == 3

    def test_cli_flagged_output_displays_validation_warnings_in_markdown(
        self,
        tmp_path: Path,
        high_severity_alert: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        db_path = tmp_path / "flagged.db"
        alert_file = tmp_path / "alert.json"
        alert_file.write_text(json.dumps(high_severity_alert), encoding="utf-8")

        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-mock")
        monkeypatch.setenv("OPENROUTER_MODELS", "m1:free")

        fabricated = _valid_ai_payload()
        fabricated["hypotheses"][0]["evidence_quotes"] = ["10.99.99.99"]

        transport = httpx.MockTransport(
            lambda request: _openrouter_ok_response(json.dumps(fabricated))
        )

        rc = cli_main([str(alert_file), "--db", str(db_path)], http_transport=transport)
        md_out = capsys.readouterr().out
        assert rc == 0
        assert "**AI Status:** `flagged`" in md_out
        assert "#### Validation Warnings" in md_out
        assert "10.99.99.99" in md_out

    def test_cache_hit_merges_ai_only_and_preserves_second_alert_facts(
        self,
        tmp_path: Path,
        high_severity_alert: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        db_path = tmp_path / "merge_cache.db"
        alert1_file = tmp_path / "alert1.json"
        alert1_file.write_text(json.dumps(high_severity_alert), encoding="utf-8")

        # Same fingerprint (rule.id, agent.name, srcip) but different id, timestamp, port, and full_log
        second_alert = deepcopy(high_severity_alert)
        second_alert["id"] = "1734999999.88888"
        second_alert["timestamp"] = "2026-12-23T09:45:00.000+0000"
        second_alert["data"]["srcport"] = "61234"
        second_alert["full_log"] = (
            "Dec 23 09:45:00 web-01 sshd[9999]: Failed password for admin "
            "from 203.0.113.42 port 61234 ssh2"
        )
        alert2_file = tmp_path / "alert2.json"
        alert2_file.write_text(json.dumps(second_alert), encoding="utf-8")

        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-mock")
        monkeypatch.setenv("OPENROUTER_MODELS", "model/primary:free")

        http_calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal http_calls
            http_calls += 1
            return _openrouter_ok_response(
                json.dumps(_valid_ai_payload()),
                prompt_tokens=200,
                completion_tokens=90,
            )

        transport = httpx.MockTransport(handler)

        # First alert populates cache with AI output
        rc1 = cli_main(
            [str(alert1_file), "--db", str(db_path), "--json"],
            http_transport=transport,
        )
        out1 = json.loads(capsys.readouterr().out)
        assert rc1 == 0
        assert http_calls == 1
        assert out1["cache_hit"] is False
        assert out1["ai_status"] == "ok"

        # Second alert hits cache: reuses AI output, preserves second alert's deterministic facts
        rc2 = cli_main(
            [str(alert2_file), "--db", str(db_path), "--json"],
            http_transport=transport,
        )
        out2 = json.loads(capsys.readouterr().out)
        assert rc2 == 0
        assert http_calls == 1
        assert out2["cache_hit"] is True
        assert out2["fingerprint"] == out1["fingerprint"]
        assert out2["ai_status"] == "ok"
        assert out2["ai_model"] == "model/primary:free"
        assert out2["ai_analysis"] == out1["ai_analysis"]

        # Deterministic identity and payload must come from alert 2, not alert 1
        assert out2["alert_id"] == "1734999999.88888"
        assert out2["timestamp"] == "2026-12-23T09:45:00.000+0000"
        assert out2["compressed_fields"]["id"] == "1734999999.88888"
        assert out2["compressed_fields"]["timestamp"] == "2026-12-23T09:45:00.000+0000"
        assert out2["compressed_fields"]["data.srcport"] == "61234"
        assert out2["compressed_fields"]["full_log"] == second_alert["full_log"]

        # Verify investigations recorded each run's real alert_id and cache_hit
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        try:
            inv_rows = conn.execute(
                "SELECT alert_id, cache_hit, report_json FROM investigations ORDER BY id ASC"
            ).fetchall()
        finally:
            conn.close()

        assert len(inv_rows) == 2
        assert inv_rows[0]["alert_id"] == high_severity_alert["id"]
        assert inv_rows[0]["cache_hit"] == 0
        assert inv_rows[1]["alert_id"] == "1734999999.88888"
        assert inv_rows[1]["cache_hit"] == 1
        inv2_report = json.loads(inv_rows[1]["report_json"])
        assert inv2_report["compressed_fields"]["full_log"] == second_alert["full_log"]
