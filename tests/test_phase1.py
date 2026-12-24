"""Offline unit tests for Phase 1 deterministic triage, reporting, and CLI."""

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from cli import main as cli_main
from config import load_config
from ingest import load_alerts
from report import render_report
from triage import redact_secrets, triage_alert


class TestConfig:
    def test_defaults(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("MIN_RULE_LEVEL", raising=False)
        monkeypatch.delenv("MAX_LOG_CHARS", raising=False)

        cfg = load_config()
        assert cfg.min_rule_level == 7
        assert cfg.max_log_chars == 400

    def test_env_overrides(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("MIN_RULE_LEVEL", "10")
        monkeypatch.setenv("MAX_LOG_CHARS", "250")

        cfg = load_config()
        assert cfg.min_rule_level == 10
        assert cfg.max_log_chars == 250

    def test_invalid_env_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("MIN_RULE_LEVEL", "high")
        with pytest.raises(ValueError, match="MIN_RULE_LEVEL"):
            load_config()


class TestIngest:
    def test_loads_single_alert_object(
        self, tmp_path: Path, high_severity_alert: dict[str, Any]
    ) -> None:
        alert_file = tmp_path / "single.json"
        alert_file.write_text(json.dumps(high_severity_alert), encoding="utf-8")

        alerts = load_alerts(alert_file)
        assert len(alerts) == 1
        assert alerts[0]["rule"]["id"] == "5763"

    def test_loads_alert_list(
        self,
        tmp_path: Path,
        high_severity_alert: dict[str, Any],
        low_severity_alert: dict[str, Any],
    ) -> None:
        alert_file = tmp_path / "batch.json"
        alert_file.write_text(
            json.dumps([high_severity_alert, low_severity_alert]), encoding="utf-8"
        )

        alerts = load_alerts(alert_file)
        assert len(alerts) == 2
        assert alerts[1]["rule"]["id"] == "5715"

    def test_missing_file_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError, match="Alert file not found"):
            load_alerts(tmp_path / "does_not_exist.json")

    def test_malformed_json_raises(self, tmp_path: Path) -> None:
        bad_file = tmp_path / "broken.json"
        bad_file.write_text("{not valid json", encoding="utf-8")

        with pytest.raises(ValueError, match="Malformed JSON"):
            load_alerts(bad_file)

    def test_non_object_root_raises(self, tmp_path: Path) -> None:
        bad_file = tmp_path / "scalar.json"
        bad_file.write_text('"just-a-string"', encoding="utf-8")

        with pytest.raises(ValueError, match="Unsupported JSON structure"):
            load_alerts(bad_file)


class TestTriage:
    def test_high_severity_alert_is_ai_eligible_and_compressed(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        result = triage_alert(high_severity_alert, min_rule_level=7)

        assert result.rule_id == "5763"
        assert result.rule_level == 10
        assert result.mitre_ids == ["T1110"]
        assert result.agent_name == "web-01"
        assert result.primary_indicator == "203.0.113.42"
        assert result.iocs["srcip"] == "203.0.113.42"
        assert result.iocs["srcuser"] == "admin"
        assert result.ai_eligible is True
        assert result.ai_status == "pending"

        # Noisy envelope fields and empty values must not appear in compressed output.
        for noisy in ("manager", "cluster", "decoder", "input", "predecoder"):
            assert noisy not in result.compressed_fields
        assert "data.dstuser" not in result.compressed_fields

    def test_low_severity_alert_is_gated(
        self, low_severity_alert: dict[str, Any]
    ) -> None:
        result = triage_alert(low_severity_alert, min_rule_level=7)

        assert result.rule_level == 3
        assert result.ai_eligible is False
        assert result.ai_status == "skipped"

    def test_sparse_alert_missing_optional_fields(
        self, sparse_alert: dict[str, Any]
    ) -> None:
        result = triage_alert(sparse_alert, min_rule_level=7)

        assert result.alert_id is None
        assert result.timestamp is None
        assert result.agent_name == "unknown"
        assert result.rule_id == "100001"
        assert result.rule_level == 8
        assert result.primary_indicator == "none"
        assert result.iocs == {}
        assert result.ai_eligible is True
        assert result.ai_status == "pending"
        assert "manager" not in result.compressed_fields
        assert "full_log" not in result.compressed_fields

    def test_secret_redaction_and_truncation(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        alert = deepcopy(high_severity_alert)
        alert["data"]["command"] = (
            'curl -H "Authorization: Bearer super-secret-jwt" '
            "https://internal.local/?api_key=sk-live-999&token=tok_abc123 "
            "password=MySecretPass passwd='OtherPass'"
        )
        alert["full_log"] = (
            "auth failed password=topsecret123 token=xyz987 "
            "Authorization: Bearer abc.def.ghi " + ("x" * 500)
        )

        result = triage_alert(alert, min_rule_level=7, max_log_chars=120)

        cmd = result.compressed_fields["data.command"]
        assert "super-secret-jwt" not in cmd
        assert "sk-live-999" not in cmd
        assert "tok_abc123" not in cmd
        assert "MySecretPass" not in cmd
        assert "OtherPass" not in cmd
        assert "Authorization: Bearer [REDACTED]" in cmd
        assert "api_key=[REDACTED]" in cmd
        assert "token=[REDACTED]" in cmd
        assert "password=[REDACTED]" in cmd
        assert "passwd=[REDACTED]" in cmd

        log = result.compressed_fields["full_log"]
        assert len(log) <= 120
        assert log.endswith("...")
        assert "topsecret123" not in log
        assert "xyz987" not in log
        assert "abc.def.ghi" not in log
        assert "[REDACTED]" in log

    def test_redact_secrets_direct(self) -> None:
        raw = "PASSWD=abc123 api_key=key_42 Authorization: Bearer mytoken99"
        redacted = redact_secrets(raw)
        assert redacted == "PASSWD=[REDACTED] api_key=[REDACTED] Authorization: Bearer [REDACTED]"

    def test_fingerprint_stable_across_timestamp_and_id_changes(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        alert_a = deepcopy(high_severity_alert)
        alert_b = deepcopy(high_severity_alert)
        alert_b["id"] = "9999999999.00001"
        alert_b["timestamp"] = "2026-12-23T05:00:00.000+0000"

        res_a = triage_alert(alert_a)
        res_b = triage_alert(alert_b)

        assert res_a.fingerprint == res_b.fingerprint
        assert len(res_a.fingerprint) == 64

    def test_fingerprint_changes_when_srcip_or_agent_changes(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        base = triage_alert(high_severity_alert)

        diff_ip_alert = deepcopy(high_severity_alert)
        diff_ip_alert["data"]["srcip"] = "198.51.100.77"
        diff_ip = triage_alert(diff_ip_alert)

        diff_agent_alert = deepcopy(high_severity_alert)
        diff_agent_alert["agent"]["name"] = "db-02"
        diff_agent = triage_alert(diff_agent_alert)

        assert diff_ip.fingerprint != base.fingerprint
        assert diff_agent.fingerprint != base.fingerprint
        assert diff_ip.fingerprint != diff_agent.fingerprint

    def test_primary_indicator_fallback_order(self) -> None:
        base_rule = {"id": "9000", "level": 9}
        base_agent = {"name": "host-1"}

        win_alert = {
            "rule": base_rule,
            "agent": base_agent,
            "data": {"win": {"eventdata": {"commandLine": "powershell -enc AAA"}}},
            "syscheck": {"path": "/etc/passwd"},
        }
        assert triage_alert(win_alert).primary_indicator == "powershell -enc AAA"

        fim_alert = {
            "rule": base_rule,
            "agent": base_agent,
            "syscheck": {"path": "/etc/shadow"},
            "data": {"srcuser": "root"},
        }
        assert triage_alert(fim_alert).primary_indicator == "/etc/shadow"

        user_alert = {
            "rule": base_rule,
            "agent": base_agent,
            "data": {"srcuser": "root"},
        }
        assert triage_alert(user_alert).primary_indicator == "root"


class TestReportAndCli:
    def test_markdown_and_json_report(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        result = triage_alert(high_severity_alert)

        md = render_report([result], as_json=False)
        assert "Deterministic Findings" in md
        assert "AI Analysis Status (Separate from Deterministic Findings)" in md
        assert result.fingerprint in md

        as_json = render_report([result], as_json=True)
        parsed = json.loads(as_json)
        assert parsed["fingerprint"] == result.fingerprint
        assert parsed["ai_status"] == "pending"

    def test_cli_markdown_and_json_modes(
        self,
        tmp_path: Path,
        high_severity_alert: dict[str, Any],
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("DB_PATH", str(tmp_path / "phase1.db"))
        alert_file = tmp_path / "alert.json"
        alert_file.write_text(json.dumps(high_severity_alert), encoding="utf-8")

        exit_md = cli_main([str(alert_file), "--no-ai"])
        out_md = capsys.readouterr()
        assert exit_md == 0
        assert "Deterministic Findings" in out_md.out
        assert out_md.err == ""

        exit_json = cli_main([str(alert_file), "--min-level", "12", "--no-ai", "--json"])
        out_json = capsys.readouterr()
        assert exit_json == 0
        parsed = json.loads(out_json.out)
        assert parsed["ai_eligible"] is False
        assert parsed["ai_status"] == "skipped"

    def test_cli_returns_clean_error_on_bad_input(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        missing_exit = cli_main([str(tmp_path / "missing.json")])
        missing_io = capsys.readouterr()
        assert missing_exit == 1
        assert "Error:" in missing_io.err
        assert "Traceback" not in missing_io.err

        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{bad", encoding="utf-8")
        bad_exit = cli_main([str(bad_json)])
        bad_io = capsys.readouterr()
        assert bad_exit == 1
        assert "Error:" in bad_io.err
        assert "Traceback" not in bad_io.err
