"""Offline unit tests for Phase 2 SQLite storage, TTL caching, and dstuser fix."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any

import pytest

from cli import main as cli_main
from config import load_config
from storage import (
    get_cached_result,
    init_db,
    log_usage,
    save_investigation,
    set_cached_result,
)
from triage import triage_alert


def _rule_5501_alert(dstuser: str = "root", agent_name: str = "web-01") -> dict[str, Any]:
    """Build a realistic Wazuh Rule 5501 (PAM session opened) alert."""
    return {
        "id": "1734905501.0001",
        "timestamp": "2026-12-22T22:00:00.000+0000",
        "rule": {
            "id": "5501",
            "level": 8,
            "description": "PAM: Login session opened.",
            "groups": ["pam", "syslog", "authentication_success"],
        },
        "agent": {
            "id": "001",
            "name": agent_name,
            "ip": "10.0.0.15",
        },
        "data": {
            "dstuser": dstuser,
        },
        "full_log": f"Dec 22 22:00:00 {agent_name} sudo: pam_unix(sudo:session): session opened for user {dstuser}",
    }


class TestPhase2Config:
    def test_db_and_ttl_defaults(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("DB_PATH", raising=False)
        monkeypatch.delenv("CACHE_TTL_SECONDS", raising=False)

        cfg = load_config()
        assert cfg.db_path == "soc_triage.db"
        assert cfg.cache_ttl_seconds == 3600

    def test_db_and_ttl_env_overrides(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("DB_PATH", "/tmp/custom_soc.db")
        monkeypatch.setenv("CACHE_TTL_SECONDS", "120")

        cfg = load_config()
        assert cfg.db_path == "/tmp/custom_soc.db"
        assert cfg.cache_ttl_seconds == 120

    def test_negative_ttl_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("CACHE_TTL_SECONDS", "-5")
        with pytest.raises(ValueError, match="CACHE_TTL_SECONDS"):
            load_config()


class TestDstUserPrimaryIndicatorFix:
    def test_rule_5501_uses_dstuser_as_primary_indicator(self) -> None:
        root_res = triage_alert(_rule_5501_alert(dstuser="root"))
        ubuntu_res = triage_alert(_rule_5501_alert(dstuser="ubuntu"))

        assert root_res.primary_indicator == "root"
        assert ubuntu_res.primary_indicator == "ubuntu"
        assert root_res.fingerprint != ubuntu_res.fingerprint
        assert root_res.cache_hit is False

    def test_srcuser_takes_precedence_over_dstuser(self) -> None:
        alert = _rule_5501_alert(dstuser="root")
        alert["data"]["srcuser"] = "alice"

        result = triage_alert(alert)
        assert result.primary_indicator == "alice"


class TestStorage:
    def test_init_db_creates_all_tables(self, tmp_path: Path) -> None:
        db_path = tmp_path / "soc.db"
        init_db(db_path)

        conn = sqlite3.connect(db_path)
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            }
        finally:
            conn.close()

        assert {"cache", "investigations", "usage_log"}.issubset(tables)

    def test_cache_miss_then_hit_and_indicator_changes_miss(
        self, tmp_path: Path, high_severity_alert: dict[str, Any]
    ) -> None:
        db_path = tmp_path / "soc.db"
        init_db(db_path)

        base = triage_alert(high_severity_alert)
        assert get_cached_result(db_path, base.fingerprint) is None

        set_cached_result(db_path, base.fingerprint, base.model_dump_json(), ttl_seconds=600)
        cached = get_cached_result(db_path, base.fingerprint)
        assert cached is not None
        assert cached.fingerprint == base.fingerprint
        assert cached.rule_id == base.rule_id

        # Changing srcip misses cache
        diff_srcip = deepcopy(high_severity_alert)
        diff_srcip["data"]["srcip"] = "198.51.100.99"
        assert get_cached_result(db_path, triage_alert(diff_srcip).fingerprint) is None

        # Changing agent.name misses cache
        diff_agent = deepcopy(high_severity_alert)
        diff_agent["agent"]["name"] = "db-02"
        assert get_cached_result(db_path, triage_alert(diff_agent).fingerprint) is None

        # Changing dstuser on Rule 5501 misses cache
        pam_root = triage_alert(_rule_5501_alert(dstuser="root"))
        set_cached_result(db_path, pam_root.fingerprint, pam_root.model_dump_json(), ttl_seconds=600)
        pam_deploy = triage_alert(_rule_5501_alert(dstuser="deploy"))
        assert get_cached_result(db_path, pam_root.fingerprint) is not None
        assert get_cached_result(db_path, pam_deploy.fingerprint) is None

    def test_expired_ttl_returns_cache_miss_and_cleans_row(
        self, tmp_path: Path, high_severity_alert: dict[str, Any]
    ) -> None:
        db_path = tmp_path / "soc.db"
        init_db(db_path)

        result = triage_alert(high_severity_alert)
        set_cached_result(db_path, result.fingerprint, result.model_dump_json(), ttl_seconds=60)

        # Backdate expires_at to force deterministic expiry without sleeping
        past = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
        conn = sqlite3.connect(db_path)
        try:
            with conn:
                conn.execute(
                    "UPDATE cache SET expires_at = ? WHERE fingerprint = ?",
                    (past, result.fingerprint),
                )
        finally:
            conn.close()

        assert get_cached_result(db_path, result.fingerprint) is None

        # Expired entry should be deleted from cache table
        conn = sqlite3.connect(db_path)
        try:
            count = conn.execute(
                "SELECT COUNT(*) FROM cache WHERE fingerprint = ?",
                (result.fingerprint,),
            ).fetchone()[0]
        finally:
            conn.close()
        assert count == 0

    def test_save_investigation_and_log_usage(
        self, tmp_path: Path, high_severity_alert: dict[str, Any]
    ) -> None:
        db_path = tmp_path / "soc.db"
        init_db(db_path)

        result = triage_alert(high_severity_alert).model_copy(update={"cache_hit": True})
        inv_id = save_investigation(db_path, result)
        usage_id = log_usage(
            db_path=db_path,
            fingerprint=result.fingerprint,
            model="meta-llama/llama-3.3-70b-instruct:free",
            prompt_tokens=320,
            completion_tokens=140,
            status="ok",
        )

        assert inv_id == 1
        assert usage_id == 1

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        try:
            inv_row = conn.execute(
                "SELECT * FROM investigations WHERE id = ?", (inv_id,)
            ).fetchone()
            usage_row = conn.execute(
                "SELECT * FROM usage_log WHERE id = ?", (usage_id,)
            ).fetchone()
        finally:
            conn.close()

        assert inv_row is not None
        assert inv_row["alert_id"] == result.alert_id
        assert inv_row["fingerprint"] == result.fingerprint
        assert inv_row["rule_id"] == "5763"
        assert inv_row["rule_level"] == 10
        assert inv_row["ai_status"] == "pending"
        assert inv_row["cache_hit"] == 1
        stored_report = json.loads(inv_row["report_json"])
        assert stored_report["cache_hit"] is True

        assert usage_row is not None
        assert usage_row["fingerprint"] == result.fingerprint
        assert usage_row["model"] == "meta-llama/llama-3.3-70b-instruct:free"
        assert usage_row["prompt_tokens"] == 320
        assert usage_row["completion_tokens"] == 140
        assert usage_row["status"] == "ok"
        assert usage_row["created_at"]


class TestCliCaching:
    def test_cli_cache_miss_then_hit_and_report_output(
        self,
        tmp_path: Path,
        high_severity_alert: dict[str, Any],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        db_path = tmp_path / "cli_cache.db"
        alert1 = tmp_path / "alert1.json"
        alert1.write_text(json.dumps(high_severity_alert), encoding="utf-8")

        # Same fingerprint, different id and timestamp
        second_payload = deepcopy(high_severity_alert)
        second_payload["id"] = "1734999999.77777"
        second_payload["timestamp"] = "2026-12-23T01:00:00.000+0000"
        alert2 = tmp_path / "alert2.json"
        alert2.write_text(json.dumps(second_payload), encoding="utf-8")

        # Run 1: miss (Markdown)
        rc1 = cli_main([str(alert1), "--db", str(db_path), "--no-ai"])
        out1 = capsys.readouterr().out
        assert rc1 == 0
        assert "**Cache Hit:** No" in out1

        # Run 2: hit (Markdown)
        rc2 = cli_main([str(alert2), "--db", str(db_path), "--no-ai"])
        out2 = capsys.readouterr().out
        assert rc2 == 0
        assert "**Cache Hit:** Yes" in out2

        # Run 3: hit (JSON)
        rc3 = cli_main([str(alert2), "--db", str(db_path), "--no-ai", "--json"])
        out3 = capsys.readouterr().out
        assert rc3 == 0
        parsed3 = json.loads(out3)
        assert parsed3["cache_hit"] is True
        assert parsed3["alert_id"] == "1734999999.77777"

        # Verify investigations logged all 3 runs with accurate cache_hit flags
        conn = sqlite3.connect(db_path)
        try:
            rows = conn.execute(
                "SELECT alert_id, cache_hit FROM investigations ORDER BY id ASC"
            ).fetchall()
        finally:
            conn.close()

        assert rows == [
            ("1734900000.12345", 0),
            ("1734999999.77777", 1),
            ("1734999999.77777", 1),
        ]

    def test_cli_no_cache_bypasses_cache_and_still_logs_investigation(
        self,
        tmp_path: Path,
        high_severity_alert: dict[str, Any],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        db_path = tmp_path / "nocache.db"
        alert_file = tmp_path / "alert.json"
        alert_file.write_text(json.dumps(high_severity_alert), encoding="utf-8")

        # Run 1 with --no-cache: should not populate cache, should log investigation
        rc1 = cli_main([str(alert_file), "--db", str(db_path), "--no-cache", "--no-ai", "--json"])
        out1 = json.loads(capsys.readouterr().out)
        assert rc1 == 0
        assert out1["cache_hit"] is False

        conn = sqlite3.connect(db_path)
        try:
            cache_count_after_1 = conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
        finally:
            conn.close()
        assert cache_count_after_1 == 0

        # Populate cache with normal run
        rc2 = cli_main([str(alert_file), "--db", str(db_path), "--no-ai", "--json"])
        out2 = json.loads(capsys.readouterr().out)
        assert rc2 == 0
        assert out2["cache_hit"] is False

        # Run 3 with --no-cache: must bypass the existing cache entry
        rc3 = cli_main([str(alert_file), "--db", str(db_path), "--no-cache", "--no-ai", "--json"])
        out3 = json.loads(capsys.readouterr().out)
        assert rc3 == 0
        assert out3["cache_hit"] is False

        conn = sqlite3.connect(db_path)
        try:
            inv_count = conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
        finally:
            conn.close()
        assert inv_count == 3
