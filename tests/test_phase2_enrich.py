"""Offline unit tests for deterministic local enrichment and gated external stub."""

from copy import deepcopy
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from cli import main as cli_main
from config import load_config
from enrich import classify_ip, enrich_alert
from report import render_report
from triage import compute_fingerprint, triage_alert
from validator import validate_and_ground


class TestEnrichmentConfig:
    def test_defaults(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("ENABLE_EXTERNAL_ENRICH", raising=False)
        monkeypatch.delenv("ENRICH_TIMEOUT", raising=False)

        cfg = load_config()
        assert cfg.enable_external_enrich is False
        assert cfg.enrich_timeout == 5.0

    def test_env_overrides_and_validation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ENABLE_EXTERNAL_ENRICH", "true")
        monkeypatch.setenv("ENRICH_TIMEOUT", "2.5")

        cfg = load_config()
        assert cfg.enable_external_enrich is True
        assert cfg.enrich_timeout == 2.5

        monkeypatch.setenv("ENRICH_TIMEOUT", "0")
        with pytest.raises(ValueError, match="ENRICH_TIMEOUT"):
            load_config()


class TestClassifyIp:
    @pytest.mark.parametrize(
        ("ip", "expected"),
        [
            ("10.0.0.15", "private"),
            ("172.16.4.1", "private"),
            ("192.168.56.20", "private"),
            ("fc00::1", "private"),
            ("127.0.0.1", "loopback"),
            ("::1", "loopback"),
            ("169.254.1.25", "link_local"),
            ("fe80::1", "link_local"),
            ("8.8.8.8", "public"),
            ("1.1.1.1", "public"),
            ("2606:4700:4700::1111", "public"),
            (None, "unknown"),
            ("", "unknown"),
            ("   ", "unknown"),
            ("not-an-ip", "unknown"),
            ("999.999.999.999", "unknown"),
        ],
    )
    def test_ip_classifications(self, ip: str | None, expected: str) -> None:
        assert classify_ip(ip) == expected


class TestEnrichAlert:
    def test_public_inbound_with_port_and_privileged_user(self) -> None:
        iocs = {
            "srcip": "8.8.8.8",
            "dstip": "10.0.0.15",
            "srcuser": "admin",
        }
        compressed_fields = {
            "agent.ip": "10.0.0.15",
            "data.srcip": "8.8.8.8",
            "data.dstip": "10.0.0.15",
            "data.dstport": "22",
            "data.srcuser": "admin",
        }

        result = enrich_alert(iocs, compressed_fields)
        assert result["ip_classifications"] == {
            "srcip": "public",
            "dstip": "private",
            "agent_ip": "private",
        }
        assert result["network_direction"] == "external_inbound"
        assert result["dst_service"] == "ssh"
        assert result["privileged_user_involved"] is True
        assert result["external_enrichment"] == "disabled"

    def test_internal_loopback_and_non_privileged_user(self) -> None:
        result = enrich_alert(
            {"srcip": "127.0.0.1", "srcuser": "alice"},
            {"data.srcip": "127.0.0.1", "data.srcuser": "alice"},
        )
        assert result["ip_classifications"] == {"srcip": "loopback"}
        assert result["network_direction"] == "internal"
        assert result["privileged_user_involved"] is False

    def test_missing_iocs_returns_compact_context(self) -> None:
        result = enrich_alert({}, {})
        assert result == {"external_enrichment": "disabled"}

    def test_gated_external_stub_makes_no_network_calls(self) -> None:
        result = enrich_alert(
            {"srcip": "8.8.8.8"},
            {"data.srcip": "8.8.8.8"},
            enable_external=True,
            timeout=3.0,
        )
        assert result["external_enrichment"] == {
            "status": "stub",
            "timeout_seconds": 3.0,
            "checked_iocs": ["srcip"],
        }


class TestTriageAndReportEnrichment:
    def test_triage_attaches_enrichment_without_altering_fingerprint(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        alert_public = deepcopy(high_severity_alert)
        alert_public["data"]["srcip"] = "8.8.8.8"

        res_default = triage_alert(alert_public)
        res_external_stub = triage_alert(
            alert_public, enable_external_enrich=True, enrich_timeout=4.0
        )

        expected_fp = compute_fingerprint("5763", "web-01", "8.8.8.8")
        assert res_default.fingerprint == expected_fp
        assert res_external_stub.fingerprint == expected_fp
        assert res_default.enrichment["ip_classifications"]["srcip"] == "public"
        assert res_default.enrichment["network_direction"] == "external_inbound"
        assert res_default.enrichment["dst_service"] == "ssh"
        assert res_default.enrichment["external_enrichment"] == "disabled"
        assert res_external_stub.enrichment["external_enrichment"]["status"] == "stub"

        # Changing enrichment-only fields (dstip, agent.ip, dstport) must not alter fingerprint
        alert_variant = deepcopy(alert_public)
        alert_variant["data"]["dstip"] = "192.168.10.20"
        alert_variant["data"]["dstport"] = "443"
        alert_variant["agent"]["ip"] = "192.168.10.20"
        res_variant = triage_alert(alert_variant)
        assert res_variant.fingerprint == expected_fp
        assert res_variant.enrichment["dst_service"] == "https"

    def test_sparse_alert_enrichment_does_not_crash(
        self, sparse_alert: dict[str, Any]
    ) -> None:
        result = triage_alert(sparse_alert)
        assert result.enrichment == {"external_enrichment": "disabled"}

    def test_report_renders_enrichment_section_and_json(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        alert = deepcopy(high_severity_alert)
        alert["data"]["srcip"] = "8.8.8.8"
        result = triage_alert(alert)

        md = render_report([result], as_json=False)
        assert "### Enrichment (Deterministic)" in md
        assert "srcip=`public`" in md
        assert "dstip=`private`" in md
        assert "`external_inbound`" in md
        assert md.index("### Enrichment (Deterministic)") < md.index(
            "### AI Analysis Status (Separate from Deterministic Findings)"
        )

        parsed_json = json.loads(render_report([result], as_json=True))
        assert parsed_json["enrichment"]["ip_classifications"]["srcip"] == "public"
        assert parsed_json["enrichment"]["dst_service"] == "ssh"

    def test_report_renders_explicit_empty_enrichment_status(
        self, sparse_alert: dict[str, Any]
    ) -> None:
        result = triage_alert(sparse_alert).model_copy(update={"enrichment": {}})
        md = render_report([result], as_json=False)
        assert "### Enrichment (Deterministic)" in md
        assert "- Status: No enrichment data available" in md

    def test_validator_grounding_remains_strictly_tied_to_compressed_fields(
        self, high_severity_alert: dict[str, Any]
    ) -> None:
        alert = deepcopy(high_severity_alert)
        alert["data"]["srcip"] = "8.8.8.8"
        result = triage_alert(alert)
        assert result.enrichment["network_direction"] == "external_inbound"

        # Quoting a real compressed_fields value passes grounding ("ok")
        valid_payload = {
            "summary": "SSH brute force from 8.8.8.8.",
            "hypotheses": [
                {
                    "statement": "External brute force against admin.",
                    "evidence_quotes": ["8.8.8.8", "Failed password for admin"],
                    "confidence": "high",
                }
            ],
            "mitre_techniques": ["T1110"],
            "missing_evidence": [],
            "next_checks": ["Check auth logs."],
        }
        status_ok, _, warnings_ok = validate_and_ground(
            json.dumps(valid_payload), result.compressed_fields
        )
        assert status_ok == "ok"
        assert warnings_ok == []

        # Quoting an enrichment-only label not present in compressed_fields is flagged
        enrichment_only_payload = deepcopy(valid_payload)
        enrichment_only_payload["hypotheses"][0]["evidence_quotes"] = [
            "external_inbound"
        ]
        status_flagged, _, warnings_flagged = validate_and_ground(
            json.dumps(enrichment_only_payload), result.compressed_fields
        )
        assert status_flagged == "flagged"
        assert any("external_inbound" in w for w in warnings_flagged)

    def test_cache_hit_markdown_and_json_preserve_current_alert_enrichment(
        self,
        tmp_path: Path,
        high_severity_alert: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        db_path = tmp_path / "enrich_cache.db"

        first_alert = deepcopy(high_severity_alert)
        first_alert["data"]["srcip"] = "8.8.8.8"
        first_alert["data"]["dstport"] = "22"
        alert1_file = tmp_path / "alert1.json"
        alert1_file.write_text(json.dumps(first_alert), encoding="utf-8")

        # Same fingerprint (rule.id, agent.name, srcip), different id/timestamp/dstport
        second_alert = deepcopy(first_alert)
        second_alert["id"] = "1734999999.44444"
        second_alert["timestamp"] = "2026-12-23T14:30:00.000+0000"
        second_alert["data"]["dstport"] = "443"
        alert2_file = tmp_path / "alert2.json"
        alert2_file.write_text(json.dumps(second_alert), encoding="utf-8")

        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-mock")
        monkeypatch.setenv("OPENROUTER_MODELS", "openrouter/free")

        ai_reply = json.dumps(
            {
                "summary": "Repeated authentication failures from 8.8.8.8 targeting admin.",
                "hypotheses": [
                    {
                        "statement": "Brute force from 8.8.8.8.",
                        "evidence_quotes": ["8.8.8.8", "web-01"],
                        "confidence": "high",
                    }
                ],
                "mitre_techniques": ["T1110"],
                "missing_evidence": [],
                "next_checks": ["Review auth logs on web-01."],
            }
        )

        http_calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal http_calls
            http_calls += 1
            return httpx.Response(
                200,
                json={
                    "model": "google/gemma-3-27b-it:free",
                    "choices": [{"message": {"role": "assistant", "content": ai_reply}}],
                    "usage": {"prompt_tokens": 150, "completion_tokens": 60},
                },
            )

        transport = httpx.MockTransport(handler)

        # Run 1 (cache miss): caches AI output
        rc1 = cli_main(
            [str(alert1_file), "--db", str(db_path)],
            http_transport=transport,
        )
        md1 = capsys.readouterr().out
        assert rc1 == 0
        assert http_calls == 1
        assert "**Cache Hit:** No" in md1
        assert "### Enrichment (Deterministic)" in md1
        assert "**dst_service:** `ssh`" in md1

        # Run 2 (cache hit, Markdown): must render second alert's fresh enrichment
        rc2 = cli_main(
            [str(alert2_file), "--db", str(db_path)],
            http_transport=transport,
        )
        md2 = capsys.readouterr().out
        assert rc2 == 0
        assert http_calls == 1
        assert "**Cache Hit:** Yes" in md2
        assert "### Enrichment (Deterministic)" in md2
        assert "srcip=`public`" in md2
        assert "**dst_service:** `https`" in md2
        assert "**AI Status:** `ok`" in md2

        # Run 3 (cache hit, JSON): includes current alert's enrichment + reused AI
        rc3 = cli_main(
            [str(alert2_file), "--db", str(db_path), "--json"],
            http_transport=transport,
        )
        out3 = json.loads(capsys.readouterr().out)
        assert rc3 == 0
        assert http_calls == 1
        assert out3["cache_hit"] is True
        assert out3["alert_id"] == "1734999999.44444"
        assert out3["enrichment"]["dst_service"] == "https"
        assert out3["enrichment"]["ip_classifications"]["srcip"] == "public"
        assert out3["ai_status"] == "ok"
