"""Command-line interface for deterministic Wazuh alert triage with caching and AI."""

import argparse
import sqlite3
import sys

import httpx

from ai_client import analyze_alert
from config import load_config
from ingest import fetch_wazuh_alerts, load_alerts
from report import render_report
from storage import (
    apply_cached_ai,
    get_cached_result,
    init_db,
    log_usage,
    save_investigation,
    set_cached_result,
)
from triage import TriageResult, triage_alert
from validator import validate_and_ground


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Deterministic Wazuh alert triage tool with SQLite caching and OpenRouter AI."
    )
    parser.add_argument(
        "alert_file",
        nargs="?",
        default=None,
        help="Path to a local JSON file containing a Wazuh alert or list of alerts.",
    )
    parser.add_argument(
        "--wazuh",
        action="store_true",
        help="Fetch recent alerts directly from the Wazuh Indexer API.",
    )
    parser.add_argument(
        "--minutes",
        type=int,
        default=60,
        help="Lookback window in minutes when using --wazuh (default: 60).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=10,
        help="Maximum number of alerts to fetch when using --wazuh (default: 10).",
    )
    parser.add_argument(
        "--min-level",
        type=int,
        default=None,
        help="Minimum Wazuh rule level eligible for AI triage (overrides MIN_RULE_LEVEL).",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Path to the SQLite database file (overrides DB_PATH).",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Bypass SQLite cache lookup and storage for this run.",
    )
    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Skip OpenRouter AI analysis and run deterministic triage only.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output triage results as JSON instead of Markdown.",
    )
    return parser


def main(
    argv: list[str] | None = None,
    http_transport: httpx.BaseTransport | None = None,
    wazuh_transport: httpx.BaseTransport | None = None,
) -> int:
    """Run the triage CLI and return an exit status code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.wazuh and args.alert_file:
            raise ValueError(
                "Provide either an alert JSON file path OR --wazuh, not both."
            )
        if not args.wazuh and not args.alert_file:
            raise ValueError(
                "Provide either a path to an alert JSON file or --wazuh."
            )

        config = load_config()
        min_level = (
            args.min_level if args.min_level is not None else config.min_rule_level
        )
        if min_level < 0:
            raise ValueError("--min-level must be 0 or greater.")
        if args.minutes <= 0:
            raise ValueError("--minutes must be greater than 0.")
        if args.limit <= 0:
            raise ValueError("--limit must be greater than 0.")

        db_path = args.db.strip() if args.db is not None else config.db_path
        if not db_path:
            raise ValueError("--db path must not be empty.")

        if args.wazuh:
            missing_env: list[str] = []
            if not config.wazuh_indexer_url:
                missing_env.append("WAZUH_INDEXER_URL")
            if not config.wazuh_indexer_password:
                missing_env.append("WAZUH_INDEXER_PASSWORD")
            if missing_env:
                raise ValueError(
                    "Missing required Wazuh environment variable(s): "
                    + ", ".join(missing_env)
                    + ". Export them before running with --wazuh."
                )

            raw_alerts = fetch_wazuh_alerts(
                url=config.wazuh_indexer_url,
                user=config.wazuh_indexer_user or "admin",
                password=config.wazuh_indexer_password,
                min_level=min_level,
                minutes=args.minutes,
                limit=args.limit,
                verify_ssl=config.wazuh_verify_ssl,
                transport=wazuh_transport,
            )
            if not raw_alerts:
                print(
                    f"No Wazuh alerts matched (min_level >= {min_level}, last {args.minutes} minutes)."
                )
                return 0
        else:
            raw_alerts = load_alerts(args.alert_file)

        init_db(db_path)

        results: list[TriageResult] = []
        for raw_alert in raw_alerts:
            result = triage_alert(
                raw_alert,
                min_rule_level=min_level,
                max_log_chars=config.max_log_chars,
                enable_external_enrich=config.enable_external_enrich,
                enrich_timeout=config.enrich_timeout,
            )

            cache_matched = False
            if not args.no_cache:
                cached = get_cached_result(db_path, result.fingerprint)
                if (
                    cached is not None
                    and cached.ai_eligible == result.ai_eligible
                    and cached.ai_status not in ("unavailable", "rejected")
                ):
                    result = apply_cached_ai(result, cached)
                    cache_matched = True

            if not cache_matched:
                if result.ai_eligible and not args.no_ai:
                    if not config.openrouter_api_key:
                        result = result.model_copy(
                            update={
                                "ai_status": "unavailable",
                                "validation_warnings": [
                                    *result.validation_warnings,
                                    "OPENROUTER_API_KEY not set",
                                ],
                            }
                        )
                    else:
                        ai_call = analyze_alert(
                            compressed_fields=result.compressed_fields,
                            api_key=config.openrouter_api_key,
                            models=config.openrouter_models,
                            timeout=config.openrouter_timeout,
                            transport=http_transport,
                        )
                        if ai_call.status == "ok" and ai_call.raw_text is not None:
                            ai_status, analysis, warnings = validate_and_ground(
                                ai_call.raw_text, result.compressed_fields
                            )
                            log_usage(
                                db_path=db_path,
                                fingerprint=result.fingerprint,
                                model=ai_call.model or "unknown",
                                prompt_tokens=ai_call.prompt_tokens,
                                completion_tokens=ai_call.completion_tokens,
                                status=ai_status,
                            )
                            result = result.model_copy(
                                update={
                                    "ai_status": ai_status,
                                    "ai_model": ai_call.model,
                                    "ai_analysis": (
                                        analysis.model_dump()
                                        if analysis is not None
                                        else None
                                    ),
                                    "validation_warnings": warnings,
                                }
                            )
                        else:
                            fallback_model = ai_call.model or (
                                config.openrouter_models[0]
                                if config.openrouter_models
                                else "unknown"
                            )
                            log_usage(
                                db_path=db_path,
                                fingerprint=result.fingerprint,
                                model=fallback_model,
                                prompt_tokens=ai_call.prompt_tokens,
                                completion_tokens=ai_call.completion_tokens,
                                status="unavailable",
                            )
                            warning_msg = (
                                ai_call.error or "OpenRouter analysis unavailable."
                            )
                            result = result.model_copy(
                                update={
                                    "ai_status": "unavailable",
                                    "ai_model": ai_call.model,
                                    "validation_warnings": [
                                        *result.validation_warnings,
                                        warning_msg,
                                    ],
                                }
                            )

                # Cache Hygiene: never cache transient API failures or rejected outputs.
                if not args.no_cache and result.ai_status not in (
                    "unavailable",
                    "rejected",
                ):
                    set_cached_result(
                        db_path,
                        result.fingerprint,
                        result.model_dump_json(),
                        config.cache_ttl_seconds,
                    )

            save_investigation(db_path, result)
            results.append(result)

        print(render_report(results, as_json=args.as_json))
        return 0
    except (FileNotFoundError, ValueError, OSError, RuntimeError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
