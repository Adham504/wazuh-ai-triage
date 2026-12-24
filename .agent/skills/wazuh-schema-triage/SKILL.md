---
name: wazuh-schema-triage
description: Use when editing ingest.py, triage.py, or report.py to parse Wazuh alerts, compress payloads, redact secrets, and compute fingerprints.
---

# Wazuh Schema & Deterministic Triage

## Core Alert Fields to Extract (Safe `.get()` Access Only)
Wazuh alerts vary by decoder. Never assume optional keys exist.
- Identity: `id`, `timestamp`
- Rule: `rule.id`, `rule.level`, `rule.description`, `rule.groups`, `rule.mitre.id`
- Agent: `agent.id`, `agent.name`, `agent.ip`
- Network/Auth: `data.srcip`, `data.dstip`, `data.srcport`, `data.dstport`, `data.srcuser`, `data.dstuser`
- Host/Process/FIM: `data.win.eventdata.commandLine`, `data.win.eventdata.image`, `data.command`, `syscheck.path`, `syscheck.sha256_after`
- Raw Log: `full_log` (truncate to max 400 chars)

## Payload Compression (Before AI Call)
- Drop noisy fields: `manager`, `cluster`, `decoder`, `input`, `predecoder`, empty/null values.
- Output a compact flat/shallow dict containing only non-empty extracted fields.

## Basic Secret Redaction
Before passing text to AI or saving external payloads, mask obvious secrets via regex:
- `password=`, `passwd=`, `token=`, `api_key=`, `Authorization: Bearer ...` -> replace value with `[REDACTED]`.

## Deterministic Fingerprint (For SQLite Cache)
- Compute `sha256` over a normalized tuple: `(rule.id, agent.name, primary_indicator)`.
- `primary_indicator`: first non-empty of `[srcip, command/commandLine, syscheck.path, srcuser, "none"]`.
- NEVER include `timestamp` or alert `id` in the fingerprint.

## Gating Rule
- If `rule.level < min_rule_level`: skip AI (`ai_status = "skipped"`), return deterministic report only.