"""Render deterministic triage results and optional AI analysis into Markdown or JSON."""

import json

from triage import TriageResult


def format_markdown(result: TriageResult) -> str:
    """Format a single TriageResult as a clearly labeled Markdown report."""
    lines: list[str] = [
        f"## Alert Triage — Rule {result.rule_id} (Level {result.rule_level})",
        "",
        "### Deterministic Findings (Verified Alert Facts)",
        f"- **Alert ID:** {result.alert_id or 'N/A'}",
        f"- **Timestamp:** {result.timestamp or 'N/A'}",
        f"- **Rule:** `{result.rule_id}` — {result.rule_description}",
        f"- **Severity Level:** {result.rule_level}",
        f"- **Rule Groups:** {', '.join(result.rule_groups) if result.rule_groups else 'None'}",
        f"- **MITRE ATT&CK IDs:** {', '.join(result.mitre_ids) if result.mitre_ids else 'None'}",
        f"- **Agent:** {result.agent_name} (ID: {result.agent_id or 'N/A'}, IP: {result.agent_ip or 'N/A'})",
        f"- **Fingerprint (SHA-256):** `{result.fingerprint}`",
        f"- **Cache Hit:** {'Yes' if result.cache_hit else 'No'}",
        "",
        "### Extracted Indicators (Deterministic)",
        f"- **Primary Indicator:** `{result.primary_indicator}`",
    ]

    if result.iocs:
        for key, value in result.iocs.items():
            lines.append(f"- **{key}:** `{value}`")
    else:
        lines.append("- No additional IOCs extracted.")

    lines.extend(["", "### Enrichment (Deterministic)"])
    if result.enrichment:
        for key, value in result.enrichment.items():
            if isinstance(value, dict):
                summary = ", ".join(f"{k}=`{v}`" for k, v in value.items())
                lines.append(f"- **{key}:** {summary}")
            elif isinstance(value, list):
                summary = ", ".join(f"`{item}`" for item in value) if value else "None"
                lines.append(f"- **{key}:** {summary}")
            else:
                lines.append(f"- **{key}:** `{value}`")
    else:
        lines.append("- Status: No enrichment data available")

    lines.extend(["", "### Compressed Alert Summary (Redacted)"])
    if result.compressed_fields:
        for key, value in result.compressed_fields.items():
            rendered = ", ".join(value) if isinstance(value, list) else str(value)
            lines.append(f"- `{key}`: {rendered}")
    else:
        lines.append("- No non-empty fields extracted.")

    lines.extend(
        [
            "",
            "### AI Analysis Status (Separate from Deterministic Findings)",
            f"- **AI Eligible:** {'Yes' if result.ai_eligible else 'No'}",
            f"- **AI Status:** `{result.ai_status}`",
        ]
    )

    if result.ai_model:
        lines.append(f"- **AI Model:** `{result.ai_model}`")

    if result.validation_warnings:
        lines.extend(["", "#### Validation Warnings"])
        for warning in result.validation_warnings:
            lines.append(f"- **WARNING:** {warning}")

    if result.ai_analysis:
        analysis = result.ai_analysis
        lines.extend(
            [
                "",
                "#### AI Triage Assessment (Advisory — Verify Against Evidence)",
                f"- **Summary:** {analysis.get('summary', 'N/A')}",
            ]
        )

        hypotheses = analysis.get("hypotheses") or []
        lines.append("- **Hypotheses:**")
        if hypotheses:
            for idx, hyp in enumerate(hypotheses, start=1):
                statement = hyp.get("statement", "")
                confidence = hyp.get("confidence", "unknown")
                quotes = hyp.get("evidence_quotes") or []
                lines.append(f"  {idx}. {statement} *(Confidence: `{confidence}`)*")
                if quotes:
                    quoted_str = ", ".join(f"`{q}`" for q in quotes)
                    lines.append(f"     - Evidence Quotes: {quoted_str}")
                else:
                    lines.append("     - Evidence Quotes: None provided")
        else:
            lines.append("  - None provided.")

        mitre = analysis.get("mitre_techniques") or []
        lines.append(
            f"- **MITRE Techniques (AI Suggested):** {', '.join(mitre) if mitre else 'None'}"
        )

        missing = analysis.get("missing_evidence") or []
        lines.append("- **Missing Evidence:**")
        if missing:
            for item in missing:
                lines.append(f"  - {item}")
        else:
            lines.append("  - None noted.")

        next_checks = analysis.get("next_checks") or []
        lines.append("- **Recommended Next Checks (Manual):**")
        if next_checks:
            for step in next_checks:
                lines.append(f"  - {step}")
        else:
            lines.append("  - None provided.")

    return "\n".join(lines)


def format_json(results: list[TriageResult]) -> str:
    """Serialize one or more TriageResult models to pretty-printed JSON."""
    if len(results) == 1:
        return json.dumps(results[0].model_dump(), indent=2)
    return json.dumps([item.model_dump() for item in results], indent=2)


def render_report(results: list[TriageResult], as_json: bool = False) -> str:
    """Render triage results as Markdown (default) or JSON."""
    if as_json:
        return format_json(results)

    header = "# Deterministic Wazuh Triage Report"
    sections = [format_markdown(result) for result in results]
    return "\n\n---\n\n".join([header, *sections])
