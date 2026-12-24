"""Deterministic local enrichment for Wazuh alerts (zero network calls by default)."""

import ipaddress
from typing import Any

_WELL_KNOWN_PORTS: dict[str, str] = {
    "21": "ftp",
    "22": "ssh",
    "23": "telnet",
    "25": "smtp",
    "53": "dns",
    "80": "http",
    "110": "pop3",
    "143": "imap",
    "443": "https",
    "445": "smb",
    "3306": "mysql",
    "3389": "rdp",
    "5432": "postgresql",
    "5985": "winrm",
    "5986": "winrm-ssl",
    "8080": "http-alt",
    "8443": "https-alt",
}

_PRIVILEGED_USERS: frozenset[str] = frozenset(
    {"root", "admin", "administrator", "system", "nt authority\\system"}
)


def classify_ip(ip: str | None) -> str:
    """Classify an IP address string using Python's stdlib ipaddress module.

    Returns one of: "loopback", "link_local", "private", "public", "unknown".
    """
    if not isinstance(ip, str) or not ip.strip():
        return "unknown"

    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return "unknown"

    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_private:
        return "private"
    if addr.is_global:
        return "public"
    return "unknown"


def _external_enrichment_stub(
    iocs: dict[str, str], timeout: float
) -> dict[str, Any]:
    """Gated stub for optional future external enrichment providers (offline no-op)."""
    return {
        "status": "stub",
        "timeout_seconds": timeout,
        "checked_iocs": sorted(iocs.keys()),
    }


def enrich_alert(
    iocs: dict[str, str],
    compressed_fields: dict[str, Any],
    enable_external: bool = False,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Build compact deterministic enrichment context for an alert.

    Performs local-only checks by default (zero network calls).
    """
    safe_iocs = iocs if isinstance(iocs, dict) else {}
    safe_fields = compressed_fields if isinstance(compressed_fields, dict) else {}

    enrichment: dict[str, Any] = {}

    ip_sources = {
        "srcip": safe_iocs.get("srcip") or safe_fields.get("data.srcip"),
        "dstip": safe_iocs.get("dstip") or safe_fields.get("data.dstip"),
        "agent_ip": safe_fields.get("agent.ip"),
    }
    ip_classifications: dict[str, str] = {}
    for label, raw_ip in ip_sources.items():
        if isinstance(raw_ip, str) and raw_ip.strip():
            ip_classifications[label] = classify_ip(raw_ip)

    if ip_classifications:
        enrichment["ip_classifications"] = ip_classifications

    srcip_class = ip_classifications.get("srcip")
    if srcip_class == "public":
        enrichment["network_direction"] = "external_inbound"
    elif srcip_class in ("private", "loopback", "link_local"):
        enrichment["network_direction"] = "internal"
    elif srcip_class == "unknown":
        enrichment["network_direction"] = "unknown"

    dstport = safe_fields.get("data.dstport")
    if dstport is not None:
        service = _WELL_KNOWN_PORTS.get(str(dstport).strip())
        if service:
            enrichment["dst_service"] = service

    users = [
        user
        for user in (
            safe_iocs.get("srcuser") or safe_fields.get("data.srcuser"),
            safe_iocs.get("dstuser") or safe_fields.get("data.dstuser"),
        )
        if isinstance(user, str) and user.strip()
    ]
    if users:
        enrichment["privileged_user_involved"] = any(
            user.strip().lower() in _PRIVILEGED_USERS for user in users
        )

    if enable_external:
        enrichment["external_enrichment"] = _external_enrichment_stub(
            safe_iocs, timeout=timeout
        )
    else:
        enrichment["external_enrichment"] = "disabled"

    return enrichment
