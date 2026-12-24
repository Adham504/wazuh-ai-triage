"""Shared offline Wazuh alert fixtures for unit tests."""

import sys
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

_HIGH_SEVERITY_ALERT: dict[str, Any] = {
    "id": "1734900000.12345",
    "timestamp": "2026-12-22T20:15:00.000+0000",
    "manager": {"name": "wazuh-manager-01"},
    "cluster": {"name": "lab-cluster", "node": "node-1"},
    "decoder": {"name": "sshd", "parent": "sshd"},
    "input": {"type": "log"},
    "predecoder": {"program_name": "sshd", "hostname": "web-01"},
    "rule": {
        "id": "5763",
        "level": 10,
        "description": "sshd: brute force trying to get access to the system.",
        "groups": ["syslog", "sshd", "authentication_failures"],
        "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]},
    },
    "agent": {
        "id": "001",
        "name": "web-01",
        "ip": "10.0.0.15",
    },
    "data": {
        "srcip": "203.0.113.42",
        "dstip": "10.0.0.15",
        "srcport": "54321",
        "dstport": "22",
        "srcuser": "admin",
        "dstuser": "",
    },
    "full_log": "Dec 22 20:15:00 web-01 sshd[1234]: Failed password for admin from 203.0.113.42 port 54321 ssh2",
}

_LOW_SEVERITY_ALERT: dict[str, Any] = {
    "id": "1734900100.99999",
    "timestamp": "2026-12-22T20:16:00.000+0000",
    "rule": {
        "id": "5715",
        "level": 3,
        "description": "sshd: authentication succeeded.",
        "groups": ["syslog", "sshd", "authentication_success"],
    },
    "agent": {
        "id": "001",
        "name": "web-01",
        "ip": "10.0.0.15",
    },
    "data": {
        "srcip": "198.51.100.10",
        "dstuser": "deploy",
    },
    "full_log": "Dec 22 20:16:00 web-01 sshd[1239]: Accepted publickey for deploy from 198.51.100.10 port 51000 ssh2",
}

_SPARSE_ALERT: dict[str, Any] = {
    "rule": {
        "id": "100001",
        "level": 8,
    },
    "manager": {"name": "wazuh-manager-01"},
    "data": None,
}


@pytest.fixture
def high_severity_alert() -> dict[str, Any]:
    """Return a fresh copy of a realistic high-severity Wazuh alert."""
    return deepcopy(_HIGH_SEVERITY_ALERT)


@pytest.fixture
def low_severity_alert() -> dict[str, Any]:
    """Return a fresh copy of a low-severity Wazuh alert below the AI gate."""
    return deepcopy(_LOW_SEVERITY_ALERT)


@pytest.fixture
def sparse_alert() -> dict[str, Any]:
    """Return a fresh copy of a minimal alert missing optional sections."""
    return deepcopy(_SPARSE_ALERT)
