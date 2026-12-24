# Deterministic Wazuh Triage Report

---

## Alert Triage — Rule 5763 (Level 10)

### Deterministic Findings (Verified Alert Facts)
- **Alert ID:** 1734890001.1001
- **Timestamp:** 2026-12-22T20:15:00.000+0000
- **Rule:** `5763` — sshd: brute force trying to get access to the system.
- **Severity Level:** 10
- **Rule Groups:** syslog, sshd, authentication_failures
- **MITRE ATT&CK IDs:** T1110
- **Agent:** ubuntu-lab-01 (ID: 001, IP: 192.168.56.10)
- **Fingerprint (SHA-256):** `22920973b84f23284046a780b909550f52ba5d0163f7b2105b2889ebe8a79872`
- **Cache Hit:** Yes

### Extracted Indicators (Deterministic)
- **Primary Indicator:** `185.220.101.42`
- **srcip:** `185.220.101.42`
- **srcuser:** `admin`

### Enrichment (Deterministic)
- **ip_classifications:** srcip=`public`, agent_ip=`private`
- **network_direction:** `external_inbound`
- **privileged_user_involved:** `True`
- **external_enrichment:** `disabled`

### Compressed Alert Summary (Redacted)
- `id`: 1734890001.1001
- `timestamp`: 2026-12-22T20:15:00.000+0000
- `rule.id`: 5763
- `rule.level`: 10
- `rule.description`: sshd: brute force trying to get access to the system.
- `rule.groups`: syslog, sshd, authentication_failures
- `rule.mitre.id`: T1110
- `agent.id`: 001
- `agent.name`: ubuntu-lab-01
- `agent.ip`: 192.168.56.10
- `data.srcip`: 185.220.101.42
- `data.srcport`: 54321
- `data.srcuser`: admin
- `full_log`: Dec 22 20:15:00 ubuntu-lab-01 sshd[4120]: Failed password for admin from 185.220.101.42 port 54321 ssh2 password=[REDACTED]

### AI Analysis Status (Separate from Deterministic Findings)
- **AI Eligible:** Yes
- **AI Status:** `ok`
- **AI Model:** `nvidia/nemotron-3.5-lightning:free`

#### AI Triage Assessment (Advisory — Verify Against Evidence)
- **Summary:** A SSH brute force attempt was detected targeting the admin account on ubuntu-lab-01. The connection originated from 185.220.101.42.
- **Hypotheses:**
  1. Brute force SSH attack targeting admin account *(Confidence: `high`)*
     - Evidence Quotes: `sshd: brute force trying to get access to the system.`
  2. External IP 185.220.101.42 is attempting SSH login as admin *(Confidence: `high`)*
     - Evidence Quotes: `Failed password for admin from 185.220.101.42 port 54321 ssh2 password=[REDACTED]`
- **MITRE Techniques (AI Suggested):** T1110
- **Missing Evidence:**
  - Password value was redacted in the source log
  - Outcome of the authentication attempt is unknown
  - Destination port for the SSH connection is not specified in the alert
- **Recommended Next Checks (Manual):**
  - Correlate source IP 185.220.101.42 with other security alerts
  - Review authentication logs for ubuntu-lab-01 around 2026-12-22T20:15:00.000+0000
  - Check for repeated SSH brute force events from the same source IP

---

## Alert Triage — Rule 5501 (Level 3)

### Deterministic Findings (Verified Alert Facts)
- **Alert ID:** 1734890002.1002
- **Timestamp:** 2026-12-22T20:16:00.000+0000
- **Rule:** `5501` — PAM: Login session opened.
- **Severity Level:** 3
- **Rule Groups:** pam, syslog, authentication_success
- **MITRE ATT&CK IDs:** None
- **Agent:** ubuntu-lab-01 (ID: 001, IP: 192.168.56.10)
- **Fingerprint (SHA-256):** `e21a8499f7f810be3c424d4be67c7052ed5558da2568e0a3a3b598129db38d1a`
- **Cache Hit:** Yes

### Extracted Indicators (Deterministic)
- **Primary Indicator:** `labuser`
- **dstuser:** `labuser`

### Enrichment (Deterministic)
- **ip_classifications:** agent_ip=`private`
- **privileged_user_involved:** `False`
- **external_enrichment:** `disabled`

### Compressed Alert Summary (Redacted)
- `id`: 1734890002.1002
- `timestamp`: 2026-12-22T20:16:00.000+0000
- `rule.id`: 5501
- `rule.level`: 3
- `rule.description`: PAM: Login session opened.
- `rule.groups`: pam, syslog, authentication_success
- `agent.id`: 001
- `agent.name`: ubuntu-lab-01
- `agent.ip`: 192.168.56.10
- `data.dstuser`: labuser
- `full_log`: Dec 22 20:16:00 ubuntu-lab-01 sudo: pam_unix(sudo:session): session opened for user labuser

### AI Analysis Status (Separate from Deterministic Findings)
- **AI Eligible:** No
- **AI Status:** `skipped`

---

## Alert Triage — Rule 100001 (Level 8)

### Deterministic Findings (Verified Alert Facts)
- **Alert ID:** 1734890003.1003
- **Timestamp:** 2026-12-22T20:17:00.000+0000
- **Rule:** `100001` — Custom test rule with minimal fields.
- **Severity Level:** 8
- **Rule Groups:** None
- **MITRE ATT&CK IDs:** None
- **Agent:** win-lab-02 (ID: 002, IP: N/A)
- **Fingerprint (SHA-256):** `8eea56a323573c8a8367a061bc98c1223c5a9316d92939776cf1b9c435dc03aa`
- **Cache Hit:** Yes

### Extracted Indicators (Deterministic)
- **Primary Indicator:** `none`
- No additional IOCs extracted.

### Enrichment (Deterministic)
- **external_enrichment:** `disabled`

### Compressed Alert Summary (Redacted)
- `id`: 1734890003.1003
- `timestamp`: 2026-12-22T20:17:00.000+0000
- `rule.id`: 100001
- `rule.level`: 8
- `rule.description`: Custom test rule with minimal fields.
- `agent.id`: 002
- `agent.name`: win-lab-02

### AI Analysis Status (Separate from Deterministic Findings)
- **AI Eligible:** Yes
- **AI Status:** `ok`
- **AI Model:** `nvidia/nemotron-3.5-lightning:free`

#### AI Triage Assessment (Advisory — Verify Against Evidence)
- **Summary:** A custom test rule (ID 100001) at level 8 was triggered on agent win-lab-02 (ID 002) at 2026-12-22T20:17:00.000+0000. The rule description states Custom test rule with minimal fields.
- **Hypotheses:**
  1. The alert may be a scheduled test or false positive due to minimal rule fields. *(Confidence: `low`)*
     - Evidence Quotes: `Custom test rule with minimal fields.`
- **MITRE Techniques (AI Suggested):** None
- **Missing Evidence:**
  - No process execution details
  - No network connection indicators
  - No user account information
  - No command line arguments
  - No file hashes
- **Recommended Next Checks (Manual):**
  - Verify if this is a legitimate test event by checking agent configuration
  - Review Wazuh manager logs for additional context around the timestamp
  - Check for correlated alerts from the same agent
  - Confirm rule intent with asset owner
