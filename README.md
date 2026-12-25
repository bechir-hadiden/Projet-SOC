# Enterprise SOC Lab

**Detection, correlation and response platform — SIEM / NIDS / Threat Intelligence / Automated response.**

Defensive security environment implementing the full chain of a SOC: event collection (HIDS), signature-based network detection (NIDS), alert correlation, Threat Intelligence enrichment, and automated response. Every capability is validated by a real attack scenario, with proof of execution and proof of detection.

![Architecture](screenshots/01-architecture.png)

## Table of contents

- [Technical environment](#technical-environment)
- [Security stack](#security-stack)
- [Implemented modules](#implemented-modules)
- [Validation scenarios](#validation-scenarios)
- [MITRE ATT&CK coverage](#mitre-attck-coverage)
- [Known limitations](#known-limitations)
- [Technical takeaways](#technical-takeaways)
- [Repository structure](#repository-structure)
- [Roadmap](#roadmap)

## Technical environment

| Host | Role | Components |
|---|---|---|
| Ubuntu Server (`vm1-application-server`) | Exposed target + SOC platform | Wazuh Manager, Wazuh Indexer, Wazuh Dashboard, Suricata, CrowdSec (agent + bouncer) |
| Windows 10 (`win10-roberto`) | Monitored host (agent) | Sysmon, Wazuh Agent |
| Kali Linux | Attacker host | Nmap, Hydra |
| VirusTotal / URLhaus (abuse.ch) | External sources | Reputation API (hash, IP, domains) |

Agent-to-manager communication runs on the standard Wazuh port (1514/tcp). Suricata operates in passive capture on the server's network interface and logs in `eve.json` format (ingested by Wazuh as a `localfile` with `log_format: json`).

## Security stack

| Component | Function | Type |
|---|---|---|
| **Wazuh** (Manager / Indexer / Dashboard) | Log aggregation, rule engine, correlation, visualization | SIEM / EDR |
| **Sysmon** | Process creation, network and file-access telemetry on the Windows host | HIDS (source) |
| **Suricata** | Signature-based network detection (Emerging Threats ruleset) | NIDS |
| **CrowdSec** | Behavioral detection via scenarios (YAML) + blocking via `iptables` bouncer | Detection + response |
| **VirusTotal** | Hash-based enrichment (FIM) — 70+ antivirus engines | Threat Intelligence |
| **URLhaus (abuse.ch)** | Network indicator-of-compromise feed (IP / domains) | Threat Intelligence |

## Implemented modules

| Module | Status | Technical reference | Evidence |
|---|---|---|---|
| Wazuh SIEM (manager / indexer / dashboard) | ✅ | `configs/wazuh/ossec.conf` | `screenshots/` |
| Sysmon collection (Windows agent) | ✅ | `localfile` → `Microsoft-Windows-Sysmon/Operational` (eventchannel) | — |
| NIDS detection — network reconnaissance | ✅ | ET rule `86601` (Suricata ruleset) | `02-nmap-scan.png`, `03-suricata-detection.png` |
| Behavioral detection — SSH brute force | ✅ | Scenario `crowdsecurity/ssh-bf` | `05-crowdsec-ban.png` |
| Custom Wazuh correlation rule (mshta → PowerShell) | ✅ | Custom rule `100100`, level 12 | `04-custom-rule-hit.png`, `configs/wazuh/local_rules.xml` |
| Threat Intelligence — VirusTotal (FIM + hash) | ✅ | Rule `87105` | `06-virustotal-eicar.png` |
| Threat Intelligence — URLhaus (network IOCs) | ✅ | Custom rules `100101` (IP, level 12), `100102` (domain, level 10) | `configs/wazuh/local_rules.xml` |

## Validation scenarios

### 1. Network reconnaissance (T1595)
```
nmap -sT 192.168.x.x        # simple connect() scan
nmap -sS -T4 -p 1-65535 -sV 192.168.x.x   # aggressive scan
```
A simple scan is logged by Suricata (`event_type:"flow"`) without triggering an alert — the traffic is captured but matches no signature. A multi-port scan with version detection triggers the `ET SCAN Possible Nmap User-Agent Observed` signature (`event_type:"alert"`, rule.id `86601`).

**Technical takeaway**: network capture (flow) and detection (alert) are two distinct events in Suricata; the absence of an alert on a captured flow does not indicate a tooling gap, it indicates traffic below the signature threshold.

### 2. SSH brute force (T1110)
Dictionary attack (Hydra) against the SSH service (22/tcp). Detected by the `crowdsecurity/ssh-bf` scenario, blocking decision enforced by the `iptables` bouncer (`cscli decisions list`).

Two configuration defects were diagnosed and fixed during implementation:
- missing `labels: type: syslog` in the CrowdSec acquisition config (`acquis.d/setup.sshd.yaml`), preventing `/var/log/auth.log` from being parsed;
- the default `crowdsecurity/whitelists` parser exempting RFC 1918 ranges by default, neutralizing detection in a lab environment (attacker on the same private network).

### 3. Suspicious execution — living-off-the-land (T1218.005 → T1059.001)
Simulation of a `.hta` file triggering PowerShell execution via `mshta.exe` (`parentImage` / `image` in Sysmon Event ID 1). Since this pattern is not covered by any native Wazuh rule, a dedicated correlation rule was written:

```xml
<rule id="100100" level="12">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.parentImage" type="pcre2">(?i)mshta\.exe</field>
  <field name="win.eventdata.image" type="pcre2">(?i)powershell\.exe</field>
  <description>Suspicious: mshta.exe spawned PowerShell - possible malicious HTA execution</description>
  <mitre><id>T1218.005</id><id>T1059.001</id></mitre>
</rule>
```

### 4. Threat Intelligence
- **VirusTotal**: EICAR test file detected by 62 antivirus engines via hash-based enrichment (FIM, rule `87105`).
- **URLhaus/abuse.ch**: indicators of compromise (IP and domains) imported and converted into CDB lists, correlated by rules `100101` (IP) and `100102` (domain).

## MITRE ATT&CK coverage

| Tactic | Technique | Detection | Evidence |
|---|---|---|---|
| Reconnaissance | T1595 — Active Scanning | Suricata (NIDS) | `03-suricata-detection.png` |
| Credential Access | T1110 — Brute Force | CrowdSec (scenario `ssh-bf`) | `05-crowdsec-ban.png` |
| Defense Evasion | T1218.005 — System Binary Proxy Execution (Mshta) | Wazuh rule `100100` | `04-custom-rule-hit.png` |
| Execution | T1059.001 — Command and Scripting Interpreter (PowerShell) | Wazuh rule `100100` | `04-custom-rule-hit.png` |

## Known limitations

Documented in detail in [`docs/limitations.md`](docs/limitations.md). Main point: Windows Active Response (`netsh`, `location: defined-agent`) could not be conclusively validated — the Windows host was joined to an external Active Directory domain (`lab.local`) whose group policy enforced NLA negotiation, interfering with the RDP brute-force test independently of the Wazuh configuration.

## Technical takeaways

- **Capture ≠ detection**: a network flow logged by a NIDS does not imply a signature match; the two are distinct events to verify separately.
- **Layered diagnosis**: a seemingly complex symptom (persistent RDP failure) can result from the stacking of several independent, elementary causes rather than a single root cause.
- **Validation through multiple proofs**: a security mechanism (blocking, detection) should only be considered operational after verification from several independent sources (logs, active decisions, observed behavior), never from a single signal.
- **A correlation rule carries no judgment**: it executes deterministic pattern-matching on defined fields; the detection logic comes entirely from the analyst who designs it.

## Repository structure

```
enterprise-soc-lab/
├── README.md
├── docs/
│   └── limitations.md
├── configs/
│   ├── wazuh/
│   │   ├── ossec.conf
│   │   └── local_rules.xml
│   └── crowdsec/
│       └── acquis.d/
│           └── setup.sshd.yaml
└── screenshots/
    ├── 01-architecture.png
    ├── 02-nmap-scan.png
    ├── 03-suricata-detection.png
    ├── 04-custom-rule-hit.png
    ├── 05-crowdsec-ban.png
    └── 06-virustotal-eicar.png
```

## Roadmap

- Network segmentation with pfSense/OPNsense (LAN / DMZ zones).
- Dedicated Active Directory integration (accounts, GPO) in an environment isolated from the current lab.
- Incident response automation via SOAR (Shuffle + TheHive).
