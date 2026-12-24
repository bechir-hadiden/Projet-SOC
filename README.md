# Enterprise SOC Lab

**Plateforme de détection, corrélation et réponse — SIEM / NIDS / Threat Intelligence / Response automatisée.**

Environnement de sécurité défensive implémentant la chaîne complète d'un SOC : collecte d'événements (HIDS), détection réseau par signatures (NIDS), corrélation d'alertes, enrichissement par Threat Intelligence et réponse automatisée. Chaque capacité est validée par un scénario d'attaque réel, avec preuve d'exécution et de détection.

![Architecture](screenshots/01-architecture.png)

## Sommaire

- [Environnement technique](#environnement-technique)
- [Stack de sécurité](#stack-de-sécurité)
- [Modules implémentés](#modules-implémentés)
- [Scénarios de validation](#scénarios-de-validation)
- [Couverture MITRE ATT&CK](#couverture-mitre-attck)
- [Limitations connues](#limitations-connues)
- [Enseignements techniques](#enseignements-techniques)
- [Structure du dépôt](#structure-du-dépôt)
- [Perspectives](#perspectives)

## Environnement technique

| Hôte | Rôle | Composants |
|---|---|---|
| Ubuntu Server (`vm1-application-server`) | Cible exposée + plateforme SOC | Wazuh Manager, Wazuh Indexer, Wazuh Dashboard, Suricata, CrowdSec (agent + bouncer) |
| Windows 10 (`win10-roberto`) | Poste surveillé (agent) | Sysmon, Wazuh Agent |
| Kali Linux | Poste attaquant | Nmap, Hydra |
| VirusTotal / URLhaus (abuse.ch) | Sources externes | API de réputation (hash, IP, domaines) |

Communication agent → manager sur le port standard Wazuh (1514/tcp). Suricata opère en capture passive sur l'interface réseau du serveur et journalise au format `eve.json` (ingéré par Wazuh comme `localfile` en `log_format: json`).

## Stack de sécurité

| Composant | Fonction | Type |
|---|---|---|
| **Wazuh** (Manager / Indexer / Dashboard) | Agrégation de logs, moteur de règles, corrélation, visualisation | SIEM / EDR |
| **Sysmon** | Télémétrie de création de processus, réseau et accès fichiers sur l'hôte Windows | HIDS (source) |
| **Suricata** | Détection réseau par signatures (ruleset Emerging Threats) | NIDS |
| **CrowdSec** | Détection comportementale par scénarios (YAML) + blocage via bouncer `iptables` | Détection + réponse |
| **VirusTotal** | Enrichissement par hash (FIM) — 70+ moteurs antivirus | Threat Intelligence |
| **URLhaus (abuse.ch)** | Flux d'indicateurs de compromission réseau (IP / domaines) | Threat Intelligence |

## Modules implémentés

| Module | Statut | Référence technique | Preuve |
|---|---|---|---|
| SIEM Wazuh (manager / indexer / dashboard) | ✅ | `configs/wazuh/ossec.conf` | `screenshots/` |
| Collecte Sysmon (agent Windows) | ✅ | `localfile` → `Microsoft-Windows-Sysmon/Operational` (eventchannel) | — |
| Détection NIDS — reconnaissance réseau | ✅ | Règle ET `86601` (ruleset Suricata) | `02-nmap-scan.png`, `03-suricata-detection.png` |
| Détection comportementale — brute force SSH | ✅ | Scénario `crowdsecurity/ssh-bf` | `05-crowdsec-ban.png` |
| Règle de corrélation Wazuh (mshta → PowerShell) | ✅ | Règle custom `100100`, niveau 12 | `04-custom-rule-hit.png`, `configs/wazuh/local_rules.xml` |
| Threat Intelligence — VirusTotal (FIM + hash) | ✅ | Règle `87105` | `06-virustotal-eicar.png` |
| Threat Intelligence — URLhaus (IOC réseau) | ✅ | Règles custom `100101` (IP, niv. 12), `100102` (domaine, niv. 10) | `configs/wazuh/local_rules.xml` |

## Scénarios de validation

### 1. Reconnaissance réseau (T1595)
```
nmap -sT 192.168.x.x        # scan connect() simple
nmap -sS -T4 -p 1-65535 -sV 192.168.x.x   # scan agressif
```
Un scan simple est journalisé par Suricata (`event_type:"flow"`) sans déclencher d'alerte — le trafic est capturé mais ne correspond à aucune signature. Un scan multi-ports avec détection de version déclenche la signature `ET SCAN Possible Nmap User-Agent Observed` (`event_type:"alert"`, rule.id `86601`).

**Constat technique** : la capture réseau (flow) et la détection (alert) sont deux événements distincts dans Suricata ; l'absence d'alerte sur un flow capturé n'indique pas une lacune de l'outil mais un trafic sous le seuil de signature.

### 2. Brute force SSH (T1110)
Attaque par dictionnaire (Hydra) contre le service SSH (22/tcp). Détection par le scénario `crowdsecurity/ssh-bf`, décision de blocage appliquée par le bouncer `iptables` (`cscli decisions list`).

Deux défauts de configuration ont été diagnostiqués et corrigés durant l'implémentation :
- absence du label `labels: type: syslog` dans l'acquisition CrowdSec (`acquis.d/setup.sshd.yaml`), empêchant le parsing de `/var/log/auth.log` ;
- parser `crowdsecurity/whitelists` exemptant par défaut les plages RFC 1918, neutralisant la détection en environnement de lab (attaquant sur le même réseau privé).

### 3. Exécution suspecte — living-off-the-land (T1218.005 → T1059.001)
Simulation d'un fichier `.hta` déclenchant l'exécution de PowerShell via `mshta.exe` (`parentImage` / `image` dans Sysmon Event ID 1). Ce pattern n'étant couvert par aucune règle Wazuh native, une règle de corrélation dédiée a été écrite :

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
- **VirusTotal** : fichier de test EICAR détecté par 62 moteurs antivirus via enrichissement par hash (FIM, règle `87105`).
- **URLhaus/abuse.ch** : indicateurs de compromission (IP et domaines) importés et convertis en listes CDB, corrélés par les règles `100101` (IP) et `100102` (domaine).

## Couverture MITRE ATT&CK

| Tactique | Technique | Détection | Preuve |
|---|---|---|---|
| Reconnaissance | T1595 — Active Scanning | Suricata (NIDS) | `03-suricata-detection.png` |
| Credential Access | T1110 — Brute Force | CrowdSec (scénario `ssh-bf`) | `05-crowdsec-ban.png` |
| Defense Evasion | T1218.005 — System Binary Proxy Execution (Mshta) | Règle Wazuh `100100` | `04-custom-rule-hit.png` |
| Execution | T1059.001 — Command and Scripting Interpreter (PowerShell) | Règle Wazuh `100100` | `04-custom-rule-hit.png` |

## Limitations connues

Documentées en détail dans [`docs/limitations.md`](docs/limitations.md). Point principal : l'Active Response Windows (`netsh`, `location: defined-agent`) n'a pas pu être validée de façon concluante — l'hôte Windows était rattaché à un domaine Active Directory externe (`lab.local`) dont la stratégie de groupe imposait la négociation NLA, interférant avec le test de brute force RDP indépendamment de la configuration Wazuh.

## Enseignements techniques

- **Capture ≠ détection** : un flux réseau journalisé par un NIDS n'implique pas une correspondance de signature ; les deux sont des événements distincts à vérifier séparément.
- **Diagnostic en couches** : un symptôme en apparence complexe (échec RDP persistant) peut résulter de la superposition de plusieurs causes élémentaires indépendantes, plutôt que d'une cause unique.
- **Validation par preuves multiples** : un mécanisme de sécurité (blocage, détection) ne doit être considéré comme opérationnel qu'après vérification par plusieurs sources indépendantes (logs, décisions actives, comportement observé), jamais sur un seul signal.
- **Une règle de corrélation ne porte aucun jugement** : elle exécute un pattern-matching déterministe sur des champs définis ; la logique de détection provient entièrement de l'analyste qui la conçoit.

## Structure du dépôt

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

## Perspectives

- Segmentation réseau avec pfSense/OPNsense (zones LAN / DMZ).
- Intégration Active Directory dédiée (comptes, GPO) dans un environnement isolé du lab actuel.
- Automatisation de la réponse à incident via SOAR (Shuffle + TheHive).
