# 5. Threat Intelligence & Framework Mapping: Mapping an intrusion to ATT&CK

Code: `intel-attack@1/20251/2` · template intel-attack@1 · variant exfil · self-check: passed

You are preparing the intel section of an ongoing incident. Brightwater Credit Union subscribes to a commercial feed that includes old and shared indicators.

_MITRE ATT&CK® is a registered trademark of The MITRE Corporation. ATT&CK content © The MITRE Corporation, used under its terms of use._

## Exhibit A: Incident timeline (UTC), 2025-03-24

```text
 1  2025-03-21 11:52  External host 203.0.113.138 probed every port on the public web servers
 2  2025-03-23 11:52  A finance clerk opened a macro-enabled invoice attachment from an external sender
 3  2025-03-23 12:59  Word launched hidden PowerShell that downloaded a script from cdn-update.test
 4  2025-03-23 14:18  A scheduled task named UpdateCheck was created to relaunch the script at logon
 5  2025-03-23 15:37  The workstation sends HTTPS requests to cdn-update.test every 60 seconds
 6  2025-03-23 15:47  The attacker used a stolen admin password to open an RDP session to the file server
 7  2025-03-23 16:39  Finance archives are being uploaded to a cloud file-sharing service (still in progress)
```

## Exhibit B: Threat intelligence feed extract (as of 2025-03-24)

```text
 1  Indicator             Type    Confidence  Last seen   Tag
 2  --------------------  ------  ----------  ----------  ----------------
 3  192.0.2.6             ipv4    High        2025-03-21  C2
 4  203.0.113.138         ipv4    Medium      2025-02-12  scanner
 5  sync-service.invalid  domain  High        2025-02-26  phishing kit
 6  cdn-update.test       domain  High        2025-03-08  loader C2
 7  secure-docs.invalid   domain  Medium      2023-10-20  expired campaign
```

## Exhibit C: Local sightings (DNS and firewall, last 7 days)

```text
 1  Indicator            Seen by        Count
 2  -------------------  -------------  -----
 3  203.0.113.138        Edge firewall  67
 4  cdn-update.test      DNS resolver   21
 5  secure-docs.invalid  DNS resolver   267
 6  203.0.113.93         Edge firewall  6
```

## Task 1 (dropdown, 1 pt, Mapping to ATT&CK)

Map each behaviour from Exhibit A to the ATT&CK tactic that best describes the adversary’s goal.

Rows:
- The attacker used a stolen admin password to open an RDP session to the file server
- A scheduled task named UpdateCheck was created to relaunch the script at logon
- Word launched hidden PowerShell that downloaded a script from cdn-update.test
- A finance clerk opened a macro-enabled invoice attachment from an external sender

Choices:
- Initial Access
- Execution
- Persistence
- Defense Evasion
- Credential Access
- Lateral Movement
- Command and Control
- Exfiltration
- Impact

**Key:** The attacker used a stolen admin password to open an RDP session to the file server -> Lateral Movement; A scheduled task named UpdateCheck was created to relaunch the script at logon -> Persistence; Word launched hidden PowerShell that downloaded a script from cdn-update.test -> Execution; A finance clerk opened a macro-enabled invoice attachment from an external sender -> Initial Access

**Why:** A tactic is the adversary’s goal at that step (why), while the technique is how they achieved it. Read what each behaviour accomplishes, then name the goal.

**Per option / row:**
- The attacker used a stolen admin password to open an RDP session to the file server: Remote Services: Remote Desktop Protocol (T1021.001) serves Lateral Movement.
- A scheduled task named UpdateCheck was created to relaunch the script at logon: Scheduled Task/Job: Scheduled Task (T1053.005) serves Persistence: here the task exists to relaunch the script at logon.
- Word launched hidden PowerShell that downloaded a script from cdn-update.test: Command and Scripting Interpreter: PowerShell (T1059.001) serves Execution.
- A finance clerk opened a macro-enabled invoice attachment from an external sender: Phishing: Spearphishing Attachment (T1566.001) serves Initial Access.

**Hints:** 1) Ask what each step lets the attacker do next. 2) A scheduled task that relaunches code at logon is about staying, not running once.

**Takeaway:** Tactic = why; technique = how.

Evidence: A:2,6,3,4

## Task 2 (match, 1 pt, Mapping to ATT&CK)

Match each behaviour to its ATT&CK technique.

Rows:
- Word launched hidden PowerShell that downloaded a script from cdn-update.test
- A finance clerk opened a macro-enabled invoice attachment from an external sender
- A scheduled task named UpdateCheck was created to relaunch the script at logon

Choices:
- T1053.005 Scheduled Task/Job: Scheduled Task
- T1190 Exploit Public-Facing Application
- T1566.001 Phishing: Spearphishing Attachment
- T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder
- T1567 Exfiltration Over Web Service
- T1059.001 Command and Scripting Interpreter: PowerShell

**Key:** Word launched hidden PowerShell that downloaded a script from cdn-update.test -> T1059.001 Command and Scripting Interpreter: PowerShell; A finance clerk opened a macro-enabled invoice attachment from an external sender -> T1566.001 Phishing: Spearphishing Attachment; A scheduled task named UpdateCheck was created to relaunch the script at logon -> T1053.005 Scheduled Task/Job: Scheduled Task

**Why:** Each behaviour corresponds to one specific technique in the vetted list; sub-techniques (the .001 suffixes) name the exact method, such as PowerShell under Command and Scripting Interpreter.

**Per option / row:**
- Word launched hidden PowerShell that downloaded a script from cdn-update.test: Word launched hidden PowerShell that downloaded a script from cdn-update.test: T1059.001 Command and Scripting Interpreter: PowerShell.
- A finance clerk opened a macro-enabled invoice attachment from an external sender: A finance clerk opened a macro-enabled invoice attachment from an external sender: T1566.001 Phishing: Spearphishing Attachment.
- A scheduled task named UpdateCheck was created to relaunch the script at logon: A scheduled task named UpdateCheck was created to relaunch the script at logon: T1053.005 Scheduled Task/Job: Scheduled Task.

**Hints:** 1) Look for the tool or mechanism named in each behaviour. 2) Prefer the sub-technique that names that mechanism.

**Takeaway:** Map the observable method to the most specific technique you can defend.

Evidence: A:4,2,3

## Task 3 (order, 1 pt, Cyber Kill Chain order)

Order these events by Cyber Kill Chain phase, earliest phase first.

- The workstation sends HTTPS requests to cdn-update.test every 60 seconds
- Finance archives are being uploaded to a cloud file-sharing service
- A finance clerk opened a macro-enabled invoice attachment from an external sender
- Word launched hidden PowerShell that downloaded a script from cdn-update.test

**Key:** A finance clerk opened a macro-enabled invoice attachment from an external sender > Word launched hidden PowerShell that downloaded a script from cdn-update.test > The workstation sends HTTPS requests to cdn-update.test every 60 seconds > Finance archives are being uploaded to a cloud file-sharing service

**Why:** Delivery (the attachment), exploitation (code runs), command and control (beacons), then actions on objectives (exfiltration or encryption).

**Per option / row:**
- A finance clerk opened a macro-enabled invoice attachment from an external sender: This step belongs to the delivery phase of the Kill Chain.
- Word launched hidden PowerShell that downloaded a script from cdn-update.test: This step belongs to the exploitation phase of the Kill Chain.
- The workstation sends HTTPS requests to cdn-update.test every 60 seconds: This step belongs to the command and control phase of the Kill Chain.
- Finance archives are being uploaded to a cloud file-sharing service: This step belongs to the actions on objectives phase of the Kill Chain.

**Hints:** 1) What has to happen before code can run? 2) Actions on objectives always come last.

**Takeaway:** Kill Chain: recon, weaponize, deliver, exploit, install, C2, act.

Evidence: A:2,3,5,7

## Task 4 (match, 1 pt, Diamond Model)

Assign each item from this incident to its Diamond Model vertex.

Rows:
- The group tracked as TA-Quartz
- Brightwater Credit Union finance workstations
- The macro document and the PowerShell loader
- The domain cdn-update.test

Choices:
- Adversary
- Capability
- Infrastructure
- Victim

**Key:** The group tracked as TA-Quartz -> Adversary; Brightwater Credit Union finance workstations -> Victim; The macro document and the PowerShell loader -> Capability; The domain cdn-update.test -> Infrastructure

**Why:** Every intrusion event links an adversary, using a capability, over infrastructure, against a victim. Pivoting between vertices (for example from the C2 domain to other victims) finds related activity.

**Per option / row:**
- The group tracked as TA-Quartz: The threat actor behind the intrusion is the adversary vertex.
- Brightwater Credit Union finance workstations: The targeted organization and its assets are the victim vertex.
- The macro document and the PowerShell loader: Tools and malware used by the adversary are capabilities.
- The domain cdn-update.test: Domains and IPs used to deliver or control are infrastructure.

**Hints:** 1) Who, with what, over what, against whom? 2) Malware is a capability; a domain is infrastructure.

**Takeaway:** Diamond: adversary, capability, infrastructure, victim.

Evidence: A:3,5

## Walkthrough

1. Read Exhibit A and write the goal (tactic) next to each behaviour before choosing techniques.
2. For the Kill Chain, anchor on delivery (the attachment) and actions on objectives (the last harmful step).
3. Intersect Exhibit B with Exhibit C, then drop stale and low-confidence shared indicators.
4. Finance archives are being uploaded to a cloud file-sharing service is still in progress: contain it first.
5. Candidates lose points by mapping the scheduled task to Execution only, or by acting on stale feed hits.
