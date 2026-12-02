# 5. Threat Intelligence & Framework Mapping: Mapping an intrusion to ATT&CK

Code: `intel-attack@3/20251/2` · template intel-attack@3 · variant ransom · self-check: passed

You are preparing the intel section of an ongoing incident. Calder Freight measures detection coverage against ATT&CK techniques.

_MITRE ATT&CK® is a registered trademark of The MITRE Corporation. ATT&CK content © The MITRE Corporation, used under its terms of use._

## Exhibit A: Incident timeline (UTC), 2025-09-15

```text
 1  2025-09-12 10:44  External host 198.51.100.68 probed every port on the public web servers
 2  2025-09-14 10:44  A finance clerk opened a macro-enabled invoice attachment from an external sender
 3  2025-09-14 11:05  Word launched hidden PowerShell that downloaded a script from mail-check.invalid
 4  2025-09-14 11:40  A scheduled task named UpdateCheck was created to relaunch the script at logon
 5  2025-09-14 11:57  The workstation sends HTTPS requests to mail-check.invalid every 60 seconds
 6  2025-09-14 12:53  The Security event log on the file server was cleared (event 1102)
 7  2025-09-14 13:48  Files on the file server are being renamed with a .lock extension (still in progress)
```

## Exhibit B: Threat intelligence feed extract (as of 2025-09-15)

```text
 1  Indicator            Type    Confidence  Last seen   Tag
 2  -------------------  ------  ----------  ----------  ----------------
 3  198.51.100.68        ipv4    Medium      2025-08-26  scanner
 4  api-metrics.example  domain  High        2025-08-06  phishing kit
 5  auth-link.example    domain  Medium      2024-03-09  expired campaign
 6  203.0.113.158        ipv4    Low         2024-07-15  old TOR exit
 7  mail-check.invalid   domain  High        2025-08-26  loader C2
 8  192.0.2.191          ipv4    High        2025-08-31  C2
```

## Exhibit C: Local sightings (DNS and firewall, last 7 days)

```text
 1  Indicator           Seen by        Count
 2  ------------------  -------------  -----
 3  198.51.100.68       Edge firewall  387
 4  auth-link.example   DNS resolver   20
 5  203.0.113.158       Edge firewall  16
 6  mail-check.invalid  DNS resolver   240
 7  198.51.100.100      Edge firewall  5
```

## Task 1 (dropdown, 1 pt, Mapping to ATT&CK)

Map each behaviour from Exhibit A to the ATT&CK tactic that best describes the adversary’s goal.

Rows:
- A finance clerk opened a macro-enabled invoice attachment from an external sender
- Files on the file server are being renamed with a .lock extension
- Word launched hidden PowerShell that downloaded a script from mail-check.invalid
- A scheduled task named UpdateCheck was created to relaunch the script at logon

Choices:
- Initial Access
- Execution
- Persistence
- Stealth
- Defense Impairment
- Credential Access
- Lateral Movement
- Command and Control
- Exfiltration
- Impact

**Key:** A finance clerk opened a macro-enabled invoice attachment from an external sender -> Initial Access; Files on the file server are being renamed with a .lock extension -> Impact; Word launched hidden PowerShell that downloaded a script from mail-check.invalid -> Execution; A scheduled task named UpdateCheck was created to relaunch the script at logon -> Persistence

**Why:** A tactic is the adversary’s goal at that step (why), while the technique is how they achieved it. Read what each behaviour accomplishes, then name the goal.

**Per option / row:**
- A finance clerk opened a macro-enabled invoice attachment from an external sender: Phishing: Spearphishing Attachment (T1566.001) serves Initial Access.
- Files on the file server are being renamed with a .lock extension: Data Encrypted for Impact (T1486) serves Impact.
- Word launched hidden PowerShell that downloaded a script from mail-check.invalid: Command and Scripting Interpreter: PowerShell (T1059.001) serves Execution.
- A scheduled task named UpdateCheck was created to relaunch the script at logon: Scheduled Task/Job: Scheduled Task (T1053.005) serves Persistence: here the task exists to relaunch the script at logon.

**Hints:** 1) Ask what each step lets the attacker do next. 2) A scheduled task that relaunches code at logon is about staying, not running once.

**Takeaway:** Tactic = why; technique = how.

Evidence: A:2,3,4,7

## Task 2 (match, 1 pt, Mapping to ATT&CK)

Match each behaviour to its ATT&CK technique.

Rows:
- The Security event log on the file server was cleared (event 1102)
- External host 198.51.100.68 probed every port on the public web servers
- The workstation sends HTTPS requests to mail-check.invalid every 60 seconds

Choices:
- T1071.001 Application Layer Protocol: Web Protocols
- T1595 Active Scanning
- T1046 Network Service Discovery
- T1685.005 Disable or Modify Tools: Clear Windows Event Logs
- T1486 Data Encrypted for Impact
- T1136 Create Account

**Key:** The Security event log on the file server was cleared (event 1102) -> T1685.005 Disable or Modify Tools: Clear Windows Event Logs; External host 198.51.100.68 probed every port on the public web servers -> T1595 Active Scanning; The workstation sends HTTPS requests to mail-check.invalid every 60 seconds -> T1071.001 Application Layer Protocol: Web Protocols

**Why:** Each behaviour corresponds to one specific technique in the vetted list; sub-techniques (the .001 suffixes) name the exact method, such as PowerShell under Command and Scripting Interpreter.

**Per option / row:**
- The Security event log on the file server was cleared (event 1102): The Security event log on the file server was cleared (event 1102): T1685.005 Disable or Modify Tools: Clear Windows Event Logs.
- External host 198.51.100.68 probed every port on the public web servers: External host 198.51.100.68 probed every port on the public web servers: T1595 Active Scanning.
- The workstation sends HTTPS requests to mail-check.invalid every 60 seconds: The workstation sends HTTPS requests to mail-check.invalid every 60 seconds: T1071.001 Application Layer Protocol: Web Protocols.

**Hints:** 1) Look for the tool or mechanism named in each behaviour. 2) Prefer the sub-technique that names that mechanism.

**Takeaway:** Map the observable method to the most specific technique you can defend.

Evidence: A:6,5,1

## Task 3 (order, 1 pt, Cyber Kill Chain order)

Order these events by Cyber Kill Chain phase, earliest phase first.

- Word launched hidden PowerShell that downloaded a script from mail-check.invalid
- The workstation sends HTTPS requests to mail-check.invalid every 60 seconds
- Files on the file server are being renamed with a .lock extension
- A finance clerk opened a macro-enabled invoice attachment from an external sender

**Key:** A finance clerk opened a macro-enabled invoice attachment from an external sender > Word launched hidden PowerShell that downloaded a script from mail-check.invalid > The workstation sends HTTPS requests to mail-check.invalid every 60 seconds > Files on the file server are being renamed with a .lock extension

**Why:** Delivery (the attachment), exploitation (code runs), command and control (beacons), then actions on objectives (exfiltration or encryption).

**Per option / row:**
- A finance clerk opened a macro-enabled invoice attachment from an external sender: This step belongs to the delivery phase of the Kill Chain.
- Word launched hidden PowerShell that downloaded a script from mail-check.invalid: This step belongs to the exploitation phase of the Kill Chain.
- The workstation sends HTTPS requests to mail-check.invalid every 60 seconds: This step belongs to the command and control phase of the Kill Chain.
- Files on the file server are being renamed with a .lock extension: This step belongs to the actions on objectives phase of the Kill Chain.

**Hints:** 1) What has to happen before code can run? 2) Actions on objectives always come last.

**Takeaway:** Kill Chain: recon, weaponize, deliver, exploit, install, C2, act.

Evidence: A:2,3,5,7

## Task 4 (match, 1 pt, Diamond Model)

Assign each item from this incident to its Diamond Model vertex.

Rows:
- The macro document and the PowerShell loader
- The domain mail-check.invalid
- Calder Freight finance workstations
- The group tracked as TA-Quartz

Choices:
- Adversary
- Capability
- Infrastructure
- Victim

**Key:** The macro document and the PowerShell loader -> Capability; The domain mail-check.invalid -> Infrastructure; Calder Freight finance workstations -> Victim; The group tracked as TA-Quartz -> Adversary

**Why:** Every intrusion event links an adversary, using a capability, over infrastructure, against a victim. Pivoting between vertices (for example from the C2 domain to other victims) finds related activity.

**Per option / row:**
- The macro document and the PowerShell loader: Tools and malware used by the adversary are capabilities.
- The domain mail-check.invalid: Domains and IPs used to deliver or control are infrastructure.
- Calder Freight finance workstations: The targeted organization and its assets are the victim vertex.
- The group tracked as TA-Quartz: The threat actor behind the intrusion is the adversary vertex.

**Hints:** 1) Who, with what, over what, against whom? 2) Malware is a capability; a domain is infrastructure.

**Takeaway:** Diamond: adversary, capability, infrastructure, victim.

Evidence: A:3,5

## Walkthrough

1. Read Exhibit A and write the goal (tactic) next to each behaviour before choosing techniques.
2. For the Kill Chain, anchor on delivery (the attachment) and actions on objectives (the last harmful step).
3. Intersect Exhibit B with Exhibit C, then drop stale and low-confidence shared indicators.
4. Files on the file server are being renamed with a .lock extension is still in progress: contain it first.
5. Candidates lose points by mapping the scheduled task to Execution only, or by acting on stale feed hits.
