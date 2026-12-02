# 5. Threat Intelligence & Framework Mapping: Mapping an intrusion to ATT&CK

Code: `intel-attack@5/20251/2` · template intel-attack@5 · variant ransom · self-check: passed

You are preparing the intel section of an ongoing incident. Calder Freight measures detection coverage against ATT&CK techniques.

_MITRE ATT&CK® is a registered trademark of The MITRE Corporation. ATT&CK content © The MITRE Corporation, used under its terms of use._

## Exhibit A: Incident timeline (UTC), compiled 2025-09-15

```text
 1  2025-09-12 10:44  External host 198.51.100.68 probed every port on the public web servers
 2  2025-09-14 10:44  An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk
 3  2025-09-14 11:05  Word launched hidden PowerShell that downloaded a script from mail-check.invalid
 4  2025-09-14 11:40  A scheduled task named UpdateCheck was created to relaunch the script at logon
 5  2025-09-14 11:57  The workstation sends HTTPS requests to mail-check.invalid every 60 seconds
 6  2025-09-14 12:53  The Security event log on the file server was cleared (event 1102)
 7  2025-09-14 13:48  Files on the file server are being encrypted and renamed with a .lock extension (still in progress)
```

## Exhibit B: Threat intelligence feed extract (as of 2025-09-15)

```text
 1  Indicator            Type    Confidence  Last seen   Tag
 2  -------------------  ------  ----------  ----------  -------------------
 3  198.51.100.68        ipv4    Medium      2025-08-26  scanner
 4  api-metrics.example  domain  High        2025-08-06  phishing kit
 5  auth-link.example    domain  Medium      2024-03-09  expired campaign
 6  203.0.113.158        ipv4    Low         2024-07-15  old TOR exit
 7  mail-check.invalid   domain  High        2025-08-26  TA-Quartz loader C2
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

Map each behaviour from Exhibit A to the ATT&CK tactic that best describes the adversary’s goal at that step.

Rows:
- An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk
- Word launched hidden PowerShell that downloaded a script from mail-check.invalid
- The workstation sends HTTPS requests to mail-check.invalid every 60 seconds
- A scheduled task named UpdateCheck was created to relaunch the script at logon

Choices:
- Initial Access
- Execution
- Persistence
- Credential Access
- Lateral Movement
- Command and Control
- Exfiltration
- Impact

**Key:** An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk -> Initial Access; Word launched hidden PowerShell that downloaded a script from mail-check.invalid -> Execution; The workstation sends HTTPS requests to mail-check.invalid every 60 seconds -> Command and Control; A scheduled task named UpdateCheck was created to relaunch the script at logon -> Persistence

**Why:** A tactic is the adversary’s goal at that step (why), while the technique is how they achieved it. Read what each behaviour accomplishes, then name the goal.

**Per option / row:**
- An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk: Phishing: Spearphishing Attachment (T1566.001) serves Initial Access.
- Word launched hidden PowerShell that downloaded a script from mail-check.invalid: Command and Scripting Interpreter: PowerShell (T1059.001) serves Execution.
- The workstation sends HTTPS requests to mail-check.invalid every 60 seconds: Application Layer Protocol: Web Protocols (T1071.001) serves Command and Control.
- A scheduled task named UpdateCheck was created to relaunch the script at logon: Scheduled Task/Job: Scheduled Task (T1053.005) serves Persistence: ATT&CK also lists Execution and Privilege Escalation for scheduled tasks, but this one exists to relaunch the script at logon, which is Persistence.

**Hints:** 1) Ask what each step lets the attacker do next. 2) Code set up to run again at every logon is about staying, not running once.

**Takeaway:** Tactic = why; technique = how.

Evidence: A:2,3,4,5

## Task 2 (match, 1 pt, Mapping to ATT&CK)

Match each behaviour to its ATT&CK technique.

Rows:
- External host 198.51.100.68 probed every port on the public web servers
- An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk
- The workstation sends HTTPS requests to mail-check.invalid every 60 seconds

Choices:
- T1566.001 Phishing: Spearphishing Attachment
- T1136 Create Account
- T1041 Exfiltration Over C2 Channel
- T1595 Active Scanning
- T1071.001 Application Layer Protocol: Web Protocols
- T1027 Obfuscated Files or Information

**Key:** External host 198.51.100.68 probed every port on the public web servers -> T1595 Active Scanning; An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk -> T1566.001 Phishing: Spearphishing Attachment; The workstation sends HTTPS requests to mail-check.invalid every 60 seconds -> T1071.001 Application Layer Protocol: Web Protocols

**Why:** Each behaviour corresponds to one specific technique in the vetted list; sub-techniques (the .001 suffixes) name the exact method, such as PowerShell under Command and Scripting Interpreter.

**Per option / row:**
- External host 198.51.100.68 probed every port on the public web servers: External host 198.51.100.68 probed every port on the public web servers: T1595 Active Scanning.
- An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk: An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk: T1566.001 Phishing: Spearphishing Attachment.
- The workstation sends HTTPS requests to mail-check.invalid every 60 seconds: The workstation sends HTTPS requests to mail-check.invalid every 60 seconds: T1071.001 Application Layer Protocol: Web Protocols.

**Hints:** 1) Look for the tool or mechanism named in each behaviour. 2) Prefer the sub-technique that names that mechanism.

**Takeaway:** Map the observable method to the most specific technique you can defend.

Evidence: A:1,5,2

## Task 3 (match, 1 pt, Diamond Model)

Assign each item from this incident to its Diamond Model vertex.

Rows:
- Calder Freight finance workstations
- The domain mail-check.invalid
- The macro document and the PowerShell loader
- The group tracked as TA-Quartz

Choices:
- Adversary
- Capability
- Infrastructure
- Victim

**Key:** Calder Freight finance workstations -> Victim; The domain mail-check.invalid -> Infrastructure; The macro document and the PowerShell loader -> Capability; The group tracked as TA-Quartz -> Adversary

**Why:** Every intrusion event links an adversary, using a capability, over infrastructure, against a victim. Pivoting between vertices (for example from the C2 domain to other victims) finds related activity.

**Per option / row:**
- Calder Freight finance workstations: The targeted organization and its assets are the victim vertex.
- The domain mail-check.invalid: Domains and IPs used to deliver or control are infrastructure.
- The macro document and the PowerShell loader: Tools and malware used by the adversary are capabilities.
- The group tracked as TA-Quartz: The threat actor behind the intrusion is the adversary vertex.

**Hints:** 1) Who, with what, over what, against whom? 2) Malware is a capability; a domain is infrastructure.

**Takeaway:** Diamond: adversary, capability, infrastructure, victim.

Evidence: A:3,5 · B:7

## Task 4 (single, 1 pt, Prioritizing alerts)

Which behaviour should the team contain first?

- An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk
- External host 198.51.100.68 probed every port on the public web servers
- A scheduled task named UpdateCheck was created to relaunch the script at logon
- Files on the file server are being encrypted and renamed with a .lock extension

**Key:** Files on the file server are being encrypted and renamed with a .lock extension

**Why:** The encryption is happening right now, so every minute adds damage. Completed steps such as the scan and the phishing email inform scoping but do not need containment first.

**Per option / row:**
- An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk: The phishing email was the entry point; it is over and its effects are what matter now.
- External host 198.51.100.68 probed every port on the public web servers: The scan happened days earlier and caused no harm by itself.
- A scheduled task named UpdateCheck was created to relaunch the script at logon: The task is persistence to remove during eradication, after containing the active harm.
- Files on the file server are being encrypted and renamed with a .lock extension: Correct: it is still in progress and causes direct harm now (IR-4).

**Hints:** 1) Which behaviour is marked as still in progress? 2) Ongoing harm beats historical steps.

**Takeaway:** Contain activity in progress before cleaning up what already happened.

Evidence: A:7 · rules IR-4

## Walkthrough

1. Read Exhibit A and write the goal (tactic) next to each behaviour before choosing techniques.
2. For the Kill Chain, anchor on delivery (the attachment) and actions on objectives (the last harmful step).
3. Intersect Exhibit B with Exhibit C, then drop stale and low-confidence shared indicators.
4. Files on the file server are being encrypted and renamed with a .lock extension is still in progress: contain it first.
5. Candidates lose points by mapping the scheduled task to Execution only, or by acting on stale feed hits.
