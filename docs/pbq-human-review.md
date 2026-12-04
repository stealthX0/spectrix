# PBQ human review packet

Independent audit, 3 December 2026 (brief: `docs/pbq-audit-spec.md`). All 20 items in section 1 were checked against
sources on 4 December 2026 (items 1-15: `docs/pbq-sources.md` section G; items 16-20: section F). None was found wrong.
Items 1 and 4 described the content inaccurately and are corrected; item 11 is a contested convention. Ordered so you
can stop early: section 1 is the riskiest, ranked from most to least uncertain; section 2 is the PBQs to read; section 3 is judgment calls.

## 1. Least-certain facts and conventions (most uncertain first)

| # | Claim | Where | Type | Confidence | Source that settles it |
|---|---|---|---|---|---|
| 1 | ATT&CK tactic and technique names, IDs and tactics match the current ATT&CK release (TA0005 is "Stealth" and TA0112 "Defense Impairment" since v20; neither is offered as a choice) | intel-attack tactic and technique tasks; win-proc technique names; quick reference | fact | **checked 4 Dec 2026: confirmed** (ATT&CK v20.1: all 15 tactics and 23 techniques in `constants/attack.ts`, plus T1036 and T1505.003, match by name, ID and tactic) | MITRE ATT&CK (G-1). The earlier wording of this item ("shown as Defense Evasion") was out of date |
| 2 | Awareness training is an operational control (not managerial) | vuln-controls type task (rule CT-3) | convention | **checked 4 Dec 2026: confirmed** | NIST SP 800-53 Rev. 3, Table 1-1: Awareness and Training (AT), class Operational (G-2). CS0-003 2.5 lists the three types without classifying controls |
| 3 | Isolating a host with EDR (powered on, memory kept) comes before capturing its memory | ir-p0, ir-cloud, mal-ransom, win-service and malware-sandbox sequencing tasks (IR-1, IR-3, IR-4 stated) | convention | **checked 4 Dec 2026: supported, order not stated by any source** | SP 800-61r2 (capture volatile data including memory); CISA playbooks (isolation and forensic imaging are both containment activities); Microsoft Defender isolation leaves live response available (G-3). The rule is stated in the exhibits (IR-1, IR-3), so the key does not depend on outside knowledge |
| 4 | Order of volatility follows RFC 3227: registers and cache; memory with the process table and network state; temporary file systems; disk; remote logs; archival media | ir-p0 volatility task | convention | **checked 4 Dec 2026: confirmed** (the lab's list matches RFC 3227 2.1; the earlier wording of this item mentioned swap, which neither the RFC nor the lab names) | RFC 3227 section 2.1 (G-4) |
| 5 | CNAME requests are a DNS-tunneling tell alongside long, unique labels ("CNAME answers can carry more data back than an A record") | siem-dns signals task | fact | **checked 4 Dec 2026: confirmed** | iodine(8): request types "in (expected) decreasing bandwidth order" are NULL, PRIVATE, TXT, SRV, MX, CNAME and A (returning CNAME) (G-5) |
| 6 | TLP 2.0 audiences: RED named recipients; AMBER+STRICT own organization; AMBER organization and its clients, need-to-know; GREEN community; CLEAR public | intel-feed TLP task | fact | **checked 4 Dec 2026: confirmed** | FIRST TLP 2.0 definitions (G-6) |
| 7 | Typical capability order: script kiddie < hacktivist < organized crime < nation-state | intel-actor capability task (Exhibit C states the tiers as a team convention) | convention | **checked 4 Dec 2026: no official ranking exists** | CS0-003 1.4 lists the actor types without ranking them; training material agrees on the ends but places hacktivists anywhere. The task already reads the order from Exhibit C and says so in its reason |
| 8 | A phishing-resistant authenticator (FIDO2) is the control that "most directly" stops the documented sign-in, not number matching | ir-cloud control task (v7 wording) | fact and convention | **checked 4 Dec 2026: confirmed** | NIST SP 800-63B-4: "Out-of-band authentication is not phishing-resistant"; manual-entry authenticators "SHALL NOT be considered phishing-resistant" (G-7) |
| 9 | `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <pid> <file> full` is the shape of an LSASS dump command line | win-proc dump variant | fact (tool output detail) | **checked 4 Dec 2026: confirmed** | ATT&CK T1003.001 gives the same command without the comma; the comma form is rundll32's documented `dll,entry` syntax (G-1) |
| 10 | Dwell time = first attacker activity to detection | ir-metrics (definition stated in Exhibit B) | convention | **checked 4 Dec 2026: confirmed** | Mandiant M-Trends 2024: "the number of days an attacker is on a system from compromise to detection" (G-8). Not in the CS0-003 objectives, which list MTTD, MTTR and alert volume |
| 11 | Strategic / operational / tactical intelligence are told apart by audience and content | intel-feed types task | convention | **checked 4 Dec 2026: contested, not in CS0-003** | The objectives do not list these types. The lab's three-tier model (tactical = indicators and rules) matches common vendor usage; the CPNI/MWR model puts indicators under a fourth type, "technical", and TTPs under tactical. The six products shown fit one type in both models (G-9) |
| 12 | A government CERT advisory published on its website counts as open source | intel-feed sources task | convention | **checked 4 Dec 2026: confirmed** | CS0-003 1.4: open source includes "Government bulletins" and "Computer emergency response team (CERT)" (S-5) |
| 13 | Ubuntu banners keep the upstream version after a backported fix, and the package revision (e.g. `4.95-4ubuntu2.11`) decides | vuln-cred, vuln-triage | fact | **checked 4 Dec 2026: confirmed** | Ubuntu Security Team FAQ (version scanners produce false positives on Ubuntu); Debian security FAQ (fixes are backported to the shipped version) (G-10) |
| 14 | The Received line written by your own MX is the trustworthy origin; lines below it can be forged | phish-headers origin task | convention | **checked 4 Dec 2026: supported** | RFC 5321 4.4 (servers prepend Received lines and must not change earlier ones) and 7.1 (SMTP "inherently cannot be authenticated" at the transport level) (G-11). That your own MX's line is the trust boundary follows from these |
| 15 | iptables LOG lines (fields trimmed, labelled so) and tcpdump one-line output look as shown | recon-scan Exhibits A and C | fact (format) | **checked 4 Dec 2026: confirmed** | Linux `nf_log_syslog.c` field order; tcpdump(1) TCP line format (G-12) |
| 16 | A collection gap (a paused export, a register behind, a log without sizes) makes "cannot tell yet" the one defensible verdict, and the next step is an independent source (AN-1, AN-2) | every template's L3 gap variant (review 3) | convention | **checked 4 Dec 2026: supported, not verbatim** | SP 800-61r2 3.2.4 (analyse "incomplete symptoms"; correlating sources "invaluable in validating"); SP 800-92 2.3.2 and 4.1 (logs can stop; failures to transfer log data must be monitored). The "cannot tell yet" verdict is the lab's own wording |
| 17 | Closing as a false positive needs every flagged event explained by documented approved activity (BN-1, BN-3) | every template's benign variant (review 3) | convention | **checked 4 Dec 2026: supported, not verbatim** | SP 800-61r2 3.2.4 (false positives; "Understand Normal Behaviors"; "focus on unexplained entries"); CS0-003 objective 2.3 (validation: true/false positives, listed under vulnerability prioritization). SP 800-61r2 was withdrawn 3 April 2025 for r3 |
| 18 | Mail-gateway link scanners request every link before delivery, so their fetches are not user clicks | phish-headers clicked and verdict, phish-url | fact (vendor behaviour) | **checked 4 Dec 2026: confirmed for Microsoft Safe Links** | Microsoft Learn, Safe Links: "URLs are scanned prior to message delivery"; other vendors not checked. The lab's register also states it |
| 19 | X-Originating-IP is written by the sending side and is not trustworthy for the origin | phish-headers origin task (distractor) | convention | **checked 4 Dec 2026: first half confirmed; second half inferred** | Wikipedia: a "de facto standard" field for the client IP seen by a mail service's web frontend (so the sending side writes it). No source fetched says outright that it is untrustworthy; that follows from item 14 |
| 20 | Local-time stamps without a zone are converted with the clock the reference exhibit states before ordering | fw-egress, fw-segment, phish-attach, web-attacks, web-idor (L3) | convention | **checked 4 Dec 2026: confirmed** | CS0-003 objective 1.1 (log ingestion: time synchronization); SP 800-92 3.2, footnote 24 ("convert all logged times to a single time zone"); SP 800-61r2 3.2.4 ("Keep All Host Clocks Synchronized") |

Not padded to 25: items the audit is confident about (CVSS 3.1 arithmetic, which tests check against published vectors;
magic bytes; first-match firewall evaluation; DMARC alignment) are left out.

## 2. Generated PBQs to read (two per topic)

Rendered at the end of the audit from the final template versions with
`npx tsx scripts/pbq-audit-render.ts packet <list>`. Each heading gives template id, version, level, seed and variant; the
**Doubt** line says what to check. PBQs changed in the audit are included. Exhibits and tasks come first, then the key
and explanations.

### ir-cloud@7 L2 seed 2002 (variant far-sydney): Impossible travel investigation

**Doubt:** Changed in the audit (control prompt now names the Exhibit C constraint). Is FIDO2 the control that "most directly" stops this sign-in, and is blocking the attacker's country correctly ruled out by Exhibit C?

Code `ir-cloud@7/2002/2`. zoe.castillo reported a burst of MFA prompts they did not expect. Arcadia Software routes some traffic through a VPN and a cloud security proxy abroad.

**Exhibit A: Cloud sign-in log (UTC)** (Identity provider sign-in export)

```text
 1  time                  user           ip              location       app           result
 2  --------------------  -------------  --------------  -------------  ------------  ---------------------------
 3  2025-04-10T12:04:53Z  lena.moreau    198.51.100.33   Chicago, US    Web mail      Success (MFA)
 4  2025-04-10T12:05:25Z  lena.moreau    198.51.100.33   Chicago, US    Chat          Success (MFA)
 5  2025-04-10T12:07:07Z  lena.moreau    198.51.100.33   Chicago, US    Chat          Success (MFA)
 6  2025-04-10T12:15:16Z  lena.moreau    198.51.100.33   Chicago, US    Web mail      Success (MFA)
 7  2025-04-10T12:21:09Z  yusuf.rahman   198.51.100.76   Toronto, CA    Web mail      Success (MFA)
 8  2025-04-10T12:44:50Z  amara.ibrahim  198.51.100.253  London, GB     Chat          Success (MFA)
 9  2025-04-10T12:56:25Z  yusuf.rahman   198.51.100.148  Frankfurt, DE  File storage  Success (MFA)
10  2025-04-10T13:01:03Z  amara.ibrahim  198.51.100.219  Singapore, SG  Web mail      Success (MFA)
11  2025-04-10T13:15:49Z  lena.moreau    198.51.100.33   Chicago, US    Chat          Success (MFA)
12  2025-04-10T13:20:45Z  zoe.castillo   198.51.100.30   Madrid, ES     Web mail      Success (MFA)
13  2025-04-10T14:04:51Z  lena.moreau    198.51.100.33   Chicago, US    Chat          Success (MFA)
14  2025-04-10T14:17:05Z  lena.moreau    198.51.100.33   Chicago, US    Web mail      Success (MFA)
15  2025-04-10T14:17:45Z  zoe.castillo   198.51.100.19   Sydney, AU     Web mail      MFA denied
16  2025-04-10T14:18:07Z  zoe.castillo   198.51.100.19   Sydney, AU     Web mail      MFA denied
17  2025-04-10T14:18:39Z  zoe.castillo   198.51.100.19   Sydney, AU     Web mail      MFA denied
18  2025-04-10T14:19:42Z  zoe.castillo   198.51.100.19   Sydney, AU     Web mail      MFA denied
19  2025-04-10T14:21:30Z  zoe.castillo   198.51.100.19   Sydney, AU     Web mail      Success (MFA push approved)
```

**Exhibit B: Tenant audit log for the account under review (UTC)** (Cloud tenant audit log)

```text
 1  time                  ip             action
 2  --------------------  -------------  ----------------------------------------------------------------------------------
 3  2025-04-10T13:29:48Z  198.51.100.30  Viewed calendar
 4  2025-04-10T13:45:47Z  198.51.100.30  Opened a shared spreadsheet
 5  2025-04-10T14:25:49Z  198.51.100.19  Granted consent to a third-party app with mail read access
 6  2025-04-10T14:27:58Z  198.51.100.19  Registered a new MFA authenticator device
 7  2025-04-10T14:27:59Z  198.51.100.19  New inbox rule: forward all mail to an external address (relay@auth-share.invalid)
 8  2025-04-10T14:51:35Z  198.51.100.19  Searched mailbox for "invoice" and "payment"
 9  2025-04-10T14:57:01Z  198.51.100.30  Sent mail to a colleague
```

**Exhibit C: Known egress points and travel** (Network and HR notes)

```text
 1  Item            Note
 2  --------------  ---------------------------------------------------------------------
 3  198.51.100.148  Corporate VPN egress (Frankfurt, DE)
 4  198.51.100.219  Cloud security proxy egress (Singapore, SG)
 5  lena.moreau     Approved travel to Tokyo this week; home desktop runs the sync client
 6  zoe.castillo    Works from Madrid, ES office
 7  yusuf.rahman    Works from Toronto, CA office
 8  amara.ibrahim   Works from London, GB office
 9  lena.moreau     Works from Chicago, US office
```

**Task 1** (single, id account): Which account shows impossible travel that nothing in Exhibit C explains?

- yusuf.rahman
- amara.ibrahim
- zoe.castillo
- lena.moreau

**Task 2** (single, id first): Which sign-in for zoe.castillo is the attacker’s first successful access?

- 12:56:25 from 198.51.100.148
- 13:20:45 from 198.51.100.30
- 14:21:30 from 198.51.100.19
- 14:17:45 from 198.51.100.19

**Task 3** (multi, id benign): The impossible-travel rule also fired on other users. Which alerts are explained? Select 2.

- lena.moreau: Tokyo and home office within an hour
- amara.ibrahim: sign-in from Singapore, SG
- yusuf.rahman: sign-in from Frankfurt, DE
- zoe.castillo: sign-in from Sydney, AU

**Task 4** (order, id order, rules IR-4, IR-3, IR-2, IR-6): The attacker still holds a valid session, and revoking it changes nothing in the sign-in or audit logs. Put the response steps in order.

- Revoke all sessions, reset the password and block sign-in
- Remove everything the attacker added to the account
- Review push-MFA approvals and update the policy
- Export zoe.castillo’s sign-in and audit logs
- Re-enable the account with new MFA and watch it

**Key and explanations**

- Task 1 key: zoe.castillo
  - Why: About 17700 km in 61 minutes is far faster than any commercial flight, and neither address is a documented egress point. The MFA denials just before the success point to push fatigue.
  - yusuf.rahman: yusuf.rahman’s second location is a documented egress point in Exhibit C.
  - amara.ibrahim: amara.ibrahim’s second location is a documented egress point in Exhibit C.
  - zoe.castillo: Correct: zoe.castillo signs in from Madrid, ES and then from Sydney, AU, about 17700 km away, 61 minutes later.
  - lena.moreau: lena.moreau only signs in from the Chicago, US office.
  - Hints: 1) For each user, compare consecutive locations and times. 2) Remove pairs explained by Exhibit C.
  - Takeaway: Impossible travel + undocumented location = likely account takeover.
  - Evidence: A:12,19
- Task 2 key: 14:21:30 from 198.51.100.19
  - Why: The attacker tried repeatedly until the user approved a push. Scoping starts at the first successful sign-in from the attacker’s address, which is when access began.
  - 12:56:25 from 198.51.100.148: This sign-in belongs to yusuf.rahman, not zoe.castillo.
  - 13:20:45 from 198.51.100.30: This is zoe.castillo’s own sign-in from the Madrid, ES office.
  - 14:21:30 from 198.51.100.19: Correct: the first success from the remote address, right after the run of MFA denials.
  - 14:17:45 from 198.51.100.19: This attempt was denied at MFA, so it did not give access.
  - Hints: 1) Look for the change from denied to success on the same address. 2) Denied attempts gave no access.
  - Takeaway: Scope from the first successful unauthorized sign-in.
  - Evidence: A:15,16,17,18,19
- Task 3 key: yusuf.rahman: sign-in from Frankfurt, DE, amara.ibrahim: sign-in from Singapore, SG
  - Why: VPN and proxy egress points move a user’s apparent location, and sync clients keep signing in from home while the user travels. Documented egress and travel explain those alerts.
  - lena.moreau: Tokyo and home office within an hour: Exhibit A has no such sign-in for lena.moreau, so this alert never fired and there is nothing to explain.
  - amara.ibrahim: sign-in from Singapore, SG: Correct: the address is the cloud security proxy egress (Exhibit C).
  - yusuf.rahman: sign-in from Frankfurt, DE: Correct: the address is the corporate VPN egress (Exhibit C).
  - zoe.castillo: sign-in from Sydney, AU: Nothing in Exhibit C explains this address or location.
  - Hints: 1) Look up each address in Exhibit C. 2) An address listed as an egress point explains the location it shows.
  - Takeaway: Check egress points and travel before calling impossible travel.
  - Evidence: A:9,10
- Task 4 key: Revoke all sessions, reset the password and block sign-in > Export zoe.castillo’s sign-in and audit logs > Remove everything the attacker added to the account > Re-enable the account with new MFA and watch it > Review push-MFA approvals and update the policy
  - Why: The attacker is active, so revoking sessions and blocking sign-in come first; that changes no log entries. Export the logs next, before remediation adds noise or they age out, then remove persistence, restore the account and improve the process.
  - Revoke all sessions, reset the password and block sign-in: Step 1: contain: cut the attacker’s sessions now (IR-4).
  - Export zoe.castillo’s sign-in and audit logs: Step 2: preserve the logs before remediation adds noise or they age out.
  - Remove everything the attacker added to the account: Step 3: eradicate the persistence (IR-2).
  - Re-enable the account with new MFA and watch it: Step 4: recover the account once it is clean.
  - Review push-MFA approvals and update the policy: Step 5: lessons learned last (IR-6).
  - Hints: 1) Does cutting the attacker’s sessions destroy any evidence? 2) Re-enabling before removing persistence lets the attacker back in.
  - Takeaway: Contain, preserve, eradicate, recover, learn.
  - Evidence: B:5,6,7,8

**Walkthrough**

1. Pair each user’s consecutive sign-ins and check distance against time.
2. Rule out documented egress points and approved travel with Exhibit C.
3. zoe.castillo: MFA denials then an approved push from 198.51.100.19 in Sydney, AU.
4. In Exhibit B, everything from 198.51.100.19 must be reversed.
5. Candidates lose points by flagging VPN or proxy egress, or by resetting the password without removing persistence.

### ir-p0@6 L3 seed 1001 (variant mixed-zones): Containment and evidence handling

**Doubt:** Containment-before-memory-capture ordering (convention, IR-1/IR-3/IR-4) and the volatility order; the L3 timeline is sorted by local time.

Code `ir-p0@6/1001/3`. The SOC escalated a cluster of beaconing workstations to IR. Larkspur County Services's EDR can isolate hosts remotely while keeping them powered on.

**Exhibit A: EDR alert timeline (each host reports local time; offsets shown)** (EDR console export)

```text
 1  time                       host        event
 2  -------------------------  ----------  ---------------------------------------------------------------------------------------------------
 3  2025-09-16T10:00:58-04:00  WS-FIN-186  Login from new location: user on approved travel (ticket TRV-118)
 4  2025-09-16T11:57:23-04:00  WS-FIN-186  Type 3 admin logon from WS-ENG-176, then service install svcupd
 5  2025-09-16T11:59:12-04:00  WS-FIN-186  Beacon to share-center.invalid every 60 s started
 6  2025-09-16T14:23:30Z       WS-OPS-128  PsExec used by it.admin under change CHG-2291 (approved)
 7  2025-09-16T15:37:48Z       WS-OPS-128  Type 3 admin logon from WS-ENG-176, then service install svcupd
 8  2025-09-16T15:40:25+01:00  WS-SAL-099  Port scan detected (source: approved vulnerability scanner SRV-SCAN-01)
 9  2025-09-16T15:41:00Z       WS-OPS-128  Beacon to share-center.invalid every 60 s started
10  2025-09-16T17:07:25+01:00  WS-SAL-099  Type 3 admin logon from WS-ENG-176, then service install svcupd
11  2025-09-16T17:11:20+01:00  WS-SAL-099  Beacon to share-center.invalid every 60 s started
12  2025-09-16T20:40:06+05:30  WS-ENG-176  User hiro.rahman opened macro-enabled attachment Q3_report.docm; WINWORD.EXE spawned powershell.exe
13  2025-09-16T20:44:56+05:30  WS-ENG-176  Beacon to share-center.invalid every 60 s started
```

**Exhibit B: Chain of custody log** (Evidence management system)

```text
 1  #  Item                        Custody                      Time (UTC)            Hash                     Signature
 2  -  --------------------------  ---------------------------  --------------------  -----------------------  ----------
 3  1  Memory image of WS-ENG-176  nadia.moreau (collected)     2025-09-16T18:10:06Z  SHA256 4140b19e2fb02dae  Signed
 4  2  Memory image of WS-ENG-176  nadia.moreau -> chen.tanaka  2025-09-16T18:45:06Z  SHA256 4140b19e2fb02dae  Not signed
 5  3  Memory image of WS-ENG-176  chen.tanaka -> nadia.tanaka  2025-09-16T20:10:06Z  SHA256 4140b19e2fb02dae  Signed
 6  4  Disk image of WS-ENG-176    nadia.moreau (collected)     2025-09-16T19:10:06Z  SHA256 1ef0a59188f67b29  Signed
```

**Task 1** (single, id p0): Which host is Patient Zero?

- WS-ENG-176
- WS-OPS-128
- WS-FIN-186
- WS-SAL-099

**Task 2** (single, id contain, rules IR-1, IR-3, IR-5): Every compromised machine is still calling out to the C2 server. Which containment action is best?

- Power off the affected hosts at once
- Isolate the affected hosts with the EDR agent
- Cut the entire office off from the corporate WAN
- Reimage the affected hosts straight away

**Task 3** (order, id sequence, rules IR-4, IR-3, IR-2, IR-6): The affected hosts are still beaconing, and EDR isolation keeps a host powered on with its memory intact. Put the response steps in the correct order.

- Hold a lessons-learned review and update the playbook
- Capture memory from WS-ENG-176 while it stays powered on
- Isolate all affected hosts
- Restore the hosts to service and monitor closely
- Remove the svcupd service and the macro payload

**Task 4** (order, id volatility, rules IR-7): Order these sources from WS-ENG-176 by order of volatility, most volatile first.

- CPU registers and cache
- Local disk image
- Archived backup media
- Temporary files and swap

**Task 5** (single, id custody, rules IR-8): Which entry in Exhibit B breaks the chain of custody?

- Entry 3
- Entry 4
- Entry 1
- Entry 2

**Task 6** (dropdown, id phases): Assign each activity to its IR lifecycle phase.

- row: Writing the incident report and updating detection rules
- row: Deploying EDR agents with isolation rights before any incident
- row: Isolating WS-ENG-176 and removing the svcupd service
- row: Correlating the EDR alerts to confirm an incident and its scope
- choices: Preparation / Detection and analysis / Containment, eradication, and recovery / Post-incident activity

**Key and explanations**

- Task 1 key: WS-ENG-176
  - Why: WS-ENG-176 has the initial-access event (macro document spawning PowerShell); every other host shows an admin logon coming from WS-ENG-176. Comparing raw local times is misleading; convert each to UTC first.
  - WS-ENG-176: Correct: WS-ENG-176 shows the initial access (the macro attachment) first, and the other hosts’ logons come from it.
  - WS-OPS-128: WS-OPS-128’s earliest alert is documented benign activity; its compromise came later via a logon from WS-ENG-176.
  - WS-FIN-186: WS-FIN-186’s local clock reads earliest, but in UTC its activity is later and starts with a logon from WS-ENG-176.
  - WS-SAL-099: WS-SAL-099’s earliest alert is documented benign activity; its compromise came later via a logon from WS-ENG-176.
  - Hints: 1) Which host shows initial access rather than a logon from another host? 2) Convert every timestamp to UTC before comparing.
  - Takeaway: Patient Zero has the initial-access event, after normalizing time zones.
  - Evidence: A:12,7,4,10
- Task 2 key: Isolate the affected hosts with the EDR agent
  - Why: EDR isolation contains every beaconing host with the least disruption and keeps them running for memory capture. Powering off or reimaging destroys evidence; cutting the whole site off is disproportionate.
  - Power off the affected hosts at once: Violates IR-3: powering off destroys the memory evidence still to be imaged.
  - Isolate the affected hosts with the EDR agent: Correct: stops C2 and spread on exactly the affected hosts while memory stays intact.
  - Cut the entire office off from the corporate WAN: Violates IR-5: far more disruptive than isolating the known hosts.
  - Reimage the affected hosts straight away: Violates IR-3 and IR-1: wipes evidence and jumps to recovery before scoping and containment.
  - Hints: 1) Which option preserves volatile evidence? 2) Which option affects only the hosts involved?
  - Takeaway: Least disruptive containment that fully stops the threat and keeps evidence.
  - Evidence: A:9,5,13,11
- Task 3 key: Isolate all affected hosts > Capture memory from WS-ENG-176 while it stays powered on > Remove the svcupd service and the macro payload > Restore the hosts to service and monitor closely > Hold a lessons-learned review and update the playbook
  - Why: Contain the active intrusion with isolation (it keeps the hosts running), capture memory before anything reboots them, remove the cause, restore and monitor, then improve the process. Restoring before eradication would reinfect the hosts.
  - Isolate all affected hosts: Step 1: the hosts are actively beaconing: contain now; EDR isolation keeps memory intact (IR-4).
  - Capture memory from WS-ENG-176 while it stays powered on: Step 2: volatile evidence from the contained host, before anything destroys it (IR-3).
  - Remove the svcupd service and the macro payload: Step 3: eradicate before recovery (IR-2).
  - Restore the hosts to service and monitor closely: Step 4: recovery after the cause is removed.
  - Hold a lessons-learned review and update the playbook: Step 5: post-incident activity last (IR-6).
  - Hints: 1) Does EDR isolation destroy memory? Does waiting let the attacker spread? 2) Restoring a host that still has persistence reinfects it.
  - Takeaway: Contain (without destroying evidence), capture, eradicate, recover, learn.
  - Evidence: A:12
- Task 4 key: CPU registers and cache > Temporary files and swap > Local disk image > Archived backup media
  - Why: Collect from the most to the least volatile (RFC 3227): registers and cache; memory with the process table and network state; temporary files; disk; remote logs; then archival media.
  - CPU registers and cache: Position 1: CPU registers and cache changes or disappears soonest.
  - Temporary files and swap: Position 2: Temporary files and swap sits between the others in how quickly it changes.
  - Local disk image: Position 3: Local disk image sits between the others in how quickly it changes.
  - Archived backup media: Position 4: Archived backup media is the most persistent of these.
  - Hints: 1) Which source is gone the moment the power is cut? 2) Remote logs and archived backups change least.
  - Takeaway: Most volatile first: CPU and RAM before disk and logs.
  - Evidence: B:3,6
- Task 5 key: Entry 2
  - Why: Every transfer must show who handed the evidence to whom, when, with a signature and a matching hash. Entry 2 is not signed.
  - Entry 3: This transfer is signed, attributed and its hash matches entry 1.
  - Entry 4: The disk image has its own hash and a signed collection record.
  - Entry 1: The original collection is signed and hashed.
  - Entry 2: Correct: the transfer was not signed, so it cannot be attributed.
  - Hints: 1) Compare each memory image hash with entry 1. 2) Check that every transfer names both people and is signed.
  - Takeaway: Who, when, signature and a matching hash for every transfer.
  - Evidence: B:4
- Task 6 key: Writing the incident report and updating detection rules -> Post-incident activity; Deploying EDR agents with isolation rights before any incident -> Preparation; Isolating WS-ENG-176 and removing the svcupd service -> Containment, eradication, and recovery; Correlating the EDR alerts to confirm an incident and its scope -> Detection and analysis
  - Why: The IR lifecycle has four phases: preparation; detection and analysis; containment, eradication, and recovery; and post-incident activity.
  - Writing the incident report and updating detection rules: Reports and improvements after recovery are post-incident activity.
  - Deploying EDR agents with isolation rights before any incident: Tooling and playbooks put in place in advance are preparation.
  - Isolating WS-ENG-176 and removing the svcupd service: Isolation and removal of persistence fall in containment, eradication, and recovery.
  - Correlating the EDR alerts to confirm an incident and its scope: Confirming and scoping an incident from alerts is detection and analysis.
  - Hints: 1) Which activity happens before the incident? 2) Which activity happens after systems are back?
  - Takeaway: Know which phase each activity belongs to.
  - Evidence: A:12

**Walkthrough**

1. Convert every timestamp in Exhibit A to UTC before comparing hosts.
2. WS-ENG-176 has the initial access; the others show logons from it.
3. Contain with EDR isolation, capture memory, then eradicate and recover.
4. In Exhibit B, entry 2 breaks custody.
5. Candidates lose points by trusting local clock readings or by powering hosts off before imaging memory.

### intel-feed@6 L2 seed 47 (variant tlp-green): What should we block?

**Doubt:** Changed in the audit (hash giveaway; this seed now renders a different TLP variant than when reviewed). TLP 2.0 audience wording.

Code `intel-feed@6/47/2`. You are reviewing the intel team’s feed policy with a new analyst. Larkspur County Services shares intelligence with clients only where TLP allows.

**Exhibit A: Indicators from the ISAC feed (report date 2025-05-08)** (Threat intelligence platform)

```text
 1  Indicator                                                         Type    Confidence  Last seen   Tag
 2  ----------------------------------------------------------------  ------  ----------  ----------  --------------------
 3  192.0.2.230                                                       ipv4    Medium      2025-05-06  shared hosting / CDN
 4  198.51.100.177                                                    ipv4    Medium      2025-03-13  scanner
 5  1d4c74c5c494cbf811ade1a724f111a5fc4c181dd7d1e8643f63bac9a3720373  sha256  High        2025-04-28  loader
 6  sync-desk.invalid                                                 domain  High        2024-07-18  C2
 7  192.0.2.240                                                       ipv4    High        2025-04-14  C2
 8  media-update.example                                              domain  High        2025-04-30  C2
```

**Exhibit B: Web proxy log (UTC)** (Web proxy)

```text
 1  2025-05-08T09:23:04Z proxy01 client=WS-FIN-022 CONNECT cloud-relay.invalid:443 status=200
 2  2025-05-08T09:32:47Z proxy01 client=WS-OPS-006 CONNECT portal-metrics.invalid:443 status=200
 3  2025-05-08T09:37:08Z proxy01 client=WS-SAL-106 CONNECT media-store.example:443 status=200
 4  2025-05-08T09:43:02Z proxy01 client=WS-OPS-006 CONNECT mail-metrics.test:443 status=200
 5  2025-05-08T09:48:31Z proxy01 client=WS-OPS-006 CONNECT sync-desk.invalid:443 status=200
 6  2025-05-08T09:56:43Z proxy01 client=WS-OPS-020 CONNECT login-box.example:443 status=200
 7  2025-05-08T10:00:23Z proxy01 client=WS-SAL-106 CONNECT data-store.example:443 status=200
 8  2025-05-08T10:02:31Z proxy01 client=WS-ENG-057 CONNECT 192.0.2.240:443 status=200
 9  2025-05-08T10:03:30Z proxy01 client=WS-ENG-057 CONNECT 192.0.2.240:443 status=200
10  2025-05-08T10:04:39Z proxy01 client=WS-ENG-057 CONNECT 192.0.2.240:443 status=200
11  2025-05-08T10:06:31Z proxy01 client=WS-FIN-022 CONNECT sync-update.example:443 status=200
12  2025-05-08T10:10:31Z proxy01 client=WS-FIN-022 CONNECT 192.0.2.230:443 status=200
13  2025-05-08T10:15:31Z proxy01 client=WS-OPS-006 CONNECT 192.0.2.230:443 status=200
14  2025-05-08T10:27:31Z proxy01 client=WS-OPS-020 CONNECT 192.0.2.230:443 status=200
15  2025-05-08T10:30:34Z proxy01 client=WS-ENG-057 CONNECT media-desk.invalid:443 status=200
16  2025-05-08T10:36:04Z proxy01 client=WS-FIN-022 CONNECT media-desk.invalid:443 status=200
```

**Exhibit C: Feed policy and sharing note** (Intel team wiki)

```text
 1  Blocking policy for feed indicators:
 2  - Block only indicators with High or Medium confidence.
 3  - Block only indicators last seen in the 30 days before the report date.
 4  - Never block indicators tagged as shared infrastructure; monitor them instead.
 5  Sharing: the analyst report that came with this feed is marked TLP:GREEN.
```

**Task 1** (multi, id block): Under the policy in Exhibit C, which indicators should be blocked? Select 3.

- 192.0.2.230
- 198.51.100.177
- 192.0.2.240
- sync-desk.invalid
- 1d4c74c5c494cbf8… (sha256)
- media-update.example

**Task 2** (single, id host): Which host contacted an indicator that the policy says to block?

- WS-OPS-020
- WS-SAL-106
- WS-OPS-006
- WS-ENG-057

**Task 3** (single, id tlp): Under TLP 2.0, who may you share the analyst report described in Exhibit C with?

- Only within your own organization
- Your organization and its clients, need-to-know
- Anyone, including public posts
- Peers in your community, not public channels

**Task 4** (dropdown, id types): Classify each product as strategic, operational or tactical intelligence.

- row: A warning that a named group is running a phishing campaign against hospitals this month
- row: A briefing on a campaign’s lures, timing and targeted teams
- row: An assessment of which nation-state groups target your industry and why
- choices: Strategic / Operational / Tactical

**Task 5** (dropdown, id sources): Classify each intelligence source.

- row: A government CERT advisory posted on its website
- row: A security researcher’s public blog post
- row: A members-only alert from your industry’s sharing and analysis center
- row: A paid vendor feed with analyst notes
- choices: Open source / Information-sharing community (ISAC) / Commercial / Internal

**Key and explanations**

- Task 1 key: 1d4c74c5c494cbf8… (sha256), 192.0.2.240, media-update.example
  - Why: Indicators decay: addresses and domains get reused, and shared infrastructure hosts many innocent sites. A policy on confidence, age and sharing keeps the block list from breaking business traffic.
  - 192.0.2.230: Tagged shared hosting / CDN: blocking it would cut off legitimate sites, so monitor it instead.
  - 198.51.100.177: Last seen 56 days before the report, outside the 30-day window: the indicator has likely moved on.
  - 192.0.2.240: Correct: 192.0.2.240 has High confidence, was last seen 24 days before the report and is not shared infrastructure.
  - sync-desk.invalid: Last seen 294 days before the report, outside the 30-day window: the indicator has likely moved on.
  - 1d4c74c5c494cbf8… (sha256): Correct: the hash has High confidence, was last seen 10 days before the report and is not shared infrastructure.
  - media-update.example: Correct: media-update.example has High confidence, was last seen 8 days before the report and is not shared infrastructure.
  - Hints: 1) Check confidence, then the last-seen date against the report date. 2) Look for the shared-infrastructure tag.
  - Takeaway: Block fresh, confident, specific indicators; monitor the rest.
  - Evidence: A:5,7,8
- Task 2 key: WS-ENG-057
  - Why: WS-ENG-057 made repeated connections to 192.0.2.240. That indicator passes every policy test, so this is the sighting to escalate; the others match stale or shared indicators.
  - WS-OPS-020: WS-OPS-020 only reached 192.0.2.230, which is shared infrastructure.
  - WS-SAL-106: WS-SAL-106 only visited ordinary sites.
  - WS-OPS-006: WS-OPS-006 only reached 192.0.2.230, which is shared infrastructure.
  - WS-ENG-057: Correct: WS-ENG-057 connected to 192.0.2.240, an actionable ipv4 indicator.
  - Hints: 1) List the actionable indicators first. 2) Then search Exhibit B for each.
  - Takeaway: A sighting matters when the indicator is actionable.
  - Evidence: B:8,9,10
- Task 3 key: Peers in your community, not public channels
  - Why: The report is TLP:GREEN. TLP 2.0: RED = named recipients only; AMBER+STRICT = own organization; AMBER = own organization and its clients; GREEN = community; CLEAR = public.
  - Only within your own organization: That is the audience for TLP:AMBER+STRICT, not TLP:GREEN.
  - Your organization and its clients, need-to-know: That is the audience for TLP:AMBER, not TLP:GREEN.
  - Anyone, including public posts: That is the audience for TLP:CLEAR, not TLP:GREEN.
  - Peers in your community, not public channels: Correct: that is the TLP:GREEN audience.
  - Hints: 1) Find the TLP label in Exhibit C. 2) AMBER+STRICT is narrower than AMBER.
  - Takeaway: RED < AMBER+STRICT < AMBER < GREEN < CLEAR.
  - Evidence: C:5
- Task 4 key: A warning that a named group is running a phishing campaign against hospitals this month -> Operational; A briefing on a campaign’s lures, timing and targeted teams -> Operational; An assessment of which nation-state groups target your industry and why -> Strategic
  - Why: Strategic intelligence informs leadership about trends and risk; operational intelligence describes specific campaigns and actor behaviour; tactical intelligence is indicators and signatures for tools.
  - A warning that a named group is running a phishing campaign against hospitals this month: “A warning that a named group is running a phishing campaign against hospitals this month” is operational: how a specific campaign or actor operates.
  - A briefing on a campaign’s lures, timing and targeted teams: “A briefing on a campaign’s lures, timing and targeted teams” is operational: how a specific campaign or actor operates.
  - An assessment of which nation-state groups target your industry and why: “An assessment of which nation-state groups target your industry and why” is strategic: high-level trends and risk for leadership decisions.
  - Hints: 1) Who is the audience of each product? 2) Indicators and rules are tactical.
  - Takeaway: Strategic = why/who for leaders; operational = how a campaign works; tactical = indicators.
  - Evidence: none
- Task 5 key: A government CERT advisory posted on its website -> Open source; A security researcher’s public blog post -> Open source; A members-only alert from your industry’s sharing and analysis center -> Information-sharing community (ISAC); A paid vendor feed with analyst notes -> Commercial
  - Why: Open-source intelligence is public; ISACs share within a trusted sector; commercial feeds are paid; internal intelligence comes from your own incidents and telemetry and is often the most relevant.
  - A government CERT advisory posted on its website: Publicly available to anyone, so “A government CERT advisory posted on its website” is open source.
  - A security researcher’s public blog post: Publicly available to anyone, so “A security researcher’s public blog post” is open source.
  - A members-only alert from your industry’s sharing and analysis center: Shared among members of a sector community: ISAC.
  - A paid vendor feed with analyst notes: Bought from a vendor: commercial.
  - Hints: 1) Is it public, paid, shared among members or your own? 2) A government website is public.
  - Takeaway: Know the source type: it affects trust, cost and sharing rules.
  - Evidence: none

**Walkthrough**

1. Apply the three policy tests in Exhibit C to every indicator in Exhibit A.
2. Actionable: the hash 1d4c74c5c494cbf8…, 192.0.2.240, media-update.example.
3. WS-ENG-057 contacted 192.0.2.240.
4. Candidates lose points by blocking stale or shared indicators or by over-sharing a TLP-marked report.

### intel-actor@5 L2 seed 1001 (variant set-cnhu): Sector threat briefing review

**Doubt:** Capability order (convention) and the incident-to-actor mapping; Exhibit B has no task at this seed.

Code `intel-actor@5/1001/2`. Leadership asked which kinds of attackers the company should worry about. Hollis Manufacturing has staff at a head office and a branch in another time zone.

**Exhibit A: Incident summaries from the sector sharing group** (ISAC quarterly digest)

```text
 1  I-1: Servers were encrypted overnight and a note demanded payment in cryptocurrency, threatening to publish stolen files on a leak site.
 2  I-2: Months of quiet access to engineering shares with a custom implant never seen before; bid documents for a defense contract were copied; no ransom, no public claim.
 3  I-3: The public website was defaced with a slogan the day after a policy announcement, and a group claimed a denial-of-service attack on social media.
 4  I-4: A public proof-of-concept was run unchanged against the VPN, with the tool’s default user agent; every attempt failed on a patched system.
```

**Exhibit B: User activity flagged by analytics (UTC)** (User behaviour analytics)

```text
 1  time                  site    user            role                    activity                                                           approval or context
 2  --------------------  ------  --------------  ----------------------  -----------------------------------------------------------------  -------------------
 3  2025-09-19T15:30:22Z  HQ      priya.ferreira  Lab technician          Copied 3,000 files to an unregistered USB drive                    -
 4  2025-09-19T16:24:53Z  HQ      quinn.kowalski  Design engineer         Downloaded 12 GB of design files; resignation submitted last week  -
 5  2025-09-19T18:35:05Z  HQ      svc_backup      Backup service account  Read 400 GB from the file server                                   Nightly backup job
 6  2025-09-19T19:19:55Z  Branch  farid.petrov    Warehouse supervisor    Opened 40 payroll files; role is warehouse supervisor              -
```

**Task 1** (dropdown, id actors): Classify the likely actor type behind each incident in Exhibit A.

- row: I-3
- row: I-1
- row: I-2
- row: I-4
- choices: Nation-state / Organized crime / Hacktivist / Insider threat / Script kiddie

**Task 2** (single, id motive): What was the most likely motivation behind I-2?

- Financial gain
- Espionage
- Revenge or grievance
- Ideology or a cause

**Task 3** (order, id capability): Order these actor types by typical capability and resources, lowest first.

- Organized crime
- Hacktivist
- Script kiddie
- Nation-state

**Task 4** (single, id hunt): Intel says Cluster K creates scheduled tasks named like updaters that launch HTTPS beacons. Which is the best hunt hypothesis?

- Our EDR will raise an alert on its own if the group is ever present here
- Updater-named scheduled tasks on our hosts are launching HTTPS beacons
- Block every IP address ever linked to Cluster K at the perimeter firewall
- Cluster K may already be present somewhere in our network environment

**Task 5** (single, id detect): Intel says Cluster K creates scheduled tasks named like updaters that launch HTTPS beacons. Which detection is most likely to keep working after the group changes its servers, domains and malware builds?

- Alert on new scheduled tasks that start HTTPS beacons
- Block the SHA-256 hash of the latest sample on every endpoint
- Sinkhole the C2 domain named in the last Cluster K report
- Block the group’s C2 address from last month’s report at the firewall

**Key and explanations**

- Task 1 key: I-3 -> Hacktivist; I-1 -> Organized crime; I-2 -> Nation-state; I-4 -> Script kiddie
  - Why: Actor types differ in motivation and capability: nation-states seek intelligence with bespoke tools and patience, organized crime seeks money, hacktivists want publicity for a cause, insiders abuse trusted access, and script kiddies run public tools as-is.
  - I-3: I-3 shows a public claim tied to a cause: hacktivist.
  - I-1: I-1 shows a direct money motive and an organized operation: organized crime.
  - I-2: I-2 shows bespoke tools, long dwell time and theft of strategic information without any payment demand: nation-state.
  - I-4: I-4 shows an unmodified public tool that failed against a patched system: script kiddie.
  - Hints: 1) Ask what each attacker wanted. 2) Custom tools and long, quiet access suggest the most capable actor.
  - Takeaway: Motive plus capability points to the actor type.
  - Evidence: A:1,2,3,4
- Task 2 key: Espionage
  - Why: Motivation is read from what the actor did and did not do: strategic information was copied over a long, quiet operation, and nothing was demanded or claimed.
  - Financial gain: Nothing here points to an attempt to make money.
  - Espionage: Correct: in I-2, strategic information was copied over a long, quiet operation, and nothing was demanded or claimed.
  - Revenge or grievance: There is no sign of a personal grievance.
  - Ideology or a cause: No cause was claimed or publicized.
  - Hints: 1) Reread I-2: what did the actor get? 2) Was there a payment demand or a public claim?
  - Takeaway: Look at what was taken, demanded or claimed.
  - Evidence: A:2
- Task 3 key: Script kiddie > Hacktivist > Organized crime > Nation-state
  - Why: Script kiddies run what they find; hacktivists usually use simple, visible attacks (capable groups exist, but this is the typical case); organized crime is well resourced; nation-states have the most resources and patience.
  - Script kiddie: Position 1: uses public tools with little skill.
  - Hacktivist: Position 2: often relies on simple attacks such as defacement and DDoS.
  - Organized crime: Position 3: well funded, with specialist tools and services.
  - Nation-state: Position 4: state resources, bespoke tools and long-term operations.
  - Hints: 1) Who writes their own tools? 2) Who runs public exploits unchanged?
  - Takeaway: Typically: script kiddie < hacktivist < organized crime < nation-state.
  - Evidence: A:1,2,3,4
- Task 4 key: Updater-named scheduled tasks on our hosts are launching HTTPS beacons
  - Why: Threat hunting starts with a hypothesis drawn from intelligence about adversary behaviour, then searches the data to prove or disprove it.
  - Our EDR will raise an alert on its own if the group is ever present here: Hunting starts from the assumption that detections may have missed it.
  - Updater-named scheduled tasks on our hosts are launching HTTPS beacons: Correct: a specific, testable statement built from the intel, which task and network data can confirm or refute.
  - Block every IP address ever linked to Cluster K at the perimeter firewall: Blocking is a response; it tests nothing and IPs change quickly.
  - Cluster K may already be present somewhere in our network environment: Too vague to test: it names no behaviour or data source to search.
  - Hints: 1) Which option can be proven true or false with data? 2) Hunting assumes alerts can miss things.
  - Takeaway: Hunt = testable hypothesis from intel, then search the data.
  - Evidence: none
- Task 5 key: Alert on new scheduled tasks that start HTTPS beacons
  - Why: Hashes, addresses and domains sit low on the Pyramid of Pain and change with each campaign. Behavioural detections cover the technique itself.
  - Alert on new scheduled tasks that start HTTPS beacons: Correct: it detects behaviour (a TTP), which the group cannot change as easily as servers or files.
  - Block the SHA-256 hash of the latest sample on every endpoint: A recompiled sample has a new hash.
  - Sinkhole the C2 domain named in the last Cluster K report: Domains are cheap to replace.
  - Block the group’s C2 address from last month’s report at the firewall: New infrastructure means a new address; the block stops working.
  - Hints: 1) Which option does not depend on a specific server or file? 2) Think Pyramid of Pain.
  - Takeaway: Detect behaviour to survive infrastructure changes.
  - Evidence: none

**Walkthrough**

1. For each incident, note what the actor took, demanded or claimed, and how capable they looked.
2. In Exhibit B, rule out activity that the role or an approval explains.
3. Insider indicators: activity outside role, collection before leaving, disabling controls, data to personal channels.
4. Candidates lose points by calling every money-related incident organized crime, or flagging activity that the user’s role or an approval explains.

### fw-rules@4 L2 seed 2002 (variant overpermissive): Over-permissive vendor rule

**Doubt:** Changed in the audit (fix task scoped to "Required behaviour"). Check every option against every MUST line.

Code `fw-rules@4/2002/2`. You are on the network security team reviewing the edge and core firewalls. Calder Freight requires every firewall change to keep the documented required flows.

**Exhibit A: Firewall policy (evaluated top-down, first match wins)** (Firewall management console)

```text
 1  #   Action  Source         Destination    Port     Proto  Comment
 2  --  ------  -------------  -------------  -------  -----  -------------------------
 3  10  ALLOW   ANY            10.98.20.25    443      TCP    Public HTTPS to web
 4  15  ALLOW   ANY            ANY            3389     TCP    Vendor support (temp)
 5  20  ALLOW   10.98.20.0/24  10.98.50.0/24  8443     TCP    Web tier to app tier
 6  30  ALLOW   10.98.50.0/24  10.98.30.23    1433     TCP    App tier to SQL
 7  40  ALLOW   10.98.70.0/24  10.98.20.0/24  443      TCP    Staff to intranet web
 8  50  ALLOW   10.98.10.7     ANY            22,3389  TCP    Admin jump host
 9  60  DENY    10.98.70.0/24  10.98.30.0/24  ANY      ANY    Staff never reach DB zone
10  70  ALLOW   10.98.70.0/24  ANY            80,443   TCP    Staff web browsing
11  90  DENY    ANY            ANY            ANY      ANY    Default deny
```

**Exhibit B: Zone map and required flows** (Network design document)

```text
 1  Zone   Subnet         Key hosts
 2  -----  -------------  ----------------------------
 3  DMZ    10.98.20.0/24  web 10.98.20.25
 4  App    10.98.50.0/24  app 10.98.50.15, 10.98.50.26
 5  DB     10.98.30.0/24  sql 10.98.30.23
 6  Staff  10.98.70.0/24  workstations
 7  Mgmt   10.98.10.0/24  jump 10.98.10.7
 8  
 9  Required behaviour:
10  MUST ALLOW  192.0.2.148 -> 10.98.20.25 TCP/443  (public site)
11  MUST ALLOW  10.98.50.15 -> 10.98.30.23 TCP/1433  (app to SQL)
12  MUST ALLOW  10.98.70.44 -> 10.98.20.25 TCP/443  (staff intranet)
13  MUST BLOCK  10.98.70.85 -> 10.98.30.23 TCP/1433  (staff to SQL)
14  MUST BLOCK  203.0.113.120 -> 10.98.70.31 TCP/3389  (internet RDP to staff)
15  MUST ALLOW  198.51.100.76 -> 10.98.10.7 TCP/3389  (vendor to jump host)
16  MUST BLOCK  198.51.100.76 -> 10.98.70.44 TCP/3389  (vendor to staff PCs)
17  MUST BLOCK  198.51.100.76 -> 10.98.10.33 TCP/3389  (vendor limited to the jump host)
18  
19  Incident ticket: 10.98.70.24 is beaconing to 192.0.2.219; at the firewall, block every connection it starts.
20  MUST BLOCK  10.98.70.24 -> 192.0.2.219 TCP/443  (containment: C2)
21  MUST BLOCK  10.98.70.24 -> 10.98.20.25 TCP/443  (containment: no internal access)
22  MUST ALLOW  10.98.70.85 -> 10.98.20.25 TCP/443  (containment: other staff keep intranet)
```

**Exhibit C: Firewall traffic log (times UTC)** (Firewall syslog)

```text
 1  2025-01-17T10:21:49Z fw-edge DENY TCP 203.0.113.120:41310 -> 10.98.20.25:21
 2  2025-01-17T10:21:54Z fw-core ALLOW TCP 10.98.70.44:40917 -> 10.98.20.25:443
 3  2025-01-17T10:22:05Z fw-edge ALLOW TCP 10.98.70.24:40524 -> 192.0.2.219:443
 4  2025-01-17T10:24:46Z fw-edge ALLOW TCP 192.0.2.148:40786 -> 10.98.20.25:443
 5  2025-01-17T10:26:19Z fw-edge ALLOW TCP 10.98.70.24:40393 -> 192.0.2.219:443
 6  2025-01-17T10:27:13Z fw-edge ALLOW TCP 203.0.113.120:40000 -> 10.98.70.31:3389
 7  2025-01-17T10:29:34Z fw-edge ALLOW TCP 203.0.113.137:40131 -> 10.98.70.44:3389
 8  2025-01-17T10:30:45Z fw-edge ALLOW TCP 198.51.100.76:40262 -> 10.98.10.7:3389
 9  2025-01-17T10:31:14Z fw-edge DENY TCP 203.0.113.120:41179 -> 10.98.20.25:22
10  2025-01-17T10:34:26Z fw-core ALLOW TCP 10.98.20.25:41048 -> 10.98.50.26:8443
11  2025-01-17T10:36:57Z fw-edge ALLOW TCP 10.98.70.24:40655 -> 192.0.2.219:443
```

**Task 1** (single, id culprit): Exhibit C shows internet hosts reaching staff PCs on 3389 (e.g. 203.0.113.120 → 10.98.70.31:3389). Which rule allows this?

- Rule 50: ALLOW 10.98.10.7 → ANY port 22,3389
- Rule 90: DENY ANY → ANY port ANY
- Rule 15: ALLOW ANY → ANY port 3389
- Rule 70: ALLOW 10.98.70.0/24 → ANY port 80,443

**Task 2** (single, id fix): Which single change meets every line under “Required behaviour” in Exhibit B? (The incident ticket’s containment lines are a separate task.)

- Change rule 15 to ALLOW 198.51.100.76 → 10.98.10.0/24 port 3389 TCP
- Change rule 15 to ALLOW 198.51.100.76 → ANY port 3389 TCP
- Change rule 15 to ALLOW 198.51.100.76 → 10.98.10.7 port 3389 TCP
- Move rule 15 below rule 90

**Task 3** (single, id contain): Exhibit B’s incident ticket asks the firewall to block every connection 10.98.70.24 starts. Which change meets the containment MUST lines without disrupting other staff?

- Insert at the top: DENY ANY → 192.0.2.219 port ANY ANY
- Add after the last rule: DENY 10.98.70.24 → ANY port ANY ANY
- Insert at the top: DENY 10.98.70.0/24 → ANY port ANY ANY
- Insert at the top: DENY 10.98.70.24 → ANY port ANY ANY

**Task 4** (dropdown, id match): For each Exhibit C line, choose the rule that handled it.

- row: Line 6: 203.0.113.120 → 10.98.70.31:3389
- row: Line 3: 10.98.70.24 → 192.0.2.219:443
- row: Line 4: 192.0.2.148 → 10.98.20.25:443
- choices: Rule 10 / Rule 15 / Rule 20 / Rule 30 / Rule 40 / Rule 50 / Rule 60 / Rule 70 / Rule 90

**Key and explanations**

- Task 1 key: Rule 15: ALLOW ANY → ANY port 3389
  - Why: Rules are evaluated top-down and the first match wins. Rule 15 (Vendor support (temp)) matches the flow before any narrower rule, so it decides the outcome.
  - Rule 50: ALLOW 10.98.10.7 → ANY port 22,3389: Rule 50 would only cover traffic from the jump host, not from the internet.
  - Rule 90: DENY ANY → ANY port ANY: The default deny only applies when nothing above it matches; rule 15 matches first.
  - Rule 15: ALLOW ANY → ANY port 3389: Correct: walking the table top-down, rule 15 is the first rule whose source, destination, port and protocol all match 203.0.113.120 → 10.98.70.31:3389.
  - Rule 70: ALLOW 10.98.70.0/24 → ANY port 80,443: Rule 70 only matches staff-zone sources on ports 80 and 443; this flow is inbound RDP from the internet.
  - Hints: 1) Walk Exhibit A from the top for this exact flow. 2) Check source, destination, port and protocol for each rule in order.
  - Takeaway: Find the first matching rule, not the most specific one.
  - Evidence: A:4 C:6
- Task 2 key: Change rule 15 to ALLOW 198.51.100.76 → 10.98.10.7 port 3389 TCP
  - Why: Narrowing the temporary rule to the vendor address and the jump host keeps vendor support working and closes RDP to everything else.
  - Change rule 15 to ALLOW 198.51.100.76 → 10.98.10.0/24 port 3389 TCP: After "Change rule 15 to ALLOW 198.51.100.76 → 10.98.10.0/24 port 3389 TCP", the "vendor limited to the jump host" flow is still allowed, against Exhibit B.
  - Change rule 15 to ALLOW 198.51.100.76 → ANY port 3389 TCP: After "Change rule 15 to ALLOW 198.51.100.76 → ANY port 3389 TCP", the "vendor to staff PCs" flow is still allowed, against Exhibit B.
  - Change rule 15 to ALLOW 198.51.100.76 → 10.98.10.7 port 3389 TCP: Correct: after this change every “Required behaviour” flow in Exhibit B behaves as specified.
  - Move rule 15 below rule 90: After "Move rule 15 below rule 90", the "vendor to jump host" flow is still blocked, against Exhibit B.
  - Hints: 1) Test each option against every MUST line under “Required behaviour”. 2) Watch for options that fix one flow but open another.
  - Takeaway: Fix rule order or scope; never fix an outage by opening access wider than needed.
  - Evidence: A:4
- Task 3 key: Insert at the top: DENY 10.98.70.24 → ANY port ANY ANY
  - Why: A host-specific deny at the top of the table matches before the staff allow rules, so 10.98.70.24 is cut off while other staff keep their access. A rule at the bottom never matches, and blocking only the C2 address leaves lateral movement open. The firewall only sees traffic that crosses it, so peers on the same staff subnet still need host-level isolation (for example EDR network containment).
  - Insert at the top: DENY ANY → 192.0.2.219 port ANY ANY: It fails "containment: no internal access": the host can still connect.
  - Add after the last rule: DENY 10.98.70.24 → ANY port ANY ANY: It fails "containment: C2": the host can still connect.
  - Insert at the top: DENY 10.98.70.0/24 → ANY port ANY ANY: It fails "containment: other staff keep intranet": it blocks traffic that must keep working.
  - Insert at the top: DENY 10.98.70.24 → ANY port ANY ANY: Correct: placed first, it blocks every connection the host starts and nothing else.
  - Hints: 1) Where must a deny rule sit to beat an allow rule? 2) Check the containment MUST lines in Exhibit B.
  - Takeaway: Containment rules must be specific and placed above the rules they override.
  - Evidence: C:3,5,11
- Task 4 key: Line 6: 203.0.113.120 → 10.98.70.31:3389 -> Rule 15; Line 3: 10.98.70.24 → 192.0.2.219:443 -> Rule 70; Line 4: 192.0.2.148 → 10.98.20.25:443 -> Rule 10
  - Why: Every log line is the result of exactly one rule: the first one in the table that matches all of its fields.
  - Line 6: 203.0.113.120 → 10.98.70.31:3389: Rule 15 is the first rule matching 203.0.113.120 → 10.98.70.31:3389 (Vendor support (temp)).
  - Line 3: 10.98.70.24 → 192.0.2.219:443: Rule 70 is the first rule matching 10.98.70.24 → 192.0.2.219:443 (Staff web browsing).
  - Line 4: 192.0.2.148 → 10.98.20.25:443: Rule 10 is the first rule matching 192.0.2.148 → 10.98.20.25:443 (Public HTTPS to web).
  - Hints: 1) Copy the source, destination and port of each line. 2) Then walk Exhibit A from the top.
  - Takeaway: Log action plus first-match simulation tells you which rule to change.
  - Evidence: C:3,4,6

**Walkthrough**

1. Start with the symptom in Exhibit C and copy the exact flow (203.0.113.120 → 10.98.70.31:3389).
2. Walk Exhibit A top-down: rule 15 is the first match.
3. Test each fix against every “Required behaviour” line in Exhibit B, not just the broken flow.
4. Ignore the scanner probes being denied by the default rule: expected noise (false positives if alerted).
5. For containment, a host deny must sit above the staff allow rules; candidates lose points by appending it at the bottom.

### fw-segment@5 L2 seed 1001 (variant place-app): Three-tier segmentation check

**Doubt:** Three of five tasks are concept questions; "Which items …" wording changed in the audit.

Code `fw-segment@5/1001/2`. An auditor compared a week of flows with the segmentation design. Calder Freight requires all server administration to go through a jump host.

**Exhibit A: Network zones** (Network design document)

```text
 1  Zone           Subnet              Contains
 2  -------------  ------------------  ---------------------------------
 3  Internet       any public address  Customers, partners, attackers
 4  DMZ            172.16.94.0/24      Public web servers, reverse proxy
 5  App tier       10.42.89.0/24       Application servers
 6  Database tier  10.42.54.0/24       Database servers
 7  User LAN       10.42.35.0/24       Staff PCs and laptops
 8  Management     10.42.39.0/24       Jump host, monitoring server
 9  Guest Wi-Fi    192.168.144.0/24    Visitor devices
```

**Exhibit B: Approved inter-zone flows (everything else is denied)** (Firewall design standard)

```text
 1  From         To             Service      Purpose
 2  -----------  -------------  -----------  ---------------------------------
 3  Internet     DMZ            TCP 443      Public website
 4  DMZ          App tier       TCP 8443     Web tier calls the app API
 5  App tier     Database tier  TCP 1433     App reads and writes the database
 6  User LAN     App tier       TCP 443      Staff use the internal app
 7  Management   DMZ            TCP 22,3389  Admin access via the jump host
 8  Management   App tier       TCP 22,3389  Admin access via the jump host
 9  Management   Database tier  TCP 22,3389  Admin access via the jump host
10  Management   DMZ            UDP 161      SNMP monitoring
11  Guest Wi-Fi  Internet       TCP 80,443   Guest internet access
```

**Exhibit C: Observed flows this week, first seen (UTC)** (Flow collector)

```text
 1  first seen            src              dst            service   sessions
 2  --------------------  ---------------  -------------  --------  --------
 3  2025-09-19T10:52:54Z  10.42.35.154     10.42.89.61    TCP 443   1688
 4  2025-09-19T17:45:03Z  172.16.94.197    10.42.89.200   TCP 8443  7041
 5  2025-09-20T13:10:33Z  10.42.35.154     10.42.89.61    TCP 443   3697
 6  2025-09-21T02:09:44Z  192.168.144.136  198.51.100.21  TCP 80    8072
 7  2025-09-21T09:58:12Z  192.168.144.184  203.0.113.170  TCP 80    4870
 8  2025-09-22T01:39:47Z  192.168.144.136  192.0.2.152    TCP 80    5496
 9  2025-09-22T10:43:11Z  192.0.2.152      172.16.94.197  TCP 443   5041
10  2025-09-22T13:54:56Z  192.0.2.152      10.42.89.167   TCP 8443  5
11  2025-09-22T17:36:33Z  198.51.100.21    172.16.94.104  TCP 443   5145
12  2025-09-22T20:23:27Z  10.42.35.182     10.42.89.167   TCP 3389  10
13  2025-09-22T21:53:54Z  10.42.35.174     10.42.89.167   TCP 443   8585
14  2025-09-23T12:05:39Z  10.42.39.238     10.42.54.76    TCP 3389  333
15  2025-09-23T17:20:29Z  172.16.94.197    10.42.54.175   TCP 1433  33
```

**Task 1** (hotspot, id place): Click the zone where a new internal API server, called only by the public web servers, should go.

- User LAN
- App tier
- DMZ
- Database tier
- Management

**Task 2** (dropdown, id flows): Does the design allow or deny each flow?

- row: App tier → Database tier TCP 1433
- row: User LAN → App tier TCP 443
- row: Guest Wi-Fi → User LAN TCP 445
- row: DMZ → App tier TCP 8443
- choices: Allow / Deny

**Task 3** (single, id admin): How should administrators reach the servers?

- From the guest Wi-Fi to keep admin traffic separate
- Through the jump host in Management, with MFA
- Over the internet with RDP published in the DMZ
- Directly from their own PCs on the user LAN

**Task 4** (single, id eastwest): Two web servers in the DMZ should not be able to talk to each other. Which control does that?

- Network address translation for the web servers
- An IDS sensor watching the internet link
- Micro-segmentation: host rules inside the zone
- A stricter rule on the perimeter firewall

**Task 5** (multi, id benign): Before tuning a new detection for flows into server zones, you review the zone pairs below. Which items appear in Exhibit C and are also approved by Exhibit B? Select 1.

- Management → DMZ UDP 161
- Management → Database tier TCP 3389
- DMZ → Database tier TCP 1433
- App tier → Database tier TCP 1433

**Key and explanations**

- Task 1 key: App tier
  - Why: A service that only the web tier calls belongs in the app tier: Exhibit B lets the DMZ reach it on TCP 8443 while the internet cannot reach it at all.
  - User LAN: Production servers do not belong on the user LAN with staff devices; any compromised PC could reach them.
  - App tier: Correct: Exhibit B lets the DMZ call the app tier on TCP 8443, and the internet cannot reach the app tier.
  - DMZ: The DMZ is exposed to the internet; an internal API belongs deeper inside.
  - Database tier: The database tier accepts only the app tier on TCP 1433 and admin access from Management; the web servers could not reach it there.
  - Management: The management zone is for admin tools such as the jump host, not production services.
  - Hints: 1) Which zones may the internet reach in Exhibit B? 2) Which zone pair and port in Exhibit B matches who must call the new server?
  - Takeaway: Exposed services in the DMZ; data in the innermost tier.
  - Evidence: B:3,4,5
- Task 2 key: App tier → Database tier TCP 1433 -> Allow; User LAN → App tier TCP 443 -> Allow; Guest Wi-Fi → User LAN TCP 445 -> Deny; DMZ → App tier TCP 8443 -> Allow
  - Why: The design is an allow list between zones: a flow is permitted only if Exhibit B names its source zone, destination zone and service.
  - App tier → Database tier TCP 1433: Exhibit B lists App tier to Database tier on TCP 1433.
  - User LAN → App tier TCP 443: Exhibit B lists User LAN to App tier on TCP 443.
  - Guest Wi-Fi → User LAN TCP 445: No line in Exhibit B covers Guest Wi-Fi to User LAN on TCP 445, so the default deny applies.
  - DMZ → App tier TCP 8443: Exhibit B lists DMZ to App tier on TCP 8443.
  - Hints: 1) Look for an exact zone pair and service in Exhibit B. 2) If it is not listed, it is denied.
  - Takeaway: Inter-zone traffic: allow list, default deny.
  - Evidence: B:3,4,5,6,7,8,9,10,11
- Task 3 key: Through the jump host in Management, with MFA
  - Why: A jump host in a management zone concentrates admin access in one hardened, monitored place, so servers only accept admin protocols from it.
  - From the guest Wi-Fi to keep admin traffic separate: Guest Wi-Fi is the least trusted zone and must not reach servers.
  - Through the jump host in Management, with MFA: Correct: one hardened, logged entry point, which is what Exhibit B allows.
  - Over the internet with RDP published in the DMZ: Publishing RDP to the internet invites brute force and exploitation.
  - Directly from their own PCs on the user LAN: Admin access from ordinary PCs exposes servers to any compromised workstation.
  - Hints: 1) Which zone may use 22 and 3389 in Exhibit B? 2) Which option keeps admin protocols off user PCs?
  - Takeaway: Admin access via a hardened jump host.
  - Evidence: B:7,8,9
- Task 4 key: Micro-segmentation: host rules inside the zone
  - Why: Zone firewalls only see traffic that crosses zones. East-west traffic within a zone needs host-based rules, private VLANs or software-defined micro-segmentation.
  - Network address translation for the web servers: NAT changes addresses for outside traffic; it does not separate hosts in one subnet.
  - An IDS sensor watching the internet link: An IDS on the internet link does not see traffic inside the DMZ and blocks nothing.
  - Micro-segmentation: host rules inside the zone: Correct: rules on each host (or a private VLAN) control traffic that never crosses the zone firewall.
  - A stricter rule on the perimeter firewall: Traffic between two hosts in the same DMZ subnet does not pass through the perimeter firewall.
  - Hints: 1) Does traffic between two DMZ hosts cross a firewall? 2) Which control works inside one subnet?
  - Takeaway: Within a zone, use micro-segmentation.
  - Evidence: A:4
- Task 5 key: Management → Database tier TCP 3389
  - Why: Database connections from the app tier, admin protocols from the jump host and SNMP from monitoring all look like attacks out of context, but the design approves them.
  - Management → DMZ UDP 161: Exhibit B would approve it, but Exhibit C shows no Management → DMZ UDP 161 flow this week.
  - Management → Database tier TCP 3389: Correct: Exhibit B approves Management → Database tier TCP 3389 (purpose: Admin access via the jump host).
  - DMZ → Database tier TCP 1433: No line in Exhibit B covers this flow.
  - App tier → Database tier TCP 1433: Exhibit B would approve it, but Exhibit C shows no App tier → Database tier TCP 1433 flow this week.
  - Hints: 1) Map each flagged flow to a line in Exhibit B. 2) Confirm the flow really appears in Exhibit C.
  - Takeaway: Check the design before calling a flow malicious.
  - Evidence: C:14

**Walkthrough**

1. Use Exhibit A to turn every address into a zone.
2. A flow is allowed only if Exhibit B names that zone pair and service.
3. Violations: the web tier skipping the app tier to reach the database; RDP to a server from a user PC instead of the jump host; the internet reaching the app API directly.
4. Candidates lose points by flagging approved app-to-database or jump host traffic.

### vuln-controls@2 L2 seed 3003 (variant web-2): Controls and risk decisions

**Doubt:** Changed in the audit (Exhibit A framing). Training as operational (CT-3) and compensating vs preventative (CT-1).

Code `vuln-controls@2/3003/2`. In INC-8564, an attacker exploited an outdated plugin on the public web server and changed site files. The annual review lists the controls from every incident this year and the risk decisions made since. Pinecrest University reports controls by function and type to its audit committee.

**Exhibit A: Controls listed in this year’s incident reviews, INC-8564 included** (Post-incident review)

```text
 1  ID   Control                                                          Status
 2  ---  ---------------------------------------------------------------  ------------------
 3  C-1  Unpatchable legacy server moved to an isolated VLAN              Interim
 4  C-2  Encrypted servers restored from offline backups                  In place
 5  C-3  Infected laptops reimaged from the gold image                    In place
 6  C-4  IDS alerts on known exploit signatures                           Added after review
 7  C-5  MFA required for every VPN sign-in                               Added after review
 8  C-6  Quarterly phishing awareness training for all staff              In place
 9  C-7  Annual risk assessment of third-party vendors                    Added after review
10  C-8  File integrity monitoring on the web servers                     Added after review
11  C-9  WAF rule blocks the exploit until the legacy app can be patched  Interim
```

**Exhibit B: Risk register: decisions recorded this quarter** (Risk register)

```text
 1  ID   Risk and decision
 2  ---  -----------------------------------------------------------------------------------
 3  R-1  Webmail password attacks: MFA rolled out to all mailboxes
 4  R-2  Lab printer weak cipher: owner documented acceptance; review in 6 months
 5  R-3  HR portal outdated library: marked resolved without a fix or an exception
 6  R-4  Payment fraud losses: cyber insurance policy now covers losses above the deductible
 7  R-5  Legacy FTP upload service: business agreed to shut the service down
 8  R-6  Backup server TLS finding: left out of the report with no recorded decision
```

**Exhibit C: Open finding F-36** (Vulnerability management ticket)

```text
 1  F-36: remote code execution in the HR application on SRV-LAB-11.
 2  The vendor ends support next quarter; no patch will be released for this version.
 3  Replacement is planned but cannot go live for four months.
 4  The application is used by HR staff on the internal network only.
```

**Task 1** (dropdown, id function, rules CT-1, CT-2): Classify each control in Exhibit A by function. Where a control stands in for one that cannot be applied yet, choose Compensating.

- row: C-3: Infected laptops reimaged from the gold image
- row: C-2: Encrypted servers restored from offline backups
- row: C-4: IDS alerts on known exploit signatures
- row: C-1: Unpatchable legacy server moved to an isolated VLAN
- row: C-5: MFA required for every VPN sign-in
- choices: Preventative / Detective / Corrective / Compensating

**Task 2** (dropdown, id type, rules CT-3): Classify each control in Exhibit A as managerial, operational or technical.

- row: C-1: Unpatchable legacy server moved to an isolated VLAN
- row: C-4: IDS alerts on known exploit signatures
- row: C-5: MFA required for every VPN sign-in
- row: C-6: Quarterly phishing awareness training for all staff
- row: C-7: Annual risk assessment of third-party vendors
- choices: Managerial / Operational / Technical

**Task 3** (single, id interim, rules VM-6, VM-7, VM-8): No patch will be released for F-36 (Exhibit C). What should the team do now?

- Lower F-36’s score since only HR staff use it
- Leave F-36 open until the replacement goes live
- Isolate SRV-LAB-11 to the HR subnets; track it
- Mark F-36 as accepted without an exception record

**Task 4** (single, id interimfn, rules CT-1, CT-2): The team restricts access to SRV-LAB-11 until the replacement for F-36 goes live. Under rule CT-1 (classify by the role the control plays here), what is that control?

- Detective
- Corrective
- Preventative
- Compensating

**Key and explanations**

- Task 1 key: C-3: Infected laptops reimaged from the gold image -> Corrective; C-2: Encrypted servers restored from offline backups -> Corrective; C-4: IDS alerts on known exploit signatures -> Detective; C-1: Unpatchable legacy server moved to an isolated VLAN -> Compensating; C-5: MFA required for every VPN sign-in -> Preventative
  - Why: Function asks what the control does relative to the event: stop it, notice it, or repair after it. A control that temporarily replaces a required fix is compensating under the stated rule, even though it also blocks.
  - C-3: Infected laptops reimaged from the gold image: C-3 is corrective: it repairs or restores after the event (CT-2).
  - C-2: Encrypted servers restored from offline backups: C-2 is corrective: it repairs or restores after the event (CT-2).
  - C-4: IDS alerts on known exploit signatures: C-4 is detective: it identifies or alerts on the event; it does not stop it (CT-2).
  - C-1: Unpatchable legacy server moved to an isolated VLAN: C-1 is compensating: it stands in for a control that cannot be applied yet (CT-1), even though it also blocks.
  - C-5: MFA required for every VPN sign-in: C-5 is preventative: it stops the event before it happens (CT-2).
  - Hints: 1) For each control, ask: does it stop, notice or repair? 2) Look at the Status column for temporary measures.
  - Takeaway: Preventative stops, detective notices, corrective repairs; a stand-in is compensating.
  - Evidence: A:3,4,5,6,7
- Task 2 key: C-1: Unpatchable legacy server moved to an isolated VLAN -> Technical; C-4: IDS alerts on known exploit signatures -> Technical; C-5: MFA required for every VPN sign-in -> Technical; C-6: Quarterly phishing awareness training for all staff -> Operational; C-7: Annual risk assessment of third-party vendors -> Managerial
  - Why: Type asks how the control is implemented: on paper as a decision or policy (managerial), by people doing the work (operational), or by technology (technical). A log review is operational even though it reads technical data.
  - C-1: Unpatchable legacy server moved to an isolated VLAN: C-1 is technical: a system enforces it (CT-3).
  - C-4: IDS alerts on known exploit signatures: C-4 is technical: a system enforces it (CT-3).
  - C-5: MFA required for every VPN sign-in: C-5 is technical: a system enforces it (CT-3).
  - C-6: Quarterly phishing awareness training for all staff: C-6 is operational: people carry it out as routine work (CT-3).
  - C-7: Annual risk assessment of third-party vendors: C-7 is managerial: it is a policy, plan or risk decision (CT-3).
  - Hints: 1) Who or what carries out each control? 2) A person reading logs is different from a system raising an alert.
  - Takeaway: Managerial = policy and risk decisions; operational = people; technical = systems.
  - Evidence: A:3,6,7,8,9
- Task 3 key: Isolate SRV-LAB-11 to the HR subnets; track it
  - Why: When a fix cannot be applied, reduce the risk with a compensating control and track it until the real fix (here the replacement) lands. Rescoring, silent acceptance and waiting all leave the risk unmanaged.
  - Lower F-36’s score since only HR staff use it: Changing the score hides the risk; the score describes the flaw, and exceptions need approval (VM-7).
  - Leave F-36 open until the replacement goes live: Waiting four months leaves a known remote code execution open with no control (VM-8).
  - Isolate SRV-LAB-11 to the HR subnets; track it: Correct: a compensating control reduces the risk until the replacement goes live, and it is tracked (VM-6).
  - Mark F-36 as accepted without an exception record: Acceptance without a documented, approved exception is not acceptance; nothing reduces the risk (VM-6, RR-2).
  - Hints: 1) Which option reduces the risk now? 2) Which options only change paperwork?
  - Takeaway: No patch available: compensate and track, never hide or ignore.
  - Evidence: C:1,2,3
- Task 4 key: Compensating
  - Why: A control applied because the required control (here a patch) cannot be applied yet is compensating. It often also prevents, which is why the rule asks for the role it plays in this situation.
  - Detective: Restricting access does not identify or alert on anything (CT-2).
  - Corrective: Nothing is being repaired or restored after an event; the flaw remains (CT-2).
  - Preventative: It does block access, but CT-1 says to classify by its role here: a stand-in for the missing fix.
  - Compensating: Correct: it stands in for the patch that cannot be applied (CT-1).
  - Hints: 1) Why is the restriction being added at all? 2) What would normally fix this finding?
  - Takeaway: Temporary stand-in for a fix you cannot apply = compensating.
  - Evidence: C:2,3

**Walkthrough**

1. Classify each control twice: by what it does (function) and by how it is carried out (type).
2. Controls marked Interim stand in for a fix that cannot be applied yet: compensating (CT-1).
3. In the risk register, look for who bears the loss and whether a decision was documented; entries with no decision are not acceptance (RR-2).
4. F-36 has no patch coming: compensate and track (VM-6).
5. Candidates lose points by calling every blocking control preventative and by treating a closed ticket as accepted risk.

### vuln-triage@4 L3 seed 2002 (variant mixed-scanners): Remediation priority review

**Doubt:** Priority rules VM-1..VM-5 and the CVSS distractor scores.

Code `vuln-triage@4/2002/3`. The monthly vulnerability scan finished overnight and the remediation queue needs an order. Calder Freight is in a quarterly change freeze for some production systems.

**Exhibit A: Scanner findings (network scan, plus endpoint agents where installed)** (Nessus and OpenVAS exports)

```text
 1  ID    Host         Finding                                         Source   CVSS vector                                   Score  Detection       Exploited in wild
 2  ----  -----------  ----------------------------------------------  -------  --------------------------------------------  -----  --------------  -----------------
 3  F-01  SRV-VPN-17   Outdated Apache httpd (version banner)          OpenVAS  AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L           7.3    Version banner  Yes
 4  F-02  SRV-WEB-07   Outdated OpenSSL library (version banner)       Nessus   CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N  7.5    Version banner  Yes
 5  F-03  SRV-WIKI-10  Remote code execution in web framework          OpenVAS  AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H           9.8    Remote check    No
 6  F-04  SRV-FS-16    SMB signing not required                        OpenVAS  AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N           4.8    Remote check    No
 7  F-05  SRV-LAB-11   Insecure deserialization in application server  OpenVAS  AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H           ?      Remote check    No
 8  F-06  SRV-PRN-03   Outdated OpenSSH server (version banner)        Nessus   CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H  8.1    Version banner  No
 9  F-07  SRV-API-19   Weak TLS protocol versions enabled              Nessus   CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N  3.7    Remote check    No
```

**Exhibit B: Asset inventory** (CMDB export)

```text
 1  Host         Role                 Exposure         Criticality  Patch window
 2  -----------  -------------------  ---------------  -----------  -----------------------
 3  SRV-API-19   Payment API          Internal only    Low          Available now
 4  SRV-FS-16    HR file server       Internal only    Critical     Available now
 5  SRV-LAB-11   Lab test VM          Isolated lab     Low          Available now
 6  SRV-PRN-03   Print server         Internal only    High         Available now
 7  SRV-VPN-17   VPN gateway          Internet-facing  Low          Available now
 8  SRV-WEB-07   Customer web portal  Internet-facing  Low          Available now
 9  SRV-WIKI-10  Internal wiki        Internal only    Low          Change freeze (2 weeks)
```

**Exhibit C: Credentialed re-check of banner-based findings** (Authenticated scan)

```text
 1  Authenticated scan of 3 hosts; package versions read locally.
 2  F-01 SRV-VPN-17: installed package includes the vendor backported fix. Result: NOT VULNERABLE
 3  F-02 SRV-WEB-07: installed package includes the vendor backported fix. Result: NOT VULNERABLE
 4  F-06 SRV-PRN-03: installed package includes the vendor backported fix. Result: NOT VULNERABLE
```

**Task 1** (single, id first, rules VM-1, VM-2, VM-3, VM-4, VM-5): Team policy: false positives are not remediated; rank exploited-in-the-wild findings on internet-facing hosts first, then by exposure (internet-facing, internal, isolated), then exploited in the wild, then asset criticality, then CVSS base score. Using Exhibits A, B and C, which finding should be remediated first?

- F-05 Insecure deserialization in application server on SRV-LAB-11
- F-03 Remote code execution in web framework on SRV-WIKI-10
- F-04 SMB signing not required on SRV-FS-16
- F-01 Outdated Apache httpd on SRV-VPN-17

**Task 2** (order, id rank, rules VM-2, VM-3, VM-4, VM-5): Team policy: false positives are not remediated; rank exploited-in-the-wild findings on internet-facing hosts first, then by exposure (internet-facing, internal, isolated), then exploited in the wild, then asset criticality, then CVSS base score. Put these findings in remediation order, highest priority first.

- F-05 Insecure deserialization in application server on SRV-LAB-11
- F-07 Weak TLS protocol versions enabled on SRV-API-19
- F-04 SMB signing not required on SRV-FS-16
- F-03 Remote code execution in web framework on SRV-WIKI-10

**Task 3** (multi, id fp, rules VM-1): Which findings are false positives? Select 3.

- F-05 Insecure deserialization in application server on SRV-LAB-11
- F-03 Remote code execution in web framework on SRV-WIKI-10
- F-02 Outdated OpenSSL library on SRV-WEB-07
- F-06 Outdated OpenSSH server on SRV-PRN-03
- F-01 Outdated Apache httpd on SRV-VPN-17
- F-04 SMB signing not required on SRV-FS-16

**Task 4** (single, id cvss): The score for F-05 is missing in Exhibit A. What is its CVSS v3.1 base score?

- 9.8
- 9.3
- 9.9
- 10.0

**Task 5** (single, id interim, rules VM-6, VM-7, VM-8): SRV-WIKI-10 (F-03) is in a change freeze according to Exhibit B. What should the team do now?

- Restrict network access to SRV-WIKI-10 until the fix is applied
- Leave F-03 open and check it again in the next monthly scan
- Mark F-03 as accepted and close it without an exception record
- Lower F-03’s score in the scanner to match the freeze

**Key and explanations**

- Task 1 key: F-04 SMB signing not required on SRV-FS-16
  - Why: F-04: internal only, asset criticality Critical, CVSS 4.8. Under the stated policy, exploitation in the wild on an internet-facing asset, then exposure, known exploitation and criticality, outrank a higher base score on a less exposed system.
  - F-05 Insecure deserialization in application server on SRV-LAB-11: F-05: isolated lab, asset criticality Low, CVSS 10.0; it ranks below F-04 under the priority rules.
  - F-03 Remote code execution in web framework on SRV-WIKI-10: F-03: internal only, asset criticality Low, CVSS 9.8; it ranks below F-04 under the priority rules.
  - F-04 SMB signing not required on SRV-FS-16: Correct (VM-2 to VM-5): F-04: internal only, asset criticality Critical, CVSS 4.8.
  - F-01 Outdated Apache httpd on SRV-VPN-17: F-01 is a false positive: the credentialed re-check in Exhibit C shows the backported fix (VM-1).
  - Hints: 1) Look up each finding’s host in Exhibit B. 2) Known exploitation on an internet-facing asset comes before raw score.
  - Takeaway: Priority = severity + exploitability + exposure + asset criticality, not CVSS alone.
  - Evidence: A:6 B:4
- Task 2 key: F-04 SMB signing not required on SRV-FS-16 > F-03 Remote code execution in web framework on SRV-WIKI-10 > F-07 Weak TLS protocol versions enabled on SRV-API-19 > F-05 Insecure deserialization in application server on SRV-LAB-11
  - Why: Apply the rules in order: exploited and internet-facing first, then exposure, then known exploitation, then asset criticality, then CVSS. That gives F-04, F-03, F-07 and F-05.
  - F-04 SMB signing not required on SRV-FS-16: Position 1: F-04: internal only, asset criticality Critical, CVSS 4.8.
  - F-03 Remote code execution in web framework on SRV-WIKI-10: Position 2: F-03: internal only, asset criticality Low, CVSS 9.8.
  - F-07 Weak TLS protocol versions enabled on SRV-API-19: Position 3: F-07: internal only, asset criticality Low, CVSS 3.7.
  - F-05 Insecure deserialization in application server on SRV-LAB-11: Position 4: F-05: isolated lab, asset criticality Low, CVSS 10.0.
  - Hints: 1) Start with anything exploited in the wild on an internet-facing host. 2) Break ties with exposure, then known exploitation, then criticality, then score.
  - Takeaway: Rank with an explicit, repeatable rule order so the list is defensible.
  - Evidence: A:6,5,9,7 B:4,9,3,5
- Task 3 key: F-01 Outdated Apache httpd on SRV-VPN-17, F-02 Outdated OpenSSL library on SRV-WEB-07, F-06 Outdated OpenSSH server on SRV-PRN-03
  - Why: The unauthenticated scan inferred F-01, F-02 and F-06 from version banners. The credentialed re-check reads installed packages and shows the backported fix, so these are false positives to document and suppress.
  - F-05 Insecure deserialization in application server on SRV-LAB-11: F-05 came from a remote check, not a version banner, and nothing contradicts it.
  - F-03 Remote code execution in web framework on SRV-WIKI-10: F-03 came from a remote check, not a version banner, and nothing contradicts it.
  - F-02 Outdated OpenSSL library on SRV-WEB-07: Correct: Exhibit C shows F-02 has the vendor backported fix, so the banner-based detection is wrong.
  - F-06 Outdated OpenSSH server on SRV-PRN-03: Correct: Exhibit C shows F-06 has the vendor backported fix, so the banner-based detection is wrong.
  - F-01 Outdated Apache httpd on SRV-VPN-17: Correct: Exhibit C shows F-01 has the vendor backported fix, so the banner-based detection is wrong.
  - F-04 SMB signing not required on SRV-FS-16: F-04 came from a remote check, not a version banner, and nothing contradicts it.
  - Hints: 1) Which findings were detected from a version banner? 2) Compare them with the results in Exhibit C.
  - Takeaway: Banner-based findings need a credentialed check before you spend remediation effort.
  - Evidence: C:2,3,4 A:3,4,8
- Task 4 key: 10.0
  - Why: F-05 has the vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H. Exploitability and impact sub-scores combine to 10.0; changing any one metric gives one of the other values.
  - 9.8: 9.8 is what the vector would score with scope Unchanged, which is not what F-05 states.
  - 9.3: 9.3 is what the vector would score with attack vector Local, which is not what F-05 states.
  - 9.9: 9.9 is what the vector would score with privileges required Low, which is not what F-05 states.
  - 10.0: Correct: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H computes to 10.0 with the CVSS v3.1 formula.
  - Hints: 1) Find F-05’s vector in Exhibit A. 2) Compare it with similar vectors whose scores are shown.
  - Takeaway: Read the vector metric by metric; one changed metric moves the score noticeably.
  - Evidence: A:7
- Task 5 key: Restrict network access to SRV-WIKI-10 until the fix is applied
  - Why: The fix cannot be applied for two weeks, so the team applies a compensating control (restricting access and filtering traffic to SRV-WIKI-10) and tracks it. That reduces exposure without breaking the freeze. A change freeze is one of the usual inhibitors to remediation, along with business process interruption, degraded functionality, legacy or proprietary systems, and MOUs or SLAs that limit maintenance windows.
  - Restrict network access to SRV-WIKI-10 until the fix is applied: Correct (VM-6): a compensating control reduces the risk while the freeze blocks the patch, and it is tracked until the fix lands.
  - Leave F-03 open and check it again in the next monthly scan: Violates VM-8: a month with no action leaves a known, reachable vulnerability open.
  - Mark F-03 as accepted and close it without an exception record: Violates VM-6: risk acceptance needs a documented, approved exception and usually a compensating control.
  - Lower F-03’s score in the scanner to match the freeze: Violates VM-7: editing the score hides the risk instead of reducing it.
  - Hints: 1) Find SRV-WIKI-10’s patch window in Exhibit B. 2) Which option reduces risk without changing the frozen system itself?
  - Takeaway: Cannot patch yet? Compensate and track; never hide or ignore the finding.
  - Evidence: B:9

**Walkthrough**

1. Read Exhibit C first: it removes the false positives before you rank anything.
2. Join each remaining finding to its host in Exhibit B for exposure and criticality. Top priority: F-04: internal only, asset criticality Critical, CVSS 4.8.
3. Apply the rule order: exploited and internet-facing, then exposure, then known exploitation, then criticality, then CVSS.
4. Candidates often pick the highest CVSS first (F-05, 10.0) and lose the ranking points.
5. SRV-WIKI-10 is frozen: compensate and track rather than wait or rescore.

### phish-headers@8 L2 seed 1001 (variant spf-fail): Phishing triage and scoping

**Doubt:** Changed in the audit (spf-fail hints). Received-chain trust and the response order (convention).

Code `phish-headers@8/1001/2`. The mail gateway flagged a campaign after it had already reached inboxes. Larkspur County Services publishes a DMARC quarantine policy and is rolling out enforcement on its gateway, starting with a pilot group.

**Exhibit A: Headers of the reported message "Shared document: Q3 bonus schedule"** (Message source (headers only))

```text
 1  Return-Path: <bounce@larkspur-county.example>
 2  Received: from mx02.larkspur-county.example (mx02.larkspur-county.example [172.18.22.8]) by mbx03.larkspur-county.example with SMTP id dbfad76fca; Wed, 10 Dec 2025 09:01:49 +0000
 3  Received: from mail.media-center.invalid (mail.media-center.invalid [192.0.2.114]) by mx02.larkspur-county.example with ESMTPS id 12a5d2af00; Wed, 10 Dec 2025 09:01:47 +0000
 4  Received: from smtp.media-center.invalid (smtp.media-center.invalid [192.0.2.33]) by mail.media-center.invalid with ESMTPS id afd35f0b9b; Wed, 10 Dec 2025 09:01:46 +0000
 5  Received: from [192.168.4.60] (unknown [192.168.4.60]) by smtp.media-center.invalid with ESMTPSA id 2dae47f432; Wed, 10 Dec 2025 09:01:45 +0000
 6  Authentication-Results: mx02.larkspur-county.example; spf=fail (sender IP is 192.0.2.114) smtp.mailfrom=larkspur-county.example; dkim=none (message not signed); dmarc=fail (p=quarantine) header.from=larkspur-county.example
 7  From: "IT Service Desk" <it-support@larkspur-county.example>
 8  Reply-To: helpdesk@pay-host.invalid
 9  To: undisclosed-recipients:;
10  Subject: Shared document: Q3 bonus schedule
11  Date: Wed, 10 Dec 2025 09:01:44 +0000
12  Message-ID: <5498ea78e3f00e29@mail.media-center.invalid>
```

**Exhibit B: Mail gateway message trace for this campaign (DMARC quarantine is enforced only for the pilot group so far)** (Gateway trace)

```text
 1  Recipient                              Delivery            Message ID
 2  -------------------------------------  ------------------  --------------------------------------------
 3  chen.ferreira@larkspur-county.example  Delivered to inbox  <5498ea78e3f00e29@mail.media-center.invalid>
 4  uma.duarte@larkspur-county.example     Delivered to inbox  <5498ea78e3f00e29@mail.media-center.invalid>
 5  zoe.silva@larkspur-county.example      Delivered to inbox  <5498ea78e3f00e29@mail.media-center.invalid>
 6  dana.duarte@larkspur-county.example    Quarantined         <5498ea78e3f00e29@mail.media-center.invalid>
 7  priya.ibrahim@larkspur-county.example  Delivered to inbox  <5498ea78e3f00e29@mail.media-center.invalid>
 8  jonas.tanaka@larkspur-county.example   Delivered to inbox  <5498ea78e3f00e29@mail.media-center.invalid>
 9  chen.petrov@larkspur-county.example    Delivered to inbox  <5498ea78e3f00e29@mail.media-center.invalid>
10  zoe.mensah@larkspur-county.example     Delivered to inbox  <5498ea78e3f00e29@mail.media-center.invalid>
```

**Exhibit C: Web proxy log (times UTC)** (Forward proxy)

```text
 1  2025-12-10 08:43:32 172.18.22.221 zoe.mensah GET https://statics-service.example/ 200 42360 "Mozilla/5.0"
 2  2025-12-10 08:47:07 172.18.22.113 priya.ibrahim GET https://docs-host.invalid/ 200 12729 "Mozilla/5.0"
 3  2025-12-10 08:55:43 172.18.22.221 zoe.mensah GET https://media-portal.example/ 200 35865 "Mozilla/5.0"
 4  2025-12-10 08:59:03 172.18.22.221 zoe.mensah GET https://cloud-update.test/ 200 26774 "Mozilla/5.0"
 5  2025-12-10 09:01:58 172.18.22.252 - GET https://pay-host.invalid/reset?u=priya.ibrahim 200 5389 "url-scanner/2.1"
 6  2025-12-10 09:02:23 172.18.22.252 - GET https://pay-host.invalid/reset?u=chen.petrov 200 5134 "url-scanner/2.1"
 7  2025-12-10 09:05:50 172.18.22.113 priya.ibrahim GET https://media-portal.example/ 200 72160 "Mozilla/5.0"
 8  2025-12-10 09:23:10 172.18.22.39 chen.ferreira GET https://pay-host.invalid/reset?u=chen.ferreira 200 5110 "Mozilla/5.0"
 9  2025-12-10 09:25:28 172.18.22.149 uma.duarte GET https://pay-host.invalid/reset?u=uma.duarte 200 4521 "Mozilla/5.0"
10  2025-12-10 09:25:58 172.18.22.149 uma.duarte POST https://pay-host.invalid/reset/submit 302 571 "Mozilla/5.0"
11  2025-12-10 09:26:49 172.18.22.113 priya.ibrahim GET https://pay-desk.invalid/ 200 49167 "Mozilla/5.0"
12  2025-12-10 09:39:12 172.18.22.39 chen.ferreira GET https://auth-desk.invalid/ 200 3570 "Mozilla/5.0"
13  2025-12-10 09:41:41 172.18.22.237 zoe.silva GET https://pay-host.invalid/reset?u=zoe.silva 200 4841 "Mozilla/5.0"
14  2025-12-10 09:42:12 172.18.22.237 zoe.silva POST https://pay-host.invalid/reset/submit 302 583 "Mozilla/5.0"
15  2025-12-10 09:49:41 172.18.22.113 priya.ibrahim GET https://auth-metrics.example/ 200 77943 "Mozilla/5.0"
16  2025-12-10 09:54:41 172.18.22.113 priya.ibrahim GET https://docs-host.invalid/ 200 88315 "Mozilla/5.0"
```

**Task 1** (single, id origin): Received lines written by servers outside your organization can be forged. Based on Exhibit A, which originating IP address is the most trustworthy?

- 172.18.22.8
- 192.0.2.114
- 192.168.4.60
- 192.0.2.33

**Task 2** (single, id dmarc): According to the Authentication-Results header in Exhibit A, why did DMARC fail?

- SPF and DKIM passed, but for media-center.invalid, not the From domain
- SPF failed for larkspur-county.example and the message had no DKIM signature
- SPF passing should be enough; the gateway made an evaluation error
- larkspur-county.example has no DMARC record, so evaluation defaulted to fail

**Task 3** (multi, id reset): Which accounts must have their passwords reset and sessions revoked? Select 2.

- jonas.tanaka
- chen.petrov
- priya.ibrahim
- zoe.mensah
- chen.ferreira
- zoe.silva
- uma.duarte

**Task 4** (dropdown, id classify): Classify each recipient using Exhibits B and C.

- row: uma.duarte
- row: priya.ibrahim
- row: jonas.tanaka
- row: chen.ferreira
- row: dana.duarte
- choices: Not delivered / Delivered, no click / Clicked, no credentials / Submitted credentials

**Task 5** (order, id order, rules IR-3, IR-1, IR-6): Put the response steps in order. Preserve evidence a later step would destroy (IR-3), stop the campaign before removing the attacker’s access (IR-1), and finish with post-incident activity (IR-6).

- Block pay-host.invalid at the proxy and purge the message from every mailbox
- Reset passwords and revoke sessions for every account that submitted credentials
- Preserve the original message with full headers as evidence
- Run targeted awareness training and tune mail filters

**Key and explanations**

- Task 1 key: 192.0.2.114
  - Why: Each hop adds its Received header above the existing ones, so the bottom ones are closest to the sender but are written by servers you do not control. The header added by mx02.larkspur-county.example shows 192.0.2.114, the first hop recorded by your own infrastructure.
  - 172.18.22.8: 172.18.22.8 is your internal MX handing the message to the mailbox server.
  - 192.0.2.114: Correct: mx02.larkspur-county.example recorded the connection from 192.0.2.114; it is the first hop your own server observed.
  - 192.168.4.60: 192.168.4.60 is a private address written by the sender’s own submission server; it cannot be verified and is not routable.
  - 192.0.2.33: 192.0.2.33 appears in a Received line written by mail.media-center.invalid, a server outside your organization; whoever runs it could have written any address there.
  - Hints: 1) Read the Received headers from the bottom up. 2) Which header was added by a server in your own domain?
  - Takeaway: Trust the Received line your own MX wrote; lines below it can be forged.
  - Evidence: A:3
- Task 2 key: SPF failed for larkspur-county.example and the message had no DKIM signature
  - Why: The sending IP is not in larkspur-county.example’s SPF record and there is no DKIM signature, so neither mechanism can produce an aligned pass. DMARC therefore fails.
  - SPF and DKIM passed, but for media-center.invalid, not the From domain: Exhibit A shows spf=fail and dkim=none, so nothing passed at all.
  - SPF failed for larkspur-county.example and the message had no DKIM signature: Correct: 192.0.2.114 is not authorized by larkspur-county.example’s SPF record and nothing was signed, so DMARC has no aligned pass.
  - SPF passing should be enough; the gateway made an evaluation error: SPF passing alone is not enough: DMARC also needs the SPF domain to align with the From domain.
  - larkspur-county.example has no DMARC record, so evaluation defaulted to fail: The result shows p=quarantine, so larkspur-county.example does publish a DMARC policy.
  - Hints: 1) Read the spf= and dkim= results in Authentication-Results. 2) DMARC needs at least one of SPF or DKIM to pass for the From domain.
  - Takeaway: DMARC = SPF or DKIM pass AND alignment with the visible From domain.
  - Evidence: A:6
- Task 3 key: uma.duarte, zoe.silva
  - Why: A POST to the phishing form means credentials were submitted. Users who only loaded the page did not send their password, so a reset is not required for them (though they should be warned).
  - jonas.tanaka: jonas.tanaka never submitted anything to pay-host.invalid.
  - chen.petrov: chen.petrov never submitted anything to pay-host.invalid.
  - priya.ibrahim: priya.ibrahim never submitted anything to pay-host.invalid.
  - zoe.mensah: zoe.mensah never submitted anything to pay-host.invalid.
  - chen.ferreira: chen.ferreira opened the page but never posted the form, so no credentials were sent.
  - zoe.silva: Correct: zoe.silva sent a POST to the phishing form, so the password must be treated as stolen.
  - uma.duarte: Correct: uma.duarte sent a POST to the phishing form, so the password must be treated as stolen.
  - Hints: 1) Which HTTP method sends form data? 2) Find the requests to pay-host.invalid/reset/submit.
  - Takeaway: Clicked is at risk; submitted credentials is compromised.
  - Evidence: C:10,14
- Task 4 key: uma.duarte -> Submitted credentials; priya.ibrahim -> Delivered, no click; jonas.tanaka -> Delivered, no click; chen.ferreira -> Clicked, no credentials; dana.duarte -> Not delivered
  - Why: Scope comes from combining the delivery trace with the proxy evidence: delivered, clicked, and submitted are three different risk levels that need different responses.
  - uma.duarte: uma.duarte: a GET then a POST to the form, credentials submitted.
  - priya.ibrahim: priya.ibrahim: only the gateway scanner fetched the link, so the user did not click.
  - jonas.tanaka: jonas.tanaka: delivered, but no request to the phishing site.
  - chen.ferreira: chen.ferreira: a GET from the user’s workstation but no POST.
  - dana.duarte: dana.duarte: the trace shows the message was quarantined.
  - Hints: 1) Start with the delivery column in Exhibit B. 2) Then look for GET and POST requests per user in Exhibit C.
  - Takeaway: Received, clicked and submitted each call for a different response.
  - Evidence: B:3,4,6,7,8 C:5,6,8,9,10,13,14
- Task 5 key: Preserve the original message with full headers as evidence > Block pay-host.invalid at the proxy and purge the message from every mailbox > Reset passwords and revoke sessions for every account that submitted credentials > Run targeted awareness training and tune mail filters
  - Why: Preserve the evidence before purging it, contain the campaign by blocking the site and purging the message so no one else submits, then remove the attacker’s access by resetting every stolen credential, and finish with lessons learned. In practice the block and the resets often run minutes apart; blocking first means no new submitter is missed.
  - Preserve the original message with full headers as evidence: Step 1: the purge in the containment step destroys the message, so preserve it first (IR-3).
  - Block pay-host.invalid at the proxy and purge the message from every mailbox: Step 2: containment stops new clicks and submissions before anything else changes (IR-1).
  - Reset passwords and revoke sessions for every account that submitted credentials: Step 3: with the campaign contained, the list of submitters is final; resetting their credentials removes the attacker’s access (eradication, after containment: IR-1).
  - Run targeted awareness training and tune mail filters: Step 4: awareness training and filter tuning are post-incident activity (IR-6).
  - Hints: 1) What would be lost if you purged first? 2) Which step makes the list of affected accounts final?
  - Takeaway: Evidence, containment, eradication, then post-incident improvements.
  - Evidence: C:10,14

**Walkthrough**

1. Read Exhibit A bottom-up: the line written by mx02.larkspur-county.example gives the origin 192.0.2.114; the lines below it were written by the sender’s own servers.
2. Authentication-Results: SPF fails and nothing is signed, so DMARC fails.
3. In Exhibit C, separate user clicks from gateway scanner fetches (172.18.22.252, url-scanner).
4. POST requests mark credential submission: uma.duarte and zoe.silva.
5. Candidates lose points by trusting the bottom Received line or by counting scanner prefetches as clicks.

### phish-url@6 L2 seed 2002 (variant tech-subdomain-typo-redirect): Look-alike domains in reported mail

**Doubt:** Changed in the audit (phantom option wording). Technique names for each link.

Code `phish-url@6/2002/2`. Users reported several messages with links this morning. Hollis Manufacturing sends newsletters through a vendor that tracks clicks.

**Exhibit A: Links from reported messages** (Phishing report mailbox)

```text
 1  Link  Display text                          Target URL
 2  ----  ------------------------------------  ---------------------------------------------------------------
 3  L-1   https://sso.hollis-mfg.example/login  https://hollls-mfg.example/login
 4  L-2   Confirm your details                  https://www.example.com/out?url=https://mail-host.example/login
 5  L-3   Read our newsletter                   https://click.mailvendor.test/r/c62327
 6  L-4   Track your delivery                   https://hollis-mfg.example.acct-review.invalid/sso
 7  L-5   https://www.hollis-mfg.example/news   https://www.hollis-mfg.example/news
```

**Exhibit B: Approved domains** (Mail and web security allow list)

```text
 1  Domain              Owner / use
 2  ------------------  ----------------------------------------------------
 3  hollis-mfg.example  Hollis Manufacturing (all subdomains, including sso)
 4  mailvendor.test     Newsletter platform click tracking
 5  cdnvendor.test      Content delivery network for our web assets
 6  example.com         Partner site (does not vouch for redirect targets)
```

**Task 1** (multi, id malicious): Which links lead somewhere other than an approved domain? Select 3.

- L-3
- L-5
- L-4
- L-2
- L-1

**Task 2** (dropdown, id technique): Name the technique each malicious link uses.

- row: L-2
- row: L-1
- row: L-4
- choices: Typosquatting / Combosquatting (brand plus a word) / Brand used as a subdomain of another domain / Punycode look-alike / Open redirect on a trusted site / URL shortener hiding the target

**Task 3** (single, id mismatch): Which link shows one address in its text but goes to another?

- L-3
- L-1
- L-5
- L-2

**Task 4** (multi, id benign): A look-alike rule also flagged links that use approved domains. Which flagged links are legitimate? Select 1.

- Link to hollis-mfg.example.acct-review.invalid
- Newsletter click-tracking link
- Link to hollls-mfg.example
- Sign-in link that goes to sso.hollis-mfg.example

**Key and explanations**

- Task 1 key: L-1, L-2, L-4
  - Why: Read each URL right to left to find the registered domain, then check it against the allow list. Brand names in a subdomain, extra words or swapped characters do not make a domain the company’s.
  - L-3: L-3 goes to mailvendor.test, which Exhibit B approves.
  - L-5: L-5 goes to hollis-mfg.example, which Exhibit B approves.
  - L-4: Correct: L-4 really goes to acct-review.invalid, which is not approved (brand used as a subdomain of another domain).
  - L-2: Correct: L-2 really goes to mail-host.example, which is not approved (open redirect on a trusted site).
  - L-1: Correct: L-1 really goes to hollls-mfg.example, which is not approved (typosquatting).
  - Hints: 1) Find the last two labels of each host name. 2) For redirects, look at the url= parameter.
  - Takeaway: The registered domain decides who controls a link.
  - Evidence: A:3,4,6
- Task 2 key: L-2 -> Open redirect on a trusted site; L-1 -> Typosquatting; L-4 -> Brand used as a subdomain of another domain
  - Why: Typosquats swap characters, combosquats add words, subdomain tricks put the brand on the left of someone else’s domain, punycode uses look-alike Unicode, redirects borrow a trusted site, and shorteners hide the target.
  - L-2: L-2 (mail-host.example): open redirect on a trusted site.
  - L-1: L-1 (hollls-mfg.example): typosquatting.
  - L-4: L-4 (acct-review.invalid): brand used as a subdomain of another domain.
  - Hints: 1) Compare each host with the real company domain character by character. 2) Look for xn--, url= and very short paths.
  - Takeaway: Name the trick to explain it to users and to block it.
  - Evidence: A:3,4,6
- Task 3 key: L-1
  - Why: Display text can say anything. When it shows a URL, compare it with the real target; a mismatch is a strong phishing sign.
  - L-3: L-3’s display text is a phrase, not an address, so there is nothing to contradict.
  - L-1: Correct: the text shows the company SSO address, but the target is hollls-mfg.example.
  - L-5: L-5’s display text is a URL, but it is the same address as the target, so nothing is hidden.
  - L-2: L-2’s display text is a phrase, not an address, so there is nothing to contradict.
  - Hints: 1) Which display texts are themselves URLs? 2) Does each one match its target?
  - Takeaway: Hover: the display text is not the destination.
  - Evidence: A:3
- Task 4 key: Newsletter click-tracking link
  - Why: A company name in a vendor’s host name, a tracking redirect or a real company subdomain can all trip look-alike rules. The registered domain and the allow list settle it.
  - Link to hollis-mfg.example.acct-review.invalid: The registered domain is acct-review.invalid, not hollis-mfg.example.
  - Newsletter click-tracking link: Correct: it resolves under mailvendor.test, which Exhibit B approves.
  - Link to hollls-mfg.example: The registered domain is hollls-mfg.example, which is not in Exhibit B.
  - Sign-in link that goes to sso.hollis-mfg.example: Exhibit A contains no “sign-in link that goes to sso.hollis-mfg.example”.
  - Hints: 1) Find each link’s registered domain. 2) Is that domain in Exhibit B?
  - Takeaway: Check the registered domain against the allow list before blocking.
  - Evidence: A:5

**Walkthrough**

1. Find each link’s registered domain by reading the host right to left (and the url= parameter for redirects).
2. Compare it with the allow list in Exhibit B.
3. L-4 is acct-review.invalid, not hollis-mfg.example.
4. Candidates lose points by blocking approved vendor links that carry the company name, or by trusting a brand name in a subdomain.

### win-proc@5 L2 seed 1001 (variant dump): What is running on the web server?

**Doubt:** comsvcs.dll MiniDump command-line format and the process tree's realism.

Code `win-proc@5/1001/2`. An analyst pulled a process snapshot from SRV-APP-04 after an alert. Arcadia Software lets admins run Sysinternals tools under change control.

**Exhibit A: Process list from SRV-APP-04 (start times UTC)** (EDR process snapshot)

```text
 1  PID   PPID  User                Started               Image                                                      CommandLine
 2  ----  ----  ------------------  --------------------  ---------------------------------------------------------  --------------------------------------------------------------------------------------
 3  1274  1993  SYSTEM              2025-05-15T08:09:28Z  C:\Windows\System32\cmd.exe                                cmd.exe /c C:\Scripts\pre-backup.cmd
 4  1993  7083  SYSTEM              2025-05-07T08:13:39Z  C:\Program Files\BackupCo\bkagent.exe                      bkagent.exe
 5  2490  7083  NETWORK SERVICE     2025-05-07T08:13:20Z  C:\Windows\System32\svchost.exe                            svchost.exe -k NetworkService -p
 6  3104  6649  IIS APPPOOL\Portal  2025-05-07T08:14:14Z  C:\Windows\System32\inetsrv\w3wp.exe                       w3wp.exe -ap "Portal"
 7  4199  7083  SYSTEM              2025-05-07T08:13:19Z  C:\Windows\System32\svchost.exe                            svchost.exe -k netsvcs -p
 8  6013  4     SYSTEM              2025-05-07T08:13:14Z  C:\Windows\System32\smss.exe                               smss.exe
 9  6148  7083  SYSTEM              2025-05-07T08:13:34Z  C:\Windows\CCM\CcmExec.exe                                 CcmExec.exe
10  6432  2649  wen.castillo        2025-05-15T05:31:27Z  C:\Windows\explorer.exe                                    explorer.exe
11  6649  7083  SYSTEM              2025-05-07T08:13:22Z  C:\Windows\System32\svchost.exe                            svchost.exe -k iissvcs
12  6684  2602  SYSTEM              2025-05-07T08:13:16Z  C:\Windows\System32\winlogon.exe                           winlogon.exe
13  6898  6970  quinn.ibrahim       2025-05-15T08:09:57Z  C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe  powershell.exe -nop
14  6970  6365  quinn.ibrahim       2025-05-15T07:31:02Z  C:\Windows\explorer.exe                                    explorer.exe
15  7083  7553  SYSTEM              2025-05-07T08:13:17Z  C:\Windows\System32\services.exe                           services.exe
16  7169  6432  wen.castillo        2025-05-15T07:23:52Z  C:\Windows\System32\Taskmgr.exe                            Taskmgr.exe
17  7238  6898  quinn.ibrahim       2025-05-15T08:13:14Z  C:\Windows\System32\rundll32.exe                           rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 7826 C:\Windows\Temp\d.dmp full
18  7322  6432  wen.castillo        2025-05-15T08:16:04Z  C:\Windows\System32\mmc.exe                                mmc.exe
19  7553  3936  SYSTEM              2025-05-07T08:13:16Z  C:\Windows\System32\wininit.exe                            wininit.exe
20  7826  7553  SYSTEM              2025-05-07T08:13:17Z  C:\Windows\System32\lsass.exe                              lsass.exe
21  7918  4199  wen.castillo        2025-05-15T05:31:43Z  C:\Windows\System32\taskhostw.exe                          taskhostw.exe
22  9420  6148  SYSTEM              2025-05-15T05:46:20Z  C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe  powershell.exe -ExecutionPolicy Bypass -File C:\Windows\CCM\SystemTemp\inventory.ps1
```

**Exhibit B: Documented administrative tooling** (Server operations runbook)

```text
 1  Parent                 Child           Purpose
 2  ---------------------  --------------  ------------------------------------------------------------
 3  explorer.exe (admins)  procdump64.exe  Crash dumps of the Portal app pool for the vendor (CHG-7181)
 4  CcmExec.exe            powershell.exe  SCCM hardware and software inventory script
 5  bkagent.exe            cmd.exe         Pre-backup script that quiesces the database
```

**Task 1** (single, id process): Which process is malicious?

- PID 9420 powershell.exe
- PID 4199 svchost.exe
- PID 1274 cmd.exe
- PID 7238 rundll32.exe

**Task 2** (single, id technique): Which technique does the malicious process show?

- OS credential dumping from LSASS
- Server-side web shell
- Masquerading as a system process
- Injection into explorer.exe

**Task 3** (multi, id benign): EDR also flagged other processes. Which are documented tooling? Select 2.

- PID 9420 powershell.exe
- PID 6898 powershell.exe
- PID 1274 cmd.exe
- PID 7238 rundll32.exe

**Task 4** (single, id impact): Which follow-up matters most for this finding?

- Reboot the server to clear the process from memory
- Find and remove the script in the web root; review uploads
- Collect the fake binary and hunt for its hash on other hosts
- Reset passwords of every account that logged on to this server

**Task 5** (single, id respond, rules IR-1, IR-3, IR-4): What should happen first?

- Keep watching SRV-APP-04 until the weekend
- Rebuild SRV-APP-04 from the gold image now
- Power off SRV-APP-04 at once
- Isolate SRV-APP-04 with the EDR agent

**Key and explanations**

- Task 1 key: PID 7238 rundll32.exe
  - Why: comsvcs.dll MiniDump against the LSASS PID writes LSASS memory, including the credential material it holds, to a file. Legitimate administration rarely does this from an interactive PowerShell, and nothing in Exhibit B covers it.
  - PID 9420 powershell.exe: PID 9420 powershell.exe matches documented tooling in Exhibit B (the SCCM inventory script).
  - PID 4199 svchost.exe: This svchost.exe runs from System32 under services.exe with a -k service group: normal.
  - PID 1274 cmd.exe: PID 1274 cmd.exe matches documented tooling in Exhibit B (the pre-backup script).
  - PID 7238 rundll32.exe: Correct: rundll32 calls comsvcs.dll MiniDump on PID 7826, which is lsass.exe: a credential dump.
  - Hints: 1) For each suspicious row, find its parent by PPID. 2) Compare the path and parent with the normal instances of the same program.
  - Takeaway: Check image path, parent and command line against what is normal.
  - Evidence: A:13,17
- Task 2 key: OS credential dumping from LSASS
  - Why: Dumping LSASS memory to collect hashes and tickets is OS credential dumping.
  - OS credential dumping from LSASS: Correct: MiniDump of the LSASS PID copies credential material to disk.
  - Server-side web shell: The web worker process has no unexpected children.
  - Masquerading as a system process: No process uses a system name from the wrong folder.
  - Injection into explorer.exe: There is no sign of code injected into explorer.exe in a process list like this.
  - Hints: 1) What does the command line or location tell you? 2) Who is the parent?
  - Takeaway: Name the technique from what the process does, not from its name.
  - Evidence: A:17
- Task 3 key: PID 9420 powershell.exe, PID 1274 cmd.exe
  - Why: Dump tools, PowerShell with -ExecutionPolicy Bypass and cmd.exe children all trigger EDR rules. When the parent, child and target match documented tooling, the alert is a false positive.
  - PID 9420 powershell.exe: Correct: PID 9420 powershell.exe and its parent match a documented entry in Exhibit B.
  - PID 6898 powershell.exe: PID 6898 powershell.exe is PowerShell started by quinn.ibrahim from explorer.exe; no runbook entry covers an interactive PowerShell, and it launched the LSASS dump.
  - PID 1274 cmd.exe: Correct: PID 1274 cmd.exe and its parent match a documented entry in Exhibit B.
  - PID 7238 rundll32.exe: Nothing in Exhibit B explains this process; it is the malicious one.
  - Hints: 1) Look up each process’s parent by PPID. 2) Compare the pair with Exhibit B.
  - Takeaway: Match parent, child and target with documented tooling.
  - Evidence: A:3,22
- Task 4 key: Reset passwords of every account that logged on to this server
  - Why: Each technique has its own consequence: credentials cached in LSASS must be considered stolen, so they need resetting.
  - Reboot the server to clear the process from memory: Rebooting destroys memory evidence and does not remove whatever started the process.
  - Find and remove the script in the web root; review uploads: That follow-up suits a web shell, but the web worker process started nothing unusual.
  - Collect the fake binary and hunt for its hash on other hosts: That follow-up suits a masquerading binary, and no fake system binary exists here.
  - Reset passwords of every account that logged on to this server: Correct: credentials cached in LSASS must be considered stolen, so they need resetting.
  - Hints: 1) What did the attacker gain or leave behind? 2) Which option addresses that directly?
  - Takeaway: The technique decides the follow-up.
  - Evidence: A:17
- Task 5 key: Isolate SRV-APP-04 with the EDR agent
  - Why: Network isolation through the EDR agent stops the attacker while the host keeps running, so memory can still be captured for analysis.
  - Keep watching SRV-APP-04 until the weekend: Violates IR-4: the attacker is active on the host now.
  - Rebuild SRV-APP-04 from the gold image now: Violates IR-3: evidence is wiped before scoping.
  - Power off SRV-APP-04 at once: Violates IR-3: memory, including the malicious process and its network connections, is lost.
  - Isolate SRV-APP-04 with the EDR agent: Correct: cuts the attacker off and keeps memory for analysis (IR-1, IR-3).
  - Hints: 1) Which option keeps volatile evidence? 2) Is the attacker still active?
  - Takeaway: Isolate, keep memory, then investigate.
  - Evidence: A:17

**Walkthrough**

1. For each flagged process, find the parent by PPID and compare path and parent with the normal instances.
2. Rule out documented tooling with Exhibit B (the SCCM inventory script, the pre-backup script).
3. PID 7238 rundll32.exe is the anomaly: an LSASS credential dump.
4. Candidates lose points by flagging documented tooling just because it runs PowerShell or cmd.exe.

### win-service@6 L2 seed 1001 (variant dir-0): Server autostart review

**Doubt:** Read only for this packet (not in Pass A); changed at the end of the audit (Event Log service no longer stops in the noise). Unquoted-path task and the response order.

Code `win-service@6/1001/2`. A weekly autostart diff for SRV-FS-04 shows new entries. Pinecrest University lets service desk staff use RDP to reach servers.

**Exhibit A: Services on SRV-FS-04** (Service inventory (name, start mode, account, path, signer))

```text
 1  Name           StartMode  Account                 Signer                 PathName
 2  -------------  ---------  ----------------------  ---------------------  -------------------------------------------------------------------------------------------------
 3  PrintHubSvc    Auto       LocalSystem             PrintHub Ltd           C:\Program Files\Print Hub\Queue Service\phsvc.exe
 4  svcupd         Auto       LocalSystem             (unsigned)             C:\ProgramData\SyncCache\svcupd.exe
 5  MSSQLSERVER    Auto       NT Service\MSSQLSERVER  Microsoft Corporation  "C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\Binn\sqlservr.exe" -sMSSQLSERVER
 6  EventLog       Auto       LocalService            Microsoft Windows      C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p
 7  Spooler        Auto       LocalSystem             Microsoft Windows      C:\Windows\System32\spoolsv.exe
 8  wuauserv       Manual     LocalSystem             Microsoft Windows      C:\Windows\system32\svchost.exe -k netsvcs -p
 9  W32Time        Manual     LocalService            Microsoft Windows      C:\Windows\system32\svchost.exe -k LocalService
10  PayrollBridge  Auto       .\svc_payroll           (unsigned)             D:\Apps\PayrollBridge\bridge.exe
```

**Exhibit B: Events from SRV-FS-04 (UTC)** (Security and System event logs)

```text
 1  time                 EventID  detail
 2  -------------------  -------  -------------------------------------------------------------------------------------------------
 3  2025-08-19 05:44:18  4624     Logon type 3 | Account: svc_sql
 4  2025-08-19 06:33:37  7036     The Windows Update service entered the running state
 5  2025-08-19 07:12:54  7036     The DNS Client service entered the running state
 6  2025-08-19 10:49:32  4624     Logon type 3 | Account: svc_web
 7  2025-08-19 11:57:35  7036     The Windows Time service entered the stopped state
 8  2025-08-19 12:44:24  4697     Service installed: PayrollBridge | File: D:\Apps\PayrollBridge\bridge.exe | Subject: wen.castillo
 9  2025-08-19 14:24:13  4624     Logon type 10 (RDP) | Account: quinn.ibrahim
10  2025-08-19 14:32:25  4697     Service installed: svcupd | File: C:\ProgramData\SyncCache\svcupd.exe | Subject: quinn.ibrahim
11  2025-08-19 14:37:30  7036     The Service Update service entered the running state
```

**Exhibit C: Approved changes this month** (Change management)

```text
 1  Change    Description                                          Implementer
 2  --------  ---------------------------------------------------  ------------
 3  CHG-8141  Install PayrollBridge (Payroll Bridge) on SRV-FS-04  wen.castillo
 4  CHG-8148  Monthly OS patching, all servers                     wen.castillo
```

**Task 1** (single, id service): Which service on SRV-FS-04 is unauthorized persistence?

- PrintHubSvc
- PayrollBridge
- svcupd
- MSSQLSERVER

**Task 2** (multi, id signals): Which observations make that service suspicious? Select 3.

- No approved change covers its install
- Its binary sits in a user-writable folder
- It starts automatically
- Its name is a single word
- It runs as LocalSystem
- Its binary is unsigned

**Task 3** (single, id unquoted): Which service has an unquoted service path that a local user could abuse to escalate privileges?

- EventLog
- svcupd
- PrintHubSvc
- MSSQLSERVER

**Task 4** (multi, id benign): A new-service alert fires on every service install. Which services on SRV-FS-04 are covered by an approved change in Exhibit C, so their alerts are false positives? Select 1.

- MSSQLSERVER
- PayrollBridge
- PrintHubSvc
- svcupd

**Task 5** (order, id order, rules IR-4, IR-3, IR-2, IR-6): Put the response steps in order.

- Isolate SRV-FS-04 and disable quinn.ibrahim
- Capture memory and copy svcupd’s binary with its hash
- Return SRV-FS-04 to service and watch it closely
- Review how the RDP access was obtained and update controls
- Stop and delete the svcupd service and its binary

**Key and explanations**

- Task 1 key: svcupd
  - Why: svcupd borrows a Windows-sounding name but runs an unsigned binary from a user-writable folder, and Exhibit B shows quinn.ibrahim installing it minutes after an RDP logon. No change in Exhibit C covers it.
  - PrintHubSvc: PrintHubSvc is a signed vendor agent; its unquoted path is a weakness, not an intrusion.
  - PayrollBridge: PayrollBridge was installed by wen.castillo under an approved change in Exhibit C.
  - svcupd: Correct: an unsigned binary in C:\ProgramData\SyncCache, auto-start as LocalSystem, installed by quinn.ibrahim right after an RDP logon, with no change record.
  - MSSQLSERVER: MSSQLSERVER is signed by Microsoft Corporation and runs from Program Files: a standard installed service.
  - Hints: 1) Check each service’s signer and folder. 2) Which recent install has no matching change in Exhibit C?
  - Takeaway: Unsigned binary + writable folder + no change record = suspect service.
  - Evidence: A:4 B:10
- Task 2 key: Its binary sits in a user-writable folder, Its binary is unsigned, No approved change covers its install
  - Why: Start mode and account are shared with legitimate services. A writable location or a missing signature can each have an innocent explanation (some vendors install under ProgramData, in-house tools are often unsigned); together, and with no change record, they set it apart.
  - No approved change covers its install: Correct: every other recent service install has a change record.
  - Its binary sits in a user-writable folder: Correct: service binaries normally sit in folders only administrators can change, such as Program Files or System32; C:\ProgramData\SyncCache lets ordinary users create files.
  - It starts automatically: 5 other services in Exhibit A also start automatically.
  - Its name is a single word: Service names are often single words; this says nothing.
  - It runs as LocalSystem: Legitimate services in Exhibit A also run as LocalSystem (PrintHubSvc, Spooler, wuauserv).
  - Its binary is unsigned: Correct: Windows and vendor service binaries are normally signed; an unsigned one needs a documented reason.
  - Hints: 1) Which properties does it share with Windows services? 2) Which properties does only this service have?
  - Takeaway: Look at location, signature and change records, not start mode.
  - Evidence: A:4
- Task 3 key: PrintHubSvc
  - Why: When a service path contains spaces and is not quoted, Windows tries each space-separated prefix as an executable. Anyone who can write one of those locations gets code run as the service account (LocalSystem here); whether a standard user can depends on the folder permissions, which by default protect the drive root and Program Files.
  - EventLog: The executable part of its path has no spaces, so quoting does not matter.
  - svcupd: Its path has no spaces; its problem is that it should not exist.
  - PrintHubSvc: Correct: the path has spaces and no quotes, so Windows tries C:\Program.exe and C:\Program Files\Print.exe first.
  - MSSQLSERVER: Its path has spaces but is quoted, so Windows reads it as one path.
  - Hints: 1) Look for paths with spaces. 2) Which of those is not wrapped in quotes?
  - Takeaway: Spaces + no quotes in a service path = privilege escalation risk.
  - Evidence: A:3
- Task 4 key: PayrollBridge
  - Why: An unsigned in-house tool or an agent in ProgramData can look suspicious, but an approved change explains it. Confirm against change records before escalating.
  - MSSQLSERVER: MSSQLSERVER is the long-standing SQL Server service; no change in Exhibit C covers it.
  - PayrollBridge: Correct: PayrollBridge appears in Exhibit A and an approved change in Exhibit C covers it, even though the in-house binary is unsigned.
  - PrintHubSvc: PrintHubSvc is a signed vendor agent already on the host, but no change in Exhibit C covers it.
  - svcupd: No change covers svcupd; it is the unauthorized service.
  - Hints: 1) Find each name in Exhibit C. 2) Check that the change names this host.
  - Takeaway: Change records turn odd-looking services into expected ones.
  - Evidence: A:10
- Task 5 key: Isolate SRV-FS-04 and disable quinn.ibrahim > Capture memory and copy svcupd’s binary with its hash > Stop and delete the svcupd service and its binary > Return SRV-FS-04 to service and watch it closely > Review how the RDP access was obtained and update controls
  - Why: Isolating the host and disabling the account stop the attacker without destroying anything; capture memory and the binary before deleting the service, which would destroy the sample; restoring before removal would leave the persistence in place.
  - Isolate SRV-FS-04 and disable quinn.ibrahim: Step 1: contain the host and the compromised account; isolation keeps memory intact (IR-4).
  - Capture memory and copy svcupd’s binary with its hash: Step 2: volatile evidence and the sample before anything is deleted (IR-3).
  - Stop and delete the svcupd service and its binary: Step 3: remove the persistence (IR-2).
  - Return SRV-FS-04 to service and watch it closely: Step 4: recover once the cause is gone.
  - Review how the RDP access was obtained and update controls: Step 5: lessons learned last (IR-6).
  - Hints: 1) What is lost if the service is deleted before anything else? 2) Recovery comes after the cause is removed.
  - Takeaway: Contain, capture, eradicate, recover, learn.
  - Evidence: A:4

**Walkthrough**

1. Scan Exhibit A for unsigned binaries and paths outside Program Files and System32.
2. Match each recent install in Exhibit B to a change in Exhibit C.
3. svcupd has no change and was installed by quinn.ibrahim: persistence and a compromised account.
4. PrintHubSvc is a separate weakness: unquoted path with spaces.
5. Candidates lose points by flagging documented in-house or vendor services.

### mal-static@5 L2 seed 2002 (variant docx-plain): What is this file really?

**Doubt:** Changed in the audit (wording). Magic bytes, entropy reading and IOC choice.

Code `mal-static@5/2002/2`. The mail gateway quarantined four attachments from the same sender. Meridian Retail Group keeps an isolated sandbox for malware analysis.

**Exhibit A: Attachment headers (first 8 bytes, hex)** (Mail gateway attachment report)

```text
 1  File                  Size    First bytes
 2  --------------------  ------  -----------------------
 3  brief_v3.docx         806 KB  50 4B 03 04 14 00 06 00
 4  receipt_1104.jpg      106 KB  FF D8 FF E0 00 10 4A 46
 5  po_5518.pdf           505 KB  25 50 44 46 2D 31 2E 37
 6  meeting_minutes.docx  299 KB  4D 5A 90 00 03 00 00 00
```

**Exhibit B: Static analysis of the quarantined sample** (PE analysis tool and sandbox)

```text
 1  SHA256: dc8411a7a2b54e045dcab07b57f2c043c321b4457d0c7d84092726c82698ef68
 2  Sections (name, raw size, entropy 0-8):
 3    .text  224 KB  entropy 6.10
 4    .rdata  45 KB  entropy 5.03
 5    .data  8 KB  entropy 2.26
 6    .rsrc  7 KB  entropy 3.24
 7  Imports in the file as shipped: HttpSendRequestA, BitBlt, InternetOpenUrlA, RegOpenKeyExA, Sleep, CloseHandle, GetProcAddress, RegSetValueExA, GetDC (9 functions)
 8  APIs resolved at run time in the sandbox: HttpSendRequestA, BitBlt, InternetOpenUrlA, RegOpenKeyExA, Sleep, CloseHandle, GetProcAddress, RegSetValueExA, GetDC
 9  Strings of interest:
10    "This program cannot be run in DOS mode."
11    "Microsoft Visual C++ Runtime Library"
12    "https://secure-share.example/gate.php"
13    "Local\qx241620b1"
14    "http://www.example.com/"
15    "Software\Microsoft\Windows\CurrentVersion\Run"
16    "%APPDATA%\Updater\svc32.exe"
```

**Task 1** (single, id disguised): Which attachment is really a Windows executable?

- meeting_minutes.docx
- po_5518.pdf
- brief_v3.docx
- receipt_1104.jpg

**Task 2** (single, id packed): Is the sample analysed in Exhibit B packed?

- It is a .NET assembly, so packing does not apply
- No: normal entropy and a full import table
- Yes: near-8 entropy and a tiny import table
- Cannot tell without a code signature

**Task 3** (multi, id iocs): Which strings are useful IOCs to hunt for? Select 3.

- Local\qx241620b1
- https://secure-share.example/gate.php
- Microsoft Visual C++ Runtime Library
- http://www.example.com/
- This program cannot be run in DOS mode.
- %APPDATA%\Updater\svc32.exe

**Task 4** (single, id hunt): Which identifier should you search for across all endpoints to find copies of this file?

- The file size in bytes
- The SHA-256 hash
- Every .docx file received this week
- The file name it arrived with

**Key and explanations**

- Task 1 key: meeting_minutes.docx
  - Why: Extensions can be anything; magic bytes cannot lie as easily. meeting_minutes.docx starts with “MZ”, so it is an executable dressed as a DOCX.
  - meeting_minutes.docx: Correct: it starts with 4D 5A (“MZ”), the DOS/PE header, whatever its .docx extension says.
  - po_5518.pdf: It starts with %PDF (25 50 44 46): a real PDF.
  - brief_v3.docx: It starts with PK (50 4B 03 04): a ZIP container, which is what a .docx is.
  - receipt_1104.jpg: It starts with FF D8 FF: a real JPEG.
  - Hints: 1) Compare each header with the file type its name claims. 2) Windows executables start with MZ (4D 5A).
  - Takeaway: Trust magic bytes, not extensions.
  - Evidence: A:6
- Task 2 key: No: normal entropy and a full import table
  - Why: Packed files usually show high-entropy (compressed or encrypted) sections and a tiny import table, because the real imports are resolved after unpacking at run time. Section names such as UPX0/UPX1 point to the packer.
  - It is a .NET assembly, so packing does not apply: Nothing in Exhibit B points to .NET, and .NET files can be packed too.
  - No: normal entropy and a full import table: Correct: section entropy is in the normal range for code and data, and the imports are all visible.
  - Yes: near-8 entropy and a tiny import table: Entropy is moderate and the full import table is visible, so it is not packed.
  - Cannot tell without a code signature: Signing says nothing about packing; entropy and imports do.
  - Hints: 1) Look at the entropy values. 2) Compare the shipped imports with the ones resolved at run time.
  - Takeaway: High entropy plus a tiny import table strongly suggests packing.
  - Evidence: B:2,3,4,5,6,7
- Task 3 key: https://secure-share.example/gate.php, Local\qx241620b1, %APPDATA%\Updater\svc32.exe
  - Why: Good IOCs are specific to this sample: its C2 URL, mutex and install path. System library names, runtime messages and connectivity-check sites appear in countless clean programs.
  - Local\qx241620b1: Correct: a unique mutex that EDR can search for on every host.
  - https://secure-share.example/gate.php: Correct: a specific C2 URL to block and search proxy logs for.
  - Microsoft Visual C++ Runtime Library: A compiler runtime message found in many legitimate programs.
  - http://www.example.com/: A well-known site used as a connectivity check; blocking it is pointless.
  - This program cannot be run in DOS mode.: The standard DOS stub message found in almost every Windows executable.
  - %APPDATA%\Updater\svc32.exe: Correct: the path the sample installs itself to.
  - Hints: 1) Would the string also appear in clean software? 2) Which strings name something unique to this sample?
  - Takeaway: IOCs must be specific; generic strings are noise.
  - Evidence: B:12,13,16
- Task 4 key: The SHA-256 hash
  - Why: A cryptographic hash identifies the exact file. Names, sizes and extensions are easy to change and match innocent files.
  - The file size in bytes: Many unrelated files share a size.
  - The SHA-256 hash: Correct: it identifies this exact file, whatever it is renamed to.
  - Every .docx file received this week: That would flag mostly legitimate attachments.
  - The file name it arrived with: Attackers rename files freely; the name also matches harmless files.
  - Hints: 1) Which identifier survives a rename? 2) Which identifier is unique to the content?
  - Takeaway: Hunt files by hash.
  - Evidence: B:1

**Walkthrough**

1. meeting_minutes.docx starts with MZ: an executable with a .docx name.
2. Normal entropy and a full import table: not packed.
3. Capabilities from the run-time APIs: registry modification, HTTP communication, screen capture.
4. Candidates lose points by listing system library names, runtime messages or a connectivity-check site as IOCs.

### malware-sandbox@4 L2 seed 1001 (variant downloader): Malware behaviour and IOC hunt

**Doubt:** Read only for this packet (not in Pass A). The sandbox VM appears in the corporate resolver log as a planted false positive: is that realistic for an isolated sandbox?

Code `malware-sandbox@4/1001/2`. EDR quarantined an executable and the SOC detonated a copy. Hollis Manufacturing must report any data theft to regulators within 72 hours.

**Exhibit A: Sandbox report for shipping_label.exe** (Sandbox / multi-engine report)

```text
 1  Sample: shipping_label.exe (from Invoice_0412.zip)    Analysis VM: SBX-01 (192.168.50.149)
 2  SHA256: 67fb3a67cb24a94b4acaa383b1dbaff3b8ff9bf0f3322d2619fabb3fb72e88a1
 3  MD5: 211a18092d8c8bbd312ea1ba60f63d63    Engines detecting: 48/70
 4  -- Process activity --
 5  shipping_label.exe (PID 2412) started from the user's Downloads folder
 6    wudhost.exe (PID 2620) launched, then shipping_label.exe exited
 7  -- File activity --
 8  Created C:\Users\Public\wudhost.exe (SHA256 3ea368108a4b1e3b381a3fe672a7afd2acd2af5591d3a7c7b7cc8080dae19c31)
 9  -- Registry activity --
10  Set HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SyncAgent = C:\Users\Public\wudhost.exe
11  Read HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName
12  Mutex created: Global\mtx_a67f0a
13  -- Network activity --
14  DNS query time.example.com -> 203.0.113.214 (connectivity check)
15  DNS query www.example.com -> 203.0.113.182 (connectivity check)
16  DNS query help-hub.test -> 192.0.2.191
17  UDP time.example.com:123 NTP  sent 48 B, received 48 B
18  TCP 192.0.2.191:443 GET /static/p.bin  sent 1 KB, received 771 KB
19  TCP 203.0.113.182:443 GET /  sent 1 KB, received 2 KB
20  TCP 192.168.50.1:445 (sandbox file share)  sent 4 KB, received 6 KB
```

**Exhibit B: Internal DNS resolver log (times UTC)** (DNS query log)

```text
 1  2025-02-24 12:26:18 client 192.168.50.215 (WS-HR-215) query A mail-store.test
 2  2025-02-24 12:37:48 client 192.168.50.226 (WS-FIN-226) query A help-hub.test
 3  2025-02-24 12:51:12 client 192.168.50.215 (WS-HR-215) query A help-hub.test
 4  2025-02-24 13:34:29 client 192.168.50.92 (WS-ENG-092) query A cloud-share.example
 5  2025-02-24 14:25:27 client 192.168.50.215 (WS-HR-215) query A pay-verify.test
 6  2025-02-24 14:28:08 client 192.168.50.129 (WS-OPS-129) query A help-hub.test
 7  2025-02-24 14:56:30 client 192.168.50.92 (WS-ENG-092) query A update-center.example
 8  2025-02-24 14:58:16 client 192.168.50.81 (WS-ENG-081) query A mail-review.example
 9  2025-02-24 15:50:59 client 192.168.50.149 (SBX-01) query A help-hub.test
10  2025-02-24 16:26:43 client 192.168.50.149 (SBX-01) query A help-hub.test
```

**Task 1** (single, id type): Based on the behaviour in Exhibit A, which type of malware is this?

- Remote access trojan (RAT)
- Ransomware
- Infostealer
- Downloader (loader)

**Task 2** (multi, id ioc): Which items are useful IOCs to block or hunt for? Select 4.

- SHA256 of wudhost.exe
- 192.0.2.191
- time.example.com
- HKLM\...\CurrentVersion\ProductName
- help-hub.test
- 192.168.50.149
- Global\mtx_a67f0a

**Task 3** (single, id persist): Which entry in Exhibit A shows how the malware survives a reboot?

- Line 8: wudhost.exe written to C:\Users\Public
- Line 10: Run key value pointing to wudhost.exe
- Line 12: mutex Global\mtx_a67f0a
- Line 11: read of the Windows product name

**Task 4** (single, id conn): Which connection retrieved the second-stage payload?

- Line 18: TCP to 192.0.2.191:443
- Line 16: DNS lookup of help-hub.test
- Line 17: UDP NTP to time.example.com
- Line 19: TCP to 203.0.113.182:443

**Task 5** (single, id respond, rules IR-1, IR-3, IR-4): What should be done first with the hosts that resolved the C2 domain?

- Isolate those hosts from the network with the EDR agent
- Reimage the affected hosts from the gold image right now
- Leave the hosts online and watch for more C2 traffic
- Pull the power on every host that resolved the C2 domain

**Key and explanations**

- Task 1 key: Downloader (loader)
  - Why: It fetches a large second-stage binary, launches it and exits: a downloader (loader). Classify by what the sample does, not by its file name or detection count.
  - Remote access trojan (RAT): Not a RAT: the report shows no commands arriving over a persistent C2 channel.
  - Ransomware: Not ransomware: the report shows no file encryption or shadow-copy deletion.
  - Infostealer: Not infostealer: the report shows no credential database theft or upload.
  - Downloader (loader): Correct: It fetches a large second-stage binary, launches it and exits: a downloader (loader).
  - Hints: 1) Read the process and file activity sections first. 2) What is the end goal of the actions you see?
  - Takeaway: Behaviour, not names, decides the malware type.
  - Evidence: A:6,18
- Task 2 key: help-hub.test, 192.0.2.191, SHA256 of wudhost.exe, Global\mtx_a67f0a
  - Why: Useful IOCs are specific to the malware: its C2 domain and IP, the hash of the dropped file and its mutex. Connectivity checks to public services, the sandbox itself and generic registry reads are noise.
  - SHA256 of wudhost.exe: Correct: the dropped file’s hash is a host IOC for hunting.
  - 192.0.2.191: Correct: 192.0.2.191 is the C2 address the sample connected to.
  - time.example.com: time.example.com is a public time or update service used as a connectivity check; blocking it would only cause outages.
  - HKLM\...\CurrentVersion\ProductName: Reading the Windows product name is generic system discovery that legitimate software does too.
  - help-hub.test: Correct: the sample resolved and contacted help-hub.test.
  - 192.168.50.149: 192.168.50.149 is the sandbox VM itself, not an attacker indicator.
  - Global\mtx_a67f0a: Correct: a unique mutex name identifies infected hosts.
  - Hints: 1) Which network contacts only exist because of the malware? 2) Is the item unique to this sample?
  - Takeaway: Extract specific indicators; leave out legitimate services the sample also touched.
  - Evidence: A:16,8,12
- Task 3 key: Line 10: Run key value pointing to wudhost.exe
  - Why: The Run key value makes Windows launch C:\Users\Public\wudhost.exe at every logon. The dropped file is the payload, but the Run key is the persistence mechanism.
  - Line 8: wudhost.exe written to C:\Users\Public: Dropping a file alone does not make it run again; something must launch it.
  - Line 10: Run key value pointing to wudhost.exe: Correct: a Run key value starts the dropped binary at every logon.
  - Line 12: mutex Global\mtx_a67f0a: A mutex prevents double infection while running; it does not survive a reboot.
  - Line 11: read of the Windows product name: Reading a registry value changes nothing; this is system discovery.
  - Hints: 1) Look in the registry section. 2) Which entry causes code to start again later?
  - Takeaway: Persistence is whatever relaunches the payload, not the payload file itself.
  - Evidence: A:10
- Task 4 key: Line 18: TCP to 192.0.2.191:443
  - Why: Compare direction and size: a large download from the C2 delivered the next stage. Sandbox, NTP and connectivity-check traffic are background.
  - Line 18: TCP to 192.0.2.191:443: Correct: hundreds of KB received from the C2 address, the size of a second-stage binary like the one that was then launched.
  - Line 16: DNS lookup of help-hub.test: The DNS lookup only resolves the address; the data moves in the TCP session that follows.
  - Line 17: UDP NTP to time.example.com: 48-byte NTP exchanges are time synchronization, a common connectivity check.
  - Line 19: TCP to 203.0.113.182:443: This session goes to 203.0.113.182, which the report resolved for www.example.com, a connectivity check; it is not the C2 address.
  - Hints: 1) Which address did the sample resolve from its own C2 domain? 2) Read the sent and received sizes on that connection.
  - Takeaway: Bytes sent vs received tells you whether data is arriving or leaving.
  - Evidence: A:16,18
- Task 5 key: Isolate those hosts from the network with the EDR agent
  - Why: Network isolation through EDR cuts the hosts off from the C2 while keeping them running for memory capture. Eradication and reimaging follow once evidence is preserved and scope is known.
  - Isolate those hosts from the network with the EDR agent: Correct: isolation contains the infection and keeps memory evidence (IR-1, IR-3).
  - Reimage the affected hosts from the gold image right now: Violates IR-1 and IR-3: recovery before containment and evidence collection; the scope may still be growing.
  - Leave the hosts online and watch for more C2 traffic: Violates IR-4: the hosts are actively infected; watching alone allows harm to continue.
  - Pull the power on every host that resolved the C2 domain: Violates IR-3: pulling power loses memory evidence such as decrypted payloads and keys.
  - Hints: 1) Which phase comes first? 2) Which option keeps volatile evidence?
  - Takeaway: Isolate, preserve, then eradicate.
  - Evidence: B:2,3,6

**Walkthrough**

1. Start with process and file activity to decide what the sample is for.
2. Pull specific IOCs: help-hub.test, 192.0.2.191, the dropped file hash and Global\mtx_a67f0a.
3. Hunt help-hub.test in Exhibit B and drop your own sandbox VM from the results.
4. Read bytes sent and received to tell downloads from exfiltration.
5. Candidates lose points by listing time servers as IOCs or by reimaging before isolating.

### siem-dns@5 L2 seed 3003 (variant cname-b32): Resolver log anomaly

**Doubt:** Changed in the audit (hint). CNAME as a tunneling tell.

Code `siem-dns@5/3003/2`. A new rule for long DNS labels fired several times this morning. Brightwater Credit Union forces all clients to use two internal resolvers.

**Exhibit A: Resolver query log (times UTC)** (DNS resolver export)

```text
 1  time                  resolver    client         query                                                                    type   rcode
 2  --------------------  ----------  -------------  -----------------------------------------------------------------------  -----  --------
 3  2025-01-27T11:00:28Z  dns-hq      172.18.22.61   jz2bz2bn753wst3l76kggtu7f6renrq5ut56bbl.sync-review.invalid              CNAME  NOERROR
 4  2025-01-27T11:00:30Z  dns-hq      172.18.22.100  uqoqpngioqod                                                             A      NXDOMAIN
 5  2025-01-27T11:00:31Z  dns-hq      172.18.22.100  utqqntaqofmaqb                                                           A      NXDOMAIN
 6  2025-01-27T11:00:32Z  dns-hq      172.18.22.61   jzjtmmn2dwqt3n66wdov4m7p3rmgvfpeus4di5t5azqk.sync-review.invalid         CNAME  NOERROR
 7  2025-01-27T11:00:32Z  dns-hq      172.18.22.100  oyzrvbfqml                                                               A      NXDOMAIN
 8  2025-01-27T11:00:35Z  dns-hq      172.18.22.61   vvv4bycgqvgs5cxuxkchlbf5g2nqwca4o3kyd3.sync-review.invalid               CNAME  NOERROR
 9  2025-01-27T11:00:44Z  dns-hq      172.18.22.61   vcjivp2ahi2frnho5ro7zim4mljapsps63bs5w23fzwczc.sync-review.invalid       CNAME  NOERROR
10  2025-01-27T11:00:47Z  dns-hq      172.18.22.61   dutphhyik67fz6d7qm57vdgmdmpcn57fuldfx.sync-review.invalid                CNAME  NOERROR
11  2025-01-27T11:00:50Z  dns-branch  172.18.22.127  statics-host.invalid                                                     A      NOERROR
12  2025-01-27T11:00:53Z  dns-hq      172.18.22.61   r7l5f4n4wb3scbwioojcv5yrq5b3nuucnobqo4wyrblqi74iih6.sync-review.invalid  CNAME  NOERROR
13  2025-01-27T11:00:54Z  dns-hq      172.18.22.51   help-store.example                                                       A      NOERROR
14  2025-01-27T11:00:56Z  dns-hq      172.18.22.61   u3ysxjpmbtzns44k4463uv3oslqmp3s47ikmjv6s.sync-review.invalid             CNAME  NOERROR
15  2025-01-27T11:01:02Z  dns-hq      172.18.22.61   oicg64bcxfybk2zownjizw74id3qtzc3nh5fewbbb.sync-review.invalid            CNAME  NOERROR
16  2025-01-27T11:01:06Z  dns-hq      172.18.22.126  mail-docs.invalid                                                        A      NOERROR
17  2025-01-27T11:01:06Z  dns-hq      172.18.22.51   cdn-drive.invalid                                                        A      NOERROR
18  2025-01-27T11:01:26Z  dns-hq      172.18.22.126  statics-update.example                                                   AAAA   NOERROR
```

**Exhibit B: Hosts and documented DNS activity** (Asset and service notes)

```text
 1  Item                 Note
 2  -------------------  -------------------------------------------------------------------------------
 3  172.18.22.51         WS-LEG-051 (staff workstation)
 4  172.18.22.126        WS-ENG-126 (staff workstation)
 5  172.18.22.100        WS-SAL-100 (staff workstation)
 6  172.18.22.61         WS-OPS-061 (staff workstation)
 7  172.18.22.127        WS-MKT-127 (staff workstation)
 8  rep.avscan.example   Endpoint protection file-reputation service: file hashes are sent as DNS labels
 9  diag.os-vendor.test  Approved OS telemetry: hashed device IDs in subdomains
10  Single-label names   Browser start-up check: a few random names expected to fail (NXDOMAIN)
```

**Task 1** (single, id host): Which host is most likely tunneling data over DNS?

- WS-SAL-100 (172.18.22.100)
- WS-ENG-126 (172.18.22.126)
- WS-OPS-061 (172.18.22.61)
- WS-LEG-051 (172.18.22.51)
- WS-MKT-127 (172.18.22.127)

**Task 2** (single, id domain): Which domain should be sinkholed on the internal resolver?

- sync-review.invalid
- rep.avscan.example
- diag.os-vendor.test
- mail-docs.invalid

**Task 3** (multi, id signals): Which characteristics of the suspect queries indicate tunneling? Select 3.

- The queries use UDP port 53
- Labels of 36+ random-looking characters
- CNAME record type requested
- Every query name is different
- The responses return NOERROR
- They go through the internal resolver

**Task 4** (multi, id benign): The tunneling rule also flagged other activity. Which items appear in Exhibit A and are expected? Select 1.

- 172.18.22.61: lookups under sync-review.invalid
- 172.18.22.126: lookups under diag.os-vendor.test
- 172.18.22.51: lookups under rep.avscan.example
- 172.18.22.100: random single-label lookups (NXDOMAIN)

**Key and explanations**

- Task 1 key: WS-OPS-061 (172.18.22.61)
  - Why: Every query from 172.18.22.61 to sync-review.invalid carries a different 36 to 52 character label and asks for CNAME records. Encoded data in labels, many unique names and an undocumented domain are the tunneling pattern.
  - WS-SAL-100 (172.18.22.100): 172.18.22.100’s random names are the browser start-up check: three quick NXDOMAIN lookups.
  - WS-ENG-126 (172.18.22.126): 172.18.22.126 makes no lookups with long encoded labels; its queries are ordinary short web names.
  - WS-OPS-061 (172.18.22.61): Correct: 172.18.22.61 sends a stream of long, unique, random-looking names under sync-review.invalid, an undocumented domain.
  - WS-LEG-051 (172.18.22.51): 172.18.22.51 makes no lookups with long encoded labels; its queries are ordinary short web names.
  - WS-MKT-127 (172.18.22.127): 172.18.22.127 makes no lookups with long encoded labels; its queries are ordinary short web names.
  - Hints: 1) Group the queries by the domain at the end of each name. 2) Which long-label domain is not in Exhibit B?
  - Takeaway: Long, unique, random labels under one undocumented domain point to DNS tunneling.
  - Evidence: A:3,6,8,9,10,12,14,15 B:6
- Task 2 key: sync-review.invalid
  - Why: sync-review.invalid is the only domain with many unique encoded labels that Exhibit B does not explain. Sinkholing it on the resolver cuts the channel for every host at once.
  - sync-review.invalid: Correct: the undocumented domain receiving the encoded labels.
  - rep.avscan.example: This is the documented reputation service; its long labels are file hashes, and blocking it breaks endpoint protection.
  - diag.os-vendor.test: This approved telemetry domain is listed in Exhibit B.
  - mail-docs.invalid: This is an ordinary web name with short labels; nothing is encoded in it.
  - Hints: 1) Long names alone are not enough: check Exhibit B. 2) Which long-label domain has no documented purpose?
  - Takeaway: Sinkhole the tunnel domain, not documented services with long names.
  - Evidence: A:3,6,8,9,10,12,14,15
- Task 3 key: Labels of 36+ random-looking characters, Every query name is different, CNAME record type requested
  - Why: Tunneling tools split data into encoded chunks, so names are long, random and do not repeat, and they often ask for record types that can carry data back (TXT, NULL, CNAME). Port, rcode and the resolver used are the same for normal traffic.
  - The queries use UDP port 53: Ordinary DNS lookups use port 53 too, so the port does not separate tunneling from normal lookups.
  - Labels of 36+ random-looking characters: Correct: data is encoded into the labels, so they are long and high-entropy.
  - CNAME record type requested: Correct: CNAME answers can carry more data back than an A record, which is why many tunneling tools use them.
  - Every query name is different: Correct: each query carries a new chunk of data, so names do not repeat and the resolver cannot answer from its cache.
  - The responses return NOERROR: Most normal lookups succeed with NOERROR too.
  - They go through the internal resolver: Every client in Exhibit A uses the internal resolvers.
  - Hints: 1) Which properties differ from the ordinary web lookups? 2) Port 53 is used by every DNS lookup, normal or not.
  - Takeaway: Label length, uniqueness and record type are the DNS tunneling tells.
  - Evidence: A:3,6,8,9,10,12,14,15
- Task 4 key: 172.18.22.100: random single-label lookups (NXDOMAIN)
  - Why: Reputation lookups and telemetry also put long hashes into names, and browsers probe random names at start-up. They are documented, so they are false positives for a tunneling rule.
  - 172.18.22.61: lookups under sync-review.invalid: Nothing in Exhibit B explains sync-review.invalid; this is the tunnel.
  - 172.18.22.126: lookups under diag.os-vendor.test: Exhibit A shows no such lookups from 172.18.22.126, so there is nothing to explain.
  - 172.18.22.51: lookups under rep.avscan.example: Exhibit A shows no such lookups from 172.18.22.51, so there is nothing to explain.
  - 172.18.22.100: random single-label lookups (NXDOMAIN): Correct: Exhibit B documents this pattern and Exhibit A shows it from 172.18.22.100.
  - Hints: 1) Match each flagged pattern to an entry in Exhibit B. 2) Make sure the pattern really appears in Exhibit A.
  - Takeaway: Check documented services before calling long DNS names a tunnel.
  - Evidence: A:4,5,7

**Walkthrough**

1. Group queries by the registered domain and look at label length and uniqueness.
2. Explain the documented patterns first with Exhibit B (probe).
3. 172.18.22.61 sends unique encoded labels under sync-review.invalid asking for CNAME: tunneling.
4. Candidates lose points by blocking the reputation service or by choosing a perimeter 443 block.

### siem-beacon@5 L2 seed 2002 (variant iv-120): Periodic outbound connections

**Doubt:** Changed in the audit (Mixed-chain fix only; standalone output unchanged in content). Not read in Pass A.

Code `siem-beacon@5/2002/2`. A threat hunt query for periodic outbound sessions returned several candidates. Hollis Manufacturing documents every approved periodic destination in its asset notes.

**Exhibit A: Firewall session log (times UTC)** (Flow / session export)

```text
 1  start                sensor     src           dst             dport  proto  bytes_out  bytes_in
 2  -------------------  ---------  ------------  --------------  -----  -----  ---------  --------
 3  2025-11-03 13:18:21  fw-edge    172.16.8.225  203.0.113.189   443    TCP    1262       594
 4  2025-11-03 13:18:45  fw-edge    172.16.8.126  198.51.100.120  123    UDP    76         76
 5  2025-11-03 13:19:40  fw-edge    172.16.8.126  198.51.100.223  443    TCP    20135      2463853
 6  2025-11-03 13:20:09  fw-edge    172.16.8.126  198.51.100.223  443    TCP    4250       2449474
 7  2025-11-03 13:20:13  fw-edge    172.16.8.225  203.0.113.189   443    TCP    1169       533
 8  2025-11-03 13:22:04  fw-edge    172.16.8.225  203.0.113.189   443    TCP    1223       552
 9  2025-11-03 13:22:20  fw-branch  172.16.8.160  198.51.100.128  443    TCP    39886      170581
10  2025-11-03 13:22:38  fw-edge    172.16.8.225  198.51.100.128  443    TCP    20866      276101
11  2025-11-03 13:24:00  fw-edge    172.16.8.225  203.0.113.189   443    TCP    1154       400
12  2025-11-03 13:25:18  fw-branch  172.16.8.237  198.51.100.128  443    TCP    16477      914689
13  2025-11-03 13:25:51  fw-edge    172.16.8.225  203.0.113.189   443    TCP    1169       522
14  2025-11-03 13:27:30  fw-branch  172.16.8.237  198.51.100.128  443    TCP    38045      1859562
15  2025-11-03 13:27:56  fw-edge    172.16.8.225  203.0.113.189   443    TCP    1242       396
16  2025-11-03 13:29:57  fw-edge    172.16.8.225  203.0.113.189   443    TCP    1104       399
17  2025-11-03 13:31:30  fw-edge    172.16.8.225  192.0.2.165     443    TCP    94520705   2780021
18  2025-11-03 13:35:49  fw-edge    172.16.8.126  198.51.100.120  123    UDP    76         76
19  2025-11-03 13:52:53  fw-edge    172.16.8.126  198.51.100.120  123    UDP    76         76
```

**Exhibit B: Hosts and documented destinations** (Asset notes)

```text
 1  Address                         Description
 2  ------------------------------  ----------------------------------------------
 3  172.16.8.237                    WS-HR-237 (staff workstation)
 4  172.16.8.126                    WS-FIN-126 (staff workstation)
 5  172.16.8.225                    WS-FIN-225 (staff workstation)
 6  172.16.8.160                    WS-FIN-160 (staff workstation)
 7  172.16.8.28                     Monitoring server: agents check in every 60 s
 8  198.51.100.120                  Public NTP pool server (time.example.com)
 9  172.16.8.125                    Backup server: agent heartbeat every 5 minutes
10  198.51.100.128, 198.51.100.223  Content delivery network used by many sites
```

**Task 1** (single, id host): Which host shows command-and-control beaconing?

- WS-FIN-126 (172.16.8.126)
- WS-FIN-225 (172.16.8.225)
- WS-HR-237 (172.16.8.237)
- WS-FIN-160 (172.16.8.160)

**Task 2** (single, id interval): Roughly how often does the beaconing host call out to 203.0.113.189?

- About every 10 minutes
- About every 5 minutes
- About every 1 minute
- About every 2 minutes

**Task 3** (multi, id benign): Which periodic flows are documented, expected activity? Select 1.

- None of the periodic flows can be explained
- 172.16.8.126 to 198.51.100.120:123/UDP
- Several hosts to 198.51.100.128:443 in bursts
- 172.16.8.225 to 203.0.113.189:443 at a steady interval

**Task 4** (single, id signal): Which characteristic in Exhibit A best separates the beacon from normal web browsing?

- Use of TCP port 443 to an external address
- Small sessions at a steady interval
- Large downloads from a single destination
- Connections to many different destinations

**Key and explanations**

- Task 1 key: WS-FIN-225 (172.16.8.225)
  - Why: 172.16.8.225 contacts 203.0.113.189 on 443 again and again at nearly the same interval, with small, similar request and response sizes, and the destination is not documented. Regularity to an unknown external address is the beacon signature.
  - WS-FIN-126 (172.16.8.126): 172.16.8.126’s periodic UDP 123 traffic is NTP to a documented time server.
  - WS-FIN-225 (172.16.8.225): Correct: 172.16.8.225 connects to 203.0.113.189:443 at a steady interval with nearly identical small byte counts.
  - WS-HR-237 (172.16.8.237): 172.16.8.237 only shows irregular CDN downloads, which is browsing.
  - WS-FIN-160 (172.16.8.160): 172.16.8.160 only shows irregular CDN downloads, which is browsing.
  - Hints: 1) Group rows by source and destination, then look at the spacing between starts. 2) Check each regular destination against Exhibit B.
  - Takeaway: Beacons are regular, small and repetitive; browsing is bursty.
  - Evidence: A:3,7,8,11,13,15,16 B:5
- Task 2 key: About every 2 minutes
  - Why: Subtracting consecutive start times for 172.16.8.225 to 203.0.113.189 gives gaps close to 120 seconds. Many implants add jitter (here up to about 8%), so the interval is not exact.
  - About every 10 minutes: The gaps between the beacon’s connections are not close to 10 minutes.
  - About every 5 minutes: The gaps between the beacon’s connections are not close to 5 minutes.
  - About every 1 minute: The gaps between the beacon’s connections are not close to 1 minute.
  - About every 2 minutes: Correct: the start times are about this far apart, with a little jitter.
  - Hints: 1) Subtract consecutive start times for the beacon rows. 2) Ignore small differences: jitter is expected.
  - Takeaway: Measure the gaps; jitter blurs but does not hide the interval.
  - Evidence: A:3,7,8,11,13,15,16
- Task 3 key: 172.16.8.126 to 198.51.100.120:123/UDP
  - Why: Regularity alone is not malicious: monitoring agents, NTP and backup heartbeats are periodic by design. They are explained by Exhibit B; the beacon is not.
  - None of the periodic flows can be explained: Exhibit B documents at least one periodic flow, so this is not true.
  - 172.16.8.126 to 198.51.100.120:123/UDP: Correct: NTP to the documented time server.
  - Several hosts to 198.51.100.128:443 in bursts: This traffic is irregular, not periodic: ordinary browsing rather than a documented periodic job.
  - 172.16.8.225 to 203.0.113.189:443 at a steady interval: This is the beacon: regular traffic to an undocumented external address.
  - Hints: 1) List every destination that shows regular spacing. 2) Which of them does Exhibit B explain?
  - Takeaway: Rule out documented periodic jobs before calling a beacon.
  - Evidence: A:4,18,19 B:7,8,9
- Task 4 key: Small sessions at a steady interval
  - Why: Browsing creates bursts of variable-size sessions to many destinations. The beacon creates evenly spaced, small, similar sessions to one address.
  - Use of TCP port 443 to an external address: Port 443 is used by most legitimate traffic too; it does not distinguish anything.
  - Small sessions at a steady interval: Correct: regular timing and consistent small sizes are the beacon fingerprint.
  - Large downloads from a single destination: Large downloads here are CDN browsing; beacons move little data per check-in.
  - Connections to many different destinations: The beacon talks to one destination; many destinations suggests browsing.
  - Hints: 1) Compare bytes and spacing of the beacon rows with the CDN rows. 2) Which property does the CDN traffic lack?
  - Takeaway: Look at timing and size consistency, not the port.
  - Evidence: A:3,7,8,11,13,15,16

**Walkthrough**

1. Group sessions by source and destination and look at spacing and sizes.
2. Explain the documented periodic flows first using Exhibit B (ntp).
3. 172.16.8.225 to 203.0.113.189: about 120 s apart, small and similar: a beacon.
4. Candidates lose points by flagging the monitoring check-ins or by blocking the CDN.

### recon-scan@5 L2 seed 1001 (variant horizontal-internal): Reconnaissance detection

**Doubt:** Changed in the audit (servers on their own subnet). iptables LOG and tcpdump line formats.

Code `recon-scan@5/1001/2`. The firewall team saw a burst of dropped SYNs and asked the SOC to look. Arcadia Software backs up servers with agents that listen on a fixed port.

**Exhibit A: Firewall kernel log (UTC)** (iptables LOG target (some fields trimmed))

```text
 1  Dec  5 08:43:42 fw-core kernel: DROP: IN=eth1 OUT=eth2 SRC=192.168.50.192 DST=192.168.150.115 LEN=60 TTL=128 PROTO=TCP SPT=59601 DPT=23 SYN
 2  Dec  5 08:43:43 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.180 DST=192.168.150.28 LEN=60 TTL=128 PROTO=TCP SPT=47900 DPT=443 SYN
 3  Dec  5 08:43:45 fw-core kernel: DROP: IN=eth1 OUT=eth2 SRC=192.168.50.192 DST=192.168.150.77 LEN=60 TTL=128 PROTO=TCP SPT=48610 DPT=23 SYN
 4  Dec  5 08:43:45 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.64 DST=192.168.150.223 LEN=60 TTL=128 PROTO=TCP SPT=57984 DPT=80 SYN
 5  Dec  5 08:43:46 fw-core kernel: DROP: IN=eth1 OUT=eth2 SRC=192.168.50.192 DST=192.168.150.235 LEN=60 TTL=128 PROTO=TCP SPT=59272 DPT=23 SYN
 6  Dec  5 08:43:47 fw-core kernel: DROP: IN=eth1 OUT=eth2 SRC=192.168.50.192 DST=192.168.150.129 LEN=60 TTL=128 PROTO=TCP SPT=41512 DPT=23 SYN
 7  Dec  5 08:43:47 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.170 DST=192.168.150.77 LEN=60 TTL=128 PROTO=TCP SPT=60464 DPT=445 SYN
 8  Dec  5 08:43:49 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.170 DST=192.168.150.77 LEN=60 TTL=128 PROTO=TCP SPT=60464 DPT=80 SYN
 9  Dec  5 08:43:50 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.192 DST=192.168.150.223 LEN=60 TTL=128 PROTO=TCP SPT=34442 DPT=23 SYN
10  Dec  5 08:43:50 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.107 DST=192.168.150.129 LEN=60 TTL=64 PROTO=TCP SPT=52927 DPT=443 SYN
11  Dec  5 08:43:51 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.64 DST=192.168.150.235 LEN=60 TTL=128 PROTO=TCP SPT=45743 DPT=443 SYN
12  Dec  5 08:43:53 fw-core kernel: DROP: IN=eth1 OUT=eth2 SRC=192.168.50.192 DST=192.168.150.153 LEN=60 TTL=128 PROTO=TCP SPT=54225 DPT=23 SYN
13  Dec  5 08:43:55 fw-core kernel: DROP: IN=eth1 OUT=eth2 SRC=192.168.50.192 DST=192.168.150.89 LEN=60 TTL=128 PROTO=TCP SPT=33271 DPT=23 SYN
14  Dec  5 08:43:55 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.64 DST=192.168.150.223 LEN=60 TTL=128 PROTO=TCP SPT=59057 DPT=443 SYN
15  Dec  5 08:43:56 fw-core kernel: DROP: IN=eth1 OUT=eth2 SRC=192.168.50.192 DST=192.168.150.151 LEN=60 TTL=128 PROTO=TCP SPT=33241 DPT=23 SYN
16  Dec  5 08:44:03 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.170 DST=192.168.150.77 LEN=60 TTL=128 PROTO=TCP SPT=60464 DPT=22 SYN
17  Dec  5 08:44:09 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.180 DST=192.168.150.235 LEN=60 TTL=128 PROTO=TCP SPT=55064 DPT=443 SYN
18  Dec  5 08:44:10 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.180 DST=192.168.150.115 LEN=60 TTL=128 PROTO=TCP SPT=45500 DPT=443 SYN
19  Dec  5 08:44:10 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.107 DST=192.168.150.129 LEN=60 TTL=64 PROTO=TCP SPT=45716 DPT=443 SYN
20  Dec  5 08:44:11 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.107 DST=192.168.150.235 LEN=60 TTL=64 PROTO=TCP SPT=47144 DPT=443 SYN
21  Dec  5 08:44:12 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=192.168.50.107 DST=192.168.150.223 LEN=60 TTL=64 PROTO=TCP SPT=56173 DPT=80 SYN
```

**Exhibit B: Documented internal sources** (Network operations notes)

```text
 1  Source                         Purpose
 2  -----------------------------  -----------------------------------------------------------
 3  192.168.50.170                 Approved vulnerability scanner (weekly authenticated scans)
 4  192.168.50.180                 Monitoring: HTTPS health checks of the servers
 5  192.168.50.198                 Backup server: connects to agents on TCP 9102
 6  192.168.50.107, 192.168.50.64  Staff workstations
```

**Exhibit C: Packet capture on the server segment, filtered to one server (tcpdump -nn, UTC)** (tcpdump)

```text
 1  08:43:14.000071 IP 192.168.50.107.54129 > 192.168.150.223.443: Flags [S], seq 1197959426, win 64240, options [mss 1460], length 0
 2  08:43:14.001369 IP 192.168.150.223.443 > 192.168.50.107.54129: Flags [S.], seq 1859387917, ack 1197959427, win 64240, options [mss 1460], length 0
 3  08:43:14.002312 IP 192.168.50.107.54129 > 192.168.150.223.443: Flags [.], ack 1, win 1026, length 0
 4  08:43:14.003121 IP 192.168.50.107.54129 > 192.168.150.223.443: Flags [P.], seq 1:518, ack 1, win 1026, length 517
 5  08:43:14.005894 IP 192.168.150.223.443 > 192.168.50.107.54129: Flags [P.], seq 1:1449, ack 518, win 501, length 1448
 6  08:43:14.006172 IP 192.168.50.107.54129 > 192.168.150.223.443: Flags [.], ack 1449, win 1020, length 0
 7  08:43:50.000299 IP 192.168.50.192.34442 > 192.168.150.223.23: Flags [S], seq 1577140306, win 64240, options [mss 1460], length 0
 8  08:43:50.001095 IP 192.168.150.223.23 > 192.168.50.192.34442: Flags [S.], seq 2506791767, ack 1577140307, win 64240, options [mss 1460], length 0
 9  08:43:50.002767 IP 192.168.50.192.34442 > 192.168.150.223.23: Flags [.], ack 1, win 502, length 0
10  08:43:50.003797 IP 192.168.50.192.34442 > 192.168.150.223.23: Flags [R.], seq 1, ack 1, win 502, length 0
```

**Task 1** (single, id source): Which source is performing an unauthorized scan?

- 192.168.50.180
- 192.168.50.192
- 192.168.50.170
- 192.168.50.107

**Task 2** (single, id shape): What kind of scan does Exhibit A show from that source?

- Horizontal: one port across many hosts
- Vertical: many ports on a single host
- Retries: one blocked connection repeated
- Ping sweep: ICMP echo to the subnet

**Task 3** (single, id pcap): Exhibit C was captured on the server segment during the accepted probe. What does the scanner’s exchange show?

- Closed port; the host answered the SYN with RST-ACK, so nothing is listening
- Open port; scanner sent ACK, then RST: full connect scan (nmap -sT)
- Open port; scanner replied RST to the SYN-ACK: half-open SYN scan (nmap -sS)
- Full session; the scanner sent application data after completing the handshake

**Task 4** (multi, id benign): A scan rule also fired on other sources. Which appear in Exhibit A and are expected? Select 2.

- 192.168.50.192: one port on many hosts
- 192.168.50.170: connections to several ports on one server
- 192.168.50.198: TCP 9102 to several servers
- 192.168.50.180: HTTPS to several servers

**Task 5** (dropdown, id activepassive): Classify each reconnaissance technique as active or passive.

- row: The port probes in Exhibit A
- row: Reading the company’s job postings for its technology stack
- row: Running a WHOIS query on the company domain
- row: Grabbing service banners with netcat
- choices: Active / Passive

**Key and explanations**

- Task 1 key: 192.168.50.192
  - Why: 192.168.50.192 makes 8 probes in a few seconds, mostly dropped, and Exhibit B does not list it. The approved scanner and the health checks touch several ports or hosts too, but they are documented.
  - 192.168.50.180: These are the monitoring server’s HTTPS health checks, listed in Exhibit B.
  - 192.168.50.192: Correct: 192.168.50.192 probes port 23 on many hosts within seconds and is not documented.
  - 192.168.50.170: This is the documented, approved vulnerability scanner.
  - 192.168.50.107: 192.168.50.107 is a staff workstation making ordinary web connections.
  - Hints: 1) Count the destinations and ports per source. 2) Remove every source listed in Exhibit B.
  - Takeaway: Rapid probes from an undocumented source are a scan; rule out approved scanners first.
  - Evidence: A:1,3,5,6,9,12,13,15
- Task 2 key: Horizontal: one port across many hosts
  - Why: The source tries port 23 on 8 hosts: a horizontal sweep looking for one service across the network.
  - Horizontal: one port across many hosts: Correct: every probe uses port 23, each to a different host.
  - Vertical: many ports on a single host: The probes all use one port, spread across hosts.
  - Retries: one blocked connection repeated: Each probe has a different destination or port, so these are not retries.
  - Ping sweep: ICMP echo to the subnet: There is no ICMP in the log; every probe is a TCP SYN.
  - Hints: 1) Do the DST values change, or the DPT values? 2) Check the PROTO field too.
  - Takeaway: Vertical = many ports on one host; horizontal = one port on many hosts.
  - Evidence: A:1,3,5,6,9,12,13,15
- Task 3 key: Open port; scanner sent ACK, then RST: full connect scan (nmap -sT)
  - Why: Read the TCP flags in order: [S] is SYN, [S.] SYN-ACK, [.] ACK, [P.] data, [R] reset. 192.168.150.223 answered SYN-ACK, so port 23 is open; the scanner completed the handshake with an ACK and reset it at once, which is what a connect scan does. The staff session shows a normal handshake followed by data.
  - Closed port; the host answered the SYN with RST-ACK, so nothing is listening: 192.168.150.223 answered with SYN-ACK [S.], which means open; a closed port answers with a reset [R.].
  - Open port; scanner sent ACK, then RST: full connect scan (nmap -sT): Correct: SYN, SYN-ACK, ACK completes the handshake, then the scanner sends RST-ACK straight away. A connect scan goes through the operating system’s socket call, so the handshake completes.
  - Open port; scanner replied RST to the SYN-ACK: half-open SYN scan (nmap -sS): The scanner sent the final ACK before resetting, so the handshake was completed: not half-open.
  - Full session; the scanner sent application data after completing the handshake: No scanner packet carries data (every one is length 0); only the staff session sends [P.] data.
  - Hints: 1) Follow only the packets to and from the scanning source. 2) What did the scanner send after the SYN-ACK?
  - Takeaway: SYN-ACK = open, RST = closed; a scanner that never sends the final ACK is SYN-scanning.
  - Evidence: C:7,8,9,10
- Task 4 key: 192.168.50.170: connections to several ports on one server, 192.168.50.180: HTTPS to several servers
  - Why: Approved scanners, monitoring and backup agents all touch many hosts or ports by design. When they are documented and their traffic matches the documented purpose, the alert is a false positive.
  - 192.168.50.192: one port on many hosts: 192.168.50.192 is not documented anywhere; this is the scan.
  - 192.168.50.170: connections to several ports on one server: Correct: Exhibit B documents 192.168.50.170, and its traffic matches that purpose.
  - 192.168.50.198: TCP 9102 to several servers: 192.168.50.198 does not appear in Exhibit A at all.
  - 192.168.50.180: HTTPS to several servers: Correct: Exhibit B documents 192.168.50.180, and its traffic matches that purpose.
  - Hints: 1) Match each source to Exhibit B. 2) Confirm the activity is really in Exhibit A.
  - Takeaway: Documented scanners and agents explain many scan-like alerts.
  - Evidence: A:2,7,8,16,17,18
- Task 5 key: The port probes in Exhibit A -> Active; Reading the company’s job postings for its technology stack -> Passive; Running a WHOIS query on the company domain -> Passive; Grabbing service banners with netcat -> Active
  - Why: Active reconnaissance sends packets to the target and can be detected, as Exhibit A shows. Passive reconnaissance uses public or third-party sources and leaves no trace on the target.
  - The port probes in Exhibit A: Active: this technique (the port probes in Exhibit A) sends traffic to the target, so the target can log it.
  - Reading the company’s job postings for its technology stack: Passive: this technique (reading the company’s job postings for its technology stack) uses third-party or public data and sends nothing to the target.
  - Running a WHOIS query on the company domain: Passive: this technique (running a WHOIS query on the company domain) uses third-party or public data and sends nothing to the target.
  - Grabbing service banners with netcat: Active: this technique (grabbing service banners with netcat) sends traffic to the target, so the target can log it.
  - Hints: 1) Would the target’s logs record it? 2) Certificate logs and WHOIS are run by third parties.
  - Takeaway: Touches the target = active; third-party data = passive.
  - Evidence: A:1,3,5,6,9,12,13,15

**Walkthrough**

1. Group lines by SRC and count the distinct destinations and ports.
2. Remove documented sources using Exhibit B (vscan, health).
3. 192.168.50.192: horizontal scan, one probe accepted.
4. Candidates lose points by flagging the approved scanner or blocking an internal address at the edge.

### recon-nmap@5 L2 seed 3003 (variant with-mail): Quarterly exposure scan

**Doubt:** Changed in the audit (reasons name the host). Not read in Pass A otherwise.

Code `recon-nmap@5/3003/2`. You ran an authorized service scan of the server subnet during the maintenance window. Northwind Health keeps an approved service baseline per host in its CMDB.

**Exhibit A: Nmap service scan of the server subnet** (Nmap (normal output))

```text
 1  # nmap -sS -sU -sV --script smb-protocols -p T:1-65535,U:69,161 172.18.22.0/24
 2  Nmap scan report for prn03.corp.example (172.18.22.36)
 3  Host is up (0.0027s latency).
 4  Not shown: 65531 closed tcp ports (reset)
 5  PORT      STATE     SERVICE        VERSION
 6  22/tcp    filtered  ssh
 7  23/tcp    open      telnet         Linux telnetd
 8  80/tcp    open      http           HP-ChaiSOE 1.0
 9  5900/tcp  open      vnc            VNC (protocol 3.8)
10  161/udp   open      snmp           SNMPv1 server (public)
11  
12  Nmap scan report for mail02.corp.example (172.18.22.74)
13  Host is up (0.0036s latency).
14  Not shown: 65532 closed tcp ports (reset)
15  PORT      STATE     SERVICE        VERSION
16  22/tcp    open      ssh            OpenSSH 9.2p1 Debian 2 (protocol 2.0)
17  25/tcp    open      smtp           Postfix smtpd
18  443/tcp   open      https          nginx 1.24.0
19  69/udp    open      tftp
20  
21  Nmap scan report for sql07.corp.example (172.18.22.50)
22  Host is up (0.0080s latency).
23  Not shown: 65531 closed tcp ports (reset)
24  PORT      STATE     SERVICE        VERSION
25  135/tcp   open      msrpc          Microsoft Windows RPC
26  1433/tcp  open      ms-sql-s       Microsoft SQL Server 2019 15.00.2000
27  3389/tcp  open      ms-wbt-server  Microsoft Terminal Services
28  8080/tcp  open      http-proxy     Jetty 10.0.18
29  
30  Nmap done: 256 IP addresses (3 hosts up) scanned in 794.14 seconds
```

**Exhibit B: Approved service baseline (CMDB)** (CMDB export)

```text
 1  Host                 IP            Role             Approved services
 2  -------------------  ------------  ---------------  -------------------------------------
 3  prn03.corp.example   172.18.22.36  network printer  80/tcp, 23/tcp, 161/udp
 4  mail02.corp.example  172.18.22.74  mail server      25/tcp, 443/tcp, 22/tcp, 69/udp
 5  sql07.corp.example   172.18.22.50  database server  1433/tcp, 135/tcp, 3389/tcp, 8080/tcp
```

**Task 1** (single, id db): Based on the scan output alone, which host is the database server?

- 172.18.22.36
- 172.18.22.50
- 172.18.22.74

**Task 2** (multi, id insecure): Which services use insecure protocols that should be replaced or disabled? Select 3.

- 172.18.22.36 161/udp (snmp)
- 172.18.22.36 23/tcp (telnet)
- 172.18.22.74 69/udp (tftp)
- 172.18.22.50 3389/tcp (ms-wbt-server)
- 172.18.22.74 22/tcp (ssh)
- 172.18.22.50 1433/tcp (ms-sql-s)

**Task 3** (dropdown, id replace): Choose the secure replacement for each insecure service.

- row: 172.18.22.74 69/udp (tftp)
- row: 172.18.22.36 23/tcp (telnet)
- row: 172.18.22.36 161/udp (snmp)
- choices: SSH / SFTP or FTPS / SNMPv3 with authPriv / SMBv3 only (disable SMBv1)

**Task 4** (single, id cred): The server team says 172.18.22.74 is fully patched, although the version strings in the scan look old. What is the best way to confirm?

- Search public DNS and certificate logs for the host instead
- Repeat the same scan faster with -T5 to reduce noise
- Run a credentialed scan of the installed packages
- Trust the banner, since services always report patch levels

**Key and explanations**

- Task 1 key: 172.18.22.50
  - Why: Port 1433/tcp with the service ms-sql-s and a SQL Server version banner identifies 172.18.22.50 as the database server. Read the open ports and VERSION column, not the hostname.
  - 172.18.22.36: 172.18.22.36 shows 80/tcp http, 23/tcp telnet and 161/udp snmp, typical of a network printer.
  - 172.18.22.50: Correct: 172.18.22.50 exposes 1433/tcp with a Microsoft SQL Server version string.
  - 172.18.22.74: 172.18.22.74 shows 25/tcp smtp, 443/tcp https and 22/tcp ssh, typical of a mail server.
  - Hints: 1) Which well-known port belongs to Microsoft SQL Server? 2) Check the VERSION column for each host.
  - Takeaway: Identify roles from open ports and version banners.
  - Evidence: A:21,26
- Task 2 key: 172.18.22.36 23/tcp (telnet), 172.18.22.36 161/udp (snmp), 172.18.22.74 69/udp (tftp)
  - Why: TELNET on 172.18.22.36, SNMP on 172.18.22.36 and TFTP on 172.18.22.74 send credentials or data without protection or rely on deprecated protocol versions. SSH, HTTPS, SQL Server logins and RDP are encrypted by design.
  - 172.18.22.36 161/udp (snmp): Correct: SNMP v1/v2c uses clear-text community strings.
  - 172.18.22.36 23/tcp (telnet): Correct: Telnet sends credentials and sessions in clear text.
  - 172.18.22.74 69/udp (tftp): Correct: TFTP has no authentication at all.
  - 172.18.22.50 3389/tcp (ms-wbt-server): ms-wbt-server on 3389/tcp at 172.18.22.50 is not a clear-text protocol: RDP sessions are encrypted (TLS with Network Level Authentication on current Windows).
  - 172.18.22.74 22/tcp (ssh): ssh on 22/tcp at 172.18.22.74 is not a clear-text protocol: SSH encrypts the session and the credentials.
  - 172.18.22.50 1433/tcp (ms-sql-s): ms-sql-s on 1433/tcp at 172.18.22.50 is not a clear-text protocol: SQL Server encrypts the login exchange and supports TLS for the whole session.
  - Hints: 1) Look for well-known clear-text services in the PORT column. 2) Read the smb-protocols output under "Host script results" for the dialects offered.
  - Takeaway: Telnet, FTP, TFTP, SNMP v1/v2c and SMBv1 are the classic insecure protocols.
  - Evidence: A:2,7 A:2,10 A:12,19
- Task 3 key: 172.18.22.74 69/udp (tftp) -> SFTP or FTPS; 172.18.22.36 23/tcp (telnet) -> SSH; 172.18.22.36 161/udp (snmp) -> SNMPv3 with authPriv
  - Why: Each clear-text protocol has an encrypted, authenticated successor: SSH for Telnet, SFTP/FTPS for FTP and TFTP, SNMPv3 with authentication and privacy, and SMBv3 instead of SMBv1.
  - 172.18.22.74 69/udp (tftp): tftp → SFTP or FTPS: TFTP has no authentication at all.
  - 172.18.22.36 23/tcp (telnet): telnet → SSH: Telnet sends credentials and sessions in clear text.
  - 172.18.22.36 161/udp (snmp): snmp → SNMPv3 with authPriv: SNMP v1/v2c uses clear-text community strings.
  - Hints: 1) Think about which protocol encrypts the same job. 2) SNMP has a version with authentication and privacy.
  - Takeaway: Replace, do not just filter, clear-text management protocols.
  - Evidence: A:2,7 A:2,10 A:12,19
- Task 4 key: Run a credentialed scan of the installed packages
  - Why: The scan of 172.18.22.74 only shows version banners. Banners are inferred evidence and can lag behind the installed fixes (Linux distributions, for example, often backport security fixes without changing the upstream version number). A credentialed (authenticated) scan reads the installed software and settles it.
  - Search public DNS and certificate logs for the host instead: Passive sources do not show installed package versions on an internal server.
  - Repeat the same scan faster with -T5 to reduce noise: Timing changes speed, not what the banner says; the result would be the same.
  - Run a credentialed scan of the installed packages: Correct: a credentialed scan checks the software actually installed, so fixes that did not change the banner are recognized.
  - Trust the banner, since services always report patch levels: Banners often keep the upstream version number even after a backported fix.
  - Hints: 1) What can an authenticated scan see that a network scan cannot? 2) Does a service banner always change when a fix is installed?
  - Takeaway: Banner says old, admin says patched: run a credentialed scan.
  - Evidence: A:12

**Walkthrough**

1. Skim each host block for open ports and the VERSION column to assign roles.
2. Flag clear-text protocols: 172.18.22.36 23/tcp (telnet), 172.18.22.36 161/udp (snmp) and 172.18.22.74 69/udp (tftp).
3. Diff the scan against Exhibit B: only 172.18.22.36 5900/tcp is unapproved.
4. Unusual but approved ports (false positives for "rogue") should be ignored.
5. Candidates lose points by reading "filtered" as closed, or by trusting banners over a credentialed scan.

### web-attacks@4 L2 seed 3003 (variant traversal-success): Suspicious requests in the access log

**Doubt:** Size-baseline reasoning for SQLi and traversal success.

Code `web-attacks@4/3003/2`. The WAF raised several alerts overnight and the web team wants to know whether anything got through. Arcadia Software stores customer accounts in the same database as the product catalog.

**Exhibit A: Access log for shop.example.com** (Apache/nginx combined log format)

```text
 1  203.0.113.95 - - [04/Apr/2025:12:47:55 +0000] "GET /download.php?file=catalog-2025.pdf HTTP/1.1" 200 348136 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
 2  203.0.113.227 - - [04/Apr/2025:12:50:38 +0000] "GET /search?q=stove HTTP/1.1" 200 3158 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
 3  203.0.113.24 - - [04/Apr/2025:13:02:42 +0000] "GET / HTTP/1.1" 200 8534 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
 4  198.51.100.49 - - [04/Apr/2025:13:19:54 +0000] "GET /products.php?id=7%27 HTTP/1.1" 500 575 "-" "sqlmap/1.7.2"
 5  198.51.100.49 - - [04/Apr/2025:13:19:58 +0000] "GET /products.php?id=7%27%20OR%20%271%27=%271 HTTP/1.1" 403 199 "-" "sqlmap/1.7.2"
 6  198.51.100.49 - - [04/Apr/2025:13:20:05 +0000] "GET /products.php?id=7%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 200 16658 "-" "sqlmap/1.7.2"
 7  192.0.2.124 - - [04/Apr/2025:13:21:14 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 403 199 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
 8  192.0.2.124 - - [04/Apr/2025:13:21:32 +0000] "GET /search?q=%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E HTTP/1.1" 200 3059 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
 9  192.0.2.124 - - [04/Apr/2025:13:21:43 +0000] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 200 2190 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
10  172.16.8.206 - - [04/Apr/2025:13:26:04 +0000] "GET /admin/ HTTP/1.1" 404 1214 "-" "internal-vuln-scanner/4.2"
11  203.0.113.227 - - [04/Apr/2025:13:28:38 +0000] "GET / HTTP/1.1" 200 8359 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
12  203.0.113.95 - - [04/Apr/2025:13:28:52 +0000] "GET /products.php?id=60 HTTP/1.1" 200 4878 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
13  203.0.113.24 - - [04/Apr/2025:13:29:09 +0000] "GET /search?q=boots HTTP/1.1" 200 3012 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
14  203.0.113.24 - - [04/Apr/2025:13:46:04 +0000] "GET /search?q=o%27brien%20hiking%20boots HTTP/1.1" 200 3209 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
15  172.16.8.206 - - [04/Apr/2025:13:49:11 +0000] "GET /admin/ HTTP/1.1" 404 1214 "-" "internal-vuln-scanner/4.2"
```

**Exhibit B: Normal response sizes and known sources** (Web team runbook)

```text
 1  Page or source                    Normal response
 2  --------------------------------  -----------------------------------------------------
 3  /products.php?id=<n>              200, 4800-5300 bytes
 4  /search?q=<text>                  200, 3000-3300 bytes
 5  /download.php?file=<name>         200, PDFs of 180000-450000 bytes
 6  Custom error page (missing file)  1214 bytes: 404 for pages, but 200 from /download.php
 7  WAF block page                    403, 199 bytes
 8  172.16.8.206                      Approved internal vulnerability scanner (weekly)
```

**Task 1** (single, id sqli): Which request most likely returned data from the database to the attacker?

- Line 4 (198.51.100.49)
- Line 5 (198.51.100.49)
- Line 6 (198.51.100.49)
- Line 14 (203.0.113.24)

**Task 2** (dropdown, id classify): Classify each request from Exhibit A (payloads shown decoded).

- row: Line 5: /products.php?id=7' OR '1'='1
- row: Line 8: /search?q="><img src=x onerror=alert(1)>
- row: Line 9: /download.php?file=../../../../etc/passwd
- row: Line 14: /search?q=o'brien hiking boots
- choices: SQL injection / Cross-site scripting / Directory traversal / Benign

**Task 3** (single, id fix): Which action fixes the root cause of the vulnerability exploited on /products.php?

- Hide database error messages from users
- Use parameterized queries for the id parameter
- HTML-encode all output from the products page
- Add a WAF signature that blocks the word UNION

**Task 4** (single, id xss): The payload on line 8 was reflected in the search page. What is the most effective fix?

- Context-aware output encoding of the q parameter
- Limit the search box to 40 characters
- Add a Content-Security-Policy header and change nothing else
- Use parameterized queries for the search

**Key and explanations**

- Task 1 key: Line 6 (198.51.100.49)
  - Why: Only the UNION SELECT request returned 200 with a response far larger than the normal product page range in Exhibit B. The extra bytes are the injected query results.
  - Line 4 (198.51.100.49): The single quote caused a 500 error: it shows the parameter is injectable, but no data came back.
  - Line 5 (198.51.100.49): A 403 with 199 bytes is the WAF block page, so this attempt never reached the application.
  - Line 6 (198.51.100.49): Correct: a 200 response roughly three times the normal product page size (Exhibit B) means the UNION query added rows to the page.
  - Line 14 (203.0.113.24): This is a customer search containing an apostrophe; status and size are normal for the search page.
  - Hints: 1) Compare each response size with the normal ranges in Exhibit B. 2) A 500 or a 403 tells you something different from a large 200.
  - Takeaway: Success = expected status AND an abnormal size compared with the page baseline.
  - Evidence: A:6
- Task 2 key: Line 5: /products.php?id=7' OR '1'='1 -> SQL injection; Line 8: /search?q="><img src=x onerror=alert(1)> -> Cross-site scripting; Line 9: /download.php?file=../../../../etc/passwd -> Directory traversal; Line 14: /search?q=o'brien hiking boots -> Benign
  - Why: Recognize the payload family from its syntax: quotes and SQL keywords, HTML or script injection, and ../ path sequences. A lone apostrophe in a natural-language search is not an attack.
  - Line 5: /products.php?id=7' OR '1'='1: A quote plus OR '1'='1' is a boolean SQL injection test.
  - Line 8: /search?q="><img src=x onerror=alert(1)>: An injected img tag with an onerror handler is a cross-site scripting payload.
  - Line 9: /download.php?file=../../../../etc/passwd: Repeated ../ sequences try to escape the web root: directory traversal.
  - Line 14: /search?q=o'brien hiking boots: An apostrophe inside a normal product search is ordinary input, a false positive for naive SQLi rules.
  - Hints: 1) Decode %27 (quote), %20 (space), %3C and %3E (angle brackets). 2) Which line contains an apostrophe but no SQL syntax?
  - Takeaway: Decode the URL first, then classify by payload syntax, not by keywords alone.
  - Evidence: A:5,8,9,14
- Task 3 key: Use parameterized queries for the id parameter
  - Why: SQL injection exists because input is concatenated into the query. Parameterized queries (prepared statements) remove that root cause; WAF rules and hidden errors only make exploitation harder.
  - Hide database error messages from users: Suppressing errors only removes a clue; blind injection still works.
  - Use parameterized queries for the id parameter: Correct: prepared statements keep user input as data, so it cannot change the SQL structure.
  - HTML-encode all output from the products page: Output encoding fixes cross-site scripting, not SQL injection.
  - Add a WAF signature that blocks the word UNION: A WAF rule is a compensating control that attackers can often bypass with encoding or other keywords; the flaw stays in the code.
  - Hints: 1) Remediation removes the flaw; a compensating control reduces risk. 2) Which option changes how the query is built?
  - Takeaway: Remediate SQLi in code with parameterized queries; WAF rules are compensating.
  - Evidence: A:4,5,6
- Task 4 key: Context-aware output encoding of the q parameter
  - Why: Reflected XSS happens because user input is written into HTML without encoding. Context-aware output encoding fixes it; CSP and input limits only reduce impact.
  - Context-aware output encoding of the q parameter: Correct: encoding on output makes the browser render the payload as text instead of markup.
  - Limit the search box to 40 characters: Short payloads still fit; length limits do not remove the injection point.
  - Add a Content-Security-Policy header and change nothing else: CSP is valuable defense in depth but a compensating control; the reflection flaw remains.
  - Use parameterized queries for the search: Parameterized queries stop SQL injection, not script injection into HTML.
  - Hints: 1) Where does the payload end up: in SQL or in HTML? 2) Which option changes how the page writes the input back out?
  - Takeaway: XSS: encode output for its context; CSP is defense in depth.
  - Evidence: A:8

**Walkthrough**

1. Decode the payloads and group requests by source address.
2. For each attack, compare status and size with Exhibit B: 403/199 bytes is the WAF; 500 is an error; a large 200 on the product page is data.
3. The traversal returned 2190 bytes: not a PDF and not the error page, so it likely leaked /etc/passwd.
4. Ignore the approved scanner and the apostrophe search: false positives.
5. Candidates lose points by trusting status codes alone and by choosing WAF rules as the fix.

### web-remed@4 L2 seed 1001 (variant vendor-sqli): Web application scan review

**Doubt:** Read only for this packet (not in Pass A). "Fix first" relies on the CVSS tie-break between W-4 (6.5) and W-1 (6.1).

Code `web-remed@4/1001/2`. Developers asked which findings are real and how to fix them. Calder Freight fixes web findings in two-week sprints.

**Exhibit A: DAST findings for the booking site** (Dynamic application scanner)

```text
 1  ID   Finding                                  Path                  CVSS  Evidence
 2  ---  ---------------------------------------  --------------------  ----  -------------------------------------------------------------------------------
 3  W-1  Reflected cross-site scripting           /search               6.1   q=<script>alert(1)</script> is returned unencoded in the page
 4  W-2  SQL injection                            /products             9.8   id=1' → 403 “Request blocked by WAF” page; no database error
 5  W-3  Session cookie without protective flags  /                     4.3   Set-Cookie: session=…; Path=/ (no Secure, no HttpOnly)
 6  W-4  Cross-site request forgery               /account/email        6.5   State-changing POST has no anti-CSRF token; a cross-site form changes the email
 7  W-5  SQL injection                            /vendor-module/login  9.8   POST username=admin'-- → 302 to /dashboard without a password
 8  W-6  Clickjacking: frame protection missing   /api/v1/status        4.3   No X-Frame-Options on a JSON-only status endpoint
```

**Exhibit B: Application notes** (App owner)

```text
 1  The booking site is internet-facing and handles customer accounts.
 2  Everything under /vendor-module is a licensed vendor component.
 3  The vendor will not ship a fix until next quarter; we cannot change its code.
 4  A web application firewall sits in front of the whole site.
```

**Task 1** (dropdown, id fixes): Choose the fix that removes the root cause of each real finding.

- row: W-5: SQL injection
- row: W-4: Cross-site request forgery
- row: W-3: Session cookie without protective flags
- row: W-1: Reflected cross-site scripting
- choices: Parameterized queries / Context-aware output encoding / Server-side authorization check per object / Anti-CSRF tokens and SameSite cookies / Set the Secure and HttpOnly flags / Allow-list outbound destinations / Canonicalize paths and allow-list files / Send CSP frame-ancestors (or X-Frame-Options)

**Task 2** (single, id interim, rules VM-6, VM-7, VM-8): W-5 is in the vendor module, which cannot be patched until next quarter. What should happen now?

- Lower W-5’s score to Low until the vendor ships
- Close W-5 as “vendor issue” without approval
- Leave it open until the vendor’s release next quarter arrives
- WAF virtual patch for /vendor-module/login; track the fix

**Task 3** (single, id first, rules VM-1, VM-5, VM-6): Your developers can change everything except /vendor-module. All findings are on the same internet-facing app. Which finding should they fix first?

- W-4
- W-1
- W-2
- W-5

**Task 4** (single, id owasp): Which OWASP Top 10 (2021) category does W-5 belong to?

- Security Misconfiguration
- Insecure Design
- Injection
- Cryptographic Failures

**Task 5** (single, id verify): The developers say the fixes are deployed. How should you confirm?

- Retest each finding, then run a full scan
- Close the findings based on the release notes
- Check that the WAF blocked no attacks this week
- Wait for next year’s penetration test

**Key and explanations**

- Task 1 key: W-5: SQL injection -> Parameterized queries; W-4: Cross-site request forgery -> Anti-CSRF tokens and SameSite cookies; W-3: Session cookie without protective flags -> Set the Secure and HttpOnly flags; W-1: Reflected cross-site scripting -> Context-aware output encoding
  - Why: Each class of flaw has a root-cause fix in code or configuration: parameterized queries for injection, encoding for XSS, authorization checks for object access, tokens for CSRF, cookie flags, outbound allow-lists for SSRF and canonical paths for traversal.
  - W-5: SQL injection: SQL injection: Parameterized queries. Input is bound as data and cannot change the query.
  - W-4: Cross-site request forgery: Cross-site request forgery: Anti-CSRF tokens and SameSite cookies. A forged cross-site request lacks the secret token, and SameSite stops the browser sending the session cookie with it.
  - W-3: Session cookie without protective flags: Session cookie without protective flags: Set the Secure and HttpOnly flags. Secure keeps the cookie off plain HTTP and HttpOnly hides it from scripts.
  - W-1: Reflected cross-site scripting: Reflected cross-site scripting: Context-aware output encoding. Input is written back as text for its HTML, attribute or script context, not as markup.
  - Hints: 1) What does the evidence show the attacker controlling? 2) Input validation alone rarely fixes the root cause.
  - Takeaway: Match each flaw to the fix that removes its cause.
  - Evidence: A:3,5,6,7
- Task 2 key: WAF virtual patch for /vendor-module/login; track the fix
  - Why: When the code cannot be fixed yet, a compensating control (a WAF virtual patch, or disabling the feature) reduces risk until the vendor fix arrives; the finding stays open and tracked (VM-6). Editing the score (VM-7), waiting (VM-8) or closing it without an approved exception (VM-6) changes only the paperwork.
  - Lower W-5’s score to Low until the vendor ships: Violates VM-7: editing the score hides the risk instead of reducing it.
  - Close W-5 as “vendor issue” without approval: Violates VM-6: risk acceptance needs a documented, approved exception.
  - Leave it open until the vendor’s release next quarter arrives: Violates VM-8: a known, exposed flaw stays open for months.
  - WAF virtual patch for /vendor-module/login; track the fix: Correct: a virtual patch reduces the risk now, and tracking it ensures the real fix lands (VM-6).
  - Hints: 1) Which option lowers the actual risk? 2) Which options only change paperwork?
  - Takeaway: Can’t patch yet? Compensate and track.
  - Evidence: A:7 B:2,3,4
- Task 3 key: W-4
  - Why: Drop false positives (VM-1) and the vendor finding the developers cannot change (VM-6). Among the rest, all on the same internet-facing app, the highest CVSS base score goes first (VM-5): W-4 (6.5).
  - W-4: Correct: the highest-scoring real finding (6.5) the developers can change (VM-5).
  - W-1: W-1 is real but scores lower (6.1), so it comes later (VM-5).
  - W-2: W-2 is a false positive, whatever its score (VM-1).
  - W-5: W-5 is in the vendor module, which the developers cannot change; it gets a compensating control instead (VM-6).
  - Hints: 1) Remove the false positives first. 2) Then compare scores.
  - Takeaway: Drop false positives, then rank what is real.
  - Evidence: A:6
- Task 4 key: Injection
  - Why: SQL injection is listed under Injection in the OWASP Top 10 (2021). Knowing the category helps pick the matching control from OWASP’s guidance.
  - Security Misconfiguration: Security Misconfiguration does not describe sql injection.
  - Insecure Design: Insecure Design does not describe sql injection.
  - Injection: Correct: sql injection falls under Injection.
  - Cryptographic Failures: Cryptographic Failures does not describe sql injection.
  - Hints: 1) What does the attacker abuse? 2) XSS is grouped with injection since 2021.
  - Takeaway: Injection, broken access control, misconfiguration and SSRF are core Top 10 categories.
  - Evidence: A:7
- Task 5 key: Retest each finding, then run a full scan
  - Why: Validation closes the loop: reproduce each finding against the fixed version, then scan broadly to make sure nothing else broke.
  - Retest each finding, then run a full scan: Correct: a targeted retest proves each fix and a full scan catches regressions.
  - Close the findings based on the release notes: Release notes are claims; only a retest shows the flaw is gone.
  - Check that the WAF blocked no attacks this week: A quiet WAF log says nothing about whether the code is fixed.
  - Wait for next year’s penetration test: That leaves unverified fixes, and possibly open flaws, for months.
  - Hints: 1) Which option produces evidence? 2) What could a fix break elsewhere?
  - Takeaway: Verify remediation by retesting.
  - Evidence: A:3,5,6,7

**Walkthrough**

1. Read the evidence of every finding: did the attack actually work?
2. False positives: W-2, W-6.
3. Fix the rest at the root cause; W-5 needs a compensating control (a WAF virtual patch) until the vendor ships.
4. Candidates lose points by fixing a 9.8 false positive first or by lowering a score instead of reducing risk.



## 3. Judgment calls on wording style and difficulty

1. **ir-p0 L3** sorts its timeline by local-time string, not by event time, which a real console export would not do; it is
   what makes the UTC conversion necessary. Kept.
2. **Walkthroughs are not filtered to the tasks shown.** At some seeds a walkthrough step mentions a task or exhibit
   that has no task at that seed (intel-attack's Kill Chain step, intel-actor's Exhibit B steps, fw-segment's
   violations step, vuln-controls' risk-register step). Low severity, left open (backlog).
3. **Exhibits with no task at some seeds** (intel-actor Exhibit B at L2): extra reading, not extra difficulty. Kept.
4. **"Slightly easy" at L2**: fw-segment (three concept questions), vuln-cvss (single-vector reads), vuln-cred (one
   comparison), mal-static (single-line reads). Not changed: making them harder would mean new content.
5. **fw-egress culprit task** can be answered from Exhibit B's rule column; the explanation calls that column
   confirmation. Kept as intended.
6. **phish-headers spf-fail hint 2** ("DMARC needs at least one of SPF or DKIM to pass for the From domain") comes close
   to the answer; chosen over the old hint, which was misleading for that variant.
7. **fw-rules fix prompt** now carries a parenthetical ("The incident ticket's containment lines are a separate task.").
   Wordier, but it removes the literal reading under which no option was correct.
8. **recon-scan** puts servers on the client subnet's third octet + 100 (for example 192.168.50.x clients, 192.168.150.x
   servers). Any separate subnet would do.
9. **intel-attack technique explanations** repeat the row label before the reason. Redundant in the UI; left (low).
10. **Concept questions without exhibit evidence** (vuln-cred agent and account, intel-actor hunt and detect, and others)
    are premise questions on purpose; they cite no evidence lines rather than a header row.
11. **Review 3 L1 blind scores** have no limit and some stay high: phish-headers L1 is 47% (the true origin address is
    on the most exhibit lines), mal-ransom L1 is about 53%. L2 and L3 are under their limits for every template.
12. **Review 3 near misses that remain** (left after attempts; see the build log): vuln-cvss group and advdead evidence,
    fw-rules culprit evidence, phish-attach's malicious task answered by option length in about half of L2 PBQs, and
    phish-headers' verdict evidence sharing an hour token with other proxy lines (one mutation miss in 80).

