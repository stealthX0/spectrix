# 7. Firewall Rules & Network Segmentation: App tier lost database access

Code: `fw-rules@1/20251/2` · template fw-rules@1 · variant outage · self-check: passed

An auditor wants proof the policy matches the design. Hollis Manufacturing requires every firewall change to keep the documented required flows.

## Exhibit A: Firewall policy (evaluated top-down, first match wins)

```text
 1  #   Action  Source         Destination    Port     Proto  Comment
 2  --  ------  -------------  -------------  -------  -----  -------------------------
 3  10  ALLOW   ANY            10.97.20.26    443      TCP    Public HTTPS to web
 4  20  ALLOW   10.97.20.0/24  10.97.50.0/24  8443     TCP    Web tier to app tier
 5  25  DENY    ANY            10.97.80.0/24  1433     TCP    CHG-4412 restrict SQL
 6  30  ALLOW   10.97.50.0/24  10.97.80.13    1433     TCP    App tier to SQL
 7  40  ALLOW   10.97.10.0/24  10.97.20.0/24  443      TCP    Staff to intranet web
 8  50  ALLOW   10.97.70.7     ANY            22,3389  TCP    Admin jump host
 9  60  DENY    10.97.10.0/24  10.97.80.0/24  ANY      ANY    Staff never reach DB zone
10  70  ALLOW   10.97.10.0/24  ANY            80,443   TCP    Staff web browsing
11  90  DENY    ANY            ANY            ANY      ANY    Default deny
```

## Exhibit B: Zone map and required flows

```text
 1  Zone   Subnet         Key hosts
 2  -----  -------------  ----------------------------
 3  DMZ    10.97.20.0/24  web 10.97.20.26
 4  App    10.97.50.0/24  app 10.97.50.17, 10.97.50.26
 5  DB     10.97.80.0/24  sql 10.97.80.13
 6  Staff  10.97.10.0/24  workstations
 7  Mgmt   10.97.70.0/24  jump 10.97.70.7
 8  
 9  Required behaviour:
10  MUST ALLOW  198.51.100.15 -> 10.97.20.26 TCP/443  (public site)
11  MUST ALLOW  10.97.50.17 -> 10.97.80.13 TCP/1433  (app to SQL)
12  MUST ALLOW  10.97.10.96 -> 10.97.20.26 TCP/443  (staff intranet)
13  MUST BLOCK  10.97.10.87 -> 10.97.80.13 TCP/1433  (staff to SQL)
14  MUST BLOCK  192.0.2.46 -> 10.97.10.38 TCP/3389  (internet RDP to staff)
15  
16  Incident ticket: 10.97.10.226 is beaconing to 198.51.100.15; isolate it completely.
17  MUST BLOCK  10.97.10.226 -> 198.51.100.15 TCP/443  (containment: C2)
18  MUST BLOCK  10.97.10.226 -> 10.97.20.26 TCP/443  (containment: no internal access)
19  MUST ALLOW  10.97.10.87 -> 10.97.20.26 TCP/443  (containment: other staff keep intranet)
```

## Exhibit C: Firewall traffic log (times UTC)

```text
 1  2025-01-27T09:12:10Z fw-edge DENY TCP 192.0.2.123:41572 -> 10.97.20.26:25
 2  2025-01-27T09:12:48Z fw-core ALLOW TCP 10.97.10.96:40917 -> 10.97.20.26:443
 3  2025-01-27T09:13:16Z fw-edge ALLOW TCP 10.97.10.226:40393 -> 198.51.100.15:443
 4  2025-01-27T09:14:46Z fw-edge ALLOW TCP 10.97.10.226:40524 -> 198.51.100.15:443
 5  2025-01-27T09:17:27Z fw-core DENY TCP 10.97.50.17:40000 -> 10.97.80.13:1433
 6  2025-01-27T09:19:36Z fw-core DENY TCP 10.97.50.26:40131 -> 10.97.80.13:1433
 7  2025-01-27T09:19:46Z fw-edge DENY TCP 192.0.2.46:41179 -> 10.97.20.26:445
 8  2025-01-27T09:20:14Z fw-edge DENY TCP 192.0.2.46:41310 -> 10.97.20.26:25
 9  2025-01-27T09:21:09Z fw-edge ALLOW TCP 198.51.100.15:40786 -> 10.97.20.26:443
10  2025-01-27T09:21:36Z fw-core DENY TCP 10.97.50.17:40262 -> 10.97.80.13:1433
11  2025-01-27T09:25:18Z fw-edge ALLOW TCP 10.97.10.226:40655 -> 198.51.100.15:443
12  2025-01-27T09:28:46Z fw-edge DENY TCP 192.0.2.123:41441 -> 10.97.20.26:22
13  2025-01-27T09:30:00Z fw-core ALLOW TCP 10.97.20.26:41048 -> 10.97.50.26:8443
```

## Task 1 (single, 1 pt, First-match rule processing)

After last night’s change, the app servers cannot reach SQL (10.97.50.17 → 10.97.80.13:1433 in Exhibit C). Which rule is responsible?

- Rule 25: DENY ANY → 10.97.80.0/24 port 1433
- Rule 30: ALLOW 10.97.50.0/24 → 10.97.80.13 port 1433
- Rule 60: DENY 10.97.10.0/24 → 10.97.80.0/24 port ANY
- Rule 90: DENY ANY → ANY port ANY

**Key:** Rule 25: DENY ANY → 10.97.80.0/24 port 1433

**Why:** Rules are evaluated top-down and the first match wins. Rule 25 (CHG-4412 restrict SQL) matches the flow before the intended allow, rule 30, so it decides the outcome.

**Per option / row:**
- Rule 25: DENY ANY → 10.97.80.0/24 port 1433: Correct: walking the table top-down, rule 25 is the first rule whose source, destination, port and protocol all match 10.97.50.17 → 10.97.80.13:1433.
- Rule 30: ALLOW 10.97.50.0/24 → 10.97.80.13 port 1433: Rule 30 would allow this flow, but it sits below rule 25 and is never reached.
- Rule 60: DENY 10.97.10.0/24 → 10.97.80.0/24 port ANY: Rule 60 does not match this flow’s source zone.
- Rule 90: DENY ANY → ANY port ANY: The default deny only applies when nothing above it matches; rule 25 matches first.

**Hints:** 1) Walk Exhibit A from the top for this exact flow. 2) Check source, destination, port and protocol for each rule in order.

**Takeaway:** Find the first matching rule, not the most specific one.

Evidence: A:5 · C:5,6,10

## Task 2 (single, 1 pt, Least-privilege firewall rules)

Which single change meets every requirement listed in Exhibit B?

- Move rule 30 below rule 60
- Move rule 25 below rule 30
- Change rule 25 to ALLOW ANY → 10.97.80.0/24 port 1433 TCP
- Delete rule 90

**Key:** Move rule 25 below rule 30

**Why:** Moving the restrictive rule below the app-to-SQL allow restores the app tier while still blocking everyone else from SQL. Turning the deny into an allow would open SQL to every source.

**Per option / row:**
- Move rule 30 below rule 60: After "Move rule 30 below rule 60", the "app to SQL" flow is still blocked, against Exhibit B.
- Move rule 25 below rule 30: Correct: after this change every required flow in Exhibit B behaves as specified.
- Change rule 25 to ALLOW ANY → 10.97.80.0/24 port 1433 TCP: After "Change rule 25 to ALLOW ANY → 10.97.80.0/24 port 1433 TCP", the "staff to SQL" flow is still allowed, against Exhibit B.
- Delete rule 90: After "Delete rule 90", the "app to SQL" flow is still blocked, against Exhibit B.

**Hints:** 1) Test each option against every MUST line in Exhibit B. 2) Watch for options that fix one flow but open another.

**Takeaway:** Fix rule order or scope; never fix an outage by opening access wider than needed.

Evidence: A:5

## Task 3 (multi, 1 pt, First-match rule processing)

With the policy exactly as shown in Exhibit A, which flows are allowed? Select 2.

- TCP 192.0.2.123 → 10.97.10.87:3389
- TCP 10.97.50.26 → 10.97.80.13:1433
- TCP 10.97.10.38 → 10.97.80.13:1433
- TCP 10.97.70.7 → 10.97.80.13:22
- TCP 10.97.10.96 → 10.97.20.26:443
- TCP 10.97.20.26 → 10.97.80.13:1433

**Key:** TCP 10.97.10.96 → 10.97.20.26:443, TCP 10.97.70.7 → 10.97.80.13:22

**Why:** Each flow is decided by the first rule that matches it. Flows that reach no specific allow fall through to the default deny at the bottom of the table.

**Per option / row:**
- TCP 192.0.2.123 → 10.97.10.87:3389: For 192.0.2.123 → 10.97.10.87:3389 the first match is rule 90 (DENY, Default deny).
- TCP 10.97.50.26 → 10.97.80.13:1433: For 10.97.50.26 → 10.97.80.13:1433 the first match is rule 25 (DENY, CHG-4412 restrict SQL).
- TCP 10.97.10.38 → 10.97.80.13:1433: For 10.97.10.38 → 10.97.80.13:1433 the first match is rule 25 (DENY, CHG-4412 restrict SQL).
- TCP 10.97.70.7 → 10.97.80.13:22: For 10.97.70.7 → 10.97.80.13:22 the first match is rule 50 (ALLOW, Admin jump host).
- TCP 10.97.10.96 → 10.97.20.26:443: For 10.97.10.96 → 10.97.20.26:443 the first match is rule 10 (ALLOW, Public HTTPS to web).
- TCP 10.97.20.26 → 10.97.80.13:1433: For 10.97.20.26 → 10.97.80.13:1433 the first match is rule 25 (DENY, CHG-4412 restrict SQL).

**Hints:** 1) Work through one flow at a time, top to bottom in Exhibit A. 2) Remember the broad rules near the top.

**Takeaway:** Simulate each flow against the table in order; stop at the first match.

Evidence: A:3,4,5,6,7,8,9,10,11

## Task 4 (single, 1 pt, Containment by segmentation)

Exhibit B’s incident ticket asks to isolate 10.97.10.226. Which change does that without disrupting other staff?

- Insert at the top: DENY ANY → 198.51.100.15 port ANY ANY
- Add after the last rule: DENY 10.97.10.226 → ANY port ANY ANY
- Insert at the top: DENY 10.97.10.0/24 → ANY port ANY ANY
- Insert at the top: DENY 10.97.10.226 → ANY port ANY ANY

**Key:** Insert at the top: DENY 10.97.10.226 → ANY port ANY ANY

**Why:** A host-specific deny at the top of the table matches before the staff allow rules, so 10.97.10.226 is cut off while other staff keep their access. A rule at the bottom never matches, and blocking only the C2 address leaves lateral movement open.

**Per option / row:**
- Insert at the top: DENY ANY → 198.51.100.15 port ANY ANY: It fails "containment: no internal access": the host can still connect.
- Add after the last rule: DENY 10.97.10.226 → ANY port ANY ANY: It fails "containment: C2": the host can still connect.
- Insert at the top: DENY 10.97.10.0/24 → ANY port ANY ANY: It fails "containment: other staff keep intranet": it blocks traffic that must keep working.
- Insert at the top: DENY 10.97.10.226 → ANY port ANY ANY: Correct: placed first, it blocks every flow from the host and nothing else.

**Hints:** 1) Where must a deny rule sit to beat an allow rule? 2) Check the containment MUST lines in Exhibit B.

**Takeaway:** Containment rules must be specific and placed above the rules they override.

Evidence: C:3,4,11

## Walkthrough

1. Start with the symptom in Exhibit C and copy the exact flow (10.97.50.17 → 10.97.80.13:1433).
2. Walk Exhibit A top-down: rule 25 is the first match.
3. Test each fix against every MUST line in Exhibit B, not just the broken flow.
4. Ignore the scanner probes being denied by the default rule: expected noise (false positives if alerted).
5. For containment, a host deny must sit above the staff allow rules; candidates lose points by appending it at the bottom.
