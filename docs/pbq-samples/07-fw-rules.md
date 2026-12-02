# 7. Firewall Rules & Network Segmentation: App tier lost database access

Code: `fw-rules@1/20251/2` · template fw-rules@1 · variant outage · self-check: passed

An auditor wants proof the policy matches the design. Hollis Manufacturing runs production and staff networks behind the same firewall pair.

## Exhibit A: Firewall policy (evaluated top-down, first match wins)

```text
 1  #   Action  Source          Destination     Port     Proto  Comment
 2  --  ------  --------------  --------------  -------  -----  -------------------------
 3  10  ALLOW   ANY             10.144.40.17    443      TCP    Public HTTPS to web
 4  20  ALLOW   10.144.40.0/24  10.144.10.0/24  8443     TCP    Web tier to app tier
 5  25  DENY    ANY             10.144.80.0/24  1433     TCP    CHG-4412 restrict SQL
 6  30  ALLOW   10.144.10.0/24  10.144.80.19    1433     TCP    App tier to SQL
 7  40  ALLOW   10.144.70.0/24  10.144.40.0/24  443      TCP    Staff to intranet web
 8  50  ALLOW   10.144.50.17    ANY             22,3389  TCP    Admin jump host
 9  60  DENY    10.144.70.0/24  10.144.80.0/24  ANY      ANY    Staff never reach DB zone
10  70  ALLOW   10.144.70.0/24  ANY             80,443   TCP    Staff web browsing
11  90  DENY    ANY             ANY             ANY      ANY    Default deny
```

## Exhibit B: Zone map and required flows

```text
 1  Zone   Subnet          Key hosts
 2  -----  --------------  ------------------------------
 3  DMZ    10.144.40.0/24  web 10.144.40.17
 4  App    10.144.10.0/24  app 10.144.10.16, 10.144.10.21
 5  DB     10.144.80.0/24  sql 10.144.80.19
 6  Staff  10.144.70.0/24  workstations
 7  Mgmt   10.144.50.0/24  jump 10.144.50.17
 8  
 9  Required behaviour:
10  MUST ALLOW  198.51.100.215 -> 10.144.40.17 TCP/443  (public site)
11  MUST ALLOW  10.144.10.16 -> 10.144.80.19 TCP/1433  (app to SQL)
12  MUST ALLOW  10.144.70.102 -> 10.144.40.17 TCP/443  (staff intranet)
13  MUST BLOCK  10.144.70.188 -> 10.144.80.19 TCP/1433  (staff to SQL)
14  MUST BLOCK  203.0.113.23 -> 10.144.70.73 TCP/3389  (internet RDP to staff)
15  
16  Incident ticket: 10.144.70.199 is beaconing to 198.51.100.91; isolate it completely.
17  MUST BLOCK  10.144.70.199 -> 198.51.100.91 TCP/443  (containment: C2)
18  MUST BLOCK  10.144.70.199 -> 10.144.40.17 TCP/443  (containment: no internal access)
19  MUST ALLOW  10.144.70.188 -> 10.144.40.17 TCP/443  (containment: other staff keep intranet)
```

## Exhibit C: Firewall traffic log (times UTC)

```text
 1  2025-10-06T09:03:59Z fw-edge ALLOW TCP 10.144.70.199:40655 -> 198.51.100.91:443
 2  2025-10-06T09:04:06Z fw-edge DENY TCP 203.0.113.23:41310 -> 10.144.40.17:25
 3  2025-10-06T09:07:17Z fw-core ALLOW TCP 10.144.70.188:41572 -> 10.144.40.17:443
 4  2025-10-06T09:08:24Z fw-core ALLOW TCP 10.144.40.17:41048 -> 10.144.10.21:8443
 5  2025-10-06T09:08:35Z fw-core DENY TCP 10.144.10.16:40000 -> 10.144.80.19:1433
 6  2025-10-06T09:10:45Z fw-core DENY TCP 10.144.10.21:40131 -> 10.144.80.19:1433
 7  2025-10-06T09:12:31Z fw-edge ALLOW TCP 198.51.100.215:40786 -> 10.144.40.17:443
 8  2025-10-06T09:12:32Z fw-core DENY TCP 10.144.10.16:40262 -> 10.144.80.19:1433
 9  2025-10-06T09:14:22Z fw-edge DENY TCP 203.0.113.23:41179 -> 10.144.40.17:23
10  2025-10-06T09:15:28Z fw-core ALLOW TCP 10.144.70.102:41441 -> 10.144.40.17:443
11  2025-10-06T09:15:59Z fw-edge ALLOW TCP 10.144.70.199:40393 -> 198.51.100.91:443
12  2025-10-06T09:20:47Z fw-core ALLOW TCP 10.144.70.102:40917 -> 10.144.40.17:443
13  2025-10-06T09:23:26Z fw-edge ALLOW TCP 10.144.70.199:40524 -> 198.51.100.91:443
```

## Task 1 (single, 1 pt, First-match rule processing)

After last night’s change, the app servers cannot reach SQL (10.144.10.16 → 10.144.80.19:1433 in Exhibit C). Which rule is responsible?

- Rule 25: DENY ANY → 10.144.80.0/24 port 1433
- Rule 30: ALLOW 10.144.10.0/24 → 10.144.80.19 port 1433
- Rule 90: DENY ANY → ANY port ANY
- Rule 60: DENY 10.144.70.0/24 → 10.144.80.0/24 port ANY

**Key:** Rule 25: DENY ANY → 10.144.80.0/24 port 1433

**Why:** Rules are evaluated top-down and the first match wins. Rule 25 (CHG-4412 restrict SQL) matches the flow before the intended allow, rule 30, so it decides the outcome.

**Per option / row:**
- Rule 25: DENY ANY → 10.144.80.0/24 port 1433: Correct: walking the table top-down, rule 25 is the first rule whose source, destination, port and protocol all match 10.144.10.16 → 10.144.80.19:1433.
- Rule 30: ALLOW 10.144.10.0/24 → 10.144.80.19 port 1433: Rule 30 would allow this flow, but it sits below rule 25 and is never reached.
- Rule 90: DENY ANY → ANY port ANY: The default deny only applies when nothing above it matches; rule 25 matches first.
- Rule 60: DENY 10.144.70.0/24 → 10.144.80.0/24 port ANY: Rule 60 does not match this flow’s source zone.

**Hints:** 1) Walk Exhibit A from the top for this exact flow. 2) Check source, destination, port and protocol for each rule in order.

**Takeaway:** Find the first matching rule, not the most specific one.

Evidence: A:5 · C:5,6,8

## Task 2 (single, 1 pt, Least-privilege firewall rules)

Which single change meets every requirement listed in Exhibit B?

- Move rule 25 below rule 30
- Move rule 30 below rule 60
- Delete rule 90
- Change rule 25 to ALLOW ANY → 10.144.80.0/24 port 1433 TCP

**Key:** Move rule 25 below rule 30

**Why:** Moving the restrictive rule below the app-to-SQL allow restores the app tier while still blocking everyone else from SQL. Turning the deny into an allow would open SQL to every source.

**Per option / row:**
- Move rule 25 below rule 30: Correct: after this change every required flow in Exhibit B behaves as specified.
- Move rule 30 below rule 60: After "Move rule 30 below rule 60", the "app to SQL" flow is still blocked, against Exhibit B.
- Delete rule 90: After "Delete rule 90", the "app to SQL" flow is still blocked, against Exhibit B.
- Change rule 25 to ALLOW ANY → 10.144.80.0/24 port 1433 TCP: After "Change rule 25 to ALLOW ANY → 10.144.80.0/24 port 1433 TCP", the "staff to SQL" flow is still allowed, against Exhibit B.

**Hints:** 1) Test each option against every MUST line in Exhibit B. 2) Watch for options that fix one flow but open another.

**Takeaway:** Fix rule order or scope; never fix an outage by opening access wider than needed.

Evidence: A:5

## Task 3 (multi, 1 pt, First-match rule processing)

With the policy exactly as shown in Exhibit A, which flows are allowed? Select 2.

- TCP 10.144.40.17 → 10.144.80.19:1433
- TCP 10.144.70.102 → 10.144.40.17:443
- TCP 10.144.70.73 → 10.144.80.19:1433
- TCP 10.144.10.21 → 10.144.80.19:1433
- TCP 203.0.113.201 → 10.144.70.188:3389
- TCP 10.144.50.17 → 10.144.80.19:22

**Key:** TCP 10.144.70.102 → 10.144.40.17:443, TCP 10.144.50.17 → 10.144.80.19:22

**Why:** Each flow is decided by the first rule that matches it. Flows that reach no specific allow fall through to the default deny at the bottom of the table.

**Per option / row:**
- TCP 10.144.40.17 → 10.144.80.19:1433: For 10.144.40.17 → 10.144.80.19:1433 the first match is rule 25 (DENY, CHG-4412 restrict SQL).
- TCP 10.144.70.102 → 10.144.40.17:443: For 10.144.70.102 → 10.144.40.17:443 the first match is rule 10 (ALLOW, Public HTTPS to web).
- TCP 10.144.70.73 → 10.144.80.19:1433: For 10.144.70.73 → 10.144.80.19:1433 the first match is rule 25 (DENY, CHG-4412 restrict SQL).
- TCP 10.144.10.21 → 10.144.80.19:1433: For 10.144.10.21 → 10.144.80.19:1433 the first match is rule 25 (DENY, CHG-4412 restrict SQL).
- TCP 203.0.113.201 → 10.144.70.188:3389: For 203.0.113.201 → 10.144.70.188:3389 the first match is rule 90 (DENY, Default deny).
- TCP 10.144.50.17 → 10.144.80.19:22: For 10.144.50.17 → 10.144.80.19:22 the first match is rule 50 (ALLOW, Admin jump host).

**Hints:** 1) Work through one flow at a time, top to bottom in Exhibit A. 2) Remember the broad rules near the top.

**Takeaway:** Simulate each flow against the table in order; stop at the first match.

Evidence: A:3,4,5,6,7,8,9,10,11

## Task 4 (single, 1 pt, Containment by segmentation)

Exhibit B’s incident ticket asks to isolate 10.144.70.199. Which change does that without disrupting other staff?

- Insert at the top: DENY ANY → 198.51.100.91 port ANY ANY
- Add after the last rule: DENY 10.144.70.199 → ANY port ANY ANY
- Insert at the top: DENY 10.144.70.199 → ANY port ANY ANY
- Insert at the top: DENY 10.144.70.0/24 → ANY port ANY ANY

**Key:** Insert at the top: DENY 10.144.70.199 → ANY port ANY ANY

**Why:** A host-specific deny at the top of the table matches before the staff allow rules, so 10.144.70.199 is cut off while other staff keep their access. A rule at the bottom never matches, and blocking only the C2 address leaves lateral movement open.

**Per option / row:**
- Insert at the top: DENY ANY → 198.51.100.91 port ANY ANY: It fails "containment: no internal access": the host can still connect.
- Add after the last rule: DENY 10.144.70.199 → ANY port ANY ANY: It fails "containment: C2": the host can still connect.
- Insert at the top: DENY 10.144.70.199 → ANY port ANY ANY: Correct: placed first, it blocks every flow from the host and nothing else.
- Insert at the top: DENY 10.144.70.0/24 → ANY port ANY ANY: It fails "containment: other staff keep intranet": it blocks traffic that must keep working.

**Hints:** 1) Where must a deny rule sit to beat an allow rule? 2) Check the containment MUST lines in Exhibit B.

**Takeaway:** Containment rules must be specific and placed above the rules they override.

Evidence: C:1,11,13

## Walkthrough

1. Start with the symptom in Exhibit C and copy the exact flow (10.144.10.16 → 10.144.80.19:1433).
2. Walk Exhibit A top-down: rule 25 is the first match.
3. Test each fix against every MUST line in Exhibit B, not just the broken flow.
4. Ignore the scanner probes being denied by the default rule: expected noise (false positives if alerted).
5. For containment, a host deny must sit above the staff allow rules; candidates lose points by appending it at the bottom.
