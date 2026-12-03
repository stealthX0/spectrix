# 4. Vulnerability Triage & Prioritization: Control types after an incident

Code: `vuln-controls@2/20251/2` · template vuln-controls@2 · variant vpn-2 · self-check: passed

The INC-8684 lessons-learned meeting is tomorrow; password guessing against the VPN went unnoticed for two days before an account was taken over. Calder Freight is preparing for an external audit of its security program.

## Exhibit A: Controls listed in this year’s incident reviews, INC-8684 included

```text
 1  ID   Control                                                          Status
 2  ---  ---------------------------------------------------------------  ------------------
 3  C-1  Infected laptops reimaged from the gold image                    In place
 4  C-2  Annual risk assessment of third-party vendors                    In place
 5  C-3  Quarterly phishing awareness training for all staff              In place
 6  C-4  SOC analysts review VPN logs every morning                       In place
 7  C-5  MFA required for every VPN sign-in                               In place
 8  C-6  SIEM alert on ten failed sign-ins within five minutes            Added after review
 9  C-7  Accounts lock after five failed sign-ins                         In place
10  C-8  Password policy approved by senior management                    In place
11  C-9  WAF rule blocks the exploit until the legacy app can be patched  Interim
```

## Exhibit B: Risk register: decisions recorded this quarter

```text
 1  ID   Risk and decision
 2  ---  ---------------------------------------------------------------------------
 3  R-1  Payroll hosting: moved to a provider that contractually bears breach costs
 4  R-2  Backup server TLS finding: left out of the report with no recorded decision
 5  R-3  VPN appliance flaw: vendor patch installed and verified by rescan
 6  R-4  HR portal outdated library: marked resolved without a fix or an exception
 7  R-5  Legacy FTP upload service: business agreed to shut the service down
 8  R-6  Lab printer weak cipher: owner documented acceptance; review in 6 months
```

## Exhibit C: Open finding F-17

```text
 1  F-17: remote code execution in the HR application on SRV-PAY-02.
 2  The vendor ends support next quarter; no patch will be released for this version.
 3  Replacement is planned but cannot go live for four months.
 4  The application is used by HR staff on the internal network only.
```

## Task 1 (dropdown, 1 pt, Control functions and types)

Classify each control in Exhibit A by function. Where a control stands in for one that cannot be applied yet, choose Compensating.

Rows:
- C-1: Infected laptops reimaged from the gold image
- C-4: SOC analysts review VPN logs every morning
- C-5: MFA required for every VPN sign-in
- C-6: SIEM alert on ten failed sign-ins within five minutes
- C-7: Accounts lock after five failed sign-ins

Choices:
- Preventative
- Detective
- Corrective
- Compensating

**Key:** C-1: Infected laptops reimaged from the gold image -> Corrective; C-4: SOC analysts review VPN logs every morning -> Detective; C-5: MFA required for every VPN sign-in -> Preventative; C-6: SIEM alert on ten failed sign-ins within five minutes -> Detective; C-7: Accounts lock after five failed sign-ins -> Preventative

**Why:** Function asks what the control does relative to the event: stop it, notice it, or repair after it. A control that temporarily replaces a required fix is compensating under the stated rule, even though it also blocks.

**Per option / row:**
- C-1: Infected laptops reimaged from the gold image: C-1 is corrective: it repairs or restores after the event (CT-2).
- C-4: SOC analysts review VPN logs every morning: C-4 is detective: it identifies or alerts on the event; it does not stop it (CT-2).
- C-5: MFA required for every VPN sign-in: C-5 is preventative: it stops the event before it happens (CT-2).
- C-6: SIEM alert on ten failed sign-ins within five minutes: C-6 is detective: it identifies or alerts on the event; it does not stop it (CT-2).
- C-7: Accounts lock after five failed sign-ins: C-7 is preventative: it stops the event before it happens (CT-2).

**Hints:** 1) For each control, ask: does it stop, notice or repair? 2) Look at the Status column for temporary measures.

**Takeaway:** Preventative stops, detective notices, corrective repairs; a stand-in is compensating.

Evidence: A:3,6,7,8,9 · rules CT-1, CT-2

## Task 2 (dropdown, 1 pt, Control functions and types)

Classify each control in Exhibit A as managerial, operational or technical.

Rows:
- C-2: Annual risk assessment of third-party vendors
- C-5: MFA required for every VPN sign-in
- C-3: Quarterly phishing awareness training for all staff
- C-6: SIEM alert on ten failed sign-ins within five minutes
- C-4: SOC analysts review VPN logs every morning

Choices:
- Managerial
- Operational
- Technical

**Key:** C-2: Annual risk assessment of third-party vendors -> Managerial; C-5: MFA required for every VPN sign-in -> Technical; C-3: Quarterly phishing awareness training for all staff -> Operational; C-6: SIEM alert on ten failed sign-ins within five minutes -> Technical; C-4: SOC analysts review VPN logs every morning -> Operational

**Why:** Type asks how the control is implemented: on paper as a decision or policy (managerial), by people doing the work (operational), or by technology (technical). A log review is operational even though it reads technical data.

**Per option / row:**
- C-2: Annual risk assessment of third-party vendors: C-2 is managerial: it is a policy, plan or risk decision (CT-3).
- C-5: MFA required for every VPN sign-in: C-5 is technical: a system enforces it (CT-3).
- C-3: Quarterly phishing awareness training for all staff: C-3 is operational: people carry it out as routine work (CT-3).
- C-6: SIEM alert on ten failed sign-ins within five minutes: C-6 is technical: a system enforces it (CT-3).
- C-4: SOC analysts review VPN logs every morning: C-4 is operational: people carry it out as routine work (CT-3).

**Hints:** 1) Who or what carries out each control? 2) A person reading logs is different from a system raising an alert.

**Takeaway:** Managerial = policy and risk decisions; operational = people; technical = systems.

Evidence: A:4,5,6,7,8 · rules CT-3

## Task 3 (single, 1 pt, Remediation vs compensating control)

No patch will be released for F-17 (Exhibit C). What should the team do now?

- Mark F-17 as accepted without an exception record
- Lower F-17’s score since only HR staff use it
- Isolate SRV-PAY-02 to the HR subnets; track it
- Leave F-17 open until the replacement goes live

**Key:** Isolate SRV-PAY-02 to the HR subnets; track it

**Why:** When a fix cannot be applied, reduce the risk with a compensating control and track it until the real fix (here the replacement) lands. Rescoring, silent acceptance and waiting all leave the risk unmanaged.

**Per option / row:**
- Mark F-17 as accepted without an exception record: Acceptance without a documented, approved exception is not acceptance; nothing reduces the risk (VM-6, RR-2).
- Lower F-17’s score since only HR staff use it: Changing the score hides the risk; the score describes the flaw, and exceptions need approval (VM-7).
- Isolate SRV-PAY-02 to the HR subnets; track it: Correct: a compensating control reduces the risk until the replacement goes live, and it is tracked (VM-6).
- Leave F-17 open until the replacement goes live: Waiting four months leaves a known remote code execution open with no control (VM-8).

**Hints:** 1) Which option reduces the risk now? 2) Which options only change paperwork?

**Takeaway:** No patch available: compensate and track, never hide or ignore.

Evidence: C:1,2,3 · rules VM-6, VM-7, VM-8

## Task 4 (single, 1 pt, Control functions and types)

The team restricts access to SRV-PAY-02 until the replacement for F-17 goes live. Under rule CT-1 (classify by the role the control plays here), what is that control?

- Detective
- Compensating
- Corrective
- Preventative

**Key:** Compensating

**Why:** A control applied because the required control (here a patch) cannot be applied yet is compensating. It often also prevents, which is why the rule asks for the role it plays in this situation.

**Per option / row:**
- Detective: Restricting access does not identify or alert on anything (CT-2).
- Compensating: Correct: it stands in for the patch that cannot be applied (CT-1).
- Corrective: Nothing is being repaired or restored after an event; the flaw remains (CT-2).
- Preventative: It does block access, but CT-1 says to classify by its role here: a stand-in for the missing fix.

**Hints:** 1) Why is the restriction being added at all? 2) What would normally fix this finding?

**Takeaway:** Temporary stand-in for a fix you cannot apply = compensating.

Evidence: C:2,3 · rules CT-1, CT-2

## Walkthrough

1. Classify each control twice: by what it does (function) and by how it is carried out (type).
2. Controls marked Interim stand in for a fix that cannot be applied yet: compensating (CT-1).
3. In the risk register, look for who bears the loss and whether a decision was documented; entries with no decision are not acceptance (RR-2).
4. F-17 has no patch coming: compensate and track (VM-6).
5. Candidates lose points by calling every blocking control preventative and by treating a closed ticket as accepted risk.
