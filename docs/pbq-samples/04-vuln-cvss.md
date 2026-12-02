# 4. Vulnerability Triage & Prioritization: Reading CVSS vectors

Code: `vuln-cvss@3/20251/2` · template vuln-cvss@3 · variant adv-nu · self-check: passed

A new analyst asked how to read the vector strings in the scan report. Larkspur County Services must score vendor advisories itself when no vector is published.

## Exhibit A: Vendor advisory VA-7732

```text
 1  Advisory VA-7732: Router OS 15.2
 2  Summary of the flaw as described by the vendor:
 3  - The service can be stopped completely.
 4  - No data is disclosed.
 5  - No action by any user is required.
 6  - Only the vulnerable component itself is affected.
 7  - Some data can be modified, with limited effect.
 8  - The flaw can be reached remotely over the network.
 9  - No account is needed.
10  - No special conditions are needed; the attack works reliably.
11  A fixed version is available.
```

## Exhibit B: Scanner findings with CVSS v3.1 vectors

```text
 1  ID   Component             Vector                                        Base
 2  ---  --------------------  --------------------------------------------  ----
 3  F-1  Document viewer 11.0  CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N  5.4
 4  F-2  Wiki engine 5.5       CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:H  8.3
 5  F-3  Backup console 6.4    CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:H  5.8
 6  F-4  VPN appliance 9.1     CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N  5.2
 7  F-5  Hypervisor 8.0        CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H  8.1
```

## Task 1 (dropdown, 1 pt, CVSS v3.1 base score)

From the wording of advisory VA-7732, choose the value of each base metric.

Rows:
- Attack Vector
- Attack Complexity
- User Interaction
- Confidentiality impact
- Scope
- Integrity impact

Choices:
- Network
- Adjacent
- Local
- Physical
- None
- Low
- High
- Required
- Unchanged
- Changed

**Key:** Attack Vector -> Network; Attack Complexity -> Low; User Interaction -> None; Confidentiality impact -> None; Scope -> Unchanged; Integrity impact -> Low

**Why:** Each sentence of the advisory maps to one base metric. Together they give CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H, a base score of 8.2 (High).

**Per option / row:**
- Attack Vector: “The flaw can be reached remotely over the network.” means Attack Vector is Network.
- Attack Complexity: “No special conditions are needed; the attack works reliably.” means Attack Complexity is Low.
- User Interaction: “No action by any user is required.” means User Interaction is None.
- Confidentiality impact: “No data is disclosed.” means Confidentiality impact is None.
- Scope: “Only the vulnerable component itself is affected.” means Scope is Unchanged.
- Integrity impact: “Some data can be modified, with limited effect.” means Integrity impact is Low.

**Hints:** 1) Find the sentence about where the attacker must be. 2) Impact sentences say what can be read, changed or stopped.

**Takeaway:** Translate each statement of an advisory into one CVSS metric.

Evidence: A:3,4,5,6,7,8,9,10

## Task 2 (multi, 1 pt, CVSS v3.1 base score)

Which findings can be exploited remotely with no account and no user action? Select 1.

- F-1 (Document viewer 11.0)
- F-5 (Hypervisor 8.0)
- F-4 (VPN appliance 9.1)
- F-2 (Wiki engine 5.5)
- F-3 (Backup console 6.4)

**Key:** F-5 (Hypervisor 8.0)

**Why:** Remote and unauthenticated with no user involvement means all three of AV:N, PR:N and UI:N. A network vector alone is not enough if an account or a user’s click is required.

**Per option / row:**
- F-1 (Document viewer 11.0): F-1 is network-reachable but needs an account (PR:L).
- F-5 (Hypervisor 8.0): Correct: F-5 is AV:N with PR:N and UI:N.
- F-4 (VPN appliance 9.1): F-4 has AV:P, so the attacker cannot reach it over the network.
- F-2 (Wiki engine 5.5): F-2 is network-reachable but needs an account (PR:L).
- F-3 (Backup console 6.4): F-3 has AV:L, so the attacker cannot reach it over the network.

**Hints:** 1) Check three metrics for each vector: AV, PR and UI. 2) AV:N alone is not sufficient.

**Takeaway:** AV:N + PR:N + UI:N = remotely exploitable by anyone.

Evidence: B:7

## Task 3 (single, 1 pt, CVSS v3.1 base score)

Which finding can affect resources beyond the vulnerable component itself?

- F-2
- F-4
- F-3
- F-1

**Key:** F-1

**Why:** Scope Changed (S:C) means exploitation affects components beyond the vulnerable one, such as a browser user hit by stored XSS or a host reached from a guest. It also raises the score.

**Per option / row:**
- F-2: F-2 has S:U; its impact stays within the vulnerable component.
- F-4: F-4 has S:U; its impact stays within the vulnerable component.
- F-3: F-3 has S:U; its impact stays within the vulnerable component.
- F-1: Correct: F-1 has S:C (scope changed).

**Hints:** 1) Look for the S metric in each vector. 2) Only one finding has S:C.

**Takeaway:** S:C = impact crosses a security boundary.

Evidence: B:3

## Task 4 (single, 1 pt, CVSS v3.1 base score)

Working exploit code for VA-7732 is published today. Which CVSS metric group reflects that?

- Temporal
- Environmental
- No CVSS group covers this
- Base

**Key:** Temporal

**Why:** The base score stays the same; the temporal group (Exploit Code Maturity, Remediation Level, Report Confidence) captures what changes over time, and the environmental group adapts the score to your organization.

**Per option / row:**
- Temporal: Correct: Exploit Code Maturity is a temporal metric; it changes over time as exploits appear.
- Environmental: Environmental metrics describe your own environment, such as asset requirements and mitigations.
- No CVSS group covers this: Exploit availability is covered by the temporal group.
- Base: Base metrics describe the flaw itself and do not change when an exploit is released.

**Hints:** 1) Does the flaw itself change when an exploit appears? 2) Which group changes over time?

**Takeaway:** Base = the flaw; temporal = changes over time; environmental = your context.

Evidence: A:1

## Walkthrough

1. Map each advisory sentence to one metric: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H.
2. For remote unauthenticated findings check AV:N, PR:N and UI:N together.
3. F-3 is AV:L; F-1 is S:C.
4. Candidates lose points by treating any AV:N finding as unauthenticated.
