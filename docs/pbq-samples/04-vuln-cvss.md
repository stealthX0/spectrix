# 4. Vulnerability Triage & Prioritization: Reading CVSS vectors

Code: `vuln-cvss@1/20251/2` · template vuln-cvss@1 · variant adv-nc · self-check: passed

A new analyst asked how to read the vector strings in the scan report. Calder Freight must score vendor advisories itself when no vector is published.

## Exhibit A: Vendor advisory VA-3625

```text
 1  Advisory VA-3625: Router OS 15.2
 2  Summary of the flaw as described by the vendor:
 3  - Availability is not affected.
 4  - Some limited data can be read.
 5  - No action by any user is required.
 6  - The attacker can break out of the component and affect the host it runs on.
 7  - Any data can be modified.
 8  - The flaw can be reached remotely over the network.
 9  - No account is needed.
10  - No special conditions are needed; the attack works reliably.
11  A fixed version is available.
```

## Exhibit B: Scanner findings with CVSS v3.1 vectors

```text
 1  ID   Component             Vector                                        Base
 2  ---  --------------------  --------------------------------------------  ----
 3  F-1  Wiki engine 5.5       CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:L  7.1
 4  F-2  Backup console 6.4    CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N  5.3
 5  F-3  VPN appliance 9.1     CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H  5.2
 6  F-4  Hypervisor 8.0        CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:L  7.0
 7  F-5  Document viewer 11.0  CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N  5.4
```

## Task 1 (dropdown, 1 pt, CVSS v3.1 base score)

From the wording of advisory VA-3625, choose the value of each base metric.

Rows:
- Attack Vector
- Attack Complexity
- Privileges Required
- Confidentiality impact
- Scope
- Availability impact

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

**Key:** Attack Vector -> Network; Attack Complexity -> Low; Privileges Required -> None; Confidentiality impact -> Low; Scope -> Changed; Availability impact -> None

**Why:** Each sentence of the advisory maps to one base metric. Together they give CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:N, a base score of 9.3 (Critical).

**Per option / row:**
- Attack Vector: “The flaw can be reached remotely over the network.” means Attack Vector is Network.
- Attack Complexity: “No special conditions are needed; the attack works reliably.” means Attack Complexity is Low.
- Privileges Required: “No account is needed.” means Privileges Required is None.
- Confidentiality impact: “Some limited data can be read.” means Confidentiality impact is Low.
- Scope: “The attacker can break out of the component and affect the host it runs on.” means Scope is Changed.
- Availability impact: “Availability is not affected.” means Availability impact is None.

**Hints:** 1) Find the sentence about where the attacker must be. 2) Impact sentences say what can be read, changed or stopped.

**Takeaway:** Translate each statement of an advisory into one CVSS metric.

Evidence: A:3,4,5,6,7,8,9,10

## Task 2 (multi, 1 pt, CVSS v3.1 base score)

Which findings can be exploited remotely with no account and no user action? Select 1.

- F-1 (Wiki engine 5.5)
- F-4 (Hypervisor 8.0)
- F-5 (Document viewer 11.0)
- F-2 (Backup console 6.4)
- F-3 (VPN appliance 9.1)

**Key:** F-4 (Hypervisor 8.0)

**Why:** Remote and unauthenticated with no user involvement means all three of AV:N, PR:N and UI:N. A network vector alone is not enough if an account or a user’s click is required.

**Per option / row:**
- F-1 (Wiki engine 5.5): F-1 is network-reachable but needs an account (PR:L).
- F-4 (Hypervisor 8.0): Correct: F-4 is AV:N with PR:N and UI:N.
- F-5 (Document viewer 11.0): F-5 is network-reachable but needs an account (PR:L).
- F-2 (Backup console 6.4): F-2 has AV:L, so the attacker cannot reach it over the network.
- F-3 (VPN appliance 9.1): F-3 has AV:P, so the attacker cannot reach it over the network.

**Hints:** 1) Check three metrics for each vector: AV, PR and UI. 2) AV:N alone is not sufficient.

**Takeaway:** AV:N + PR:N + UI:N = remotely exploitable by anyone.

Evidence: B:6

## Task 3 (single, 1 pt, CVSS v3.1 base score)

Which finding requires the attacker to already have a session on the host?

- F-2
- F-3
- F-1
- F-4

**Key:** F-2

**Why:** AV:L means local access is needed: an existing session or a user tricked into running something on the host. F-2 is the only AV:L finding.

**Per option / row:**
- F-2: Correct: F-2 is AV:L, so the attacker must already be logged on locally.
- F-3: F-3 is AV:P: the attacker needs hands on the device, not a session.
- F-1: F-1 is AV:N (Network), so no local session is needed.
- F-4: F-4 is AV:N (Network), so no local session is needed.

**Hints:** 1) Read the AV value of each vector. 2) Physical access is a different value from local.

**Takeaway:** AV:L = needs local access; AV:P = needs physical access.

Evidence: B:4

## Task 4 (single, 1 pt, CVSS v3.1 base score)

Which finding can affect resources beyond the vulnerable component itself?

- F-1
- F-3
- F-2
- F-5

**Key:** F-5

**Why:** Scope Changed (S:C) means exploitation affects components beyond the vulnerable one, such as a browser user hit by stored XSS or a host reached from a guest. It also raises the score.

**Per option / row:**
- F-1: F-1 has S:U; its impact stays within the vulnerable component.
- F-3: F-3 has S:U; its impact stays within the vulnerable component.
- F-2: F-2 has S:U; its impact stays within the vulnerable component.
- F-5: Correct: F-5 has S:C (scope changed).

**Hints:** 1) Look for the S metric in each vector. 2) Only one finding has S:C.

**Takeaway:** S:C = impact crosses a security boundary.

Evidence: B:7

## Walkthrough

1. Map each advisory sentence to one metric: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:N.
2. For remote unauthenticated findings check AV:N, PR:N and UI:N together.
3. F-2 is AV:L; F-5 is S:C.
4. Candidates lose points by treating any AV:N finding as unauthenticated.
