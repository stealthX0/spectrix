# 4. Vulnerability Triage & Prioritization: Scanner findings triage

Code: `vuln-triage@1/20251/2` · template vuln-triage@1 · variant no-kev · self-check: passed

The vulnerability management board meets in an hour and needs a defensible priority list. Arcadia Software is in a quarterly change freeze for some production systems.

## Exhibit A: Scanner findings (unauthenticated scan)

```text
 1  ID    Host         Finding                                    CVSS v3.1 vector                              Score  Detection       Exploited in wild
 2  ----  -----------  -----------------------------------------  --------------------------------------------  -----  --------------  -----------------
 3  F-01  SRV-MAIL-20  Outdated OpenSSH server (version banner)   CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H  8.1    Version banner  No
 4  F-02  SRV-PRN-03   SQL injection in admin portal              CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N  8.1    Remote check    No
 5  F-03  SRV-BLD-04   Outdated Apache httpd (version banner)     CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L  ?      Version banner  No
 6  F-04  SRV-LAB-15   Insecure deserialization in app server     CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H  10.0   Remote check    No
 7  F-05  SRV-WEB-17   SMB signing not required                   CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N  4.8    Remote check    No
 8  F-06  SRV-FS-05    Outdated OpenSSL library (version banner)  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N  7.5    Version banner  No
```

## Exhibit B: Asset inventory

```text
 1  Host         Role                 Exposure         Criticality  Patch window
 2  -----------  -------------------  ---------------  -----------  -----------------------
 3  SRV-BLD-04   Build server         Isolated lab     Low          Available now
 4  SRV-FS-05    HR file server       Internal only    High         Available now
 5  SRV-LAB-15   Lab test VM          Isolated lab     Low          Available now
 6  SRV-MAIL-20  Mail relay           Internal only    Critical     Available now
 7  SRV-PRN-03   Print server         Internal only    Low          Change freeze (2 weeks)
 8  SRV-WEB-17   Customer web portal  Internet-facing  Critical     Available now
```

## Exhibit C: Credentialed re-check of banner-based findings

```text
 1  Authenticated scan of 3 hosts; package versions read locally.
 2  F-01 SRV-MAIL-20: installed package includes the vendor backported fix. Result: NOT VULNERABLE
 3  F-03 SRV-BLD-04: installed version is affected and unpatched. Result: VULNERABLE
 4  F-06 SRV-FS-05: installed package includes the vendor backported fix. Result: NOT VULNERABLE
```

## Task 1 (single, 1 pt, Risk-based prioritization)

Using Exhibits A, B and C, which finding should be remediated first?

- F-05 SMB signing not required on SRV-WEB-17
- F-04 Insecure deserialization in app server on SRV-LAB-15
- F-01 Outdated OpenSSH server on SRV-MAIL-20
- F-02 SQL injection in admin portal on SRV-PRN-03

**Key:** F-05 SMB signing not required on SRV-WEB-17

**Why:** F-05: internet-facing, critical criticality, CVSS 4.8. Exploitation in the wild on an exposed asset, then exposure and criticality, outrank a higher base score on a less exposed system.

**Per option / row:**
- F-05 SMB signing not required on SRV-WEB-17: Correct (VM-2 to VM-5): F-05: internet-facing, critical criticality, CVSS 4.8.
- F-04 Insecure deserialization in app server on SRV-LAB-15: F-04: isolated lab, low criticality, CVSS 10.0; it ranks below F-05 under the priority rules.
- F-01 Outdated OpenSSH server on SRV-MAIL-20: F-01 is a false positive: the credentialed re-check in Exhibit C shows the backported fix (VM-1).
- F-02 SQL injection in admin portal on SRV-PRN-03: F-02: internal only, low criticality, CVSS 8.1; it ranks below F-05 under the priority rules.

**Hints:** 1) Look up each finding’s host in Exhibit B. 2) Known exploitation on an internet-facing asset comes before raw score.

**Takeaway:** Priority = severity + exploitability + exposure + asset criticality, not CVSS alone.

Evidence: A:7 · B:8 · rules VM-1, VM-2, VM-3, VM-4, VM-5

## Task 2 (order, 1 pt, Risk-based prioritization)

Put these findings in remediation order, highest priority first.

- F-03 Outdated Apache httpd on SRV-BLD-04
- F-05 SMB signing not required on SRV-WEB-17
- F-04 Insecure deserialization in app server on SRV-LAB-15
- F-02 SQL injection in admin portal on SRV-PRN-03

**Key:** F-05 SMB signing not required on SRV-WEB-17 > F-02 SQL injection in admin portal on SRV-PRN-03 > F-04 Insecure deserialization in app server on SRV-LAB-15 > F-03 Outdated Apache httpd on SRV-BLD-04

**Why:** Apply the rules in order: exploited and internet-facing first, then exposure, then asset criticality, then CVSS. That gives F-05, F-02, F-04 and F-03.

**Per option / row:**
- F-05 SMB signing not required on SRV-WEB-17: Position 1: F-05: internet-facing, critical criticality, CVSS 4.8.
- F-02 SQL injection in admin portal on SRV-PRN-03: Position 2: F-02: internal only, low criticality, CVSS 8.1.
- F-04 Insecure deserialization in app server on SRV-LAB-15: Position 3: F-04: isolated lab, low criticality, CVSS 10.0.
- F-03 Outdated Apache httpd on SRV-BLD-04: Position 4: F-03: isolated lab, low criticality, CVSS 7.3.

**Hints:** 1) Start with anything exploited in the wild on an internet-facing host. 2) Break ties with exposure, then criticality, then score.

**Takeaway:** Rank with an explicit, repeatable rule order so the list is defensible.

Evidence: A:7,4,6,5 · B:8,7,5,3 · rules VM-2, VM-3, VM-4, VM-5

## Task 3 (multi, 1 pt, Scanner false positives)

Which findings are false positives? Select 2.

- F-05 SMB signing not required on SRV-WEB-17
- F-02 SQL injection in admin portal on SRV-PRN-03
- F-03 Outdated Apache httpd on SRV-BLD-04
- F-04 Insecure deserialization in app server on SRV-LAB-15
- F-01 Outdated OpenSSH server on SRV-MAIL-20
- F-06 Outdated OpenSSL library on SRV-FS-05

**Key:** F-01 Outdated OpenSSH server on SRV-MAIL-20, F-06 Outdated OpenSSL library on SRV-FS-05

**Why:** The unauthenticated scan inferred F-01 and F-06 from version banners. The credentialed re-check reads installed packages and shows the backported fix, so these are false positives to document and suppress.

**Per option / row:**
- F-05 SMB signing not required on SRV-WEB-17: F-05 came from a remote check, not a banner, and nothing contradicts it.
- F-02 SQL injection in admin portal on SRV-PRN-03: F-02 came from a remote check, not a banner, and nothing contradicts it.
- F-03 Outdated Apache httpd on SRV-BLD-04: F-03 was re-checked and confirmed VULNERABLE, so it is a true positive.
- F-04 Insecure deserialization in app server on SRV-LAB-15: F-04 came from a remote check, not a banner, and nothing contradicts it.
- F-01 Outdated OpenSSH server on SRV-MAIL-20: Correct: Exhibit C shows F-01 has the vendor backported fix, so the banner-based detection is wrong.
- F-06 Outdated OpenSSL library on SRV-FS-05: Correct: Exhibit C shows F-06 has the vendor backported fix, so the banner-based detection is wrong.

**Hints:** 1) Which findings were detected from a version banner? 2) Compare them with the results in Exhibit C.

**Takeaway:** Banner-based findings need a credentialed check before you spend remediation effort.

Evidence: C:2,4 · A:3,8 · rules VM-1

## Task 4 (single, 1 pt, CVSS v3.1 base score)

The score for F-03 is missing in Exhibit A. What is its CVSS v3.1 base score?

- 8.3
- 5.9
- 6.3
- 7.3

**Key:** 7.3

**Why:** F-03 has the vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L. Exploitability and impact sub-scores combine to 7.3; changing any one metric gives one of the other values.

**Per option / row:**
- 8.3: 8.3 is what the vector would score with scope Changed, which is not what F-03 states.
- 5.9: 5.9 is what the vector would score with attack vector Local, which is not what F-03 states.
- 6.3: 6.3 is what the vector would score with privileges required Low, which is not what F-03 states.
- 7.3: Correct: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L computes to 7.3 with the CVSS v3.1 formula.

**Hints:** 1) Find F-03’s vector in Exhibit A. 2) Compare it with similar vectors whose scores are shown.

**Takeaway:** Read the vector metric by metric; one changed metric moves the score noticeably.

Evidence: A:5

## Walkthrough

1. Read Exhibit C first: it removes the false positives before you rank anything.
2. Join each remaining finding to its host in Exhibit B for exposure and criticality. F-05 is F-05: internet-facing, critical criticality, CVSS 4.8.
3. Apply the rule order: exploited and internet-facing, then exposure, then criticality, then CVSS.
4. Candidates often pick the highest CVSS first (F-04, 10.0) and lose the ranking points.
5. SRV-PRN-03 is frozen: compensate and track rather than wait or rescore.
