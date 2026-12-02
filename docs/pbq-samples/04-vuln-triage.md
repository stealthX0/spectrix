# 4. Vulnerability Triage & Prioritization: Scanner findings triage

Code: `vuln-triage@1/20251/2` · template vuln-triage@1 · variant kev-exposed · self-check: passed

The vulnerability management board meets in an hour and needs a defensible priority list. Northwind Health had an auditor flag stale findings that were never verified.

## Exhibit A: Scanner findings (unauthenticated scan)

```text
 1  ID    Host         Finding                                       CVSS v3.1 vector                              Score  Detection       Exploited in wild
 2  ----  -----------  --------------------------------------------  --------------------------------------------  -----  --------------  -----------------
 3  F-01  SRV-WEB-03   Outdated OpenSSL library (version banner)     CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N  7.5    Version banner  No
 4  F-02  SRV-DB-05    Outdated OpenSSH server (version banner)      CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H  ?      Version banner  Yes
 5  F-03  SRV-PRN-02   Stored cross-site scripting in help desk app  CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N  5.4    Remote check    Yes
 6  F-04  SRV-VPN-09   Remote code execution in web framework        CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  9.8    Remote check    Yes
 7  F-05  SRV-MAIL-04  Insecure deserialization in app server        CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H  10.0   Remote check    No
 8  F-06  SRV-SFTP-06  Outdated Apache httpd (version banner)        CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L  7.3    Version banner  No
```

## Exhibit B: Asset inventory

```text
 1  Host         Role                 Exposure         Criticality  Patch window
 2  -----------  -------------------  ---------------  -----------  -----------------------
 3  SRV-DB-05    Database server      Internal only    Low          Available now
 4  SRV-MAIL-04  Mail relay           Internal only    Low          Available now
 5  SRV-PRN-02   Print server         Internal only    Low          Available now
 6  SRV-SFTP-06  Partner SFTP server  Internet-facing  High         Available now
 7  SRV-VPN-09   VPN gateway          Internet-facing  High         Available now
 8  SRV-WEB-03   Customer web portal  Internet-facing  Low          Change freeze (2 weeks)
```

## Exhibit C: Credentialed re-check of banner-based findings

```text
 1  Authenticated scan of 3 hosts; package versions read locally.
 2  F-01 SRV-WEB-03: installed version is affected and unpatched. Result: VULNERABLE
 3  F-02 SRV-DB-05: installed version is affected and unpatched. Result: VULNERABLE
 4  F-06 SRV-SFTP-06: installed package includes the vendor backported fix. Result: NOT VULNERABLE
```

## Task 1 (single, 1 pt, Risk-based prioritization)

Using Exhibits A, B and C, which finding should be remediated first?

- F-04 Remote code execution in web framework on SRV-VPN-09
- F-05 Insecure deserialization in app server on SRV-MAIL-04
- F-01 Outdated OpenSSL library on SRV-WEB-03
- F-06 Outdated Apache httpd on SRV-SFTP-06

**Key:** F-04 Remote code execution in web framework on SRV-VPN-09

**Why:** F-04: internet-facing, high criticality, CVSS 9.8, exploited in the wild. Exploitation in the wild on an exposed asset, then exposure and criticality, outrank a higher base score on a less exposed system.

**Per option / row:**
- F-04 Remote code execution in web framework on SRV-VPN-09: Correct (VM-2 to VM-5): F-04: internet-facing, high criticality, CVSS 9.8, exploited in the wild.
- F-05 Insecure deserialization in app server on SRV-MAIL-04: F-05: internal only, low criticality, CVSS 10.0; it ranks below F-04 under the priority rules.
- F-01 Outdated OpenSSL library on SRV-WEB-03: F-01: internet-facing, low criticality, CVSS 7.5; it ranks below F-04 under the priority rules.
- F-06 Outdated Apache httpd on SRV-SFTP-06: F-06 is a false positive: the credentialed re-check in Exhibit C shows the backported fix (VM-1).

**Hints:** 1) Look up each finding’s host in Exhibit B. 2) Known exploitation on an internet-facing asset comes before raw score.

**Takeaway:** Priority = severity + exploitability + exposure + asset criticality, not CVSS alone.

Evidence: A:6 · B:7 · rules VM-1, VM-2, VM-3, VM-4, VM-5

## Task 2 (order, 1 pt, Risk-based prioritization)

Put these findings in remediation order, highest priority first.

- F-04 Remote code execution in web framework on SRV-VPN-09
- F-02 Outdated OpenSSH server on SRV-DB-05
- F-01 Outdated OpenSSL library on SRV-WEB-03
- F-05 Insecure deserialization in app server on SRV-MAIL-04

**Key:** F-04 Remote code execution in web framework on SRV-VPN-09 > F-01 Outdated OpenSSL library on SRV-WEB-03 > F-05 Insecure deserialization in app server on SRV-MAIL-04 > F-02 Outdated OpenSSH server on SRV-DB-05

**Why:** Apply the rules in order: exploited and internet-facing first, then exposure, then asset criticality, then CVSS. That gives F-04, F-01, F-05 and F-02.

**Per option / row:**
- F-04 Remote code execution in web framework on SRV-VPN-09: Position 1: F-04: internet-facing, high criticality, CVSS 9.8, exploited in the wild.
- F-01 Outdated OpenSSL library on SRV-WEB-03: Position 2: F-01: internet-facing, low criticality, CVSS 7.5.
- F-05 Insecure deserialization in app server on SRV-MAIL-04: Position 3: F-05: internal only, low criticality, CVSS 10.0.
- F-02 Outdated OpenSSH server on SRV-DB-05: Position 4: F-02: internal only, low criticality, CVSS 8.1, exploited in the wild.

**Hints:** 1) Start with anything exploited in the wild on an internet-facing host. 2) Break ties with exposure, then criticality, then score.

**Takeaway:** Rank with an explicit, repeatable rule order so the list is defensible.

Evidence: A:6,3,7,4 · B:7,8,4,3 · rules VM-2, VM-3, VM-4, VM-5

## Task 3 (multi, 1 pt, Scanner false positives)

Which finding is a false positive? Select 1.

- F-06 Outdated Apache httpd on SRV-SFTP-06
- F-01 Outdated OpenSSL library on SRV-WEB-03
- F-03 Stored cross-site scripting in help desk app on SRV-PRN-02
- F-02 Outdated OpenSSH server on SRV-DB-05
- F-05 Insecure deserialization in app server on SRV-MAIL-04
- F-04 Remote code execution in web framework on SRV-VPN-09

**Key:** F-06 Outdated Apache httpd on SRV-SFTP-06

**Why:** The unauthenticated scan inferred F-06 from version banners. The credentialed re-check reads installed packages and shows the backported fix, so these are false positives to document and suppress.

**Per option / row:**
- F-06 Outdated Apache httpd on SRV-SFTP-06: Correct: Exhibit C shows F-06 has the vendor backported fix, so the banner-based detection is wrong.
- F-01 Outdated OpenSSL library on SRV-WEB-03: F-01 was re-checked and confirmed VULNERABLE, so it is a true positive.
- F-03 Stored cross-site scripting in help desk app on SRV-PRN-02: F-03 came from a remote check, not a banner, and nothing contradicts it.
- F-02 Outdated OpenSSH server on SRV-DB-05: F-02 was re-checked and confirmed VULNERABLE, so it is a true positive.
- F-05 Insecure deserialization in app server on SRV-MAIL-04: F-05 came from a remote check, not a banner, and nothing contradicts it.
- F-04 Remote code execution in web framework on SRV-VPN-09: F-04 came from a remote check, not a banner, and nothing contradicts it.

**Hints:** 1) Which findings were detected from a version banner? 2) Compare them with the results in Exhibit C.

**Takeaway:** Banner-based findings need a credentialed check before you spend remediation effort.

Evidence: C:4 · A:8 · rules VM-1

## Task 4 (single, 1 pt, CVSS v3.1 base score)

The score for F-02 is missing in Exhibit A. What is its CVSS v3.1 base score?

- 9.0
- 7.4
- 8.1
- 7.5

**Key:** 8.1

**Why:** F-02 has the vector CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H. Exploitability and impact sub-scores combine to 8.1; changing any one metric gives one of the other values.

**Per option / row:**
- 9.0: 9.0 is what the vector would score with scope Changed, which is not what F-02 states.
- 7.4: 7.4 is what the vector would score with attack vector Local, which is not what F-02 states.
- 8.1: Correct: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H computes to 8.1 with the CVSS v3.1 formula.
- 7.5: 7.5 is what the vector would score with privileges required Low, which is not what F-02 states.

**Hints:** 1) Find F-02’s vector in Exhibit A. 2) Compare it with similar vectors whose scores are shown.

**Takeaway:** Read the vector metric by metric; one changed metric moves the score noticeably.

Evidence: A:4

## Walkthrough

1. Read Exhibit C first: it removes the false positives before you rank anything.
2. Join each remaining finding to its host in Exhibit B for exposure and criticality. F-04 is F-04: internet-facing, high criticality, CVSS 9.8, exploited in the wild.
3. Apply the rule order: exploited and internet-facing, then exposure, then criticality, then CVSS.
4. Candidates often pick the highest CVSS first (F-05, 10.0) and lose the ranking points.
5. SRV-WEB-03 is frozen: compensate and track rather than wait or rescore.
