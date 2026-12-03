# 4. Vulnerability Triage & Prioritization: Scanner findings triage

Code: `vuln-triage@4/20251/2` · template vuln-triage@4 · variant kev-exposed · self-check: passed

The vulnerability management board meets in an hour and needs a defensible priority list. Northwind Health had an auditor flag stale findings that were never verified.

## Exhibit A: Scanner findings (network scan, plus endpoint agents where installed)

```text
 1  ID    Host         Finding                                         CVSS v3.1 vector                              Score  Detection       Exploited in wild
 2  ----  -----------  ----------------------------------------------  --------------------------------------------  -----  --------------  -----------------
 3  F-01  SRV-WEB-03   Outdated OpenSSL library (version banner)       CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N  7.5    Version banner  No
 4  F-02  SRV-DB-05    Outdated OpenSSH server (version banner)        CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H  8.1    Version banner  Yes
 5  F-03  SRV-PRN-02   Stored cross-site scripting in web application  CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N  ?      Remote check    Yes
 6  F-04  SRV-VPN-09   Remote code execution in web framework          CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  9.8    Remote check    Yes
 7  F-05  SRV-MAIL-04  Insecure deserialization in application server  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H  10.0   Remote check    No
 8  F-06  SRV-SFTP-06  Outdated Apache httpd (version banner)          CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L  7.3    Version banner  No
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

Team policy: false positives are not remediated; rank exploited-in-the-wild findings on internet-facing hosts first, then by exposure (internet-facing, internal, isolated), then exploited in the wild, then asset criticality, then CVSS base score. Using Exhibits A, B and C, which finding should be remediated first?

- F-04 Remote code execution in web framework on SRV-VPN-09
- F-05 Insecure deserialization in application server on SRV-MAIL-04
- F-01 Outdated OpenSSL library on SRV-WEB-03
- F-06 Outdated Apache httpd on SRV-SFTP-06

**Key:** F-04 Remote code execution in web framework on SRV-VPN-09

**Why:** F-04: internet-facing, asset criticality High, CVSS 9.8, exploited in the wild. Under the stated policy, exploitation in the wild on an internet-facing asset, then exposure, known exploitation and criticality, outrank a higher base score on a less exposed system.

**Per option / row:**
- F-04 Remote code execution in web framework on SRV-VPN-09: Correct (VM-2 to VM-5): F-04: internet-facing, asset criticality High, CVSS 9.8, exploited in the wild.
- F-05 Insecure deserialization in application server on SRV-MAIL-04: F-05: internal only, asset criticality Low, CVSS 10.0; it ranks below F-04 under the priority rules.
- F-01 Outdated OpenSSL library on SRV-WEB-03: F-01: internet-facing, asset criticality Low, CVSS 7.5; it ranks below F-04 under the priority rules.
- F-06 Outdated Apache httpd on SRV-SFTP-06: F-06 is a false positive: the credentialed re-check in Exhibit C shows the backported fix (VM-1).

**Hints:** 1) Look up each finding’s host in Exhibit B. 2) Known exploitation on an internet-facing asset comes before raw score.

**Takeaway:** Priority = severity + exploitability + exposure + asset criticality, not CVSS alone.

Evidence: A:6 · B:7 · rules VM-1, VM-2, VM-3, VM-4, VM-5

## Task 2 (order, 1 pt, Risk-based prioritization)

Team policy: false positives are not remediated; rank exploited-in-the-wild findings on internet-facing hosts first, then by exposure (internet-facing, internal, isolated), then exploited in the wild, then asset criticality, then CVSS base score. Put these findings in remediation order, highest priority first.

- F-04 Remote code execution in web framework on SRV-VPN-09
- F-03 Stored cross-site scripting in web application on SRV-PRN-02
- F-01 Outdated OpenSSL library on SRV-WEB-03
- F-02 Outdated OpenSSH server on SRV-DB-05

**Key:** F-04 Remote code execution in web framework on SRV-VPN-09 > F-01 Outdated OpenSSL library on SRV-WEB-03 > F-02 Outdated OpenSSH server on SRV-DB-05 > F-03 Stored cross-site scripting in web application on SRV-PRN-02

**Why:** Apply the rules in order: exploited and internet-facing first, then exposure, then known exploitation, then asset criticality, then CVSS. That gives F-04, F-01, F-02 and F-03.

**Per option / row:**
- F-04 Remote code execution in web framework on SRV-VPN-09: Position 1: F-04: internet-facing, asset criticality High, CVSS 9.8, exploited in the wild.
- F-01 Outdated OpenSSL library on SRV-WEB-03: Position 2: F-01: internet-facing, asset criticality Low, CVSS 7.5.
- F-02 Outdated OpenSSH server on SRV-DB-05: Position 3: F-02: internal only, asset criticality Low, CVSS 8.1, exploited in the wild.
- F-03 Stored cross-site scripting in web application on SRV-PRN-02: Position 4: F-03: internal only, asset criticality Low, CVSS 5.4, exploited in the wild.

**Hints:** 1) Start with anything exploited in the wild on an internet-facing host. 2) Break ties with exposure, then known exploitation, then criticality, then score.

**Takeaway:** Rank with an explicit, repeatable rule order so the list is defensible.

Evidence: A:6,3,4,5 · B:7,8,3,5 · rules VM-2, VM-3, VM-4, VM-5

## Task 3 (single, 1 pt, CVSS v3.1 base score)

The score for F-03 is missing in Exhibit A. What is its CVSS v3.1 base score?

- 6.4
- 4.6
- 5.4
- 6.1

**Key:** 5.4

**Why:** F-03 has the vector CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N. Exploitability and impact sub-scores combine to 5.4; changing any one metric gives one of the other values.

**Per option / row:**
- 6.4: 6.4 is what the vector would score with user interaction None, which is not what F-03 states.
- 4.6: 4.6 is what the vector would score with attack vector Local, which is not what F-03 states.
- 5.4: Correct: CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N computes to 5.4 with the CVSS v3.1 formula.
- 6.1: 6.1 is what the vector would score with privileges required None, which is not what F-03 states.

**Hints:** 1) Find F-03’s vector in Exhibit A. 2) Compare it with similar vectors whose scores are shown.

**Takeaway:** Read the vector metric by metric; one changed metric moves the score noticeably.

Evidence: A:5

## Task 4 (dropdown, 1 pt, Remediation vs compensating control)

Choose the right treatment for each finding.

Rows:
- F-01 Outdated OpenSSL library on SRV-WEB-03
- F-04 Remote code execution in web framework on SRV-VPN-09
- F-06 Outdated Apache httpd on SRV-SFTP-06

Choices:
- Remediate now (patch or fix the configuration)
- Compensating control until it can be fixed
- False positive: document and suppress

**Key:** F-01 Outdated OpenSSL library on SRV-WEB-03 -> Compensating control until it can be fixed; F-04 Remote code execution in web framework on SRV-VPN-09 -> Remediate now (patch or fix the configuration); F-06 Outdated Apache httpd on SRV-SFTP-06 -> False positive: document and suppress

**Why:** Treatment follows the evidence: real with an open patch window means remediate, real but frozen means a compensating control, and a disproved banner finding is a false positive to document.

**Per option / row:**
- F-01 Outdated OpenSSL library on SRV-WEB-03: F-01 is real but SRV-WEB-03 is frozen for two weeks, so compensate until it can be fixed (VM-6).
- F-04 Remote code execution in web framework on SRV-VPN-09: F-04 is real and its host’s patch window is open now (Exhibit B), so remediate it.
- F-06 Outdated Apache httpd on SRV-SFTP-06: F-06 is not vulnerable per the credentialed re-check, so document and suppress it (VM-1).

**Hints:** 1) Check Exhibit C first for findings that are not real. 2) Then use the patch window column in Exhibit B.

**Takeaway:** Remediate, compensate or suppress, each with evidence.

Evidence: A:3,6,8 · B:7,8 · C:4

## Walkthrough

1. Read Exhibit C first: it removes the false positives before you rank anything.
2. Join each remaining finding to its host in Exhibit B for exposure and criticality. Top priority: F-04: internet-facing, asset criticality High, CVSS 9.8, exploited in the wild.
3. Apply the rule order: exploited and internet-facing, then exposure, then known exploitation, then criticality, then CVSS.
4. Candidates often pick the highest CVSS first (F-05, 10.0) and lose the ranking points.
5. SRV-WEB-03 is frozen: compensate and track rather than wait or rescore.
