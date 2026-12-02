# 8. Malware & IOC Analysis: Ransomware on the file server

Code: `mal-ransom@1/20251/2` · template mal-ransom@1 · variant ext-enc9 · self-check: passed

The help desk is getting calls about unreadable documents. Calder Freight maps department shares as drive letters on every PC.

## Exhibit A: File server FS01: SMB audit events (UTC)

```text
 1  time                  client        user          op      path
 2  --------------------  ------------  ------------  ------  ----------------------------------------------------------------------------------
 3  2025-11-10T12:37:48Z  172.20.4.6    svc_av        READ    \\FS01\Sales\forecast.xlsx
 4  2025-11-10T12:37:49Z  172.20.4.6    svc_av        READ    \\FS01\Projects\budget_2025.xlsx
 5  2025-11-10T12:37:50Z  172.20.4.6    svc_av        READ    \\FS01\Finance\contract_v2.docx
 6  2025-11-10T12:44:36Z  172.20.4.210  sam.moreau    READ    \\FS01\Projects\payroll_q3.xlsx
 7  2025-11-10T12:49:43Z  172.20.4.99   sam.moreau    READ    \\FS01\Finance\audit_notes.docx
 8  2025-11-10T13:03:49Z  172.20.4.210  jonas.petrov  READ    \\FS01\HR\budget_2025.xlsx
 9  2025-11-10T13:08:58Z  172.20.4.210  it.helpdesk   READ    \\FS01\Legal\vendor_list.csv
10  2025-11-10T13:13:14Z  172.20.4.78   jonas.petrov  WRITE   \\FS01\Legal\tender.pdf
11  2025-11-10T13:17:05Z  172.20.4.101  jonas.petrov  RENAME  \\FS01\Projects\Alpha\contract_v2.docx -> \Projects\Archive-Alpha\contract_v2.docx
12  2025-11-10T13:17:07Z  172.20.4.101  jonas.petrov  RENAME  \\FS01\Projects\Alpha\pricing.xlsx -> \Projects\Archive-Alpha\pricing.xlsx
13  2025-11-10T13:17:09Z  172.20.4.101  jonas.petrov  RENAME  \\FS01\Projects\Alpha\vendor_list.csv -> \Projects\Archive-Alpha\vendor_list.csv
14  2025-11-10T13:26:54Z  172.20.4.101  it.helpdesk   READ    \\FS01\Legal\vendor_list.csv
15  2025-11-10T13:39:44Z  172.20.4.78   jonas.petrov  WRITE   \\FS01\Sales\budget_2025.xlsx
16  2025-11-10T14:07:12Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Sales\vendor_list.csv -> vendor_list.csv.enc9
17  2025-11-10T14:07:14Z  172.20.4.73   sam.moreau    CREATE  \\FS01\Sales\HOW_TO_RESTORE.txt
18  2025-11-10T14:07:23Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Legal\handbook.docx -> handbook.docx.enc9
19  2025-11-10T14:07:25Z  172.20.4.73   sam.moreau    CREATE  \\FS01\Legal\HOW_TO_RESTORE.txt
20  2025-11-10T14:07:29Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Projects\audit_notes.docx -> audit_notes.docx.enc9
21  2025-11-10T14:07:31Z  172.20.4.73   sam.moreau    CREATE  \\FS01\Projects\HOW_TO_RESTORE.txt
22  2025-11-10T14:07:34Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Sales\plan_b.docx -> plan_b.docx.enc9
23  2025-11-10T14:07:37Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Legal\forecast.xlsx -> forecast.xlsx.enc9
24  2025-11-10T14:07:44Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Projects\budget_2025.xlsx -> budget_2025.xlsx.enc9
25  2025-11-10T14:07:50Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Sales\tender.pdf -> tender.pdf.enc9
26  2025-11-10T14:24:08Z  172.20.4.101  it.helpdesk   WRITE   \\FS01\Finance\vendor_list.csv
```

## Exhibit B: EDR events from WS-SAL-073 (UTC)

```text
 1  time                  event
 2  --------------------  ------------------------------------------------------------------------------
 3  2025-11-10T13:58:12Z  WS-SAL-073: invoice_viewer.exe started from the Downloads folder by sam.moreau
 4  2025-11-10T14:04:12Z  WS-SAL-073: cmd.exe /c vssadmin delete shadows /all /quiet
 5  2025-11-10T14:06:42Z  WS-SAL-073: bcdedit /set {default} recoveryenabled no
 6  2025-11-10T14:08:12Z  WS-SAL-073: invoice_viewer.exe enumerating mapped drive letters
```

## Exhibit C: Scheduled jobs and approved changes on FS01

```text
 1  Account or client  Activity
 2  -----------------  ----------------------------------------------------------------------------------
 3  svc_archive        Nightly archiving: moves files older than two years to \Archive with a .bak suffix
 4  svc_av             Antivirus on-access and weekly full scans read every file
 5  jonas.petrov       CHG-4688: move Projects\Alpha into Projects\Archive-Alpha this week
```

## Task 1 (single, 1 pt, Ransomware on shared drives)

Which client is encrypting files on FS01?

- WS-HR-101 (172.20.4.101)
- WS-SAL-073 (172.20.4.73)
- WS-HR-210 (172.20.4.210)
- WS-ENG-099 (172.20.4.99)

**Key:** WS-SAL-073 (172.20.4.73)

**Why:** Every rename to .enc9 and every ransom note comes from 172.20.4.73. Ransomware on one client encrypts whatever shares that user can write to.

**Per option / row:**
- WS-HR-101 (172.20.4.101): 172.20.4.101’s renames are the approved folder migration (CHG-4688), keeping the original names.
- WS-SAL-073 (172.20.4.73): Correct: 172.20.4.73 renames file after file to .enc9 across several shares and drops ransom notes.
- WS-HR-210 (172.20.4.210): 172.20.4.210 only reads and writes files normally.
- WS-ENG-099 (172.20.4.99): 172.20.4.99 only reads and writes files normally.

**Hints:** 1) Filter Exhibit A for renames that add .enc9. 2) Which client address do they share?

**Takeaway:** The client session doing the renames is the source.

Evidence: A:16,17,18,19,20,21,22,23,24,25

## Task 2 (single, 1 pt, Ransomware on shared drives)

Which account must be disabled to stop the encryption on every share it can reach?

- sam.moreau
- jonas.petrov
- svc_archive
- svc_av

**Key:** sam.moreau

**Why:** The renames and notes are written as sam.moreau, and Exhibit B shows sam.moreau starting the program on WS-SAL-073. Disabling the account stops it on every share, even if another device is involved.

**Per option / row:**
- sam.moreau: Correct: the encrypting session runs as sam.moreau, so any share sam.moreau can write to is at risk.
- jonas.petrov: jonas.petrov is doing the approved migration in Exhibit C.
- svc_archive: svc_archive runs the documented nightly archiving job.
- svc_av: svc_av is the antivirus service account; it only reads.

**Hints:** 1) Look at the user column of the renames. 2) Exhibit B shows who started the program.

**Takeaway:** Disable the account the encryption runs as.

Evidence: A:16,17,18,19,20,21,22,23,24,25 · B:3

## Task 3 (single, 1 pt, Ransomware on shared drives)

When was the first file on FS01 encrypted (UTC)?

- 14:07:23
- 14:07:12
- 14:04:12
- 14:07:50

**Key:** 14:07:12

**Why:** The first rename to .enc9 is the start of impact on FS01. Shadow copy deletion on the client came just before, as preparation.

**Per option / row:**
- 14:07:23: This is a later rename; encryption had already started.
- 14:07:12: Correct: the earliest rename to the new extension in Exhibit A.
- 14:04:12: This is when shadow copies were deleted on WS-SAL-073, before any file was touched.
- 14:07:50: This is one of the last renames in the burst.

**Hints:** 1) Find the earliest rename that adds .enc9. 2) Exhibit B shows preparation, not encryption.

**Takeaway:** Impact starts at the first encrypted file; preparation comes before it.

Evidence: A:16

## Task 4 (multi, 1 pt, True vs false positive)

The mass-file-change rule also fired on other activity. Which of it is expected? Select 2.

- jonas.petrov renaming files into Projects\Archive-Alpha
- sam.moreau renaming files to .enc9
- svc_av reading many files in a few seconds
- svc_archive renaming old files to .bak

**Key:** jonas.petrov renaming files into Projects\Archive-Alpha, svc_av reading many files in a few seconds

**Why:** Archiving, antivirus and planned moves also touch many files quickly. The difference is that they are documented and keep files usable, while ransomware adds an unknown extension and leaves notes.

**Per option / row:**
- jonas.petrov renaming files into Projects\Archive-Alpha: Correct: change CHG-4688 in Exhibit C explains it, and the names stay readable.
- sam.moreau renaming files to .enc9: Nothing explains renames to .enc9 plus ransom notes.
- svc_av reading many files in a few seconds: Correct: antivirus scanning in Exhibit C explains it, and the names stay readable.
- svc_archive renaming old files to .bak: Exhibit A shows no “svc_archive renaming old files to .bak” activity.

**Hints:** 1) Match each account to Exhibit C. 2) Does the activity really appear in Exhibit A?

**Takeaway:** Bulk change is normal when documented; unknown extensions plus notes are not.

Evidence: A:3,4,5,11,12,13

## Walkthrough

1. Filter Exhibit A for renames adding .enc9 and new ransom notes.
2. All come from 172.20.4.73 as sam.moreau; Exhibit B shows shadow copy deletion just before.
3. Rule out documented bulk jobs with Exhibit C (migrate, av).
4. Candidates lose points by flagging the archiving job or taking the shadow copy time as first impact.
