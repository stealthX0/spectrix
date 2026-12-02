# 8. Malware & IOC Analysis: Ransomware on the file server

Code: `mal-ransom@3/20251/2` · template mal-ransom@3 · variant ext-enc9 · self-check: passed

The help desk is getting calls about unreadable documents. Calder Freight maps department shares as drive letters on every PC.

## Exhibit A: File server FS01: SMB audit events (UTC)

```text
 1  time                  client        user          op      path
 2  --------------------  ------------  ------------  ------  ----------------------------------------------------------------------------------
 3  2025-11-10T12:37:48Z  172.20.4.6    svc_av        READ    \\FS01\Sales\forecast.xlsx
 4  2025-11-10T12:37:49Z  172.20.4.6    svc_av        READ    \\FS01\Projects\budget_2025.xlsx
 5  2025-11-10T12:37:50Z  172.20.4.6    svc_av        READ    \\FS01\Finance\contract_v2.docx
 6  2025-11-10T12:47:27Z  172.20.4.101  jonas.petrov  READ    \\FS01\Finance\plan_b.docx
 7  2025-11-10T13:17:05Z  172.20.4.101  jonas.petrov  RENAME  \\FS01\Projects\Alpha\contract_v2.docx -> \Projects\Archive-Alpha\contract_v2.docx
 8  2025-11-10T13:17:07Z  172.20.4.101  jonas.petrov  RENAME  \\FS01\Projects\Alpha\pricing.xlsx -> \Projects\Archive-Alpha\pricing.xlsx
 9  2025-11-10T13:17:09Z  172.20.4.101  jonas.petrov  RENAME  \\FS01\Projects\Alpha\vendor_list.csv -> \Projects\Archive-Alpha\vendor_list.csv
10  2025-11-10T13:26:54Z  172.20.4.101  jonas.petrov  WRITE   \\FS01\Projects\plan_b.docx
11  2025-11-10T13:38:46Z  172.20.4.78   nadia.moreau  READ    \\FS01\Legal\roadmap.pptx
12  2025-11-10T13:42:21Z  172.20.4.101  jonas.petrov  WRITE   \\FS01\HR\budget_2025.xlsx
13  2025-11-10T13:59:15Z  172.20.4.78   nadia.moreau  READ    \\FS01\HR\handbook.docx
14  2025-11-10T13:59:18Z  172.20.4.78   nadia.moreau  WRITE   \\FS01\Legal\budget_2025.xlsx
15  2025-11-10T14:03:49Z  172.20.4.210  it.helpdesk   READ    \\FS01\Legal\vendor_list.csv
16  2025-11-10T14:06:31Z  172.20.4.101  jonas.petrov  READ    \\FS01\Projects\vendor_list.csv
17  2025-11-10T14:07:12Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Sales\vendor_list.csv -> vendor_list.csv.enc9
18  2025-11-10T14:07:14Z  172.20.4.73   sam.moreau    CREATE  \\FS01\Sales\HOW_TO_RESTORE.txt
19  2025-11-10T14:07:23Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Legal\handbook.docx -> handbook.docx.enc9
20  2025-11-10T14:07:25Z  172.20.4.73   sam.moreau    CREATE  \\FS01\Legal\HOW_TO_RESTORE.txt
21  2025-11-10T14:07:29Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Projects\audit_notes.docx -> audit_notes.docx.enc9
22  2025-11-10T14:07:31Z  172.20.4.73   sam.moreau    CREATE  \\FS01\Projects\HOW_TO_RESTORE.txt
23  2025-11-10T14:07:34Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Sales\plan_b.docx -> plan_b.docx.enc9
24  2025-11-10T14:07:37Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Legal\forecast.xlsx -> forecast.xlsx.enc9
25  2025-11-10T14:07:44Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Projects\budget_2025.xlsx -> budget_2025.xlsx.enc9
26  2025-11-10T14:07:50Z  172.20.4.73   sam.moreau    RENAME  \\FS01\Sales\tender.pdf -> tender.pdf.enc9
```

## Exhibit B: EDR events from WS-SAL-073 (UTC)

```text
 1  time                  event
 2  --------------------  ------------------------------------------------------------------------------
 3  2025-11-10T14:03:12Z  WS-SAL-073: invoice_viewer.exe started from the Downloads folder by sam.moreau
 4  2025-11-10T14:04:12Z  WS-SAL-073: cmd.exe /c vssadmin delete shadows /all /quiet
 5  2025-11-10T14:06:42Z  WS-SAL-073: bcdedit /set {default} recoveryenabled no
 6  2025-11-10T14:09:12Z  WS-SAL-073: invoice_viewer.exe enumerating mapped drive letters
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

Evidence: A:17,18,19,20,21,22,23,24,25,26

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

Evidence: A:17,18,19,20,21,22,23,24,25,26 · B:3

## Task 3 (multi, 1 pt, True vs false positive)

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

Evidence: A:3,4,5,7,8,9

## Task 4 (order, 1 pt, Containment vs eradication)

Put the response steps in order.

- Review how the program got in and update controls
- Isolate WS-SAL-073 and disable sam.moreau
- Remove the ransomware and its persistence from WS-SAL-073
- Capture memory from WS-SAL-073 while it is still running
- Restore the encrypted files from offline backups

**Key:** Isolate WS-SAL-073 and disable sam.moreau > Capture memory from WS-SAL-073 while it is still running > Remove the ransomware and its persistence from WS-SAL-073 > Restore the encrypted files from offline backups > Review how the program got in and update controls

**Why:** Encryption is still spreading, so isolate the host and disable the account first (CISA: isolate impacted systems immediately). Isolation keeps the host running, so memory, which may hold keys and the binary, is captured next; then eradicate, restore from offline backups and review.

**Per option / row:**
- Isolate WS-SAL-073 and disable sam.moreau: Step 1: stop the encryption spreading now; isolation keeps the host running (IR-4).
- Capture memory from WS-SAL-073 while it is still running: Step 2: memory can hold the encryption key and is lost on power-off (IR-3).
- Remove the ransomware and its persistence from WS-SAL-073: Step 3: remove the cause before restoring (IR-2).
- Restore the encrypted files from offline backups: Step 4: restore only once the source is clean.
- Review how the program got in and update controls: Step 5: lessons learned last (IR-6).

**Hints:** 1) Every minute of waiting encrypts more files. 2) Isolation, unlike power-off, keeps memory.

**Takeaway:** Isolate, capture, eradicate, restore from offline backups, learn.

Evidence: A:17,18,19,20,21,22,23,24,25,26 · rules IR-4, IR-3, IR-2, IR-6

## Walkthrough

1. Filter Exhibit A for renames adding .enc9 and new ransom notes.
2. All come from 172.20.4.73 as sam.moreau; Exhibit B shows shadow copy deletion just before.
3. Rule out documented bulk jobs with Exhibit C (migrate, av).
4. Candidates lose points by flagging the archiving job or taking the shadow copy time as first impact.
