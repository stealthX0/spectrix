# 3. Windows, EDR & PowerShell Investigation: Suspicious Windows service

Code: `win-service@6/20251/2` · template win-service@6 · variant dir-1 · self-check: passed

Threat hunting for service-based persistence started with SRV-FS-04. Calder Freight lets service desk staff use RDP to reach servers.

## Exhibit A: Services on SRV-FS-04

```text
 1  Name         StartMode  Account                 Signer                 PathName
 2  -----------  ---------  ----------------------  ---------------------  -------------------------------------------------------------------------------------------------
 3  MSSQLSERVER  Auto       NT Service\MSSQLSERVER  Microsoft Corporation  "C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\Binn\sqlservr.exe" -sMSSQLSERVER
 4  Dnscache     Auto       NetworkService          Microsoft Windows      C:\Windows\system32\svchost.exe -k NetworkService -p
 5  W32Time      Manual     LocalService            Microsoft Windows      C:\Windows\system32\svchost.exe -k LocalService
 6  MonAgent     Auto       LocalSystem             MonVendor Ltd          "C:\Program Files\MonVendor\monagent.exe"
 7  EventLog     Auto       LocalService            Microsoft Windows      C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p
 8  Spooler      Auto       LocalSystem             Microsoft Windows      C:\Windows\System32\spoolsv.exe
 9  AcmeSync     Auto       LocalSystem             Acme Tools Ltd         C:\Program Files\Acme Tools\Sync Agent\acmesync.exe
10  MonitorSvc   Auto       LocalSystem             (unsigned)             C:\Windows\Temp\monitorsvc.exe
11  BkAgent      Auto       LocalSystem             BackupCo Inc.          C:\ProgramData\BackupCo\bkagent.exe
```

## Exhibit B: Events from SRV-FS-04 (UTC)

```text
 1  time                 EventID  detail
 2  -------------------  -------  ---------------------------------------------------------------------------------------------------
 3  2025-05-18 22:25:13  4624     Logon type 3 | Account: svc_web
 4  2025-05-18 23:01:41  4624     Logon type 3 | Account: svc_sql
 5  2025-05-18 23:03:05  4624     Logon type 3 | Account: svc_sql
 6  2025-05-19 01:05:02  4624     Logon type 3 | Account: svc_web
 7  2025-05-19 02:00:09  4697     Service installed: MonAgent | File: C:\Program Files\MonVendor\monagent.exe | Subject: grace.duarte
 8  2025-05-19 04:32:09  4624     Logon type 3 | Account: svc_sql
 9  2025-05-19 06:14:47  4697     Service installed: BkAgent | File: C:\ProgramData\BackupCo\bkagent.exe | Subject: grace.duarte
10  2025-05-19 07:43:09  4624     Logon type 3 | Account: svc_sql
11  2025-05-19 08:22:37  4624     Logon type 10 (RDP) | Account: omar.nguyen
12  2025-05-19 08:30:34  4697     Service installed: MonitorSvc | File: C:\Windows\Temp\monitorsvc.exe | Subject: omar.nguyen
13  2025-05-19 08:32:39  7036     The Monitoring Service service entered the running state
```

## Exhibit C: Approved changes this month

```text
 1  Change    Description                                       Implementer
 2  --------  ------------------------------------------------  ------------
 3  CHG-2164  Install MonAgent (Monitoring Agent) on SRV-FS-04  grace.duarte
 4  CHG-2165  Install BkAgent (Backup Agent) on SRV-FS-04       grace.duarte
 5  CHG-2171  Monthly OS patching, all servers                  grace.duarte
```

## Task 1 (single, 1 pt, Persistence mechanisms)

Which service on SRV-FS-04 is unauthorized persistence?

- MSSQLSERVER
- MonitorSvc
- AcmeSync
- MonAgent

**Key:** MonitorSvc

**Why:** MonitorSvc borrows a Windows-sounding name but runs an unsigned binary from a user-writable folder, and Exhibit B shows omar.nguyen installing it minutes after an RDP logon. No change in Exhibit C covers it.

**Per option / row:**
- MSSQLSERVER: MSSQLSERVER is signed by Microsoft Corporation and runs from Program Files: a standard installed service.
- MonitorSvc: Correct: an unsigned binary in C:\Windows\Temp, auto-start as LocalSystem, installed by omar.nguyen right after an RDP logon, with no change record.
- AcmeSync: AcmeSync is a signed vendor agent; its unquoted path is a weakness, not an intrusion.
- MonAgent: MonAgent was installed by grace.duarte under an approved change in Exhibit C.

**Hints:** 1) Check each service’s signer and folder. 2) Which recent install has no matching change in Exhibit C?

**Takeaway:** Unsigned binary + writable folder + no change record = suspect service.

Evidence: A:10 · B:12

## Task 2 (multi, 1 pt, Persistence mechanisms)

Which observations make that service suspicious? Select 3.

- No approved change covers its install
- Its binary is unsigned
- Its name is a single word
- It starts automatically
- Its binary sits in a user-writable folder
- It runs as LocalSystem

**Key:** Its binary sits in a user-writable folder, Its binary is unsigned, No approved change covers its install

**Why:** Start mode and account are shared with legitimate services. A writable location or a missing signature can each have an innocent explanation (some vendors install under ProgramData, in-house tools are often unsigned); together, and with no change record, they set it apart.

**Per option / row:**
- No approved change covers its install: Correct: every other recent service install has a change record.
- Its binary is unsigned: Correct: Windows and vendor service binaries are normally signed; an unsigned one needs a documented reason.
- Its name is a single word: Service names are often single words; this says nothing.
- It starts automatically: 7 other services in Exhibit A also start automatically.
- Its binary sits in a user-writable folder: Correct: service binaries normally sit in folders only administrators can change, such as Program Files or System32; C:\Windows\Temp lets ordinary users create files.
- It runs as LocalSystem: Legitimate services in Exhibit A also run as LocalSystem (MonAgent, Spooler, AcmeSync).

**Hints:** 1) Which properties does it share with Windows services? 2) Which properties does only this service have?

**Takeaway:** Look at location, signature and change records, not start mode.

Evidence: A:10

## Task 3 (single, 1 pt, Unquoted service paths)

Which service has an unquoted service path that a local user could abuse to escalate privileges?

- MonitorSvc
- AcmeSync
- Dnscache
- MSSQLSERVER

**Key:** AcmeSync

**Why:** When a service path contains spaces and is not quoted, Windows tries each space-separated prefix as an executable. Anyone who can write one of those locations gets code run as the service account (LocalSystem here); whether a standard user can depends on the folder permissions, which by default protect the drive root and Program Files.

**Per option / row:**
- MonitorSvc: Its path has no spaces; its problem is that it should not exist.
- AcmeSync: Correct: the path has spaces and no quotes, so Windows tries C:\Program.exe and C:\Program Files\Acme.exe first.
- Dnscache: The executable part of its path has no spaces, so quoting does not matter.
- MSSQLSERVER: Its path has spaces but is quoted, so Windows reads it as one path.

**Hints:** 1) Look for paths with spaces. 2) Which of those is not wrapped in quotes?

**Takeaway:** Spaces + no quotes in a service path = privilege escalation risk.

Evidence: A:9

## Task 4 (order, 1 pt, Containment vs eradication)

Put the response steps in order.

- Stop and delete the MonitorSvc service and its binary
- Return SRV-FS-04 to service and watch it closely
- Review how the RDP access was obtained and update controls
- Isolate SRV-FS-04 and disable omar.nguyen
- Capture memory and copy MonitorSvc’s binary with its hash

**Key:** Isolate SRV-FS-04 and disable omar.nguyen > Capture memory and copy MonitorSvc’s binary with its hash > Stop and delete the MonitorSvc service and its binary > Return SRV-FS-04 to service and watch it closely > Review how the RDP access was obtained and update controls

**Why:** Isolating the host and disabling the account stop the attacker without destroying anything; capture memory and the binary before deleting the service, which would destroy the sample; restoring before removal would leave the persistence in place.

**Per option / row:**
- Isolate SRV-FS-04 and disable omar.nguyen: Step 1: contain the host and the compromised account; isolation keeps memory intact (IR-4).
- Capture memory and copy MonitorSvc’s binary with its hash: Step 2: volatile evidence and the sample before anything is deleted (IR-3).
- Stop and delete the MonitorSvc service and its binary: Step 3: remove the persistence (IR-2).
- Return SRV-FS-04 to service and watch it closely: Step 4: recover once the cause is gone.
- Review how the RDP access was obtained and update controls: Step 5: lessons learned last (IR-6).

**Hints:** 1) What is lost if the service is deleted before anything else? 2) Recovery comes after the cause is removed.

**Takeaway:** Contain, capture, eradicate, recover, learn.

Evidence: A:10 · rules IR-4, IR-3, IR-2, IR-6

## Walkthrough

1. Scan Exhibit A for unsigned binaries and paths outside Program Files and System32.
2. Match each recent install in Exhibit B to a change in Exhibit C.
3. MonitorSvc has no change and was installed by omar.nguyen: persistence and a compromised account.
4. AcmeSync is a separate weakness: unquoted path with spaces.
5. Candidates lose points by flagging documented in-house or vendor services.
