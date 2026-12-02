# 3. Windows, EDR & PowerShell Investigation: Suspicious Windows service

Code: `win-service@1/20251/2` · template win-service@1 · variant dir-0 · self-check: passed

Threat hunting for service-based persistence started with SRV-FS-04. Meridian Retail Group lets service desk staff use RDP to reach servers.

## Exhibit A: Services on SRV-FS-04

```text
 1  Name         StartMode  Account                 Signer                 PathName
 2  -----------  ---------  ----------------------  ---------------------  -------------------------------------------------------------------------------------------------
 3  MSSQLSERVER  Auto       NT Service\MSSQLSERVER  Microsoft Corporation  "C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\Binn\sqlservr.exe" -sMSSQLSERVER
 4  W32Time      Manual     LocalService            Microsoft Windows      C:\Windows\system32\svchost.exe -k LocalService
 5  Spooler      Auto       LocalSystem             Microsoft Windows      C:\Windows\System32\spoolsv.exe
 6  EventLog     Auto       LocalService            Microsoft Windows      C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p
 7  Dnscache     Auto       NetworkService          Microsoft Windows      C:\Windows\system32\svchost.exe -k NetworkService -p
 8  TelHost      Auto       LocalSystem             (unsigned)             C:\ProgramData\SyncCache\telhost.exe
 9  AcmeSync     Auto       LocalSystem             Acme Tools Ltd         C:\Program Files\Acme Tools\Sync Agent\acmesync.exe
10  BkAgent      Auto       LocalSystem             BackupCo Inc.          C:\ProgramData\BackupCo\bkagent.exe
```

## Exhibit B: Events from SRV-FS-04 (UTC)

```text
 1  time                 EventID  detail
 2  -------------------  -------  ----------------------------------------------------------------------------------------------
 3  2025-11-10 04:26:12  7036     The Windows Event Log service entered the running state
 4  2025-11-10 05:04:43  7036     The Windows Update service entered the stopped state
 5  2025-11-10 08:22:45  7036     The Print Spooler service entered the stopped state
 6  2025-11-10 10:56:05  4624     Logon type 3 | Account: svc_backup
 7  2025-11-10 11:39:22  4697     Service installed: BkAgent | File: C:\ProgramData\BackupCo\bkagent.exe | Subject: grace.duarte
 8  2025-11-10 12:42:00  7036     The Print Spooler service entered the stopped state
 9  2025-11-10 13:03:22  4624     Logon type 10 (RDP) | Account: omar.nguyen
10  2025-11-10 13:10:22  4697     Service installed: TelHost | File: C:\ProgramData\SyncCache\telhost.exe | Subject: omar.nguyen
11  2025-11-10 13:17:22  7036     The Telemetry Host Service service entered the running state
```

## Exhibit C: Approved changes this month

```text
 1  Change    Description                                  Implementer
 2  --------  -------------------------------------------  ------------
 3  CHG-6579  Install BkAgent (Backup Agent) on SRV-FS-04  grace.duarte
 4  CHG-6586  Monthly OS patching, all servers             grace.duarte
```

## Task 1 (single, 1 pt, Persistence mechanisms)

Which service on SRV-FS-04 is unauthorized persistence?

- TelHost
- AcmeSync
- BkAgent
- MSSQLSERVER

**Key:** TelHost

**Why:** TelHost borrows a Windows-sounding name but runs an unsigned binary from a user-writable folder, and Exhibit B shows omar.nguyen installing it minutes after an RDP logon. No change in Exhibit C covers it.

**Per option / row:**
- TelHost: Correct: an unsigned binary in C:\ProgramData\SyncCache, auto-start as LocalSystem, installed by omar.nguyen right after an RDP logon, with no change record.
- AcmeSync: AcmeSync is a signed vendor agent; its unquoted path is a weakness, not an intrusion.
- BkAgent: BkAgent was installed by grace.duarte under an approved change in Exhibit C.
- MSSQLSERVER: A standard Windows service, signed by Microsoft, running from System32.

**Hints:** 1) Check each service’s signer and folder. 2) Which recent install has no matching change in Exhibit C?

**Takeaway:** Unsigned binary + writable folder + no change record = suspect service.

Evidence: A:8 · B:10

## Task 2 (multi, 1 pt, Persistence mechanisms)

Which observations make that service suspicious? Select 3.

- Its binary is unsigned
- It runs as LocalSystem
- Its name is a single word
- Its binary sits in a user-writable folder
- It starts automatically
- No approved change covers its install

**Key:** Its binary sits in a user-writable folder, Its binary is unsigned, No approved change covers its install

**Why:** Start mode and account are shared with legitimate services. The writable location, missing signature and missing change record are what set it apart.

**Per option / row:**
- Its binary is unsigned: Correct: vendor and Windows binaries are signed; an unsigned service binary needs a reason.
- It runs as LocalSystem: Many legitimate services, including the backup and print services, run as LocalSystem.
- Its name is a single word: Service names are often single words; this says nothing.
- Its binary sits in a user-writable folder: Correct: legitimate services install under Program Files or System32, which normal users cannot write to.
- It starts automatically: Most of the legitimate services on the host also start automatically.
- No approved change covers its install: Correct: every other recent service install has a change record.

**Hints:** 1) Which properties does it share with Windows services? 2) Which properties does only this service have?

**Takeaway:** Look at location, signature and change records, not start mode.

Evidence: A:8

## Task 3 (single, 1 pt, Account creation and group changes)

Which account installed the unauthorized service, and so must be treated as compromised?

- omar.nguyen
- svc_sql
- grace.duarte
- SYSTEM

**Key:** omar.nguyen

**Why:** Event 4697 records who installed a service. For TelHost it is omar.nguyen, who logged on over RDP minutes before, so that account’s credentials are in the attacker’s hands.

**Per option / row:**
- omar.nguyen: Correct: the 4697 event for TelHost names omar.nguyen as the subject, right after their RDP logon.
- svc_sql: svc_sql only appears in routine network logons.
- grace.duarte: grace.duarte installed the approved services under change records.
- SYSTEM: SYSTEM runs the service, but the install event names a user as the subject.

**Hints:** 1) Find the 4697 event for TelHost. 2) Read its Subject field.

**Takeaway:** 4697 names the installer; scope from that account.

Evidence: B:9,10

## Task 4 (single, 1 pt, Unquoted service paths)

Which service has an unquoted service path that a local user could abuse to escalate privileges?

- AcmeSync
- W32Time
- TelHost
- MSSQLSERVER

**Key:** AcmeSync

**Why:** When a service path contains spaces and is not quoted, Windows tries each space-separated prefix as an executable. Anyone who can write one of those locations gets code run as the service account (LocalSystem here).

**Per option / row:**
- AcmeSync: Correct: the path has spaces and no quotes, so Windows tries C:\Program.exe and C:\Program Files\Acme.exe first.
- W32Time: The executable part of its path has no spaces, so quoting does not matter.
- TelHost: Its path has no spaces; its problem is that it should not exist.
- MSSQLSERVER: Its path has spaces but is quoted, so Windows reads it as one path.

**Hints:** 1) Look for paths with spaces. 2) Which of those is not wrapped in quotes?

**Takeaway:** Spaces + no quotes in a service path = privilege escalation risk.

Evidence: A:9

## Walkthrough

1. Scan Exhibit A for unsigned binaries and paths outside Program Files and System32.
2. Match each recent install in Exhibit B to a change in Exhibit C.
3. TelHost has no change and was installed by omar.nguyen: persistence and a compromised account.
4. AcmeSync is a separate weakness: unquoted path with spaces.
5. Candidates lose points by flagging documented in-house or vendor services.
