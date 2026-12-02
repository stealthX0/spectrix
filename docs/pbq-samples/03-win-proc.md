# 3. Windows, EDR & PowerShell Investigation: Process tree review

Code: `win-proc@2/20251/2` · template win-proc@2 · variant webshell · self-check: passed

The vendor asked for a crash dump from SRV-APP-04 this week, and alerts followed. Northwind Health lets admins run Sysinternals tools under change control.

## Exhibit A: Process list from SRV-APP-04 (start times UTC)

```text
 1  PID   PPID  User                Started               Image                                                         CommandLine
 2  ----  ----  ------------------  --------------------  ------------------------------------------------------------  -------------------------------------------------
 3  896   8472  SYSTEM              2025-04-08T15:14:35Z  C:\Windows\System32\lsass.exe                                 lsass.exe
 4  1541  3881  grace.duarte        2025-04-08T15:16:02Z  C:\Windows\System32\taskhostw.exe                             taskhostw.exe
 5  2070  4660  grace.duarte        2025-04-11T11:52:32Z  C:\Tools\Sysinternals\procdump64.exe                          procdump64.exe -ma 8088 C:\Dumps\portal.dmp
 6  2725  4     SYSTEM              2025-04-08T15:14:32Z  C:\Windows\System32\smss.exe                                  smss.exe
 7  3120  7138  SYSTEM              2025-04-08T15:14:40Z  C:\Windows\System32\svchost.exe                               svchost.exe -k iissvcs
 8  3711  4660  grace.duarte        2025-04-11T13:22:32Z  C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe  msedge.exe
 9  3794  1103  SYSTEM              2025-04-08T15:14:34Z  C:\Windows\System32\winlogon.exe                              winlogon.exe
10  3881  7138  SYSTEM              2025-04-08T15:14:37Z  C:\Windows\System32\svchost.exe                               svchost.exe -k netsvcs -p
11  4660  7482  grace.duarte        2025-04-11T13:31:32Z  C:\Windows\explorer.exe                                       explorer.exe
12  6060  4660  grace.duarte        2025-04-11T15:35:32Z  C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe  msedge.exe
13  6252  7138  NETWORK SERVICE     2025-04-08T15:14:38Z  C:\Windows\System32\svchost.exe                               svchost.exe -k NetworkService -p
14  6542  8088  IIS APPPOOL\Portal  2025-04-11T15:14:32Z  C:\Windows\System32\cmd.exe                                   cmd.exe /c whoami & net localgroup administrators
15  7138  8472  SYSTEM              2025-04-08T15:14:35Z  C:\Windows\System32\services.exe                              services.exe
16  7540  4660  grace.duarte        2025-04-11T15:02:32Z  C:\Windows\System32\notepad.exe                               notepad.exe
17  8088  3120  IIS APPPOOL\Portal  2025-04-08T15:15:32Z  C:\Windows\System32\inetsrv\w3wp.exe                          w3wp.exe -ap "Portal"
18  8410  4660  grace.duarte        2025-04-11T11:23:32Z  C:\Windows\System32\notepad.exe                               notepad.exe
19  8472  5243  SYSTEM              2025-04-08T15:14:34Z  C:\Windows\System32\wininit.exe                               wininit.exe
```

## Exhibit B: Documented administrative tooling

```text
 1  Parent                 Child           Purpose
 2  ---------------------  --------------  ------------------------------------------------------------
 3  explorer.exe (admins)  procdump64.exe  Crash dumps of the Portal app pool for the vendor (CHG-3687)
 4  CcmExec.exe            powershell.exe  SCCM hardware and software inventory script
 5  bkagent.exe            cmd.exe         Pre-backup script that quiesces the database
```

## Task 1 (single, 1 pt, Process tree anomalies)

Which process is malicious?

- PID 896 lsass.exe
- PID 6542 cmd.exe
- PID 3881 svchost.exe
- PID 2070 procdump64.exe

**Key:** PID 6542 cmd.exe

**Why:** An IIS worker process has no reason to start a shell. cmd.exe under w3wp.exe running whoami and group lookups is a web shell executing an attacker’s commands.

**Per option / row:**
- PID 896 lsass.exe: This is the genuine lsass.exe: System32, parent wininit.exe.
- PID 6542 cmd.exe: Correct: cmd.exe started by the IIS worker process w3wp.exe running recon commands: a web shell.
- PID 3881 svchost.exe: This svchost.exe runs from System32 under services.exe with a -k service group: normal.
- PID 2070 procdump64.exe: PID 2070 procdump64.exe matches documented tooling in Exhibit B (vendor crash dumps of the app pool, not LSASS).

**Hints:** 1) For each suspicious row, find its parent by PPID. 2) Compare the path and parent with the normal instances of the same program.

**Takeaway:** Check image path, parent and command line against what is normal.

Evidence: A:14

## Task 2 (single, 1 pt, Process tree anomalies)

Which technique does the malicious process show?

- Injection into explorer.exe
- Masquerading as a system process
- Server-side web shell
- OS credential dumping from LSASS

**Key:** Server-side web shell

**Why:** A shell under the web server process means commands arrive through the web application: a web shell.

**Per option / row:**
- Injection into explorer.exe: There is no sign of code injected into explorer.exe in a process list like this.
- Masquerading as a system process: No process uses a system name from the wrong folder.
- Server-side web shell: Correct: the web server worker spawns a shell that runs commands.
- OS credential dumping from LSASS: Nothing reads LSASS memory here.

**Hints:** 1) What does the command line or location tell you? 2) Who is the parent?

**Takeaway:** Name the technique from what the process does, not from its name.

Evidence: A:14

## Task 3 (dropdown, 1 pt, Process tree anomalies)

Using the normal instances in Exhibit A, choose the expected parent of each process.

Rows:
- svchost.exe
- services.exe
- taskhostw.exe
- lsass.exe

Choices:
- services.exe
- wininit.exe
- smss.exe
- svchost.exe
- explorer.exe

**Key:** svchost.exe -> services.exe; services.exe -> wininit.exe; taskhostw.exe -> svchost.exe; lsass.exe -> wininit.exe

**Why:** Core Windows processes have fixed parents: wininit.exe starts services.exe and lsass.exe, services.exe starts svchost.exe, and the Task Scheduler svchost.exe starts taskhostw.exe. wininit.exe and winlogon.exe come from smss.exe instances that exit, so their PPIDs match nothing. Knowing this makes a wrong parent stand out.

**Per option / row:**
- svchost.exe: svchost.exe is normally started by services.exe; any other parent deserves a look.
- services.exe: services.exe is normally started by wininit.exe; any other parent deserves a look.
- taskhostw.exe: taskhostw.exe is normally started by svchost.exe; any other parent deserves a look.
- lsass.exe: lsass.exe is normally started by wininit.exe; any other parent deserves a look.

**Hints:** 1) Follow each PPID to the matching PID. 2) Use the instances that run from System32.

**Takeaway:** Know the normal Windows process tree.

Evidence: A:3,4,6,7,9,10,11,13,15,17,19

## Task 4 (multi, 1 pt, True vs false positive)

EDR also flagged other processes. Which are documented tooling? Select 1.

- PID 2057 powershell.exe
- PID 2658 cmd.exe
- PID 2070 procdump64.exe
- PID 6542 cmd.exe

**Key:** PID 2070 procdump64.exe

**Why:** Dump tools, PowerShell with -ExecutionPolicy Bypass and cmd.exe children all trigger EDR rules. When the parent, child and target match documented tooling, the alert is a false positive.

**Per option / row:**
- PID 2057 powershell.exe: There is no PID 2057 in Exhibit A.
- PID 2658 cmd.exe: There is no PID 2658 in Exhibit A.
- PID 2070 procdump64.exe: Correct: PID 2070 procdump64.exe and its parent match a documented entry in Exhibit B. It dumps the app pool, not LSASS.
- PID 6542 cmd.exe: Nothing in Exhibit B explains this process; it is the malicious one.

**Hints:** 1) Look up each process’s parent by PPID. 2) Compare the pair with Exhibit B.

**Takeaway:** Match parent, child and target with documented tooling.

Evidence: A:5

## Walkthrough

1. For each flagged process, find the parent by PPID and compare path and parent with the normal instances.
2. Rule out documented tooling with Exhibit B (procdump).
3. PID 6542 cmd.exe is the anomaly: webshell.
4. Candidates lose points by treating procdump of the app pool as an LSASS dump.
