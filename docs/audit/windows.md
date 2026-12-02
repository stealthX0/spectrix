# PBQ audit: Windows topic (win-proc, win-ps, win-service)

Reliability and exam-fidelity audit of `shared/pbq/templates/windows/`. Nothing here has been checked against official
sources (no browsing); confidence ratings are the reviewer's own.

## Ambiguity findings

| ID | Template / task | Severity | Finding | Fix | Status |
|---|---|---|---|---|---|
| WIN-A1 | win-ps / exec | high | The prompt asked which event shows "the malicious code first executing". The VBA macro runs inside WINWORD.EXE, so the "Word opening a macro-enabled .docm file" option was defensible. | The prompt now asks for "the first malicious process the attack launched". The .docm explanation says WINWORD.EXE is the legitimate program and the macro's first visible action is the PowerShell child. | fixed |
| WIN-A2 | win-ps / ioc | medium | The benign domain distractor appeared in no exhibit, so it could be ruled out without analysis (audit giveaway). SRV-BKP-01 was not a network indicator at all. | Exhibit A now has Sysmon 22 DNS queries: the C2 domain resolved by powershell.exe, plus two benign domains resolved by msedge/Teams/Outlook, drawn per PBQ from the noise stream. Those two benign domains replace the old distractors. | fixed |
| WIN-A3 | win-ps / lateral | medium | The "via the svc_backup network logon" option and its explanation cited a logon that exists only when the backup false positive is drawn. | That option appears only when the backup logon is in the exhibit. Otherwise the option is "via a logon by the new <account> account", which no event supports. | fixed |
| WIN-A4 | win-ps / order | low | The attacker steps always came in the same order (execution, autostart, account, service), so the order could be learned. | In half the PBQs the backdoor account is created before the autostart entry (new fact `acctFirst`, drawn last). | fixed |
| WIN-A5 | win-ps / respond | low | The power-off explanation mentioned "injected PowerShell", but nothing in the exhibit shows injection. | Reworded to "the running PowerShell and its decoded payload". | fixed |
| WIN-A6 | win-service / installer | medium | The `svc_sql` distractor was often missing from the exhibits (audit giveaway). | The first noise row is always a service-account type 3 logon, and the distractor is that account. | fixed |
| WIN-A7 | win-service / benign | medium | Filler options were services "not installed on this host at all", which can be ruled out because they are absent. "Which are expected?" did not state the deciding rule. | The prompt now names the rule: "covered by an approved change in Exhibit C, so their alerts are false positives". Fillers are services that are installed but have no change record (the unquoted vendor agent, MSSQLSERVER). | fixed |
| WIN-A8 | win-service / service | medium | The MSSQLSERVER distractor's explanation said "signed by Microsoft, running from System32". The exhibit shows Microsoft Corporation and Program Files. | The explanation is now built from the row's signer and folder. | fixed |
| WIN-A9 | win-service / signals | medium | Explanations cited "the backup and print services", which may not be shown. "Legitimate services install under Program Files or System32" is contradicted by the approved BkAgent in ProgramData. | The explanations count and name rows from Exhibit A. The reason now says each signal alone can be innocent, and the combination plus the missing change record decides. | fixed |
| WIN-A10 | win-service / unquoted | low | The reason implied that any local user can exploit an unquoted path. By default the ACLs on C:\ and Program Files block standard users. | The reason now says exploitability depends on folder permissions. | fixed |
| WIN-A11 | win-service / exhibit B | low | 7036 noise rows could show a service entering the running state twice with no stop in between. | Each service's noise state alternates in time order. | fixed |
| WIN-A12 | win-service / installer | low | "That account's credentials are in the attacker's hands" was too absolute. | Changed to "must be treated as compromised until proven otherwise". | fixed |
| WIN-A13 | win-proc / benign | medium | Filler options were PIDs that do not exist in Exhibit A, so they could be ruled out without analysis. | Fillers are now real rows: the attacker's interactive PowerShell (dump variant), then the genuine netsvcs svchost.exe and lsass.exe. | fixed |
| WIN-A14 | win-proc / exhibit A | medium | The malicious process ran as user X under admin Y's explorer.exe. A child process carries its parent's user token, so this was inconsistent. | The attacker now has their own explorer.exe session (PPID = an exited userinit, as for the admin). | fixed |
| WIN-A15 | win-proc / walkthrough | low | Raw variant ids ("masq", "sccm, backup") were shown to the candidate. | Replaced with readable names. | fixed |
| WIN-A16 | win-proc / process reason | low | "svchost.exe always runs from System32", "Nothing legitimate … does this" and "no reason to start a shell" were too absolute. | Reworded ("a genuine svchost.exe", "rarely", "nothing in Exhibit B covers it"). | fixed |
| WIN-A17 | win-ps / persist | low | The 7045 service install on the target is not an option, even though the persistence concept card lists services. The key is still unique: the service is demand-start, so it is not an autostart. | None needed. Noted in case someone adds the 7045 row as an option. | open |
| WIN-A18 | win-proc / parents | low | taskhostw.exe's parent is the netsvcs svchost.exe. On current Windows 10/11 the Task Scheduler runs in its own `svchost.exe -k netsvcs -p -s Schedule`. The expected answer (svchost.exe) is still right. | See "To verify". | open |

## Consistency and realism fixes

First audit run (`scripts/pbq-audit.ts`, 20 seeds):
- win-proc: the solver threw (`destroysVolatile` of undefined) because it fed option ids (`r-isolate` → `isolate`) to `bestContainment`. The technique and impact keys were also built from ids. Fixed in the solver.
- win-ps: the ioc option (a benign domain) appeared in no exhibit (WIN-A2).
- win-service: the installer option `svc_sql` appeared in no exhibit (WIN-A6).

After the fixes, `npx tsx scripts/pbq-audit.ts --template win-proc,win-ps,win-service --seeds 100 --no-write` reports 0 findings, both with the original checker and with the stricter checker from `claude/kind-franklin-xc09kf` (giveaway options that start with a value, title leaks, row text). Other realism fixes found in review: WIN-A11 and WIN-A14.

## Solver changes

All three solvers read only the SolverView: exhibit text and option/row text, with opaque ids.
- **win-proc**: parses the process table and finds the one anomaly (system name outside System32, MiniDump of the LSASS PID, or a shell under w3wp.exe).
  - process / benign: matched by the PID in the option text.
  - technique / impact: `optionByText` with the template's wording tables `TECHNIQUE` / `IMPACT`, keyed by the detected behaviour.
  - parents: `choiceByLabel` with the parent image name of the System32 instance.
  - respond: every option is read with `classifyAction`, and `bestContainment` (IR-1/3/4/5) picks the one action. A wording that does not classify is reported as a problem.
- **win-ps**:
  - exec: by line number and event content.
  - persist: by event text, minus accounts ticketed in Exhibit B.
  - ioc: the domain in the 4104 DownloadString.
  - lateral: the host with a type 3 logon before the 7045.
  - order: by parsed timestamps (offsets honoured).
  - respond: `classifyAction` + `bestContainment` instead of `/^Isolate/`.
- **win-service**:
  - service / installer / unquoted / benign: from table text and Exhibit C.
  - order: `classifyAction` per step, then `lifecycleOrder` (IR-2/3/4/6) instead of a hard-coded prefix ranking.

## Content review

| Item | Where used | Confidence | Check against | Action |
|---|---|---|---|---|
| Security 4624 logon success; logon types 2 (interactive), 3 (network), 10 (RemoteInteractive/RDP) | win-ps, win-service | certain (spec starter set) | Microsoft docs | keep |
| Security 4672 special privileges assigned to new logon | win-ps | certain (starter set) | Microsoft docs | keep |
| Security 4688 process creation, with Parent/Cmd fields in a generic SIEM table | win-ps | certain (starter set); field layout is a generic SIEM rendering | Microsoft docs | keep, labelled "SIEM table" |
| Security 4698 scheduled task created | win-ps | certain (starter set) | Microsoft docs | keep |
| Security 4720 user created; 4732 member added to security-enabled local group | win-ps | certain (starter set) | Microsoft docs | keep |
| PowerShell 4104 script block logging | win-ps | certain (starter set) | Microsoft docs | keep |
| Sysmon 13 registry value set; Sysmon 22 DNS query | win-ps | certain (starter set) | Sysmon docs | keep (22 newly used) |
| System 7045 service installed (demand start) | win-ps | certain (starter set) | Microsoft docs | keep |
| **Security 4697 "A service was installed in the system"** (Subject = installing account; needs the "Audit Security System Extension" subcategory) | win-service | likely (high): title and Security log placement well known; not in the spec's trusted list | Microsoft Learn event 4697 | keep; listed under To verify |
| **System 7036 "The <service> service entered the <running/stopped> state"** (Service Control Manager) | win-service | likely (high): the message text is widely quoted; not in the trusted list | Microsoft docs / Event Viewer | keep; listed under To verify |
| Normal parents: wininit → services.exe, lsass.exe; services → svchost.exe; svchost (Schedule) → taskhostw.exe; wininit/winlogon from exited smss instances; explorer from exited userinit | win-proc | likely (SANS Hunt Evil) | SANS Hunt Evil poster | keep; taskhostw detail to verify (WIN-A18) |
| `rundll32 comsvcs.dll, MiniDump <pid> <file> full` as LSASS dumping | win-proc | certain | MITRE ATT&CK T1003.001 | keep |
| `procdump64.exe -ma <pid> <file>` full dump | win-proc | certain | Sysinternals docs | keep |
| IIS: w3wp.exe under the WAS svchost (`-k iissvcs`), user `IIS APPPOOL\<pool>` | win-proc | likely | Microsoft IIS docs | keep |
| Techniques: Masquerading, OS Credential Dumping (LSASS), Server Software Component: Web Shell (names only, no ids shown) | win-proc | certain | MITRE ATT&CK T1036, T1003.001, T1505.003 | keep |
| Unquoted service path search order (C:\Program.exe, then C:\Program Files\<word>.exe …) | win-service | certain | Microsoft CreateProcess docs, ATT&CK T1574.009 | keep |
| ProgramData, Windows\Temp, Users\Public as user-writable | win-service | likely (default ACLs allow users to create files) | Microsoft default ACL docs | wording softened to "lets ordinary users create files" |
| Encoded PowerShell flags `-nop -w hidden -enc`, `IEX (New-Object Net.WebClient).DownloadString` | win-ps | certain | Microsoft PowerShell docs | inert, truncated base64 |
| IR phase terms, IR-1..IR-6 rules | all respond/order tasks | certain (project rule table) | CompTIA objectives 3.2 | keep |

## Wording, absolute statements and terminology

- win-proc reasons: "always runs from System32" → "a genuine svchost.exe runs from System32"; "Nothing legitimate … does this" → "rarely … and nothing in Exhibit B covers it"; "no reason to start a shell" → "rarely has a legitimate reason"; "with every cached credential" → "including the credential material it holds".
- win-ps takeaway "never destroy memory first" → "do not destroy memory before it is captured".
- win-service: "vendor and Windows binaries are signed" → "normally signed"; "credentials are in the attacker's hands" → "treated as compromised until proven otherwise"; "legitimate services install under Program Files or System32" → "normally sit in folders only administrators can change"; the unquoted-path reason now depends on folder permissions.
- "Type 2 console logon" → "type 2 (interactive) logon at the console".

## Added tasks

None. Every template already has 6 tasks covering identification, false-positive triage, IOC and response ordering.

## To verify

1. Security event 4697: exact title "A service was installed in the system", logged in Security, and the subcategory that must be enabled (Audit Security System Extension).
2. System event 7036 message format "The %1 service entered the %2 state." (source Service Control Manager).
3. On current Windows 10/11 and Server 2019+, is taskhostw.exe's parent the Schedule service's svchost.exe (`-k netsvcs -p -s Schedule`)? The exhibit shows it under the generic netsvcs instance (WIN-A18).
4. wininit.exe and winlogon.exe show non-existent PPIDs (the exited smss child instances), and explorer.exe has an exited userinit.exe parent.
5. Default ACLs on C:\ProgramData subfolders, C:\Windows\Temp and C:\Users\Public\Libraries let standard users create files.

## Proposed shared changes

- `shared/pbq/constants/windows.ts`: if 4697 and 7036 are confirmed (To verify 1-2), mark them as verified in the header comment. If they are not confirmed, win-service should fall back to System 7045 for the install event. That would be a template change: 7045 has no Subject field, so the installer task would need a 4624 type 10 logon + 7045 correlation instead.
- `shared/pbq/concepts.ts` `persistence` card: add "or Security 4697" after "new services (7045)", so it matches win-service's exhibit.
- `shared/pbq/rules/ir.ts` ACTION_WORDING: none needed. All response wordings in these templates classify (`Isolate …`, `Power off … at once`, `Rebuild …`, `Keep watching …`, `Shut down X and Y immediately`, `Delete …`, `Monitor …`, `Capture memory …`, `Stop and delete …`, `Return … to service`, `Review how …`).

## Version bumps

| Template | Old | New |
|---|---|---|
| win-proc | 4 | 5 |
| win-ps | 3 | 4 |
| win-service | 4 | 5 |

## Objective coverage notes

Exercised:
- 1.2 Host-related: malicious processes, abnormal OS process behavior, unauthorized software, unauthorized scheduled tasks, registry changes, introduction of new accounts, unauthorized privileges.
- 1.3 Log analysis/correlation; common techniques (process trees, encoded PowerShell).
- 1.4 Threat hunting (process tree hunt).
- 2.3 Validation: true/false positives (documented tooling, change records).
- 2.4 Privilege escalation (unquoted service path).
- 3.2 Detection and analysis (IoC), Containment/eradication/recovery (isolation, scope, re-imaging as a distractor), evidence preservation.

Gaps that would suit a PBQ:
- 1.2 "Unexpected outbound communication" from a Windows host (a Sysmon 3 table).
- 3.2 "Evidence acquisitions / chain of custody" applied to a Windows memory image.
- 1.2 "File system changes or anomalies" (Sysmon 11 drops into startup folders).
- Selecting the evidence lines themselves (a hotspot-style "select the log lines that prove persistence") is a natural PBQ type not yet used here.
