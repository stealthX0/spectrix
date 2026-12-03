# PBQ content review

Every constant, mapping, format and concept card the PBQ lab uses, with a confidence level and the source to check it
against. **Nothing in this document has been verified against official sources in this audit** (no browsing was
available). Anything not certain was removed or neutralized (for example a clearly labelled generic table instead of an
imitated product format, or a contested ATT&CK name kept out of every task); what remains uncertain is on the
"To verify" list. Confidence: **certain** = standard, stable fact (or the spec's starter set); **likely** = believed
correct, written from memory; **unsure** = plausible but not reliable without a source.

## Review table (audit, December 2026)

The last column (added by the second audit, 3 December 2026) names the ledger rows in `docs/pbq-sources.md` that
cover each item, with their result. It was assigned by keyword matching against the ledger topics and spot-checked, so
treat it as a pointer to the ledger, not a verdict on every detail of the row.

Per-topic rows come from the topic reviews in `docs/audit/`; shared rows cover `shared/pbq/constants/`, `rules/`,
`engines/` and `concepts.ts`.

| Scope | Item | Where used | Confidence | Check against | Action | Ledger (second audit) |
|---|---|---|---|---|---|---|
| shared | Output formats imitated: auth.log sshd lines, Apache/nginx combined log, iptables LOG lines (some fields trimmed, labelled), Nmap normal and grepable output, tcpdump one-line output, RFC 5322 headers with Received chain and Authentication-Results; everything else is a labelled generic table | engines/log.ts, net.ts, email.ts and templates | likely (formats written from memory; plausibility checked by the realism checks) | tool documentation and real samples | keep; uncertain details on the per-topic to-verify lists | A-6, B-13 verified; B-57, B-58 verified; B-28..B-31 verified |
| shared | NIST SP 800-61 Rev. 2 phase names; Rev. 3 (2025) maps onto CSF 2.0 | concepts.ts ir-lifecycle, ir-p0 | certain for Rev. 2 phase names; likely for the Rev. 3 note | NIST CSRC | keep | A-9 verified |
| shared | TLP 2.0 definitions (RED, AMBER+STRICT, AMBER, GREEN, CLEAR) | concepts.ts tlp, intel-feed | likely | first.org/tlp | keep; to verify | B-7 verified |
| shared | Concept cards (68 cards, title plus up to about 65 words) | concepts.ts, debrief, History | likely; see the card corrections in this audit | Topic sources listed per card in the table below | reviewed for accuracy and absolutes; corrected: vuln-false-positive, sqli, threat-actors, ransomware, nmap-reading, ir-metrics, beaconing, least-privilege, brute-force-success, received-chain, compensating-control, ir-reporting, intel-types, persistence, risk-prioritization | B-11 unverified (not in official wording); B-40..B-44 verified; B-53 verified |
| shared | Control rule table CT-1..CT-3 and RR-1..RR-2; control pool classifications (function and type) and risk-register decisions | rules/controls.ts, vuln-controls (new) | likely; unsure for awareness training function (left out) and for "responsive" (not offered) | CompTIA CS0-003 objective 2.5 and CompTIA study material | new; each control is used only in the dimension it is unambiguous in | B-4 verified |
| shared | VM rule table VM-1..VM-8 (priority order, compensating controls, no silent acceptance) | rules/vuln.ts | likely (a documented policy, not a universal standard) | CompTIA objectives 2.3/2.5, CISA KEV guidance | keep; policy stated in prompts (VULN-A1) | no ledger row (not separately source-checked; mechanical checks only) |
| shared | IR rule table IR-1..IR-8 (contain before eradicate, preserve volatile evidence, least disruptive containment, RFC 3227 tiers, chain of custody) | rules/ir.ts | likely (consensus practice; the ordering of isolation vs memory capture varies by organization) | NIST SP 800-61, RFC 3227, CISA #StopRansomware guide | keep; stated in prompts where it decides a key | A-5 corrected (RFC 3227 tier wording); A-9 verified; B-5 consistent with practice (convention) |
| shared | CVSS v3.1 base equations, weights, Roundup, rating bands; temporal group holds Exploit Code Maturity | engines/cvss.ts, vuln-cvss, vuln-triage, quick reference | certain (tested against published vectors) | FIRST CVSS v3.1 specification | keep | B-17..B-21 verified |
| shared | Cyber Kill Chain phases (7) and Diamond Model vertices (4) | constants/attack.ts, intel-attack | certain | Lockheed Martin Cyber Kill Chain paper; Caltagirone et al. 2013 | keep | B-47, B-48 verified |
| shared | ATT&CK techniques T1595, T1566.001/.002, T1190, T1059.001, T1204.002, T1053.005, T1543.003, T1547.001, T1136, T1027, T1110.001/.003, T1003.001, T1046, T1021.001/.002, T1071.001, T1105, T1041, T1567, T1486 | constants/attack.ts, intel-attack | likely (well-known ids; names can change between releases) | attack.mitre.org | keep; listed to verify | B-1, B-2 verified (ATT&CK v20.1) |
| shared | ATT&CK tactic order and names (TA0043 … TA0040), TA0005 shown as Defense Evasion | constants/attack.ts, quick reference, intel-attack | certain for names as of ATT&CK v15-era material; unsure for current release | attack.mitre.org (current release) | neutralized: TA0112 removed, T1685.005 context-only, quick-reference note says names may change | A-1, A-2 corrected (v20.1 names); B-3 verified; A-3 corrected; B-1, B-2 verified (ATT&CK v20.1) |
| shared | Ports and Nmap service names (21 ftp … 8080 http-proxy) and insecure-protocol replacements | constants/ports.ts, recon-nmap | certain for port numbers; likely for Nmap service names | Nmap nmap-services file, IANA registry | keep; TFTP replacement aligned to "SFTP or FTPS" | B-35 verified; B-37 verified; B-32, B-33 verified |
| shared | Windows event IDs and titles: Security 4624, 4625, 4648, 4672, 4688, 4697, 4698, 4720, 4732, 4740, 4768, 4769, 4776, 1102; System 7045, 7036; PowerShell 4104; Sysmon 1, 3, 11, 13, 22; logon types 2, 3, 10 | constants/windows.ts, quick reference, win-*, siem-auth | certain for the spec starter set; likely for 4697 and 7036 | Microsoft Learn event pages, Sysmon documentation | keep; 4697/7036 on the to-verify list | B-27 verified; B-22, B-26 verified; B-23 verified |
| siem | Windows Security 4624 / 4625 | siem-auth Exhibit A | certain | Microsoft docs | keep | B-22, B-26 verified |
| siem | Logon types 2, 3, 10 | siem-auth | certain (meanings) | Microsoft docs | keep; type 2 removed from remote-source rows | B-23 verified |
| siem | 4625 Logon_Type for failed RDP when NLA is on (often 3, not 10) | siem-auth Windows attacker rows show 10 | unsure | Microsoft docs, RDP/NLA logging | To verify; no task depends on it | B-22, B-26 verified |
| siem | 4769 as the Kerberoasting signal | siem-auth tech explanation | certain | Microsoft docs, MITRE T1558.003 | keep | B-1, B-2 verified (ATT&CK v20.1); B-22, B-26 verified |
| siem | Pass-the-hash shows as successful network logons without failures | siem-auth tech explanation | likely | MITRE T1550.002 | keep | B-1, B-2 verified (ATT&CK v20.1) |
| siem | sshd `Accepted/Failed password|publickey for [invalid user] X from IP port N ssh2` | siem-auth | certain | OpenSSH logs | keep | B-45 verified |
| siem | Discovery commands (whoami /all, net group "Domain Admins" /domain, nltest /dclist:, net user /domain, quser) | siem-auth Exhibit B | likely (nltest with an empty domain) | Microsoft docs | keep | no ledger row (not separately source-checked; mechanical checks only) |
| siem | Spray vs brute force definitions | siem-auth | certain | MITRE T1110.003 / T1110.001 | keep; softened the lockout claim | B-1, B-2 verified (ATT&CK v20.1) |
| siem | NTP UDP 123, 76-byte packets (48-byte payload + UDP + IPv4 headers), poll 1024 s | siem-beacon | likely | RFC 5905, ntpd docs | keep | B-49 verified |
| siem | Backup agent on TCP 9102 (Bacula file daemon port) | siem-beacon, recon-scan | likely | Bacula docs | keep; the label is generic | B-34 verified |
| siem | Beacon jitter, exfiltration direction (bytes_out) | siem-beacon | certain (concepts) | CompTIA 1.2 | keep; "Many implants add jitter" | no ledger row (not separately source-checked; mechanical checks only) |
| siem | Tunneling record types TXT, NULL, CNAME | siem-dns | likely | iodine / dnscat2 docs | keep; wording softened | B-6 verified |
| siem | Browser start-up probes of random single labels returning NXDOMAIN | siem-dns Exhibit B | likely | Chromium docs (intranet redirect detector) | keep | no ledger row (not separately source-checked; mechanical checks only) |
| siem | AV file reputation via DNS lookups of hashes | siem-dns | likely | vendor docs | keep; labelled as a generic service | no ledger row (not separately source-checked; mechanical checks only) |
| siem | Sinkhole plus egress DNS only from the resolvers | siem-dns control | certain | NIST / CISA guidance | keep | no ledger row (not separately source-checked; mechanical checks only) |
| siem | IR rule ids IR-1, 3, 4, 5 (contain before eradicate, keep volatile evidence) | siem-* respond/next | certain (rule table) | docs/pbq-rules.md, NIST SP 800-61 | keep | A-9 verified |
| recon | Nmap service names (ftp, ssh, telnet, smtp, tftp, http, msrpc, netbios-ssn, snmp, https, microsoft-ds, ms-sql-s, ms-wbt-server, vnc, http-proxy, postgresql, mysql) | recon-nmap | certain | nmap-services | keep | B-32, B-33 verified; B-40..B-44 verified; E-3 fixed (recon-nmap@6) |
| recon | 4444/tcp = krb524, 8888/tcp = sun-answerbook in nmap-services | recon-nmap rogue | likely | nmap-services | To verify | B-32, B-33 verified; B-40..B-44 verified; E-3 fixed (recon-nmap@6) |
| recon | "Not shown: N closed tcp ports (reset)" line | recon-nmap | likely | Nmap ≥ 7.92 output | To verify | B-40..B-44 verified; E-3 fixed (recon-nmap@6) |
| recon | smb-protocols is a host script; dialect formatting ("2.0.2", "3.1.1") | recon-nmap | likely / unsure (format) | NSE docs, smb-protocols.nse | To verify | A-7, B-38 verified; B-40..B-44 verified; E-3 fixed (recon-nmap@6) |
| recon | Grepable `Ports: p/state/proto//service//version/` and `Ignored State: closed (N)` | recon-nmap L3 | likely | Nmap -oG docs | keep | B-40..B-44 verified; E-3 fixed (recon-nmap@6) |
| recon | Version banners (OpenSSH 8.9p1 Ubuntu 3ubuntu0.6, nginx 1.24.0, vsftpd 3.0.5, SQL Server 2019 15.00.2000, HP-ChaiSOE 1.0) | recon-nmap | likely | vendor / Nmap probes | keep | B-12 verified; B-39, B-50 verified; B-40..B-44 verified |
| recon | Nmap "filtered" definition | recon-nmap | certain | Nmap reference guide | keep | B-40..B-44 verified; E-3 fixed (recon-nmap@6) |
| recon | SNMPv1/v2c clear-text community strings; SNMPv3 authPriv | recon-nmap | certain | RFC 3414 | keep | B-36 verified; B-40..B-44 verified; E-3 fixed (recon-nmap@6) |
| recon | SMBv1 deprecated; SMB 3 encryption | recon-nmap | certain | Microsoft docs | keep | A-7, B-38 verified; B-40..B-44 verified; E-3 fixed (recon-nmap@6) |
| recon | SQL Server encrypts the login packet even without forced encryption | recon-nmap insecure explanation | likely | Microsoft docs | To verify | B-37 verified; B-39, B-50 verified; B-40..B-44 verified |
| recon | RDP encrypted with TLS / NLA | recon-nmap | certain | Microsoft docs | keep | B-40..B-44 verified; E-3 fixed (recon-nmap@6) |
| recon | TFTP has no authentication; SFTP/FTPS as replacement | recon-nmap | certain / likely | RFC 1350 | keep | B-35 verified; B-40..B-44 verified; E-3 fixed (recon-nmap@6) |
| recon | Credentialed scans and backported fixes | recon-nmap cred | certain (concept) | CompTIA 2.1 | keep | B-12 verified; B-40..B-44 verified; E-3 fixed (recon-nmap@6) |
| recon | iptables LOG line fields | recon-scan | likely (trimmed) | netfilter docs | relabelled as trimmed | B-57, B-58 verified |
| recon | SYN scan: SYN, SYN-ACK, RST; connect scan: ACK then RST-ACK; window 1024 on SYN probes | recon-scan pcap | certain / likely / likely | Nmap reference guide | To verify (window, RST-ACK) | B-40..B-44 verified |
| recon | tcpdump flag notation [S] [S.] [.] [P.] [R] [R.] | recon-scan | certain | tcpdump man page | keep | B-57, B-58 verified |
| recon | TTL 64 / 128 defaults | recon-scan exhibit only | likely | OS defaults | keep (no task uses it) | no ledger row (not separately source-checked; mechanical checks only) |
| recon | Active vs passive (WHOIS, CT logs, search engine cache, job postings passive; banner grab, ICMP sweep active) | recon-scan, recon-surface | certain | CompTIA 2.1 | keep | no ledger row (not separately source-checked; mechanical checks only) |
| recon | Vertical vs horizontal scan | recon-scan | certain | common usage | keep | no ledger row (not separately source-checked; mechanical checks only) |
| recon | Dangling CNAME and subdomain takeover; fix by removing the record | recon-surface | certain | OWASP / vendor guidance | keep | B-6 verified; B-55 verified |
| recon | CT logs, WHOIS, passive DNS and search engines as passive sources | recon-surface | certain | CompTIA 1.3 / 2.1 | keep | no ledger row (not separately source-checked; mechanical checks only) |
| windows | Security 4624 logon success; logon types 2 (interactive), 3 (network), 10 (RemoteInteractive/RDP) | win-ps, win-service | certain (spec starter set) | Microsoft docs | keep | B-22, B-26 verified; B-23 verified |
| windows | Security 4672 special privileges assigned to new logon | win-ps | certain (starter set) | Microsoft docs | keep | no ledger row (not separately source-checked; mechanical checks only) |
| windows | Security 4688 process creation, with Parent/Cmd fields in a generic SIEM table | win-ps | certain (starter set); field layout is a generic SIEM rendering | Microsoft docs | keep, labelled "SIEM table" | B-22, B-26 verified |
| windows | Security 4698 scheduled task created | win-ps | certain (starter set) | Microsoft docs | keep | no ledger row (not separately source-checked; mechanical checks only) |
| windows | Security 4720 user created; 4732 member added to security-enabled local group | win-ps | certain (starter set) | Microsoft docs | keep | B-22, B-26 verified |
| windows | PowerShell 4104 script block logging | win-ps | certain (starter set) | Microsoft docs | keep | B-25 verified |
| windows | Sysmon 13 registry value set; Sysmon 22 DNS query | win-ps | certain (starter set) | Sysmon docs | keep (22 newly used) | B-24 verified |
| windows | System 7045 service installed (demand start) | win-ps | certain (starter set) | Microsoft docs | keep | B-22, B-26 verified |
| windows | **Security 4697 "A service was installed in the system"** (Subject = installing account; needs the "Audit Security System Extension" subcategory) | win-service | likely (high): title and Security log placement well known; not in the spec's trusted list | Microsoft Learn event 4697 | keep; listed under To verify | B-22, B-26 verified |
| windows | **System 7036 "The <service> service entered the <running/stopped> state"** (Service Control Manager) | win-service | likely (high): the message text is widely quoted; not in the trusted list | Microsoft docs / Event Viewer | keep; listed under To verify | B-27 verified |
| windows | Normal parents: wininit → services.exe, lsass.exe; services → svchost.exe; svchost (Schedule) → taskhostw.exe; wininit/winlogon from exited smss instances; explorer from exited userinit | win-proc | likely (SANS Hunt Evil) | SANS Hunt Evil poster | keep; taskhostw detail to verify (WIN-A18) | A-8 partly verified |
| windows | `rundll32 comsvcs.dll, MiniDump <pid> <file> full` as LSASS dumping | win-proc | certain | MITRE ATT&CK T1003.001 | keep | B-1, B-2 verified (ATT&CK v20.1); B-9 verified |
| windows | `procdump64.exe -ma <pid> <file>` full dump | win-proc | certain | Sysinternals docs | keep | no ledger row (not separately source-checked; mechanical checks only) |
| windows | IIS: w3wp.exe under the WAS svchost (`-k iissvcs`), user `IIS APPPOOL\<pool>` | win-proc | likely | Microsoft IIS docs | keep | no ledger row (not separately source-checked; mechanical checks only) |
| windows | Techniques: Masquerading, OS Credential Dumping (LSASS), Server Software Component: Web Shell (names only, no ids shown) | win-proc | certain | MITRE ATT&CK T1036, T1003.001, T1505.003 | keep | B-1, B-2 verified (ATT&CK v20.1); B-9 verified |
| windows | Unquoted service path search order (C:\Program.exe, then C:\Program Files\<word>.exe …) | win-service | certain | Microsoft CreateProcess docs, ATT&CK T1574.009 | keep | B-1, B-2 verified (ATT&CK v20.1) |
| windows | ProgramData, Windows\Temp, Users\Public as user-writable (no longer keyed or explained from v7, E-13) | win-service | likely (default ACLs allow users to create files) | Microsoft default ACL docs | wording softened to "lets ordinary users create files" | no ledger row (not separately source-checked; mechanical checks only) |
| windows | Encoded PowerShell flags `-nop -w hidden -enc`, `IEX (New-Object Net.WebClient).DownloadString` | win-ps | certain | Microsoft PowerShell docs | inert, truncated base64 | no ledger row (not separately source-checked; mechanical checks only) |
| windows | IR phase terms, IR-1..IR-6 rules | all respond/order tasks | certain (project rule table) | CompTIA objectives 3.2 | keep | no ledger row (not separately source-checked; mechanical checks only) |
| vuln | CVSS v3.1 base formula, weights and Roundup | engines/cvss.ts (shared), all vuln templates | certain (spec test vectors pass) | FIRST CVSS v3.1 spec | keep | B-17..B-21 verified |
| vuln | Qualitative bands None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0 | vuln-cvss bands | certain | FIRST CVSS v3.1 spec section 5 | keep | B-17..B-21 verified |
| vuln | Metric names/values (AV N/A/L/P, AC L/H, PR N/L/H, UI N/R, S U/C, C/I/A H/L/N) | vuln-cvss metrics | certain | FIRST CVSS v3.1 spec | keep | B-17..B-21 verified |
| vuln | Advisory sentences per metric (e.g. AC:H "race condition the attacker does not control", S:C "affect the host it runs on") | vuln-cvss | likely (paraphrases of the spec's definitions) | FIRST CVSS v3.1 spec section 2 | AV:L reworded (VULN-A9) | B-17..B-21 verified |
| vuln | Temporal group = Exploit Code Maturity, Remediation Level, Report Confidence; Environmental = requirements + modified base | vuln-cvss group | certain (v3.1) | FIRST CVSS v3.1 spec | prompt names v3.1 | B-17..B-21 verified |
| vuln | KINDS vectors (e.g. weak TLS AV:N/AC:H/…/C:L = 3.7, SMB signing 4.8, kernel LPE 7.8) | vuln-triage | likely (typical, not tied to real CVEs) | NVD examples | keep; generic titles | no ledger row (not separately source-checked; mechanical checks only) |
| vuln | Debian/Ubuntu backporting: upstream version in banner unchanged, fix in package revision | vuln-cred, vuln-triage | certain (concept) | Ubuntu security docs | keep | B-12 verified |
| vuln | Banners: `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0`, `Server: Apache/2.4.52 (Ubuntu)`, `Server: nginx/1.18.0 (Ubuntu)` | vuln-cred | likely (Ubuntu 22.04 defaults; the real SSH banner also carries the .N suffix) | Ubuntu 22.04 packages | keep; SSH suffix to verify | B-12 verified; B-45 verified; B-46 verified |
| vuln | `220 ESMTP Exim 4.95 Ubuntu` (real banners also carry the hostname and date) | vuln-cred | likely | Exim docs | keep (simplified); to verify | B-12 verified |
| vuln | Package names/base versions (openssh-server 1:8.9p1-3ubuntu0, apache2 2.4.52-1ubuntu4, libssl3 3.0.2-0ubuntu1, nginx-core 1.18.0-6ubuntu14, exim4-daemon-light 4.95-4ubuntu2, sudo 1.9.9-1ubuntu2, policykit-1 0.105-33, libc6 2.35-0ubuntu3, vim 2:8.2.3995-1ubuntu2) | vuln-cred | likely (jammy) | Ubuntu package archive | keep; to verify | B-12 verified; B-46 verified |
| vuln | Removed: Postfix banner as a versioned banner; PHP X-Powered-By | vuln-cred | – | – | removed (VULN-A6) | no ledger row (not separately source-checked; mechanical checks only) |
| vuln | Credentialed vs non-credentialed; agent-based scanning for roaming laptops; scan-account hygiene | vuln-cred | certain | CompTIA objectives 2.1 | keep | no ledger row (not separately source-checked; mechanical checks only) |
| vuln | Remediation inhibitors list (change freeze, business process interruption, degraded functionality, legacy/proprietary systems, MOUs/SLAs) | vuln-triage interim reason | likely (CS0-002 wording; CS0-003 2.5 lists maintenance windows, exceptions) | CompTIA objectives 2.5 | keep; to verify | B-52 verified |
| vuln | Nessus / OpenVAS vector formats (with and without the `CVSS:3.1/` prefix) | vuln-triage L3 | likely | tool docs | keep; labelled "-style" at L1/L2 | B-17..B-21 verified |
| intel | T1595 Active Scanning (Reconnaissance) | intel-attack | certain | MITRE ATT&CK | kept | B-1, B-2 verified (ATT&CK v20.1) |
| intel | T1566.001 Phishing: Spearphishing Attachment (Initial Access) | intel-attack | certain | MITRE ATT&CK | kept; behaviour reworded to delivery | B-1, B-2 verified (ATT&CK v20.1) |
| intel | T1059.001 Command and Scripting Interpreter: PowerShell (Execution) | intel-attack | certain | MITRE ATT&CK | kept | B-1, B-2 verified (ATT&CK v20.1) |
| intel | T1053.005 Scheduled Task/Job: Scheduled Task (Execution, Persistence, Privilege Escalation) | intel-attack | certain | MITRE ATT&CK | kept; explanation names all three | B-1, B-2 verified (ATT&CK v20.1) |
| intel | T1003.001 OS Credential Dumping: LSASS Memory (Credential Access) | intel-attack | certain | MITRE ATT&CK | kept | B-1, B-2 verified (ATT&CK v20.1); B-9 verified |
| intel | T1021.001 Remote Services: Remote Desktop Protocol (Lateral Movement) | intel-attack | certain | MITRE ATT&CK | kept | B-1, B-2 verified (ATT&CK v20.1) |
| intel | T1071.001 Application Layer Protocol: Web Protocols (Command and Control) | intel-attack | certain | MITRE ATT&CK | kept | B-1, B-2 verified (ATT&CK v20.1) |
| intel | T1567 Exfiltration Over Web Service (Exfiltration) | intel-attack | certain | MITRE ATT&CK | kept (parent technique; T1567.002 to cloud storage would be more specific but is not in the table) | B-1, B-2 verified (ATT&CK v20.1) |
| intel | T1486 Data Encrypted for Impact (Impact) | intel-attack | certain | MITRE ATT&CK | kept; wording now says "encrypted" | B-1, B-2 verified (ATT&CK v20.1) |
| intel | Distractor techniques T1566.002, T1190, T1543.003, T1547.001, T1136, T1027, T1110.001, T1110.003, T1021.002, T1041 (names as in constants/attack.ts) | intel-attack | likely | MITRE ATT&CK | kept | B-1, B-2 verified (ATT&CK v20.1) |
| intel | TA0005 "Stealth", TA0112 "Defense Impairment", T1685.005 "Disable or Modify Tools: Clear Windows Event Logs", T1070.001 revoked (ATT&CK v20 claims in constants/attack.ts) | intel-attack | unsure | MITRE ATT&CK release notes v18–v20 | neutralized: not asked or offered (INTEL-A5) | A-1, A-2 corrected (v20.1 names); B-3 verified; A-3 corrected; B-1, B-2 verified (ATT&CK v20.1) |
| intel | Event 1102 = Security audit log cleared | intel-attack Exhibit A | certain | Microsoft docs | kept (context only) | B-22, B-26 verified |
| intel | Cyber Kill Chain phases and order | intel-attack | certain | Lockheed Martin Cyber Kill Chain | kept | B-47, B-48 verified |
| intel | Macro/PowerShell step = Exploitation | intel-attack | likely | Lockheed Martin paper | kept; order unaffected (INTEL-A22) | no ledger row (not separately source-checked; mechanical checks only) |
| intel | Diamond Model vertices: Adversary, Capability, Infrastructure, Victim | intel-attack | certain | Caltagirone, Pendergast, Betz (2013) | kept | B-47, B-48 verified |
| intel | Pyramid of Pain order: hash, IP, domain, network/host artifacts, tools, TTPs | intel-feed, intel-actor | certain | David Bianco, "The Pyramid of Pain" | kept | no ledger row (not separately source-checked; mechanical checks only) |
| intel | TLP 2.0 audiences (RED, AMBER+STRICT, AMBER, GREEN, CLEAR) | intel-feed | likely | FIRST TLP 2.0 standard | kept; TLP 2.0 named in prompt | B-7 verified |
| intel | Strategic / operational / tactical intelligence | intel-feed | likely (definitions vary between models) | vendor and government intel-type models; not in CS0-003 objectives | operational row reworded (INTEL-A18) | B-11 unverified (not in official wording) |
| intel | Source types: open source covers government bulletins and CERT advisories; closed source covers paid feeds, ISACs and internal | intel-feed | certain | CS0-003 objectives 1.4 | kept | no ledger row (not separately source-checked; mechanical checks only) |
| intel | Actor types: APT, hacktivists, organized crime, nation-state, script kiddie, insider (intentional/unintentional), supply chain | intel-actor | certain | CS0-003 objectives 1.4 | "Unskilled attacker" renamed to "Script kiddie" | E-b verified (lab uses nation-state, organized crime, hacktivist, intentional insider, script kiddie; APT, supply chain and unintentional insider are not covered) |
| intel | Capability tiers (Exhibit C, team convention) | intel-actor | n/a (stated in the exhibit) | not ranked in CS0-003 | replaced the typical ranking (E-14, intel-actor v6) | B-15 resolved |
| intel | Insider-risk indicators (out-of-role access, collection before departure, disabling DLP, personal webmail, USB) | intel-actor | certain | CERT insider threat guidance | kept | no ledger row (not separately source-checked; mechanical checks only) |
| intel | Proxy log line `… client=<host> CONNECT <dest>:443 status=200` and DNS line `… dns01 query <name> A from client=<host>` | intel-feed Exhibit B | likely (generic, not a specific product's format) | proxy and DNS server docs | kept as generic "Web proxy" / "Proxy and DNS servers" | no ledger row (not separately source-checked; mechanical checks only) |
| ir | IR lifecycle phase names: Preparation; Detection and analysis; Containment, eradication, and recovery; Post-incident activity | ir-p0 phases | certain | NIST SP 800-61r2; CS0-003 3.2/3.3 | kept | A-9 verified |
| ir | Order of volatility tiers (registers/cache; memory with routing/ARP/process table; temporary files; disk; remote logs/monitoring; archival media) | ir-p0 volatility, rules/ir.ts | certain | RFC 3227 §2.1 | kept (the "physical configuration, network topology" tier is not used) | A-5 corrected (RFC 3227 tier wording) |
| ir | Chain-of-custody elements (who, when, signature, matching hash) | ir-p0 custody | certain | NIST SP 800-86; CS0-003 3.2 | kept | no ledger row (not separately source-checked; mechanical checks only) |
| ir | Windows "Type 3" logon = network logon | ir-p0 Exhibit A | certain | Microsoft docs (event 4624 logon types) | kept | B-22, B-26 verified; B-23 verified |
| ir | Isolate first when the threat is active and isolation preserves memory | ir-p0, ir-cloud (rules IR-3/IR-4) | likely (practice varies; CISA ransomware guide says isolate first) | CISA #StopRansomware guide; NIST SP 800-61 | kept; deciding facts now stated in the prompts | A-9 verified; B-5 consistent with practice (convention); E-1, E-2 fixed (ir-cloud@8) |
| ir | Impossible-travel distances (haversine over city coordinates) | ir-cloud | certain (rounded to 100 km) | geographic coordinates | kept | E-1, E-2 fixed (ir-cloud@8) |
| ir | MFA fatigue beaten by phishing-resistant MFA (FIDO2) or number matching | ir-cloud control | certain | CISA phishing-resistant MFA fact sheet | kept | B-8 verified; E-1, E-2 fixed (ir-cloud@8) |
| ir | Persistence after account takeover (inbox forwarding rule, new MFA device, API key, OAuth consent) | ir-cloud eradicate | certain | Microsoft and CISA cloud-compromise guidance | kept | E-1, E-2 fixed (ir-cloud@8) |
| ir | Time to detect = dwell time; time to contain = detection to containment | ir-metrics Exhibit B | likely (organizations define dwell time differently; the exhibit defines it) | CS0-003 4.2 metrics | kept, defined in the exhibit | B-16 unverified (not in official wording); B-53 verified |
| ir | Stakeholder communication (executives, technical staff, PR/media, regulators, legal) | ir-metrics comms | certain | CS0-003 4.2 | media row reworded (IR-A5) | B-53 verified |
| ir | Lessons-learned report contents (root cause, timeline, recommendations; blameless) | ir-metrics report | certain | CS0-003 3.3/4.2; NIST SP 800-61 | kept | A-9 verified; B-53 verified |
| firewall | First-match, top-down rule evaluation; implicit deny after the last rule | fw-rules, fw-egress | certain (as the convention for ACL-style firewalls; some products differ) | Vendor docs (e.g. Cisco ACL, pfSense, iptables) | Exhibit titles state the convention explicitly | B-57, B-58 verified |
| firewall | TCP 25 SMTP, UDP 53 DNS, TCP 445 SMB, TCP 6667 IRC, UDP 123 NTP | fw-egress | certain | IANA service registry | none | B-49 verified |
| firewall | TCP 1433 MS SQL, TCP 3389 RDP, TCP 22 SSH, UDP 161 SNMP, TCP 8443 alt-HTTPS (app API) | fw-rules, fw-segment | certain (8443 is a convention, not an assignment) | IANA service registry | none | B-36 verified; B-39, B-50 verified |
| firewall | Forcing DNS through internal resolvers, for logging and sinkholing and against tunnelling | fw-egress / dns | certain | CompTIA objectives 1.2/1.3; common guidance | none | no ledger row (not separately source-checked; mechanical checks only) |
| firewall | Workstation SMTP to the internet as a spam-bot indicator | fw-egress / spam | likely | Common practice (port 25 egress blocking) | The prompt already says "most likely" | no ledger row (not separately source-checked; mechanical checks only) |
| firewall | Micro-segmentation, host rules or a private VLAN for east-west traffic inside one zone | fw-segment / eastwest | certain | CompTIA 1.1 network segmentation, zero trust | none | no ledger row (not separately source-checked; mechanical checks only) |
| firewall | Jump host in a management zone, with MFA, as the admin path | fw-segment / admin | certain | CompTIA 1.1 (PAM, MFA) | none | no ledger row (not separately source-checked; mechanical checks only) |
| firewall | DMZ for internet-facing services; DB tier reachable only from the app tier | fw-segment / place | certain (design principle) | Three-tier architecture references | none | no ledger row (not separately source-checked; mechanical checks only) |
| firewall | A firewall only filters traffic that crosses it (same-subnet traffic bypasses it) | fw-rules / contain, fw-segment / eastwest | certain | Networking fundamentals | Added to the contain reason | no ledger row (not separately source-checked; mechanical checks only) |
| firewall | Session-log and syslog line formats (`fw-edge ALLOW TCP a:p -> b:p`) | fw-rules Exhibit C, fw-egress Exhibit B | likely (generic, not a named product) | n/a: labelled "Firewall syslog" / "Firewall session log", no vendor named | Kept generic | no ledger row (not separately source-checked; mechanical checks only) |
| malware | `vssadmin delete shadows /all /quiet` as ransomware pre-encryption step | mal-ransom B, sandbox A | certain | MITRE ATT&CK T1490 Inhibit System Recovery | none | B-1, B-2 verified (ATT&CK v20.1) |
| malware | `bcdedit /set {default} recoveryenabled no` | mal-ransom B | certain | MITRE ATT&CK T1490 | none | B-1, B-2 verified (ATT&CK v20.1) |
| malware | Shadow copies are deleted to stop local restore | mal-ransom / vss | certain | T1490 description | none | B-1, B-2 verified (ATT&CK v20.1) |
| malware | "CISA: isolate impacted systems immediately" | mal-ransom / order reason | likely | CISA #StopRansomware Guide | To verify | B-5 consistent with practice (convention) |
| malware | Memory may hold encryption keys / decrypted payloads; isolation keeps it, power-off loses it | mal-ransom / order, sandbox / respond | likely ("can hold") | NIST SP 800-86, RFC 3227 | Wording already hedged ("can hold") | A-5 corrected (RFC 3227 tier wording); B-5 consistent with practice (convention) |
| malware | Chrome credential store `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data` | sandbox infostealer | certain | Chromium docs / ATT&CK T1555.003 | none | B-1, B-2 verified (ATT&CK v20.1) |
| malware | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value as logon persistence | sandbox / persist | certain | ATT&CK T1547.001 | none | B-1, B-2 verified (ATT&CK v20.1) |
| malware | Mutex as a host IOC; mutex does not survive reboot | sandbox / ioc, persist | certain | Malware-analysis references | none | no ledger row (not separately source-checked; mechanical checks only) |
| malware | NTP exchange of 48 bytes each way | sandbox Exhibit A | certain | RFC 5905 (48-byte header without extensions) | none | B-49 verified |
| malware | Sandbox report layout and the "(connectivity check)" annotation | sandbox Exhibit A | likely (generic, not a named product) | Cuckoo / Joe Sandbox report samples | Kept generic ("Sandbox / multi-engine report") | no ledger row (not separately source-checked; mechanical checks only) |
| malware | Magic bytes: `%PDF-1.7`, `PK 03 04 14 00 06 00` (OOXML), `FF D8 FF E0 00 10 4A 46` (JFIF), `4D 5A 90 00 03 00 00 00` (MZ) | mal-static A | certain | File-signature references, PE/COFF spec | none | no ledger row (not separately source-checked; mechanical checks only) |
| malware | base64 of `MZ\x90` starts "TVq" | mal-static reason | certain | RFC 4648 | none | no ledger row (not separately source-checked; mechanical checks only) |
| malware | "This program cannot be run in DOS mode." DOS stub string | mal-static strings | certain | PE/COFF spec (default MS linker stub) | none | no ledger row (not separately source-checked; mechanical checks only) |
| malware | UPX section names UPX0 (raw size 0) / UPX1 | mal-static B | certain | UPX documentation | none | no ledger row (not separately source-checked; mechanical checks only) |
| malware | UPX stub imports (LoadLibraryA, GetProcAddress, VirtualProtect, ExitProcess) | mal-static B | likely | UPX source / a packed sample | To verify; the option text no longer depends on the exact count | no ledger row (not separately source-checked; mechanical checks only) |
| malware | Entropy ≥ ~7.5 suggests compression or encryption; code sections ~6–6.5 | mal-static B, solver | likely | Malware-analysis texts (e.g. Practical Malware Analysis) | Wording hedged ("usually", "strongly suggests") | no ledger row (not separately source-checked; mechanical checks only) |
| malware | API → capability map: SetWindowsHookExA/GetAsyncKeyState (keylogging), VirtualAllocEx/WriteProcessMemory/CreateRemoteThread (injection), InternetOpenUrlA/HttpSendRequestA (HTTP), IsDebuggerPresent/CheckRemoteDebuggerPresent (anti-debug) | mal-static caps | certain | Microsoft API docs, ATT&CK T1056.001 / T1055 / T1622 | none | B-1, B-2 verified (ATT&CK v20.1) |
| malware | BitBlt/GetDC → screen capture | mal-static caps | likely (also used by ordinary GUI code) | ATT&CK T1113 | To verify; acceptable as "indicate" | B-1, B-2 verified (ATT&CK v20.1) |
| malware | RegSetValueExA/RegOpenKeyExA → registry modification | mal-static caps | certain | Microsoft API docs | Relabelled from "Run key persistence" | no ledger row (not separately source-checked; mechanical checks only) |
| malware | Hash is the right identifier to hunt copies of a file | mal-static / hunt | certain | CompTIA 1.3 Hashing | none | no ledger row (not separately source-checked; mechanical checks only) |
| malware | Public multi-scanner upload can tip off the attacker | mal-static / dynamic | likely | Common SOC guidance | none | no ledger row (not separately source-checked; mechanical checks only) |
| malware | Malware type definitions (ransomware, RAT, downloader/loader, infostealer) | sandbox / type | certain | CompTIA / ATT&CK software descriptions | none | no ledger row (not separately source-checked; mechanical checks only) |
| malware | IR phase order: containment → evidence → eradication → recovery → post-incident (IR rules) | mal-ransom / order, sandbox / respond | certain (as stated by the repo's IR rule table) | NIST SP 800-61, CompTIA 3.2/3.3 | none | A-9 verified; B-5 consistent with practice (convention) |
| malware | SMB audit log layout (time, client, user, op, path) | mal-ransom A | likely (generic table, not a Windows event display) | n/a: labelled "File server audit log" | Kept generic | no ledger row (not separately source-checked; mechanical checks only) |
| phishing | Received headers are prepended, newest first; the first hop your own MX recorded is the trustworthy origin | phish-headers origin | certain | RFC 5321 §4.4, RFC 5322 | kept | A-6, B-13 verified |
| phishing | Received line syntax `from X (Y [ip]) by Z with ESMTPS id …; date` | phish-headers A | likely | RFC 5321 §4.4 | kept | A-6, B-13 verified |
| phishing | ESMTPSA for authenticated submission | phish-headers A | likely | RFC 3848 | kept | no ledger row (not separately source-checked; mechanical checks only) |
| phishing | DMARC passes when SPF or DKIM passes with an identifier aligned (relaxed: same organizational domain) with header From | phish-headers dmarc, solver | certain | RFC 7489 §3.1, §4.2 | kept | B-28..B-31 verified |
| phishing | Authentication-Results field format (`spf=… smtp.mailfrom=…; dkim=… header.d=…; dmarc=… header.from=…`) | phish-headers A | likely | RFC 8601; Microsoft 365 and Gmail header samples | to verify the comment wording | B-28..B-31 verified |
| phishing | DKIM-Signature tags v, a, c, d, s, h, bh, b | phish-headers A | certain | RFC 6376 §3.5 | added | B-28..B-31 verified |
| phishing | p=quarantine published but delivered (phased enforcement) | phish-headers B title | likely | RFC 7489 (pct, local policy) | kept, explained in the exhibit title | no ledger row (not separately source-checked; mechanical checks only) |
| phishing | Link scanners prefetch URLs (false clicks) | phish-headers clicked | certain | vendor docs (Safe Links, URL Defense) | kept | no ledger row (not separately source-checked; mechanical checks only) |
| phishing | POST to the form means credentials submitted | phish-headers reset | likely (inference) | n/a | kept | no ledger row (not separately source-checked; mechanical checks only) |
| phishing | Disabling breached accounts is eradication | phish-headers order | likely | NIST SP 800-61r2 §3.3.4 | stated in the explanations | A-9 verified; B-54 verified |
| phishing | Double extension, HTML smuggling, encrypted archive, ISO with LNK, macro documents | phish-attach | certain | MITRE ATT&CK T1566.001, T1027.006 (HTML Smuggling), T1553.005 (MOTW bypass) | kept; no ATT&CK ids are shown | B-1, B-2 verified (ATT&CK v20.1) |
| phishing | ISO contents and Mark-of-the-Web | phish-attach reason | likely | Microsoft Nov 2022 update (CVE-2022-41091) | reworded | no ledger row (not separately source-checked; mechanical checks only) |
| phishing | Word AutoOpen; Excel Workbook_Open / Auto_Open | phish-attach B | likely | Microsoft VBA docs | fixed | no ledger row (not separately source-checked; mechanical checks only) |
| phishing | PE files begin with MZ | phish-attach B | certain | Microsoft PE format | kept | no ledger row (not separately source-checked; mechanical checks only) |
| phishing | Punycode `xn--` prefix | phish-url | certain | RFC 3492, RFC 5890 | kept; suffixes are illustrative, not real encodings | no ledger row (not separately source-checked; mechanical checks only) |
| phishing | Registered domain = last two labels | phish-url, solver | likely (simplification) | Public Suffix List | true for the reserved suffixes used; to verify wording | no ledger row (not separately source-checked; mechanical checks only) |
| phishing | Defanging hxxps / [.] | phish-url | certain | common practice | kept | no ledger row (not separately source-checked; mechanical checks only) |
| webapp | Apache/nginx combined log format (`ip - - [dd/Mon/yyyy:hh:mm:ss +zzzz] "GET path HTTP/1.1" status size "referer" "ua"`) | web-attacks, web-idor | certain | Apache mod_log_config, nginx log_format combined | kept | B-46 verified |
| webapp | sqlmap user agent `sqlmap/1.7.2` | web-attacks | likely | sqlmap docs (default UA is `sqlmap/<ver> (https://sqlmap.org)`) | to verify; the exact default UA string is longer | B-56 verified |
| webapp | Status vs size reasoning (WAF 403 block page, 500 on quote, large 200 = UNION data) | web-attacks | certain (as scenario logic) | n/a | kept | no ledger row (not separately source-checked; mechanical checks only) |
| webapp | Parameterized queries fix SQLi; output encoding fixes XSS; CSP, WAF and length limits are compensating | web-attacks, web-remed | certain | OWASP Cheat Sheets (SQLi Prevention, XSS Prevention) | kept | B-55 verified |
| webapp | IDOR = missing object-level authorization; fix = server-side ownership check | web-idor | certain | OWASP API1:2023 BOLA, OWASP Top 10 A01 | kept | B-55 verified |
| webapp | OWASP Top 10 2021: XSS under A03 Injection; IDOR, CSRF (CWE-352) and path traversal (CWE-22) under A01; SSRF under A10; missing cookie flags (CWE-614/1004) under A05 | web-remed owasp | likely | OWASP Top 10 2021 category CWE lists | to verify CWE-352, CWE-22, CWE-614 and CWE-1004 placement | B-55 verified |
| webapp | Clickjacking CWE-1021 under A04 Insecure Design | web-remed (no longer asked) | likely | OWASP Top 10 2021 A04 list | neutralized (WEB-A2) | B-55 verified |
| webapp | CVSS scores 9.8 / 6.1 / 6.5 / 6.5 / 4.3 / 8.6 / 7.5 / 4.3 | web-remed A | likely (typical, no vectors shown) | FIRST CVSS v3.1 calculator | kept; the exhibit shows no vectors, so no claim is checkable | B-17..B-21 verified |
| webapp | Anti-CSRF tokens and SameSite cookies; Secure and HttpOnly flags; frame-ancestors or X-Frame-Options; outbound allow-list for SSRF; canonicalize paths for traversal | web-remed fixes | certain | OWASP Cheat Sheets | kept | B-55 verified |
| webapp | JSON-only endpoint without X-Frame-Options is not clickjackable | web-remed fp-frame | likely | OWASP Clickjacking Defense Cheat Sheet | kept | B-55 verified |
| webapp | A WAF cannot enforce object ownership or CSRF tokens | web-remed interim | likely | general practice | stated in an explanation | no ledger row (not separately source-checked; mechanical checks only) |
| webapp | VM-1, VM-5, VM-6, VM-7, VM-8 | web-remed | n/a (project rule table) | docs/pbq-rules.md | cited | no ledger row (not separately source-checked; mechanical checks only) |

## Independent audit (3 December 2026)

Content changes made by the independent audit (details and severities in the "Independent audit" section of
`docs/pbq-build-log.md`). None of them changes a technical fact; they fix keys made ambiguous by prompt wording, Mixed-chain
collisions, giveaways, evidence references, hints and wording.

| Template | Version | What changed in the content |
|---|---|---|
| web-idor | 3→4 | plural wording |
| intel-actor | 4→5 | capability-task evidence |
| vuln-cred | 4→6 | agent and account tasks cite no evidence (premise questions) |
| phish-headers | 6→8 | classify-task evidence; variant-specific DMARC hints |
| siem-auth | 4→5 | class-task evidence |
| vuln-triage | 3→4 | plan-task evidence |
| ir-cloud | 6→7 | control prompt states the Exhibit C constraint; benign explanation |
| intel-attack | 5→6 | tactic hint shown only when its row is shown |
| intel-feed | 5→6 | the stale indicator is an old hash half the time; explanation wording |
| fw-rules | 3→4 | fix task scoped to "Required behaviour"; Mixed-chain host collision |
| fw-egress | 4→5 | variant-specific reason; benign prompt wording |
| fw-segment | 4→5 | benign prompt wording |
| mal-ransom | 4→5 | benign prompt wording |
| vuln-controls | 1→2 | Exhibit A covers the year's incident reviews |
| siem-beacon | 4→5 | Mixed-chain host collision |
| phish-url | 5→6 | phantom option reworded |
| mal-static | 4→5 | absolute claim softened; walkthrough; acronym case |
| siem-dns | 4→5 | hint wording |
| recon-scan | 4→5 | servers on their own subnet |
| recon-nmap | 4→5 | reasons name the host |
| recon-surface | 4→5 | reason names the host; "points" instead of "delegates" |

Second-audit key review (Phase E, 3 December 2026). Details and regression tests: `docs/pbq-build-log.md`, Phase E
changes. Only E-5 changes which option is keyed; the others fix explanations, exhibit consistency or wording.

| Template | Version | What changed in the content |
|---|---|---|
| ir-cloud | 7→8 | benign-alert distractor and attacker city (E-1, E-2) |
| recon-nmap | 5→6 | database-host distractor explanation (E-3) |
| fw-segment | 5→6 | correct-option explanation names the Management admin path (E-4) |
| vuln-controls | 2→3 | detection-gap key drawn from the incident's own detectors; new EDR mass-encryption control (E-5) |
| phish-attach | 5→6 | exception-covered attachments take names that fit the exception (E-6) |
| mal-ransom | 5→6 | timeline order, archive renames and "every few hours" job (E-7) |
| siem-beacon | 5→6 | hosts with no sessions explained as such (E-8) |
| siem-dns | 5→6 | hosts with no queries explained as such (E-9) |
| intel-feed | 6→7 | "1 day" singular (L-E1) |
| phish-url | 6→7 | "URL shortener" case (L-E2) |
| recon-surface | 5→6 | source-mapping reasons read "Use …" (L-E3) |
| web-attacks | 4→5 | scanner sentence only when the scanner is logged (L-E4) |
| web-remed | 4→5 | WAF-blocked SQL injection keyed "unconfirmed, retest with the scanner allow-listed"; new anchored task (E-10, high) |
| vuln-controls | 3→4 | detection-gap task is select-all with a defined correct set; sharper incident texts (E-11) |
| vuln-triage | 4→5 | remediation policy stated in Exhibit C, varied by seed (exposure, criticality, known-exploited first) (E-12) |
| win-service | 6→7 | signals keyed only when they distinguish the rogue from the approved services (E-13) |
| intel-actor | 5→6 | capability tiers stated in Exhibit C; task orders the incidents shown (E-14) |

### Convention-dependent answers (tag: convention)

Each of these answers follows a convention rather than a universal fact. The governing rule is stated in the task or its
explanation, and each is listed for a human in `docs/pbq-human-review.md`.

| Tag | Item | Where | Rule stated | Check against |
|---|---|---|---|---|
| convention | Isolate with EDR (host stays powered, memory kept) before capturing memory | ir-p0, ir-cloud, mal-ransom, win-service sequencing tasks | IR-1, IR-3, IR-4 in the prompt | NIST SP 800-61; CompTIA CS0-003 objectives |
| convention | Volatility order places temporary files and swap after RAM and before disk | ir-p0 volatility task | IR rule table (RFC 3227 tiers) | RFC 3227 |
| convention | Dwell time = first attacker activity to detection | ir-metrics | definition in Exhibit B | CompTIA CS0-003 objectives |
| convention | Capability tiers (Tier 1 public tools … Tier 4 custom tooling and long, quiet access; insiders untiered) | intel-actor capability task | definitions in Exhibit C | CompTIA CS0-003 objectives (types listed, not ranked) |
| convention | Remediation priority policy: exposure-first, criticality-first or known-exploited-first | vuln-triage first and rank tasks | the policy lines in Exhibit C | CompTIA CS0-003 objectives 2.3 (prioritization factors, no single order) |
| convention | Strategic / operational / tactical intelligence by audience and content | intel-feed types task | definitions in the reason | CompTIA CS0-003 objectives |
| convention | A government CERT advisory on a public website is open source | intel-feed sources task | "publicly available to anyone" | CompTIA CS0-003 objectives |
| convention | Awareness training is an operational control | vuln-controls type task | CT-3 | CompTIA CS0-003 objectives |
| convention | A stand-in for a fix that cannot be applied yet is compensating, even though it also blocks | vuln-controls, vuln-triage, web-remed | CT-1, VM-6 | CompTIA CS0-003 objectives |
| convention | Phishing response order: preserve, contain (block and purge), reset, then training | phish-headers order task | IR-3, IR-1, IR-6 in the prompt | NIST SP 800-61 |
| convention | CNAME requests counted as a tunneling tell, next to label length and uniqueness | siem-dns signals task | reason names TXT, NULL and CNAME | tool documentation for common DNS tunneling tools |

## To verify (exact items)

Check each against the named primary source (Microsoft docs, MITRE ATT&CK, FIRST, RFCs, tool documentation, CompTIA
objectives). Report results by editing this list and the template, then bump the template version.

1. **shared**: Control classifications in rules/controls.ts: MFA, account lockout and DLP blocking as preventative/technical; SIEM alert, FIM and IDS as detective/technical; daily SOC log review as detective/operational; restore from backup and reimaging as corrective; WAF rule and VLAN isolation for an unpatchable system as compensating (CT-1); password policy, vendor risk assessment and AUP as managerial; awareness training as operational.
2. **shared**: Risk responses: an insurance policy or a provider contract as transfer; shutting down a service as avoid; a documented, time-limited exception as accept; closing a finding with no recorded decision as "not a valid response" (RR-2).
3. **shared**: Whether CompTIA material uses "Responsive" as a control function distinct from corrective (vuln-controls does not offer it).
4. **shared**: Security 4697 and System 7036 titles and logs (also in docs/audit/windows.md).
5. **siem**: Logon_Type recorded in 4625 events for failed RDP logons with Network Level Authentication enabled (3 or 10).
6. **siem**: `nltest /dclist:` with an empty domain name works as shown.
7. **siem**: NTP default maximum poll interval of 1024 s and the 76-byte IPv4 packet size.
8. **siem**: Bacula File Daemon default port 9102.
9. **siem**: iodine's default record type (NULL) and the record types dnscat2 supports.
10. **siem**: Chromium's random-hostname start-up probes (length 7–15, NXDOMAIN expected).
11. **recon**: The nmap-services names for 4444/tcp (krb524) and 8888/tcp (sun-answerbook).
12. **recon**: The current Nmap normal-output line "Not shown: N closed tcp ports (reset)".
13. **recon**: smb-protocols output: printed under "Host script results:", and the dialect formatting (2.0.2 / 2.02 / 2:0:2).
14. **recon**: That SQL Server always encrypts the login packet, even when encryption is not forced.
15. **recon**: The Nmap -sT teardown: a client ACK followed by RST-ACK. Also whether Nmap SYN-scan probes use window 1024.
16. **recon**: The nmap -sV version string for SQL Server 2019 RTM. The exhibit shows "15.00.2000"; Nmap may print "15.00.2000.00; RTM".
17. **windows**: Security event 4697: exact title "A service was installed in the system", logged in Security, and the subcategory that must be enabled (Audit Security System Extension).
18. **windows**: System event 7036 message format "The %1 service entered the %2 state." (source Service Control Manager).
19. **windows**: On current Windows 10/11 and Server 2019+, is taskhostw.exe's parent the Schedule service's svchost.exe (`-k netsvcs -p -s Schedule`)? The exhibit shows it under the generic netsvcs instance (WIN-A18).
20. **windows**: wininit.exe and winlogon.exe show non-existent PPIDs (the exited smss child instances), and explorer.exe has an exited userinit.exe parent.
21. **windows**: Default ACLs on C:\ProgramData subfolders, C:\Windows\Temp and C:\Users\Public\Libraries let standard users create files.
22. **vuln**: CVSS v3.1 AV:A definition: does "same network segment" fairly paraphrase "bound to the network stack but limited at the protocol level to a logically adjacent topology"?
23. **vuln**: Ubuntu 22.04 default banners: `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.N`, `nginx/1.18.0 (Ubuntu)`, and Exim's `220 <host> ESMTP Exim 4.95 Ubuntu <date>`.
24. **vuln**: Ubuntu 22.04 package base versions listed in the content table.
25. **vuln**: Whether Ubuntu's php8.1 X-Powered-By header includes the Debian revision. If it does not, PHP could come back as a banner finding.
26. **vuln**: Whether the CS0-003 objectives' "inhibitors to remediation" list matches the interim reason's list (it may be CS0-002 wording).
27. **vuln**: Policy question (VULN-A1): should known exploitation (KEV) on an internal asset outrank an unexploited internet-facing one?
28. **intel**: ATT&CK tactic TA0005: current name ("Defense Evasion" vs "Stealth").
29. **intel**: ATT&CK tactic TA0112: does it exist, and is it named "Defense Impairment"?
30. **intel**: ATT&CK technique T1685.005: does it exist, with the name "Disable or Modify Tools: Clear Windows Event Logs"?
31. **intel**: ATT&CK technique T1070.001 (Indicator Removal: Clear Windows Event Logs): revoked or still current?
32. **intel**: Names and tactics of the distractor techniques in constants/attack.ts (T1027, T1110.001, T1110.003, T1136, T1543.003, T1547.001, T1021.002, T1041, T1190, T1566.002) against the current ATT&CK Enterprise matrix.
33. **intel**: TLP 2.0 wording for RED ("individual recipients only, no further disclosure") and AMBER ("organization and its clients, need-to-know") against first.org/tlp.
34. **ir**: CS0-003 4.2 metric names: whether exam items use "mean time to respond" for the interval this template calls "time to contain" (both are defined in Exhibit B, so no key depends on it).
35. **ir**: RFC 3227 §2.1 tier list as worded in `VOLATILITY` (rules/ir.ts): memory, process table and network state share one tier.
36. **firewall**: That the CS0-003 exam treats "first match wins + implicit deny" as the default model for firewall PBQs (check CompTIA sample PBQs).
37. **firewall**: That 8443 as the app-tier API port is acceptable: it is a convention, so confirm nothing in the objectives expects a different port.
38. **malware**: CISA #StopRansomware Guide wording for "isolate impacted systems immediately", cited in the mal-ransom order reason.
39. **malware**: UPX stub import list for 32-bit PE (LoadLibraryA, GetProcAddress, VirtualProtect, ExitProcess, sometimes VirtualAlloc/VirtualFree).
40. **malware**: The entropy threshold (~7.5) used to call a section compressed or encrypted.
41. **malware**: BitBlt/GetDC as a screen-capture indicator: acceptable, but it is also common in benign GUI code.
42. **malware**: Whether CompTIA expects memory capture before or after network isolation when the threat is active. The repo's rule table (IR-3 note, CISA guidance) puts non-destructive isolation first.
43. **phishing**: Authentication-Results comment wording: Microsoft 365 writes `spf=pass (sender IP is x.x.x.x)`; check whether `dmarc=fail (p=quarantine)` matches any real MTA, or use `action=quarantine` (Microsoft) or `(p=QUARANTINE sp=… dis=…)` (Google).
44. **phishing**: NIST SP 800-61r2 §3.3.4: eradication includes "disabling breached user accounts" (used to order the password reset after containment).
45. **phishing**: MOTW: confirm the Nov 2022 Windows update stopped ISO/IMG contents from losing Mark-of-the-Web.
46. **phishing**: Excel macro auto-run names: Workbook_Open (ThisWorkbook) and Auto_Open.
47. **phishing**: RFC 7489 relaxed alignment uses the organizational domain (the Public Suffix List). The templates approximate it with the last two labels, which is correct for `.example`, `.test`, `.invalid` and `example.com`.
48. **webapp**: OWASP Top 10 2021 CWE mappings: CWE-352 (CSRF) and CWE-22 (path traversal) in A01; CWE-614 and CWE-1004 (cookie flags) in A05; CWE-1021 in A04.
49. **webapp**: sqlmap's default User-Agent string (the exhibit shows `sqlmap/1.7.2`; the real default may include ` (https://sqlmap.org)`). Consider showing the full form.
50. **webapp**: Typical CVSS v3.1 base scores used for each finding class (no vectors are shown, so this is realism only).

## Earlier source-check notes (2 December 2026, not re-verified in this audit)

An earlier session recorded the checks below. This audit (3 December 2026) could not browse and did not repeat them; where they conflict with CS0-003 material (ATT&CK v20 naming) the content was neutralized instead of relying on them. Treat every "Confirmed" here as a claim to re-check, not as verification.

| Area | Source | Result |
|---|---|---|
| Windows Security event titles 4624, 4625, 4648, 4672, 4688, 4697, 4698, 4720, 4732, 4740, 4768, 4769, 4776, 1102; logon types 2, 3, 10 | Microsoft Learn, "Advanced security auditing" event pages (`learn.microsoft.com/.../auditing/event-NNNN`) | Confirmed word for word. |
| Sysmon 1, 3, 11, 13, 22 | Microsoft Learn, Sysinternals Sysmon page | Confirmed (Microsoft's names: Process creation, Network connection, FileCreate, RegistryEvent (Value Set), DNSEvent (DNS query)). |
| PowerShell 4104 script block logging | Microsoft Learn, about_Logging_Windows | Confirmed. |
| System 7036 | Microsoft TechNet "Event ID 7036 — Basic Service Operations" | Confirmed ("The %1 service entered the %2 state."). |
| System 7045 | Third-party only (ManageEngine KB, LogRhythm) | Not on a Microsoft page; Windows itself logs "A service was installed in the system." Secondary source. |
| ATT&CK tactics and techniques | MITRE `attack-stix-data` enterprise bundle v20.1 and attack.mitre.org | **Changed.** v20 renamed TA0005 to Stealth, added TA0112 Defense Impairment, and revoked T1070.001 in favour of T1685.005 "Disable or Modify Tools: Clear Windows Event Logs" (Defense Impairment). Constants and intel/attackMap updated. All other technique ids, names and tactics confirmed. |
| CVSS v3.1 weights, Roundup, qualitative ratings, Exploit Code Maturity in the Temporal group | FIRST CVSS v3.1 specification document | Confirmed. |
| TLP 2.0 definitions | FIRST, first.org/tlp | Confirmed (RED individual recipients only; AMBER+STRICT organization only; AMBER organization and its clients, need-to-know; GREEN community, not public channels; CLEAR no limit). |
| OWASP Top 10 mappings | OWASP Top 10 source repository (2021 and 2025 category pages) | Confirmed for 2021: CWE-22, CWE-352 and CWE-639 (IDOR) in A01; CWE-79 and CWE-89 in A03; CWE-614 and CWE-1004 in A05; SSRF is A10. Note: the 2021 list is now superseded by **OWASP Top 10:2025**, where SSRF (CWE-918) moved into A01 Broken Access Control. Templates name categories without a year, so no change was made. |
| Order of volatility | RFC 3227 section 2.1 | **Changed.** RFC 3227 puts memory, the process table and network state in one tier. The volatility task used to make students order "RAM" before "network connections and processes"; they are now one item, and the list follows the RFC tiers through to archival media. |
| IR lifecycle | NIST CSRC, SP 800-61 | Rev. 2 phases kept (the CySA+ lifecycle). Rev. 3 (final, April 2025) supersedes Rev. 2 and maps incident response onto the CSF 2.0 functions; the concept card now says so. |
| Nmap service names and `smb-protocols` output | Nmap `nmap-services`, `scripts/smb-protocols.nse`, `nselib/smb2.lua` (master) | Service names confirmed. **Changed:** current Nmap prints SMB2/3 dialects as `2.0.2 … 3.1.1` (not the old `3:1:1`), and a host with SMBv1 also lists its SMB2/3 dialects. recon/nmapBaseline updated. |
| Pyramid of Pain | David J Bianco, "The Pyramid of Pain" (2013) | Confirmed: hash values, IP addresses, domain names, network/host artifacts, tools, TTPs. |
| Cyber Kill Chain | Lockheed Martin page and secondary sources | Seven phases confirmed. |
| Diamond Model | Caltagirone, Pendergast and Betz (2013, DTIC ADA586960), via search | Adversary, capability, infrastructure, victim confirmed (secondary summary). |
| Windows process parents | SANS "Hunt Evil" poster (copies found by search; sans.org not reachable) | **Changed.** wininit.exe and winlogon.exe are started by smss.exe instances that exit, so their PPIDs match no live process. windows/procTree now shows them that way and no longer asks for winlogon.exe's parent; the concept card explains it. |
| Received headers | RFC 5321 trace behaviour | **Changed wording:** each hop adds its Received header above the existing ones (was "added top-down"). |
| Unquoted service path card | (bug) | **Fixed:** a missing escape rendered `C:\Program.exe` as "C:Program.exe". |
| CompTIA CySA+ domains | Third-party summaries (comptia.org renders its exam page in script) | CS0-004 has replaced CS0-003 (third-party reports put the change in mid-2026). The four domain names are unchanged, so the PBQ tags are still correct; weights are not used. The CySA+ Study page still says CS0-003. |

Still not checked against a primary source: magic-byte values (standard, unchanged), threat-actor capability ranking and insider indicators (judgment items), impossible-travel threshold and IR SLA targets (scenario policy), Debian revision strings (fictional), attachment and URL technique lists (descriptive).

## Windows event IDs (`shared/pbq/constants/windows.ts`)

| Log | ID | Meaning | Used in |
|---|---|---|---|
| Security | 4624 | An account was successfully logged on | siem/authAttack, windows/psPersistence, windows/servicePersist |
| Security | 4625 | An account failed to log on | siem/authAttack |
| Security | 4648 | A logon was attempted using explicit credentials | (constants table only) |
| Security | 4672 | Special privileges assigned to new logon | windows/psPersistence |
| Security | 4688 | A new process has been created | windows/psPersistence |
| Security | 4697 | A service was installed in the system | windows/servicePersist |
| Security | 4698 | A scheduled task was created | windows/psPersistence |
| Security | 4720 | A user account was created | windows/psPersistence |
| Security | 4732 | A member was added to a security-enabled local group | windows/psPersistence |
| Security | 4740 | A user account was locked out | (constants table only) |
| Security | 4768 | A Kerberos authentication ticket (TGT) was requested | (constants table only) |
| Security | 4769 | A Kerberos service ticket was requested | siem/authAttack |
| Security | 4776 | The computer attempted to validate the credentials for an account | (constants table only) |
| Security | 1102 | The audit log was cleared | intel/attackMap |
| System | 7045 | A service was installed in the system | windows/psPersistence |
| System | 7036 | A service entered the running or stopped state | windows/servicePersist |
| PowerShell | 4104 | Script block logging | windows/psPersistence |
| Sysmon | 1 | Process creation | (constants table only) |
| Sysmon | 3 | Network connection | (constants table only) |
| Sysmon | 11 | File created | (constants table only) |
| Sysmon | 13 | Registry value set | windows/psPersistence |
| Sysmon | 22 | DNS query | (constants table only) |

Logon types: 2 = Interactive, 3 = Network, 10 = RemoteInteractive (used in siem/authAttack, windows/psPersistence).

## MITRE ATT&CK (`shared/pbq/constants/attack.ts`)

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. ATT&CK content © The MITRE Corporation, used under its terms of use.

Tactic order: Reconnaissance (TA0043), Resource Development (TA0042), Initial Access (TA0001), Execution (TA0002), Persistence (TA0003), Privilege Escalation (TA0004), Stealth (TA0005), Defense Impairment (TA0112), Credential Access (TA0006), Discovery (TA0007), Lateral Movement (TA0008), Collection (TA0009), Command and Control (TA0011), Exfiltration (TA0010), Impact (TA0040).

| Technique | Name | Tactics | Used in |
|---|---|---|---|
| T1595 | Active Scanning | Reconnaissance | intel/attackMap |
| T1566.001 | Phishing: Spearphishing Attachment | Initial Access | intel/attackMap |
| T1566.002 | Phishing: Spearphishing Link | Initial Access | intel/attackMap (distractor pool for technique matching) |
| T1190 | Exploit Public-Facing Application | Initial Access | intel/attackMap (distractor pool for technique matching) |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Execution | intel/attackMap |
| T1204.002 | User Execution: Malicious File | Execution | intel/attackMap (distractor pool for technique matching) |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Execution, Persistence, Privilege Escalation | intel/attackMap |
| T1543.003 | Create or Modify System Process: Windows Service | Persistence, Privilege Escalation | intel/attackMap (distractor pool for technique matching) |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence, Privilege Escalation | intel/attackMap (distractor pool for technique matching) |
| T1136 | Create Account | Persistence | intel/attackMap (distractor pool for technique matching) |
| T1685.005 | Disable or Modify Tools: Clear Windows Event Logs | Defense Impairment | intel/attackMap |
| T1027 | Obfuscated Files or Information | Stealth | intel/attackMap (distractor pool for technique matching) |
| T1110.001 | Brute Force: Password Guessing | Credential Access | intel/attackMap (distractor pool for technique matching) |
| T1110.003 | Brute Force: Password Spraying | Credential Access | intel/attackMap (distractor pool for technique matching) |
| T1003.001 | OS Credential Dumping: LSASS Memory | Credential Access | intel/attackMap |
| T1046 | Network Service Discovery | Discovery | intel/attackMap (distractor pool for technique matching) |
| T1021.001 | Remote Services: Remote Desktop Protocol | Lateral Movement | intel/attackMap |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | Lateral Movement | intel/attackMap (distractor pool for technique matching) |
| T1071.001 | Application Layer Protocol: Web Protocols | Command and Control | intel/attackMap |
| T1105 | Ingress Tool Transfer | Command and Control | intel/attackMap (distractor pool for technique matching) |
| T1041 | Exfiltration Over C2 Channel | Exfiltration | intel/attackMap (distractor pool for technique matching) |
| T1567 | Exfiltration Over Web Service | Exfiltration | intel/attackMap |
| T1486 | Data Encrypted for Impact | Impact | intel/attackMap |

Kill Chain phases: Reconnaissance, Weaponization, Delivery, Exploitation, Installation, Command and control, Actions on objectives. Diamond Model vertices: Adversary, Capability, Infrastructure, Victim. Note: intel-attack maps T1053.005 (Scheduled Task) to Persistence when the task relaunches code at logon; ATT&CK lists Execution, Persistence and Privilege Escalation for it.

## Ports and services (`shared/pbq/constants/ports.ts`)

| Port | Proto | Nmap service | Insecure note | Replacement |
|---|---|---|---|---|
| 21 | tcp | ftp | FTP sends credentials and data in clear text | SFTP or FTPS |
| 22 | tcp | ssh |  |  |
| 23 | tcp | telnet | Telnet sends credentials and sessions in clear text | SSH |
| 25 | tcp | smtp |  |  |
| 53 | udp | domain |  |  |
| 69 | udp | tftp | TFTP has no authentication at all | SFTP or SCP |
| 80 | tcp | http |  |  |
| 123 | udp | ntp |  |  |
| 135 | tcp | msrpc |  |  |
| 139 | tcp | netbios-ssn |  |  |
| 161 | udp | snmp | SNMP v1/v2c uses clear-text community strings | SNMPv3 with authPriv |
| 389 | tcp | ldap |  |  |
| 443 | tcp | https |  |  |
| 445 | tcp | microsoft-ds |  |  |
| 636 | tcp | ldapssl |  |  |
| 1433 | tcp | ms-sql-s |  |  |
| 3306 | tcp | mysql |  |  |
| 3389 | tcp | ms-wbt-server |  |  |
| 5432 | tcp | postgresql |  |  |
| 5900 | tcp | vnc |  |  |
| 8080 | tcp | http-proxy |  |  |

## CVSS v3.1 (`shared/pbq/engines/cvss.ts`)

Weights: AV N 0.85 / A 0.62 / L 0.55 / P 0.2; AC L 0.77 / H 0.44; PR N 0.85, L 0.62 (0.68 scope changed), H 0.27 (0.5 scope changed); UI N 0.85 / R 0.62; C/I/A H 0.56 / L 0.22 / N 0. Impact and Roundup per the v3.1 specification. Tested vectors: 9.8, 10.0, 7.8, 8.8, 6.1, 9.9, 8.1 and 0.0 as listed in the spec. Vectors per finding type are in vuln/triage.ts (KINDS).

## Output formats imitated

- Linux auth.log sshd lines (`Mmm dd HH:MM:SS host sshd[pid]: Failed|Accepted password for USER from IP port N ssh2`) and sudo lines: siem/authAttack.
- Apache/nginx combined log format: webapp/accessLog.
- Nmap normal output (`Nmap scan report for`, `Host is up`, `Not shown: N closed tcp ports (reset)`, PORT/STATE/SERVICE/VERSION columns, `smb-protocols` script lines including `NT LM 0.12 (SMBv1) [dangerous, but default]` and dialects `2.0.2`…`3.1.1`, `Nmap done`) and grepable output (`Host: … Ports: port/state/proto//service//version/`): recon/nmapBaseline. The `Starting Nmap … ( https://nmap.org )` banner is omitted because exhibits may contain only reserved domains.
- Email headers: Received lines, `Authentication-Results` with spf/dkim/dmarc and header.from: phishing/headerScope.
- Windows events, firewall logs, flow logs, EDR timelines, proxy logs, DNS logs, sandbox reports, scanner exports and CMDB tables are shown as clearly labelled generic SIEM/console tables, not imitations of a specific product.
- Payloads are textbook, inert strings: SQLi (`'`, `' OR '1'='1`, `UNION SELECT username,password FROM users--`), XSS (`<script>alert(1)</script>`, `"><img src=x onerror=alert(1)>`), traversal (`../../../../etc/passwd`), a truncated base64 PowerShell fragment and an `IEX (New-Object Net.WebClient).DownloadString(...)` cradle pointing at a `.test`/`.invalid` domain. Hashes are generated hex and fictional.

## Concept cards (`shared/pbq/concepts.ts`)

- **Brute force followed by success** (`brute-force-success`): Many failed logons for one account from one source, then a success from the same source, is the classic sign that a password was guessed. The success is the event that matters: it marks the start of unauthorized access and the time to scope from.
- **Password spraying** (`password-spray`): One or two attempts against many accounts from the same source, usually with a common password, avoids lockout thresholds. Look for one source touching many usernames with few attempts each, rather than many attempts on one account.
- **True vs false positive** (`false-positive-triage`): An alert is a false positive when the activity it flags is benign, for example a scanner, a backup job or a user mistyping a password. Confirm by correlating with known-good sources, schedules and change records before escalating or closing.
- **Correlating across log sources** (`log-correlation`): Join events by a shared field (source IP, account, host, session) and order them by time in one zone. A single log rarely proves an attack; the sequence across sources does.
- **Time zone normalization** (`time-normalization`): Logs from different systems often record local time with an offset. Convert every timestamp to UTC before ordering events, otherwise the sequence (and Patient Zero) can be wrong.
- **C2 beaconing** (`beaconing`): Malware often calls home at a regular interval with small jitter and similar byte counts. Regularity across hours, not volume, is the signal; browsers and updates are bursty and irregular.
- **Prioritizing alerts** (`alert-priority`): Rank by impact and confidence: confirmed success on a critical asset beats failed attempts, and activity still in progress beats activity that has stopped.
- **CVSS v3.1 base score** (`cvss-base`): The base score combines exploitability (attack vector, complexity, privileges required, user interaction) with impact (confidentiality, integrity, availability) and scope. It describes the vulnerability, not your environment.
- **Risk-based prioritization** (`risk-prioritization`): Severity alone is not priority. Combine the CVSS score with exploit availability, exposure (internet-facing or internal), and asset criticality. A known-exploited flaw on an exposed critical server outranks a higher score on an isolated test box.
- **Scanner false positives** (`vuln-false-positive`): Scanners often infer a vulnerability from a version banner. A backported patch, a compensating configuration or a credentialed check showing the fixed package means the finding is a false positive; document and suppress it with evidence.
- **Remediation vs compensating control** (`compensating-control`): Remediation removes the flaw (patch, upgrade, configuration change). A compensating control reduces risk when remediation is not possible yet (segmentation, WAF rule, disabling a feature) and must be tracked until the fix lands.
- **First-match rule processing** (`firewall-rule-order`): Most firewalls evaluate rules top-down and apply the first match. A broad rule above a specific one shadows it. To find which rule handled traffic, walk the table in order and stop at the first rule whose source, destination, port and protocol all match.
- **Least-privilege firewall rules** (`least-privilege-rules`): Allow only the sources, destinations and ports a service needs, and end with an explicit deny. "Any" in the source or service field of an allow rule is the usual cause of over-permissive access.
- **Network segmentation** (`segmentation`): Zones separate systems by trust: internet, DMZ, app tier, database tier, users, management, guests, with an allow list of flows between them, so databases are reachable only from the app tier and admin access only from a jump host. Segmentation also contains incidents: a host-specific deny placed above the rules it must override cuts off a compromised host without touching unrelated services.
- **SPF, DKIM and DMARC** (`email-auth`): SPF checks the sending IP against the envelope domain; DKIM checks a signature for the signing domain; DMARC passes only when SPF or DKIM passes AND that domain aligns with the visible From domain.
- **Reading the Received chain** (`received-chain`): Each hop adds its Received header above the ones already there, so the bottom one is closest to the sender. The first external hop that your own servers recorded is the most trustworthy origin IP.
- **Scoping a phishing campaign** (`phish-scope`): Affected users are those who received the message; at risk are those who clicked or opened an attachment; confirmed compromise needs evidence such as credential submission or a process launch on the device.
- **Insecure protocols** (`insecure-protocols`): Telnet, FTP, TFTP, SNMP v1/v2c and SMBv1 send credentials or data in clear text or have known design weaknesses. Replace them with SSH, SFTP/FTPS, SNMPv3 and SMBv3, or restrict them to isolated management networks.
- **Reading Nmap output** (`nmap-reading`): Each host block lists port/protocol, state (open, closed, filtered) and the service. With -sV the version column shows the banner Nmap identified. Filtered means a firewall dropped the probe; it does not prove the service is absent.
- **Active vs passive reconnaissance** (`active-passive`): Active techniques send packets to the target (port scans, banner grabbing) and can be detected. Passive techniques use third-party data (DNS records, certificate logs, search engines) and do not touch the target.
- **Rogue services** (`rogue-service`): A service that is not on the approved baseline for a host, especially on an unusual port or with a remote-access banner, may be an unauthorized install or attacker persistence and should be investigated.
- **SQL injection in logs** (`sqli`): Quotes, comments (--), UNION SELECT and boolean tests (OR 1=1) in parameters indicate SQL injection attempts. A 200 response with a much larger size than normal suggests data was returned; a 403 or 500 suggests it was blocked or failed.
- **Cross-site scripting** (`xss`): Script tags, event handlers (onerror=) or javascript: URLs in parameters are XSS attempts. Output encoding fixes the cause; a WAF rule or CSP is a compensating control.
- **Directory traversal** (`traversal`): Sequences such as ../ or encoded %2e%2e%2f try to escape the web root. A 200 with a response size matching a system file indicates success; canonicalize paths and allow-list files to fix it.
- **Status codes and response size** (`web-status-size`): Status alone is not proof: a 200 may be a generic error page. Compare response size with the normal size for that page; an unusual size on a 200 is the stronger signal of success.
- **Encoded PowerShell** (`encoded-powershell`): powershell.exe with -enc/-EncodedCommand, -nop, -w hidden or a download cradle (IEX, DownloadString) launched by an Office application or script host is a strong execution indicator. Script block logging (4104) shows the decoded content.
- **Persistence mechanisms** (`persistence`): Scheduled tasks (4698), new services (7045), Run keys (Sysmon 13) and new accounts (4720) let an attacker survive reboots. Find them, remove them during eradication, and check for more than one.
- **Lateral movement** (`lateral-movement`): Network logons (type 3) with administrative rights to several hosts in a short time, often followed by remote service creation (7045), show an attacker moving between systems with stolen credentials.
- **Account creation and group changes** (`account-manipulation`): A new account (4720) quickly added to a privileged local group (4732) outside change control is a common persistence and privilege escalation step.
- **Mapping to ATT&CK** (`attack-mapping`): Tactics are the adversary goal (why); techniques are how. Map observed behaviour to the technique that describes it, then read off its tactic. One technique can serve more than one tactic.
- **Cyber Kill Chain order** (`kill-chain`): Reconnaissance, weaponization, delivery, exploitation, installation, command and control, actions on objectives. Ordering events this way shows where a defence could have broken the chain.
- **Diamond Model** (`diamond-model`): Every intrusion event has four vertices: adversary, capability (tools, malware), infrastructure (IPs, domains) and victim. Pivoting from one vertex to another finds related activity.
- **IOC matching and false positives** (`ioc-matching`): A match against a feed is only as good as the indicator. Shared hosting IPs, popular domains and expired indicators produce false positives; check context and age before acting.
- **Classifying malware by behaviour** (`malware-type`): Ransomware encrypts and leaves notes, a RAT gives interactive remote control, a downloader fetches further payloads, a keylogger or infostealer collects credentials, a worm spreads by itself.
- **Extracting IOCs** (`ioc-extraction`): Useful IOCs are specific: file hashes, C2 domains and IPs actually contacted by the sample, mutexes and dropped file paths. Legitimate services the sample also touched (time servers, OS update sites) are not IOCs.
- **Exfiltration indicators** (`exfiltration`): Large or steady outbound transfers to unfamiliar destinations, especially outside business hours or over unusual protocols, indicate data leaving. Compare bytes out with bytes in.
- **IR lifecycle** (`ir-lifecycle`): NIST SP 800-61 Rev. 2 phases: preparation; detection and analysis; containment, eradication, and recovery; post-incident activity. Contain before you eradicate, and eradicate before you restore. (Rev. 3, 2025, maps the same work onto the CSF 2.0 functions.)
- **Containment vs eradication** (`containment-vs-eradication`): Containment limits spread (isolate the host, disable the account, block the IP). Eradication removes the cause (delete persistence, remove malware, patch). Recovery returns systems to service and monitors them.
- **Finding Patient Zero** (`patient-zero`): The first host to show the initial-access event, after timestamps are normalized to one zone, is Patient Zero. Later hosts usually show lateral-movement artifacts that point back to it.
- **Order of volatility** (`order-of-volatility`): Collect the most volatile evidence first (RFC 3227): CPU registers and cache; memory, which holds the process table, routing and ARP caches and network state; temporary files; disk; remote logs; then archival media.
- **Chain of custody** (`chain-of-custody`): Every transfer of evidence is recorded: who, when, why, and a hash proving it did not change. A gap or a missing hash can make evidence inadmissible.
- **Regular expressions for log searches** (`regex-filtering`): SIEM searches and grep use regular expressions to match patterns rather than fixed strings. ^ and $ anchor the start and end, [a-z0-9]{36,} means 36 or more of those characters, and a literal dot must be escaped as \. because . matches any character. Test a pattern against the whole log: it must catch every malicious line and none of the benign ones.
- **Data exfiltration in flow logs** (`data-exfiltration`): Flow and session logs count bytes in each direction. Normal browsing downloads (large bytes_in); exfiltration uploads (large bytes_out) to a destination with no business reason, often from a host that already shows C2. Unusual volume, odd hours and undocumented destinations raise the priority.
- **DNS tunneling** (`dns-tunneling`): Tools hide data in DNS names: long, random-looking labels that never repeat, under one domain the operator controls, often asking for TXT, NULL or CNAME records that can carry replies. Reputation and telemetry services also use hashed labels, so check documented services first. Sinkhole the domain and force DNS through internal resolvers.
- **Reading packet captures (TCP flags)** (`packet-analysis`): tcpdump flags: [S] SYN, [S.] SYN-ACK, [.] ACK, [P.] data, [R] reset. A SYN-ACK reply means open, a reset means closed, no reply means filtered. A SYN scan (nmap -sS) answers the SYN-ACK with a reset; a connect scan (-sT) completes the handshake, then resets.
- **Detecting port scans** (`scan-detection`): Many connection attempts from one source in seconds, mostly dropped, is a scan. Vertical scans try many ports on one host; horizontal sweeps try one port on many hosts. Approved scanners, monitoring and backup agents look similar, so check documented sources, then see which probes were accepted.
- **External attack surface** (`attack-surface`): Compare what passive sources (certificate transparency, passive DNS) reveal with the asset inventory. Unlisted hosts are shadow IT with no owner or patching. A CNAME pointing to a provider resource that no longer exists is dangling: whoever claims it can serve content under your name, so remove the record.
- **Unquoted service paths** (`unquoted-path`): If a service path contains spaces and is not in quotes, Windows tries each space-separated prefix as a program (C:\Program.exe first). A user who can write to one of those folders gets code run with the service account, often LocalSystem. Quote the path and restrict folder permissions.
- **Process tree anomalies** (`process-tree`): Core Windows processes have fixed locations and parents: services.exe starts svchost.exe, wininit.exe starts lsass.exe and services.exe, all from System32; wininit.exe and winlogon.exe come from smss.exe instances that exit. A system name in the wrong folder, a web server spawning a shell, or anything dumping LSASS memory stands out once you know the normal tree.
- **Credentialed scanning** (`credentialed-scan`): An unauthenticated scan judges only what services reveal over the network, such as banners. A credentialed scan (or an agent) logs on and reads installed package versions and settings, confirming or clearing banner findings and finding local flaws. Use a dedicated least-privilege account with a vaulted secret.
- **Pyramid of Pain** (`pyramid-of-pain`): Indicator types ranked by how hard they are for an adversary to change: hash values, IP addresses, domain names, network and host artifacts, tools, then TTPs at the top. Blocking hashes or IPs costs the attacker little; detecting behaviour (TTPs) forces real change and lasts longer.
- **Traffic Light Protocol (TLP 2.0)** (`tlp`): TLP labels limit sharing. RED: only the people it was given to. AMBER+STRICT: your own organization only. AMBER: your organization and its clients, on a need-to-know basis. GREEN: your wider community, not public channels. CLEAR: no limit.
- **Intelligence types and sources** (`intel-types`): Strategic intelligence informs leaders about trends and risk; operational describes specific campaigns and actor behaviour; tactical is indicators and signatures for tools. Sources can be open source (public), ISACs (sector sharing), commercial (paid) or internal (your own incidents), each with different trust and sharing rules.
- **Threat actor types** (`threat-actors`): Nation-states seek intelligence with bespoke tools and long, quiet access. Organized crime wants money (ransomware, fraud). Hacktivists want publicity for a cause. Insiders misuse trusted access. Unskilled attackers run public tools unchanged. Motive and capability, not the attack type alone, point to the actor.
- **Insider threat indicators** (`insider-threat`): Watch for access that does not fit the role, bulk collection before leaving, disabling monitoring, and moving data to personal email, cloud or USB. Late work or large reads are normal when the role, a schedule or an approval explains them.
- **Threat hunting** (`threat-hunting`): Hunting assumes an adversary may already be present undetected. Start from a testable hypothesis drawn from intelligence about behaviour (for example, updater-named scheduled tasks launching beacons), search the data to confirm or refute it, and turn findings into new detections.
- **Impossible travel and MFA fatigue** (`impossible-travel`): Two successful sign-ins for one account from places too far apart for the time between them suggest a stolen credential. VPN and proxy egress points or a home sync client during travel explain many alerts. A run of denied MFA pushes before an approval points to MFA fatigue; phishing-resistant MFA prevents it.
- **Incident response metrics** (`ir-metrics`): Time to detect (dwell time) runs from first malicious activity to detection; time to contain from detection to containment; time to recover to full restoration. Exclude false positives, normalize time zones before subtracting, and compare each incident with the target for its own severity.
- **Incident communication and reporting** (`ir-reporting`): Tailor the message: executives get impact and decisions, engineers get IOCs and steps, the public gets an approved statement through PR, regulators get formal notice within legal deadlines, and legal counsel is involved early. Lessons-learned reports are blameless: root cause, timeline, recommendations with owners.
- **Egress filtering** (`egress-filtering`): Outbound traffic needs an allow list too: only named servers send mail, DNS or time queries to the internet, and staff browse on 80/443. Workstations sending SMTP, SMB, IRC or DNS directly out suggest malware. A leftover allow-all rule defeats the list; remove it and let the default deny work.
- **Ransomware on shared drives** (`ransomware`): Ransomware on one PC encrypts every share its user can write to: a burst of renames to a new extension and ransom notes from one client session. Shadow copy deletion and disabled recovery come first. Disable the account, isolate the host, then restore from offline backups once the source is clean.
- **Static malware analysis** (`static-analysis`): Without running a file: magic bytes show its real type (MZ for Windows executables), section entropy near 8 with a tiny import table shows packing, imported APIs reveal capabilities such as keylogging or injection, and strings give specific IOCs like C2 URLs and mutexes. Run samples only in an isolated sandbox.
- **Malicious attachment techniques** (`attachment-analysis`): Attackers hide payloads behind double extensions, build files in the browser with HTML smuggling, send encrypted archives with the password in the body to dodge scanning, wrap shortcuts in ISO images, or use unsigned macros. Judge by true content and sender; block risky types by real file type, including inside containers.
- **Analysing phishing links** (`url-analysis`): Read host names right to left: the registered domain decides who controls the link. Brands in subdomains, extra words (combosquatting), swapped characters (typosquatting), punycode, open redirects and shorteners all hide the real destination. Compare display text with the target, defang links to share them, and visit them only in a sandbox.
- **Fixing web application flaws** (`web-remediation`): Fix the root cause: parameterized queries for SQL injection, context-aware output encoding for XSS, server-side authorization per object for IDOR, anti-CSRF tokens, Secure and HttpOnly cookies, outbound allow-lists for SSRF, canonical paths for traversal. Check scanner evidence for false positives, and retest after fixing.
- **Insecure direct object references** (`idor`): When an API returns objects by ID without checking that the caller owns them, anyone can walk the IDs and read other users' data. In logs it shows as one session requesting many distinct IDs with 200s. Fix it with a server-side ownership check on every request; random IDs or rate limits only slow it down.

## Facts used by the Phase 4 templates

- TLP 2.0 audiences (intel/feedTriage): RED named recipients only; AMBER+STRICT own organization; AMBER own organization and its clients on a need-to-know basis; GREEN community, not public; CLEAR public.
- Pyramid of Pain order (intel/feedTriage, intel/actors): hash values, IP addresses, domain names, network/host artifacts, tools, TTPs.
- Intelligence types (strategic / operational / tactical) and source types (open source, ISAC, commercial, internal): intel/feedTriage.
- Threat actor typical capability order used as a judgment item: unskilled < hacktivist < organized crime < nation-state (intel/actors). Insiders are not ranked.
- Normal Windows parents (windows/procTree): exited smss.exe instances → wininit.exe and winlogon.exe (PPID matches no live process); wininit.exe → services.exe and lsass.exe; services.exe → svchost.exe; svchost.exe → taskhostw.exe; IIS w3wp.exe under the WAS svchost. comsvcs.dll MiniDump against the LSASS PID as the credential-dump example.
- Unquoted service path behaviour (windows/servicePersist): Windows tries each space-separated prefix of an unquoted path plus .exe (C:\Program.exe, then C:\Program Files\Acme.exe, …); the explanation is computed from the actual path.
- Magic bytes (malware/staticAnalysis): MZ 4D 5A, %PDF 25 50 44 46, ZIP/OOXML 50 4B 03 04, JPEG FF D8 FF; base64 of MZ starts "TVq". Packing judged by section entropy near 8 and a two-function import table (UPX section names).
- CVSS v3.1 qualitative ratings and the temporal group holding Exploit Code Maturity (vuln/cvssRead); advisory sentences map one-to-one to metrics.
- Debian/Ubuntu package revisions and backports (vuln/credScan): fixed revisions are compared numerically on the last component; version strings are fictional.
- OWASP Top 10 (2021) categories as used by web/remediation: SQL injection and XSS under Injection; IDOR, CSRF and path traversal under Broken Access Control; cookie flags under Security Misconfiguration; SSRF as its own category; clickjacking (CWE-1021) under Insecure Design. Confirmed against the 2021 CWE lists (A04 lists CWE-1021); in the 2025 edition SSRF sits under Broken Access Control.
- Root-cause fixes per web flaw (web/remediation, web/idor) and WAF virtual patching as the VM-6 compensating control.
- DNS tunneling tells and record types TXT/NULL/CNAME (siem/dnsTunnel); reputation lookups encoding hashes in DNS labels as a known false positive.
- Subdomain takeover via dangling CNAME and passive sources (recon/surface): certificate transparency, WHOIS, passive DNS, search engines.
- Scan shapes (recon/scanDetect): vertical = many ports on one host; horizontal = one port on many hosts.
- Impossible travel (ir/cloudAccount): approximate city coordinates in the template, 900 km/h threshold; MFA fatigue and FIDO2 as the preventive control.
- IR metrics definitions and SLA targets (ir/metrics) are the scenario's own policy (Critical 4 h, High 8 h, Medium 24 h), not an industry standard. Stakeholder communication rows touch the Reporting and Communication domain but the tasks are tagged Incident Response and Management.
- Ransomware precursors (malware/ransomware): vssadmin delete shadows, bcdedit recoveryenabled no.
- Attachment techniques (phishing/attachments): double extension, HTML smuggling, encrypted archive with the password in the body, ISO containing an LNK, unsigned macros. Link techniques (phishing/urls): typosquatting, combosquatting, brand-as-subdomain, punycode, open redirect, shorteners; defanging as hxxps and [.].
- Egress policy items (firewall/egress): workstation SMTP as a spam-bot sign; forcing DNS through internal resolvers.
- Segmentation (firewall/segmentDesign): DMZ placement, jump host administration, micro-segmentation for east-west traffic, guest Wi-Fi isolation.

## Other content decisions to review

- Domain names only (Security Operations, Vulnerability Management, Incident Response and Management); no objective numbers or weights. Reporting and Communication is out of scope.
- Difficulty targets (L2 8-12 minutes) are practice targets, not official limits.
- Tool/vendor names used generically: Nessus/OpenVAS (scanner export labels), Splunk-style SIEM table, SCCM client (CcmExec.exe), Sysmon.
