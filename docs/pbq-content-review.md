# PBQ content review

The content was first written without browsing. It was checked against sources on 2 December 2026, and the results are below: what was confirmed, what changed, and what still rests on secondary sources. Templates use only these constants.

## Source check (2 December 2026)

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
