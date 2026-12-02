# PBQ content review

Everything below is **to verify against official sources (Microsoft docs, MITRE ATT&CK, FIRST CVSS spec, CompTIA objectives)**: it was written without browsing. Templates use only these constants.

## Windows event IDs (`shared/pbq/constants/windows.ts`)

| Log | ID | Meaning | Used in |
|---|---|---|---|
| Security | 4624 | An account was successfully logged on | siem/authAttack, windows/psPersistence |
| Security | 4625 | An account failed to log on | siem/authAttack |
| Security | 4648 | A logon was attempted using explicit credentials | (constants table only) |
| Security | 4672 | Special privileges assigned to new logon | windows/psPersistence |
| Security | 4688 | A new process has been created | windows/psPersistence |
| Security | 4698 | A scheduled task was created | windows/psPersistence |
| Security | 4720 | A user account was created | windows/psPersistence |
| Security | 4732 | A member was added to a security-enabled local group | windows/psPersistence |
| Security | 4740 | A user account was locked out | (constants table only) |
| Security | 4768 | A Kerberos authentication ticket (TGT) was requested | (constants table only) |
| Security | 4769 | A Kerberos service ticket was requested | siem/authAttack |
| Security | 4776 | The computer attempted to validate the credentials for an account | (constants table only) |
| Security | 1102 | The audit log was cleared | intel/attackMap |
| System | 7045 | A service was installed in the system | windows/psPersistence |
| PowerShell | 4104 | Script block logging | windows/psPersistence |
| Sysmon | 1 | Process creation | (constants table only) |
| Sysmon | 3 | Network connection | (constants table only) |
| Sysmon | 11 | File created | (constants table only) |
| Sysmon | 13 | Registry value set | windows/psPersistence |
| Sysmon | 22 | DNS query | (constants table only) |

Logon types: 2 = Interactive, 3 = Network, 10 = RemoteInteractive (used in siem/authAttack, windows/psPersistence).

## MITRE ATT&CK (`shared/pbq/constants/attack.ts`)

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. ATT&CK content © The MITRE Corporation, used under its terms of use.

Tactic order: Reconnaissance (TA0043), Resource Development (TA0042), Initial Access (TA0001), Execution (TA0002), Persistence (TA0003), Privilege Escalation (TA0004), Defense Evasion (TA0005), Credential Access (TA0006), Discovery (TA0007), Lateral Movement (TA0008), Collection (TA0009), Command and Control (TA0011), Exfiltration (TA0010), Impact (TA0040).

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
| T1070.001 | Indicator Removal: Clear Windows Event Logs | Defense Evasion | intel/attackMap |
| T1027 | Obfuscated Files or Information | Defense Evasion | intel/attackMap (distractor pool for technique matching) |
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

## Output formats imitated (to verify)

- Linux auth.log sshd lines (`Mmm dd HH:MM:SS host sshd[pid]: Failed|Accepted password for USER from IP port N ssh2`) and sudo lines: siem/authAttack.
- Apache/nginx combined log format: webapp/accessLog.
- Nmap normal output (`Nmap scan report for`, `Host is up`, `Not shown: N closed tcp ports (reset)`, PORT/STATE/SERVICE/VERSION columns, `smb-protocols` script lines including `NT LM 0.12 (SMBv1) [dangerous, but default]`, `Nmap done`) and grepable output (`Host: … Ports: port/state/proto//service//version/`): recon/nmapBaseline. The `Starting Nmap … ( https://nmap.org )` banner is omitted because exhibits may contain only reserved domains.
- Email headers: Received lines, `Authentication-Results` with spf/dkim/dmarc and header.from: phishing/headerScope.
- Windows events, firewall logs, flow logs, EDR timelines, proxy logs, DNS logs, sandbox reports, scanner exports and CMDB tables are shown as clearly labelled generic SIEM/console tables, not imitations of a specific product.
- Payloads are textbook, inert strings: SQLi (`'`, `' OR '1'='1`, `UNION SELECT username,password FROM users--`), XSS (`<script>alert(1)</script>`, `"><img src=x onerror=alert(1)>`), traversal (`../../../../etc/passwd`), a truncated base64 PowerShell fragment and an `IEX (New-Object Net.WebClient).DownloadString(...)` cradle pointing at a `.test`/`.invalid` domain. Hashes are generated hex and fictional.

## Concept cards (`shared/pbq/concepts.ts`), all to verify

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
- **Containment by segmentation** (`segmentation`): Blocking a compromised host or subnet at the firewall contains it without touching unrelated services. A good containment rule is specific, placed above the rules it must override, and does not cut critical traffic.
- **SPF, DKIM and DMARC** (`email-auth`): SPF checks the sending IP against the envelope domain; DKIM checks a signature for the signing domain; DMARC passes only when SPF or DKIM passes AND that domain aligns with the visible From domain.
- **Reading the Received chain** (`received-chain`): Received headers are added top-down by each hop, so the bottom one is closest to the sender. The first external hop that your own servers recorded is the most trustworthy origin IP.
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
- **IR lifecycle** (`ir-lifecycle`): Preparation; detection and analysis; containment, eradication, and recovery; post-incident activity. Contain before you eradicate, and eradicate before you restore.
- **Containment vs eradication** (`containment-vs-eradication`): Containment limits spread (isolate the host, disable the account, block the IP). Eradication removes the cause (delete persistence, remove malware, patch). Recovery returns systems to service and monitors them.
- **Finding Patient Zero** (`patient-zero`): The first host to show the initial-access event, after timestamps are normalized to one zone, is Patient Zero. Later hosts usually show lateral-movement artifacts that point back to it.
- **Order of volatility** (`order-of-volatility`): Collect the most volatile evidence first: CPU registers and cache, memory (RAM), network state and running processes, temporary files, disk, then remote logs and archived media.
- **Chain of custody** (`chain-of-custody`): Every transfer of evidence is recorded: who, when, why, and a hash proving it did not change. A gap or a missing hash can make evidence inadmissible.

## Other content decisions to review

- Domain names only (Security Operations, Vulnerability Management, Incident Response and Management); no objective numbers or weights. Reporting and Communication is out of scope.
- Difficulty targets (L2 8-12 minutes) are practice targets, not official limits.
- Tool/vendor names used generically: Nessus/OpenVAS (scanner export labels), Splunk-style SIEM table, SCCM client (CcmExec.exe), Sysmon.
