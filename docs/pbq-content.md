# PBQ content: objective coverage, sources and open questions

What the lab covers, how its facts were checked, and what is still open. How the lab works and how to maintain it:
`docs/pbq-guide.md`. Generated reports: `docs/pbq-reports.md`. History of the build and audits: `docs/pbq-history.md`.

## Objective coverage (CS0-003)

Source for the objective list: `docs/cs0-003-objectives.pdf` (CompTIA CySA+ CS0-003 Exam Objectives, version 3.0). The
objective numbers and bullet names below are taken from that document and used only for mapping; descriptions are not
copied. Mapping by the PBQ lab maintainers (audit, December 2026; 31 templates, extended to 42 in review 3, phase 4) from every task each template can build
(`npx tsx scripts/pbq-review.ts <id>` lists them). Domain 4.0 (Reporting and Communication) is out of scope by design.

Second audit (3 December 2026): the domain names and weights (33/30/20/17%) and the bullet list were re-read against
the same PDF (ledger D-1); no template or task was added or removed in this audit, so the mapping rows stand. The
help page's exam statements were re-checked against CompTIA material (ledger D-1 to D-6); the unverifiable "scaled"
claim was removed. Lab topics outside the objectives: none found. Every topic maps to a 1.x, 2.x or 3.x bullet, and
ir-metrics' stakeholder-communication context touches 4.2 only as background.

Review 3 (4 December 2026): the 1.1 time-synchronization, 2.3 validation and 3.2 data-and-log-analysis rows were
updated for the Phase 2 and 3 retrofit (time normalization in five more templates; false-positive triage and
collection gaps in every template). No row lost coverage.

Legend: **C** covered (a task needs the skill), **P** partial (appears in exhibits, explanations or one distractor, or
only a narrow case), **—** gap. "PBQ-suitable" says whether the bullet suits an exhibit-based task (Y), suits only
recall questions (N), or partly (~).

### 1.0 Security Operations

| Obj. | Bullet | Cov. | Templates / tasks | PBQ-suitable |
|---|---|---|---|---|
| 1.1 | Log ingestion: time synchronization | C | siem-auth time (L3 offsets), ir-p0 p0 (mixed zones), ir-metrics (mixed zones), fw-egress first (L3: fw-dc in site local time), fw-segment first (L3: Wi-Fi controller in office local time), phish-attach first (L3: cloud relay in local time), web-attacks and web-idor (L3: web2 logs local time; the reference states each clock) | Y |
| 1.1 | Log ingestion: logging levels | — | | ~ |
| 1.1 | OS concepts: Windows Registry | P | win-ps persist (Run key, Sysmon 13) | Y |
| 1.1 | OS concepts: system hardening | P | win-service unquoted, recon-nmap insecure/replace | Y |
| 1.1 | OS concepts: file structure / configuration file locations | P | win-proc (System32 paths) | Y |
| 1.1 | OS concepts: system processes | C | win-proc process / parents | Y |
| 1.1 | OS concepts: hardware architecture | — | | N |
| 1.1 | Infrastructure: serverless, virtualization, containerization | — | | ~ |
| 1.1 | Network architecture: on-premises / cloud / hybrid | P | ir-cloud (cloud identity), fw-* (on-premises) | ~ |
| 1.1 | Network architecture: network segmentation | C | fw-segment place/flows/violations/eastwest, fw-rules contain | Y |
| 1.1 | Network architecture: zero trust, SASE, SDN | P | fw-segment eastwest (micro-segmentation) | ~ |
| 1.1 | IAM: MFA | C | ir-cloud first / control (MFA fatigue, phishing-resistant MFA) | Y |
| 1.1 | IAM: SSO, federation, PAM, passwordless, CASB | P | fw-segment admin (jump host, PAM-style access); ir-cloud control (FIDO2) | ~ |
| 1.1 | Encryption: PKI, SSL inspection | — | | ~ |
| 1.1 | Sensitive data protection: DLP, PII, CHD | C | ir-metrics comms (customer data breach), ir-dlp (DLP transfers of PII and card data against registered devices and approved channels) | Y |
| 1.2 | Network: bandwidth consumption / unusual traffic spikes | P | siem-beacon exfil (bytes out), siem-resource drive (upload volume) | Y |
| 1.2 | Network: beaconing | C | siem-beacon host/interval/signal, malware-sandbox conn | Y |
| 1.2 | Network: irregular peer-to-peer communication | P | win-ps lateral, mal-ransom source (SMB from a client) | Y |
| 1.2 | Network: rogue devices on the network | P | recon-nmap rogue (rogue service, not device) | Y |
| 1.2 | Network: scans/sweeps | C | recon-scan source/shape/reached, siem-honeypot sweep (internal sweep across decoys) | Y |
| 1.2 | Network: activity on unexpected ports | C | fw-egress violations/spam, recon-nmap rogue | Y |
| 1.2 | Host: processor / memory / drive capacity consumption | C | siem-resource host/scope/follow/class (CPU, disk writes and drive use against a job register; memory is not covered) | Y |
| 1.2 | Host: unauthorized software, malicious processes | C | win-proc process/technique, win-service service, win-lolbin (watched binaries used outside an approved use) | Y |
| 1.2 | Host: unauthorized changes / privileges | C | win-ps persist, win-service installer, win-ps order (account + group) | Y |
| 1.2 | Host: data exfiltration | C | siem-beacon exfil, siem-dns, malware-sandbox (infostealer), ir-dlp (removable drive, web upload, external email) | Y |
| 1.2 | Host: abnormal OS process behavior | C | win-proc parents/technique | Y |
| 1.2 | Host: file system changes or anomalies | C | mal-ransom first/source, mal-static disguised | Y |
| 1.2 | Host: registry changes or anomalies | C | win-ps persist (Run key variant) | Y |
| 1.2 | Host: unauthorized scheduled tasks | C | win-ps persist (task variant), intel-actor hunt | Y |
| 1.2 | Application: anomalous activity, application logs | C | web-attacks, web-idor client | Y |
| 1.2 | Application: introduction of new accounts | C | win-ps order (account created), ir-cloud eradicate | Y |
| 1.2 | Application: unexpected output / unexpected outbound communication | P | web-attacks sqli (response size), fw-egress, win-lolbin (a system binary fetching from the internet) | Y |
| 1.2 | Application: service interruption | P | fw-rules culprit (outage variant) | Y |
| 1.2 | Other: social engineering attacks | C | phish-headers, phish-attach | Y |
| 1.2 | Other: obfuscated links | C | phish-url malicious/technique/mismatch | Y |
| 1.3 | Tools: packet capture (Wireshark, tcpdump) | C | recon-scan pcap (tcpdump flags) | Y |
| 1.3 | Tools: SIEM log analysis/correlation | C | siem-auth, siem-dns regex, ir-p0, win-kerberoast (event 4769), recon-dns (DNS query log with firewall sessions) | Y |
| 1.3 | Tools: SOAR | C | ir-soar (playbook run log, gated actions, case-log approvals) | Y |
| 1.3 | Tools: EDR | C | win-proc, win-ps (EDR / Sysmon style exhibits), siem-resource and siem-honeypot (EDR performance and process events) | Y |
| 1.3 | Tools: DNS and IP reputation (WHOIS, AbuseIPDB) | P | intel-feed (feed confidence), recon-surface (passive DNS / CT) | Y |
| 1.3 | Tools: file analysis (strings, VirusTotal) | C | mal-static iocs/hunt (strings, hash) | Y |
| 1.3 | Tools: sandboxing (Joe Sandbox, Cuckoo) | C | malware-sandbox (generic sandbox report), mal-static dynamic | Y |
| 1.3 | Techniques: pattern recognition, command and control | C | siem-beacon, siem-dns | Y |
| 1.3 | Techniques: interpreting suspicious commands | C | win-ps exec/ioc (encoded PowerShell), win-lolbin (certutil, bitsadmin, mshta) | Y |
| 1.3 | Techniques: email header analysis, impersonation | C | phish-headers origin/dmarc | Y |
| 1.3 | Techniques: SPF, DKIM, DMARC | C | phish-headers dmarc | Y |
| 1.3 | Techniques: embedded links | C | phish-url | Y |
| 1.3 | Techniques: file analysis, hashing | C | mal-static hunt, ir-p0 custody (hash) | Y |
| 1.3 | Techniques: user behavior analysis (abnormal account activity, impossible travel) | C | ir-cloud account/first, intel-actor insider | Y |
| 1.3 | Programming/scripting: JSON, XML, Python, shell script | P | terminal tasks (siem-dns count, web-idor count: shell-style pipelines) | Y |
| 1.3 | Programming/scripting: PowerShell | C | win-ps exec | Y |
| 1.3 | Programming/scripting: regular expressions | C | siem-dns regex | Y |
| 1.4 | Threat actors (APT, hacktivists, organized crime, nation-state, script kiddie, insider, supply chain) | C | intel-actor actors/motive/capability, intel-attrib (APT, supply chain, unintentional insider by signer, register and behaviour) | Y |
| 1.4 | TTP | C | intel-attack tactic/technique, intel-actor detect | Y |
| 1.4 | Confidence levels (timeliness, relevancy, accuracy) | C | intel-feed block (confidence, age), intel-hunt (indicator validity periods and expiry) | Y |
| 1.4 | Collection methods and sources (open/closed source, ISACs, internal, CERT/CSIRT, deep/dark web) | C | intel-feed sources | ~ |
| 1.4 | Threat intelligence sharing | C | intel-feed tlp | ~ |
| 1.4 | Threat hunting: IoC collection/analysis/application, focus areas | C | intel-actor hunt, malware-sandbox hunt, intel-feed host, intel-hunt (hunt results against indicators, approved uses and retention) | Y |
| 1.4 | Threat hunting: active defense, honeypot | C | siem-honeypot source/scope/trace/follow (decoy hosts, honeytokens, decoy shares; approved testers) | Y |
| 1.5 | Standardize processes, automation, SOAR, enrichment, feed combination, API, webhooks, plugins, single pane of glass | P | ir-soar (enrichment and response actions through integrations; which actions are automatic and which need a person) | Y |

### 2.0 Vulnerability Management

| Obj. | Bullet | Cov. | Templates / tasks | PBQ-suitable |
|---|---|---|---|---|
| 2.1 | Asset discovery: map scans, device fingerprinting | C | recon-nmap db (service/OS identification), recon-surface | Y |
| 2.1 | Special considerations (scheduling, operations, performance, sensitivity, segmentation, regulatory) | P | vuln-cred agent (laptops off-site), vuln-triage interim (change freeze) | Y |
| 2.1 | Internal vs external scanning | P | recon-scan (external/internal variants) | Y |
| 2.1 | Agent vs agentless | C | vuln-cred agent | Y |
| 2.1 | Credentialed vs non-credentialed | C | vuln-cred localonly/whymiss/account, recon-nmap cred | Y |
| 2.1 | Passive vs active | C | recon-scan activepassive, recon-surface sources/authorize | Y |
| 2.1 | Static vs dynamic (reverse engineering, fuzzing) | P | mal-static (static vs dynamic analysis of malware, not of applications) | Y |
| 2.1 | Critical infrastructure (OT, ICS, SCADA) | C | recon-ot (scans of OT asset groups: passive-only groups, approved scanner window and tool) | Y |
| 2.1 | Security baseline scanning | P | recon-nmap rogue (approved baseline) | Y |
| 2.1 | Industry frameworks (PCI DSS, CIS, OWASP, ISO 27000) | P | web-remed owasp | ~ |
| 2.2 | Output of network scanning/mapping tools (Nmap) | C | recon-nmap | Y |
| 2.2 | Output of web application scanners (Burp, ZAP, Arachni, Nikto) | C | web-remed (generic web scanner findings, false positives) | Y |
| 2.2 | Output of vulnerability scanners (Nessus, OpenVAS) | C | vuln-triage, vuln-cred (generic scanner tables) | Y |
| 2.2 | Debuggers (Immunity, GDB) | — | | N |
| 2.2 | Multipurpose (Metasploit, Recon-ng) | — | | ~ |
| 2.2 | Cloud infrastructure assessment tools (Scout Suite, Prowler, Pacu) | C | vuln-cloud (generic posture findings table, exception register, access logs) | Y |
| 2.3 | CVSS interpretation (AV, AC, PR, UI, scope, impact) | C | vuln-cvss metrics/remote/local/scope/bands, vuln-triage cvss | Y |
| 2.3 | Validation: true/false positives, true/false negatives | C (FN: P) | vuln-triage fp, vuln-cred falsepos/whymiss (false negatives of the network scan); review 3: every template's anchor `verdict` has a benign variant (about 10% of L2, 10-20% of L3) where the alert is a false positive settled by the reference exhibit (BN-1/BN-3), and phish-headers clicked (scanner prefetches) | Y |
| 2.3 | Context awareness: internal / external / isolated | C | vuln-triage first/rank | Y |
| 2.3 | Exploitability / weaponization | C | vuln-triage (exploited in the wild), vuln-cvss group | Y |
| 2.3 | Asset value | C | vuln-triage rank (criticality) | Y |
| 2.3 | Zero-day | — | | ~ |
| 2.4 | Cross-site scripting (reflected, persistent) | C | web-attacks xss, web-remed fixes | Y |
| 2.4 | Overflow vulnerabilities (buffer, integer, heap, stack) | — | | ~ |
| 2.4 | Data poisoning | — | | N |
| 2.4 | Broken access control | C | web-idor, web-remed (IDOR variant) | Y |
| 2.4 | Cryptographic failures | P | vuln-triage (weak TLS finding), web-remed (cookie flags) | Y |
| 2.4 | Injection flaws | C | web-attacks sqli/classify/fix | Y |
| 2.4 | Cross-site request forgery | P | web-remed (CSRF variant) | Y |
| 2.4 | Directory traversal | C | web-attacks trav | Y |
| 2.4 | Insecure design / security misconfiguration | P | web-remed (framing, cookie), recon-surface takeover, recon-dns (zone transfers open to unlisted clients) | Y |
| 2.4 | End-of-life or outdated components | P | vuln-triage (outdated components), vuln-cred | Y |
| 2.4 | Identification and authentication failures | P | siem-auth, ir-cloud, win-kerberoast (RC4 service tickets) | Y |
| 2.4 | Server-side request forgery | P | web-remed (SSRF variant) | Y |
| 2.4 | Remote code execution | P | vuln-triage (RCE finding), win-proc (web shell) | Y |
| 2.4 | Privilege escalation | C | win-service unquoted | Y |
| 2.4 | LFI / RFI | — | | Y |
| 2.5 | Compensating control | C | vuln-triage interim/plan, web-remed interim, vuln-controls interim/interimfn | Y |
| 2.5 | Control types (managerial, operational, technical, preventative, detective, responsive, corrective) | C (responsive: —) | vuln-controls function/type/gap (new) | Y |
| 2.5 | Patching and configuration management (testing, implementation, rollback, validation) | P | web-remed verify (retest) | Y |
| 2.5 | Maintenance windows, exceptions | C | vuln-triage interim (freeze, exception record), vuln-controls risk (exception) | Y |
| 2.5 | Risk management principles (accept, transfer, avoid, mitigate) | C | vuln-controls risk (new), vuln-triage plan | Y |
| 2.5 | Policies, governance, SLOs; prioritization and escalation | P | ir-metrics sla (containment target) | Y |
| 2.5 | Attack surface management (edge/passive discovery, controls testing, pentest, bug bounty, reduction) | C | recon-surface | Y |
| 2.5 | Secure coding best practices (input validation, output encoding, session management, parameterized queries) | C | web-remed fixes, web-attacks fix/xss | Y |
| 2.5 | Secure SDLC, threat modeling | — | | ~ |

### 3.0 Incident Response and Management

| Obj. | Bullet | Cov. | Templates / tasks | PBQ-suitable |
|---|---|---|---|---|
| 3.1 | Cyber kill chains | C | intel-attack killchain | Y |
| 3.1 | Diamond Model of Intrusion Analysis | C | intel-attack diamond | Y |
| 3.1 | MITRE ATT&CK | C | intel-attack tactic/technique | Y |
| 3.1 | OSSTMM, OWASP Testing Guide | — | | N |
| 3.2 | Detection and analysis: IoC | C | malware-sandbox ioc, mal-static iocs, win-ps ioc | Y |
| 3.2 | Evidence acquisition: chain of custody, validating data integrity | C | ir-p0 custody | Y |
| 3.2 | Evidence acquisition: preservation, legal hold | P | ir-p0 volatility, phish-headers order (preserve message) | Y |
| 3.2 | Data and log analysis | C | ir-p0 p0, ir-cloud; review 3: every template's L3 gap variant (a log source paused, missing a host or recording no sizes: the verdict is "cannot tell yet" (AN-1) and a `gap` task names the independent source that settles it (AN-2)) | Y |
| 3.2 | Containment, eradication and recovery: scope, impact | C | phish-headers clicked/reset/classify, malware-sandbox hunt | Y |
| 3.2 | Isolation | C | siem-beacon respond, win-proc respond, ir-p0 contain, fw-rules contain | Y |
| 3.2 | Remediation, re-imaging | C | ir-p0 sequence, win-service order, mal-ransom order | Y |
| 3.2 | Compensating controls | C | vuln-triage interim | Y |
| 3.3 | Preparation (IR plan, tools, playbooks, tabletop, training, BC/DR) | P | ir-p0 phases (lifecycle assignment), ir-soar (playbook approval gates) | ~ |
| 3.3 | Post-incident: forensic analysis, root cause analysis, lessons learned | C | ir-metrics report, ir-p0 phases | Y |

### 4.0 Reporting and Communication

Out of scope by design (see the lab's "How to use this lab"). ir-metrics touches incident metrics and stakeholder
communication (4.2 territory) only as context for incident response tasks.

### Gaps ranked by likely exam relevance and PBQ suitability

Ranking judgement: how often the topic appears in CS0-003 study material as a scenario (our estimate, not CompTIA
data) and whether an exhibit-based task can test it.

| Rank | Gap | Why it matters | PBQ idea | Status |
|---|---|---|---|---|
| 1 | 2.5 Control types (preventative, detective, corrective, compensating, managerial / operational / technical) | Frequent classification question; the brief names it | Dropdown: classify each control from an incident's remediation list | **Filled**: new template vuln-controls |
| 2 | 1.2 Host resource consumption (CPU, memory, disk) | Common indicator scenario | EDR / performance table: pick the host whose spike matches a cryptominer or a ransomware burst | **Filled**: new template siem-resource |
| 3 | 2.4 LFI / RFI and overflow indicators in logs | Web-log PBQs often mix LFI/RFI with traversal | Extend web-attacks with an `include=` / `?page=http://` request class | Open |
| 4 | 2.2 Cloud assessment output (Prowler / Scout Suite style) | Cloud misconfiguration scenarios | Generic cloud posture findings table: prioritize, spot false positives | **Filled**: new template vuln-cloud |
| 5 | 2.1 OT / ICS / SCADA scanning considerations | Special-considerations questions | Choose a safe scanning approach for an OT segment (passive, scheduled, agentless) | **Filled**: new template recon-ot |
| 6 | 2.5 Risk responses (accept, transfer, avoid, mitigate) | Classic classification | Dropdown per finding with a stated business constraint | **Filled**: vuln-controls risk |
| 7 | 1.5 Automation / SOAR playbooks | Process-improvement questions | Order a SOAR playbook, pick the step that needs a human | **Filled**: new template ir-soar (the step that needs a human, and whether its approval was valid; no ordering task) |
| 8 | 1.4 Honeypot / active defense | Hunting questions | Read honeypot logs: which hits are scans vs targeted | **Filled**: new template siem-honeypot |
| 9 | 1.1 Logging levels, encryption/SSL inspection, DLP | Architecture questions, mostly recall | Limited PBQ value | DLP **filled**: new template ir-dlp; logging levels and SSL inspection open (low) |
| 10 | 2.2 Debuggers, Metasploit, Recon-ng; 3.1 OSSTMM / OWASP Testing Guide; 2.4 data poisoning | Mostly recall | Not PBQ-suitable | Not planned |

### D3: comparison with CompTIA's public description of PBQs (second audit)

Sources: CompTIA "Performance-based questions explained" and "Approach to performance-based testing" (ledger D-5, D-6),
public pages only, read 3 December 2026. Paraphrased: CySA+ uses simulation PBQs, restricted approximations of a tool
or environment (firewall, network diagram, terminal, operating system). They save work when the candidate moves on, can
be skipped and revisited, have a reset button, allow several responses or paths, and score different approaches with
partial credit. CompTIA picks knowledge-based or performance-based items per objective rather than using one style.

| Aspect | CompTIA (public) | This lab | Difference |
|---|---|---|---|
| Form | Simulated tool or environment | Simulated exhibits (logs, scans, headers, rule tables, diagrams, terminal transcript) with selection, ordering, matching, hotspot and dropdown tasks | Close in spirit. The lab mostly asks the candidate to read and decide; it rarely asks them to operate a tool (e.g. edit a rule). |
| Several valid paths | Allowed; scoring handles different approaches | One keyed answer set per task; where several answers are right the task asks for a defined correct set ("select all that apply") or the exhibit states the governing policy | Stricter than CompTIA's description, by decision (see below). |
| Partial credit | Yes | Per-task points across a PBQ; multi-select, dropdown and ordering tasks score per item | Similar. |
| Skip and return; work saved | Yes | Navigator, flags, drafts that survive a refresh | Matches. |
| Reset | A reset button covers the whole item | Reset per task, and "Reset PBQ" for the whole item, both with confirmation | Matches, plus per-task reset. |
| Mix with multiple choice | The exam mixes both | PBQ-style only, stated on the help page | Deliberate scope. |
| Timing | The objectives give 165 minutes for the whole exam (D-2) | No timers by design | Deliberate; the lab does not state a per-PBQ time. |

Decisions (3 December 2026, after the Phase E review):

1. Operate-the-tool tasks (for example filtering or grepping a log in a simulated terminal, or editing one firewall
   rule row scored by the rule simulator) are in the backlog (`docs/pbq-history.md`), not implemented yet.
2. Two defensible answers are not accepted. A task that could be read two ways is given a defined correct set or a
   stated policy instead (vuln-controls v4, vuln-triage v5).
3. Whole-PBQ reset with confirmation is implemented ("Reset PBQ" in the run bar).

Objective 1.4 gap: intel-actor uses nation-state, organized crime, hacktivist, intentional insider and script kiddie.
APT, supply chain and unintentional insider are listed in the objectives but not exercised (ledger E-b).
3. A whole-PBQ "Reset all tasks" control next to the per-task reset, matching the simulation reset CompTIA describes.
4. Keep the help page free of exam numbers the lab does not need. If any are added later, cite the objectives PDF
   (D-2), not memory.

## Source ledger

One row per checked claim. Result is one of: verified, corrected, removed, unverified (source unavailable),
conflicting sources. Notes are short paraphrases, not quotations. Access date for every row is 2026-12-03 unless the
row says otherwise. Item ids: A-n (Phase A, changes made by earlier passes), B-n (Phase B inventory). "Human list n" is item n
of the human-review packet, which was folded into this document on 4 December 2026 (results: sections F and G).

| Id | Claim (short) | Where used | Source URL | Accessed | Result | Note |
|---|---|---|---|---|---|---|
| A-1 | ATT&CK TA0005 is named Stealth in the current release (an earlier pass made this change; the first audit reverted the constants to Defense Evasion) | constants/attack.ts, quick reference (no task offers TA0005) | https://attack.mitre.org/tactics/enterprise/ (ATT&CK v20.1) | 2026-12-03 | corrected | v20.1 lists 15 enterprise tactics; TA0005 is Stealth. Constants and quick reference now use v20.1 names, with a note on the CS0-003-era name. |
| A-2 | ATT&CK TA0112 Defense Impairment exists, between TA0005 and TA0006 | constants/attack.ts, quick reference | https://attack.mitre.org/tactics/enterprise/ (v20.1) | 2026-12-03 | corrected | Listed right after TA0005 in the v20.1 tactic table; added to the constants (the first audit had removed it). |
| A-3 | T1070.001 was replaced by T1685.005 "Disable or Modify Tools: Clear Windows Event Logs" | constants/attack.ts, intel-attack (context only) | https://attack.mitre.org/techniques/T1070/001/ ; https://attack.mitre.org/techniques/T1685/005/ (v20.1) | 2026-12-03 | corrected | The T1070.001 page redirects to T1685.005, whose title gives that name and whose tactic is Defense Impairment. Constant renamed (the "(id unverified)" label dropped). |
| A-4 | T1027 Obfuscated Files or Information belongs to TA0005 | constants/attack.ts, intel-attack technique task | https://attack.mitre.org/techniques/T1027/ (v20.1) | 2026-12-03 | verified | Tactic shown is Stealth (TA0005); name unchanged. |
| A-5 | Order of volatility follows RFC 3227 tiers; RAM, process table and network state form one tier | rules/ir.ts VOLATILITY, ir-p0 volatility task, concept card | https://www.rfc-editor.org/rfc/rfc3227.txt (section 2.1) | 2026-12-03 | corrected | Tiers confirmed: registers/cache; routing table, ARP cache, process table, kernel stats, memory; temporary file systems; disk; remote logging; physical configuration; archival media. The lab's third item said "Temporary files and swap": the RFC names temporary file systems and does not mention swap, so the item and card now use the RFC wording (ir-p0 6→7). |
| A-6 | Each mail hop prepends its Received header | phish-headers, received-chain card | https://www.rfc-editor.org/rfc/rfc5321.txt (sections 3.7.2 and 4.4) | 2026-12-03 | verified | SMTP servers and gateways must prepend a Received line and must not change existing ones. |
| A-7 | Nmap smb-protocols prints dialects as "NT LM 0.12 (SMBv1) [dangerous, but default]", 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1 under a "dialects:" heading; it is a host script | recon-nmap Exhibit A | https://nmap.org/nsedoc/scripts/smb-protocols.html ; https://raw.githubusercontent.com/nmap/nmap/master/scripts/smb-protocols.nse | 2026-12-03 | verified | The NSE page lists hostrule and those dialects; the script's own @output block matches the lab's lines exactly. |
| A-8 | wininit.exe and winlogon.exe are started by child smss.exe instances that exit, so their parent PID matches no running process | win-proc process tree and parent task reason | https://devblogs.microsoft.com/oldnewthing/?p=44313 (Microsoft, The Old New Thing); https://techcommunity.microsoft.com/t5/ask-the-performance-team/ws2008-startup-processes-and-delayed-automatic-start/ba-p/372692 (HTTP 403 to automated requests) | 2026-12-03 | partly verified | Old New Thing: a recorded parent PID is a snapshot from creation time and is orphaned once the parent exits. The smss.exe-child-exits half is only in the Microsoft Tech Community article, which refuses automated requests; SANS's Hunt Evil poster needs a registration form (not used). |
| A-9 | IR lifecycle phase names are NIST SP 800-61 Rev. 2's; Rev. 3 (2025) maps the work onto CSF 2.0 | ir-lifecycle card, IR templates | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf ; https://csrc.nist.gov/pubs/sp/800/61/r2/final ; https://csrc.nist.gov/pubs/sp/800/61/r3/final | 2026-12-03 | verified (card wording extended) | Rev. 2 figures 3-1..3-4 name preparation; detection and analysis; containment, eradication, and recovery; post-incident activity. CSRC: Rev. 2 withdrawn 3 April 2025, superseded by Rev. 3 (April 2025, a CSF 2.0 community profile). Card now says Rev. 2 was withdrawn. |
| B-1 | ATT&CK technique ids and names: T1595, T1566.001/.002, T1190, T1059.001, T1204.002, T1053.005, T1543.003, T1547.001, T1136, T1027, T1110.001/.003, T1003.001, T1046, T1021.001/.002, T1071.001, T1105, T1041, T1567, T1486 (plus T1558.003, T1550.002 named in siem-auth explanations) | constants/attack.ts, intel-attack technique and tactic tasks, siem-auth | https://attack.mitre.org/techniques/<id>/ (ATT&CK v20.1, one page per id) | 2026-12-03 | verified | Every page title gives the lab's exact name; none revoked or deprecated. |
| B-2 | Technique-to-tactic mapping in the constants (T1053.005: Execution, Persistence, Privilege Escalation; T1543.003 and T1547.001: Persistence, Privilege Escalation; the rest single-tactic as listed) | constants/attack.ts, intel-attack tactic task keys | same pages (v20.1) | 2026-12-03 | verified | Each page's tactic list matches the constants (T1027 now Stealth, see A-4). |
| B-3 | ATT&CK enterprise tactic ids and order TA0043 … TA0040 | constants/attack.ts, quick reference | https://attack.mitre.org/tactics/enterprise/ (v20.1) | 2026-12-03 | verified | Same order as the site's table, with TA0112 after TA0005 (A-2). |
| B-4 | Human list 2: awareness training is an operational control | vuln-controls type task (CT-3) | https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-53r3.pdf (Table 1-1) ; https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-12.pdf (Section III) | 2026-12-03 | verified | SP 800-53 Rev. 3 classes the AT (Awareness and Training) family as Operational; SP 800-12 puts awareness, training and education under Operational Controls. Later 800-53 revisions dropped the classes; the CS0-003 objectives list the control types without classifying training. |
| B-5 | Human list 3: non-destructive isolation before memory capture with an active threat | ir-p0, ir-cloud, mal-ransom, win-service, malware-sandbox sequencing (IR-3, IR-4) | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf (3.3.2 and Appendix G) ; https://www.cisa.gov/stopransomware/ransomware-guide (site refused automated access) | 2026-12-03 | verified as consistent (convention) | Appendix G's crisis steps stop the incident by disconnecting systems, then preserve evidence; 3.3.2 asks for a snapshot of the system as-is as early as possible. The lab's rule (isolation that keeps the host powered keeps memory) satisfies both. Not in CompTIA's own wording; CISA page unavailable. |
| B-6 | Human list 5: CNAME (and TXT, NULL) answers carry more data than A records and are used by tunnelling tools | siem-dns signals task | https://raw.githubusercontent.com/yarrick/iodine/master/README.md ; https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md | 2026-12-03 | verified | iodine supports NULL/PRIVATE, TXT, SRV, MX, CNAME and A (A returns CNAME) in decreasing bandwidth order; dnscat2's default types are TXT, CNAME and MX. |
| B-7 | Human list 6: TLP 2.0 audiences (RED recipients only; AMBER+STRICT organization; AMBER organization and clients, need-to-know; GREEN community, not public; CLEAR no limit) | tlp card, intel-feed TLP task | https://www.first.org/tlp/ | 2026-12-03 | verified | Matches the FIRST definitions; FIRST counts four labels, with AMBER+STRICT a stricter form of AMBER. |
| B-8 | Human list 8: phishing-resistant MFA (FIDO2) stops an MFA-fatigue push approval; push is not phishing-resistant | ir-cloud control task | https://pages.nist.gov/800-63-4/sp800-63b.html | 2026-12-03 | verified | SP 800-63B-4 says out-of-band (push) and OTP authentication are not phishing-resistant and requires a phishing-resistant cryptographic authenticator at AAL3. Number matching is not an option in the task. |
| B-9 | Human list 9: LSASS dump with rundll32 comsvcs.dll MiniDump <pid> <file> full | win-proc dump variant | https://attack.mitre.org/techniques/T1003/001/ (v20.1) | 2026-12-03 | verified | ATT&CK shows the same command shape; the lab writes the DLL and entry point with a comma, the rundll32 DLL,EntryPoint form. |
| B-10 | Human list 12: a government CERT advisory is an open-source intelligence source | intel-feed sources task | docs/cs0-003-objectives.pdf (objective 1.4) | 2026-12-03 | verified (official wording) | Objective 1.4 lists government bulletins and CERT/CSIRT under open-source collection methods. |
| B-11 | Human list 11: strategic / operational / tactical intelligence told apart by audience and content | intel-feed types task | docs/cs0-003-objectives.pdf | 2026-12-03 | contested; sources for both readings 2026-12-04 (section G, item 11) | The objectives do not name these intelligence levels; no primary source fetched. Kept; on the human list. |
| B-12 | Human list 13: Ubuntu keeps the upstream version after a security fix; the package revision decides; version-only scans give false positives | vuln-cred, vuln-triage | https://wiki.ubuntu.com/SecurityTeam/FAQ ("Versions") | 2026-12-03 | verified | Ubuntu patches specific issues instead of updating whole versions, and scanners that do not check package versions report false positives. |
| B-13 | Human list 14: the Received line written by your own MX is trustworthy; lines below it can be forged | phish-headers origin task | https://www.rfc-editor.org/rfc/rfc5321.txt (7.1) ; https://www.rfc-editor.org/rfc/rfc7601.txt (7.1) | 2026-12-03 | verified (consistent with two RFCs) | RFC 5321 says crafting misleading trace data is feasible; RFC 7601 says to trust header fields only from your own verified border MTA. |
| B-14 | Human list 15: iptables LOG and tcpdump one-line formats | recon-scan Exhibits A and C | netfilter.org, tcpdump.org and man7.org are blocked; settled from source code instead, see B-57 and B-58 | 2026-12-03 | verified (see B-57, B-58) | Both formats confirmed from the projects' source. |
| B-15 | Human list 7: capability order script kiddie < hacktivist < organized crime < nation-state | intel-actor capability task | docs/cs0-003-objectives.pdf (1.4) | 2026-12-03 | resolved (criteria stated in the exhibit) | The objectives list the actor types without ranking them. After the Phase E decision, intel-actor v6 states five capability tiers in Exhibit C and the task orders the incidents shown by those tiers, so the key needs no outside ranking. Tagged as a team convention. |
| B-16 | Human list 10: dwell time = first attacker activity to detection | ir-metrics (definition stated in Exhibit B) | docs/cs0-003-objectives.pdf | 2026-12-03 | verified 2026-12-04 (section G, item 10) | Not in the objectives; the exhibit states the definition, so the key does not depend on outside knowledge. |
| B-17 | CVSS v3.1 base equations, weights (AV .85/.62/.55/.2; AC .77/.44; PR .85/.62/.27, .68/.5 when changed; UI .85/.62; CIA .56/.22/0), 1.08 multiplier, 10 cap | engines/cvss.ts, vuln-cvss, vuln-triage, quick reference | https://www.first.org/cvss/v3.1/specification-document (sections 7.1, 7.4) | 2026-12-03 | verified | Every constant and both impact formulas match the code. |
| B-18 | CVSS v3.1 Roundup (integer math on x*100000) | engines/cvss.ts roundup | same, Appendix A | 2026-12-03 | verified | The code is the specification's suggested implementation line for line. |
| B-19 | CVSS qualitative bands None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0 | engines/cvss.ts severity, vuln-cvss rating rows | same, section 5 (Table 14) | 2026-12-03 | verified | Matches. |
| B-20 | Temporal group holds Exploit Code Maturity | vuln-cvss temporal task, quick reference | same, section 3.1 | 2026-12-03 | verified | E is the first temporal metric. |
| B-21 | Calculator against published scores: 28 vectors (10 scope-changed) | engines/cvss.ts | https://www.first.org/cvss/v3.1/examples | 2026-12-03 | verified | 28/28 base scores match FIRST's worked examples (script in the scratchpad; the spec's starter vectors are already in tests). |
| B-22 | Security event ids and titles 4624, 4625, 4648, 4672, 4688, 4697, 4698, 4720, 4732, 4740, 4768, 4769, 4776, 1102 | constants/windows.ts, quick reference, siem-auth, win-ps, win-service, win-proc | https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-<id> | 2026-12-03 | verified | All 14 page titles match the constants' names exactly (4697 included, which was on the to-verify list). |
| B-23 | Logon types 2 Interactive, 3 Network, 10 RemoteInteractive (RDP) | siem-auth, win-ps, constants | https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624 | 2026-12-03 | verified | 4624's logon-type table gives these meanings. |
| B-24 | Sysmon 1 process creation, 3 network connection, 11 file create, 13 registry value set, 22 DNS query | constants/windows.ts, quick reference | https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon | 2026-12-03 | verified | Sysmon page lists these event ids with those meanings (FileCreate, RegistryEvent Value Set, DNSEvent). |
| B-25 | PowerShell 4104 = script block logging | constants, win-ps | https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows | 2026-12-03 | verified | The page shows script block events with EventId 4104 in the Operational log. |
| B-26 | System 7045 = a service was installed | constants, win-ps lateral task, win-service | https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection | 2026-12-03 | verified | Defender for Identity lists 7045 as New Service Installed. |
| B-27 | System 7036 = a service entered the running or stopped state | win-service Exhibit B rows (no answer depends on the number) | https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/windows-installer-reconfigured-all-applications | 2026-12-03 | verified | Microsoft Learn shows a Service Control Manager event 7036 whose description says a service entered the stopped state. |
| B-28 | SPF results none, neutral, pass, fail, softfail, temperror, permerror; lab uses pass/fail/softfail/none | engines/email.ts, phish-headers | https://www.rfc-editor.org/rfc/rfc7208.txt (2.6) | 2026-12-03 | verified | The lab's result strings are a subset of RFC 7208's. |
| B-29 | DMARC passes when SPF or DKIM passes on an aligned identifier; relaxed alignment compares Organizational Domains, strict needs exact match | engines/email.ts aligned/dmarcPass, email-auth card, phish-headers dmarc task | https://www.rfc-editor.org/rfc/rfc7489.txt (3.1, 4.2) | 2026-12-03 | verified | Matches. The engine approximates the Organizational Domain with the last two labels, which is exact for the reserved domains the lab uses (the RFC uses a public suffix list). |
| B-30 | Authentication-Results syntax: spf=… smtp.mailfrom=, dkim=… header.d=, dkim=none means unsigned, dmarc=… header.from= | engines/email.ts, phish-headers exhibits | https://www.rfc-editor.org/rfc/rfc8601.txt (2.7.1, examples) ; https://www.rfc-editor.org/rfc/rfc7489.txt (11.1) | 2026-12-03 | verified | RFC 8601 (obsoletes 7601) defines these ptypes and DKIM none = not signed; RFC 7489 registers dmarc with header.from. Parenthesised text is a comment, so "(sender IP is …)" and "(p=…)" are allowed free text. |
| B-31 | email-auth and received-chain concept cards | concepts.ts | RFC 7208, 7489, 5321, 7601 as above | 2026-12-03 | verified | Card statements match the RFCs (see B-13, B-29, A-6). |
| B-32 | Ports and Nmap service names in constants/ports.ts (21 ftp … 8080 http-proxy, 21 entries) | constants/ports.ts, recon-nmap | https://raw.githubusercontent.com/nmap/nmap/master/nmap-services | 2026-12-03 | verified | All 21 port/protocol/service triples match nmap-services. |
| B-33 | 4444/tcp krb524 and 8888/tcp sun-answerbook in nmap-services | recon-nmap rogue service | same | 2026-12-03 | verified | Both entries present with those names. |
| B-34 | TCP 9102 is a backup agent port | siem-beacon, recon-scan | https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.txt | 2026-12-03 | verified | IANA registers 9102/tcp and udp as bacula-fd, the Bacula File Daemon (9101 director, 9103 storage daemon). |
| B-35 | TFTP has no authentication | constants/ports.ts, recon-nmap insecure task | https://www.rfc-editor.org/rfc/rfc1350.txt | 2026-12-03 | verified | RFC 1350 says TFTP has no provisions for user authentication. |
| B-36 | SNMP v1/v2c use clear-text community strings; SNMPv3 authPriv adds authentication and privacy | constants/ports.ts, recon-nmap | https://www.rfc-editor.org/rfc/rfc3410.txt (8.2) ; https://www.rfc-editor.org/rfc/rfc3411.txt | 2026-12-03 | verified | RFC 3410: v1/v2c have only trivial authentication with plain-text community strings and are fundamentally insecure; RFC 3411 defines the authPriv security level. |
| B-37 | FTP and Telnet send credentials in clear text; SSH encrypts | constants/ports.ts | https://www.rfc-editor.org/rfc/rfc959.txt ; https://www.rfc-editor.org/rfc/rfc4253.txt | 2026-12-03 | verified | RFC 959 sends USER/PASS as plain commands on the control connection; RFC 4253 gives SSH encryption, server authentication and integrity. Telnet (RFC 854) has no encryption of its own. |
| B-38 | SMBv1 deprecated: not installed by default on current Windows | recon-nmap insecure task, SMB explanation | https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3 | 2026-12-03 | verified | Windows 10 1709+ and Server 2019-2025 do not install SMBv1 by default; Server 2028 Preview removes it. |
| B-39 | SQL Server encrypts the login packet even without forced encryption | recon-nmap insecure explanation (SECURE_WHY 1433) | https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-sql-server-encryption | 2026-12-03 | verified | Credentials in the login packet are always encrypted, with a self-signed fallback certificate if none is configured. |
| B-40 | Nmap normal output: "Nmap scan report for", "Host is up (Ns latency).", "Not shown: N closed tcp ports (reset)", PORT/STATE/SERVICE/VERSION header, "Nmap done" line | engines/net.ts, recon-nmap | https://nmap.org/book/output-formats-normal-output.html ; https://raw.githubusercontent.com/nmap/nmap/master/output.cc | 2026-12-03 | verified | The book's example shows the layout (from Nmap 5.35); current output.cc prints the "N closed tcp ports (reset)" form with the reason, as the lab does. |
| B-41 | Nmap grepable output "Ports: p/state/proto//service//version/" and "Ignored State: closed (N)" | engines/net.ts, recon-nmap L3 | https://nmap.org/book/output-formats-grepable-output.html | 2026-12-03 | verified | Field layout and the Ignored State field match the book's examples. |
| B-42 | Nmap port state "filtered" = packet filtering prevents probes reaching the port | recon-nmap filtered task, nmap-reading card | https://nmap.org/book/man-port-scanning-basics.html | 2026-12-03 | verified | The six states include filtered with that meaning. |
| B-43 | SYN scan: SYN, SYN-ACK, then a bare RST from the scanner; connect scan completes the handshake through the OS and then resets | recon-scan pcap task | https://nmap.org/book/synscan.html ; https://nmap.org/book/scan-methods-connect-scan.html | 2026-12-03 | verified | Both pages describe exactly this; the connect scan asks the OS to end the connection with a RST. |
| B-44 | Nmap raw SYN probes use TCP window 1024 | recon-scan Exhibit C | https://raw.githubusercontent.com/nmap/nmap/master/tcpip.cc | 2026-12-03 | verified | build_tcp_raw sets the window to 1024 when none is given. |
| B-45 | OpenSSH auth.log: "Accepted/Failed <method> for [invalid user ]<user> from <ip> port <n> ssh2" | engines/log.ts sshLine, siem-auth | https://raw.githubusercontent.com/openssh/openssh-portable/master/auth.c | 2026-12-03 | verified | auth.c's format string produces this line. |
| B-46 | Apache and nginx combined log format | engines/log.ts combinedLine, web-attacks, web-idor | https://raw.githubusercontent.com/apache/httpd/trunk/docs/conf/httpd.conf.in ; https://raw.githubusercontent.com/nginx/nginx/master/src/http/modules/ngx_http_log_module.c (httpd.apache.org and nginx.org are blocked; these are the projects' own source repositories) | 2026-12-03 | verified | Apache's "combined" LogFormat and nginx's built-in combined format both give the lab's field order. A scan of 13,950 PBQs found the only empty-body rows ("302 0") in web-idor, whose exhibit is labelled nginx, which logs 0 (Apache's %b would log "-"). Also confirmed in the official docs: httpd.apache.org/docs/2.4/logs.html and nginx.org/en/docs/http/ngx_http_log_module.html define the same combined format (read 2026-12-03). |
| B-47 | Cyber Kill Chain phases and order (7) | constants/attack.ts KILL_CHAIN, intel-attack | https://www.lockheedmartin.com/content/dam/lockheed-martin/rms/documents/cyber/LM-White-Paper-Intel-Driven-Defense.pdf | 2026-12-03 | verified | Reconnaissance, Weaponization, Delivery, Exploitation, Installation, Command and Control, Actions on Objectives, in that order. |
| B-48 | Diamond Model core features: adversary, capability, infrastructure, victim | constants/attack.ts DIAMOND, intel-attack | https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf (Caltagirone, Pendergast, Betz, 2013) | 2026-12-03 | verified | The paper defines the event by these four core features. |
| B-49 | NTP: 1024 s poll interval, 76-byte IPv4 packets (48-byte header + UDP + IPv4) | siem-beacon benign NTP flow | https://www.rfc-editor.org/rfc/rfc5905.txt | 2026-12-03 | verified | RFC 5905 notes 1024 s was the NTPv3 maximum and is a common poll interval (NTPv4 MAXPOLL is higher); the header without extensions is 48 octets, so 76 bytes with UDP and IPv4 headers. Exhibit also documents the NTP server. |
| B-50 | Nmap -sV prints "Microsoft SQL Server 2019 15.00.2000" | recon-nmap db host | https://raw.githubusercontent.com/nmap/nmap/master/nmap-service-probes | 2026-12-03 | verified | The ms-sql-s match for 2019 renders product "Microsoft SQL Server 2019" and version "15.00.<build>"; 2000 is the RTM build. |
| B-51 | CVSS AV:A paraphrase "same network segment" | vuln-cvss metric task, quick reference | https://www.first.org/cvss/v3.1/specification-document (2.1.1) | 2026-12-03 | verified (fair paraphrase) | Spec: bound to the network stack but limited to a logically adjacent topology, e.g. the same physical or logical (local IP subnet) network. |
| B-52 | Inhibitors to remediation: business process interruption, degraded functionality, legacy or proprietary systems, MOUs or SLAs (plus change freeze as an example) | vuln-triage plan reason | docs/cs0-003-objectives.pdf (objective 4.1) | 2026-12-03 | verified (official wording) | Objective 4.1 lists MOU, SLA, organizational governance, business process interruption, degrading functionality, legacy systems and proprietary systems. "Change freeze" is the lab's scenario example, framed as a usual inhibitor. |
| B-53 | IR metric names: the lab's "time to contain" vs the objectives' metrics | ir-metrics (definitions given in Exhibit B) | docs/cs0-003-objectives.pdf (objective 4.2) | 2026-12-03 | verified (no conflict) | Objective 4.2 lists mean time to detect, respond and remediate, and alert volume. The lab defines its intervals in the exhibit, so no key depends on the name. |
| B-54 | Eradication includes disabling breached user accounts | phishing ordering (password reset after containment) | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf (3.3.4) | 2026-12-03 | verified | 3.3.4 gives deleting malware and disabling breached user accounts as eradication examples. |
| B-55 | OWASP Top 10 2021 CWE mappings: CWE-352 and CWE-22 in A01; CWE-614 and CWE-1004 in A05; CWE-1021 in A04 | web-remed OWASP category task | https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/ ; …/A05_2021-Security_Misconfiguration/ ; …/A04_2021-Insecure_Design/ | 2026-12-03 | verified | Each CWE is listed on the named category page. |
| B-56 | sqlmap User-Agent | web-attacks Exhibit A | https://raw.githubusercontent.com/sqlmapproject/sqlmap/master/lib/core/settings.py | 2026-12-03 | verified (deliberately shortened) | Real default is "sqlmap/<version>#<type> (https://sqlmap.org)". The lab shows "sqlmap/1.7.2" because the safe-data rule allows only reserved domains; the tool name, which is the signal, is right. |
| B-57 | iptables LOG line: IN= OUT= SRC= DST= LEN= … TTL= … PROTO= SPT= DPT= … SYN, shown with some fields trimmed | engines/log.ts iptablesLine, recon-scan Exhibit A (labelled "some fields trimmed") | https://raw.githubusercontent.com/torvalds/linux/master/net/netfilter/nf_log_syslog.c | 2026-12-03 | verified (trimmed, labelled) | Kernel source prints SRC/DST, then LEN TOS PREC TTL ID, PROTO, SPT/DPT, WINDOW RES, the flag names, URGP. The lab keeps the real order and drops TOS, PREC, ID, WINDOW, RES and URGP, and the exhibit says so. |
| B-58 | tcpdump one-line TCP output: Flags [S], [S.], [.], [R], [R.], [P.]; ", seq …, ack …, win …, options [mss …], length N" | recon-scan Exhibit C, pcap task reason | https://raw.githubusercontent.com/the-tcpdump-group/tcpdump/master/print-tcp.c | 2026-12-03 | verified | print-tcp.c maps S=SYN, R=RST, P=PUSH, .=ACK and prints Flags, seq, ack, win, options and length in that order. |

### B3: convention-dependent answers

Compared with the CS0-003 objectives (docs/cs0-003-objectives.pdf, July 2022 edition) and NIST SP 800-61 Rev. 2.

| Convention | Where | Classification | Basis |
|---|---|---|---|
| IR phase names and order (preparation; detection and analysis; containment, eradication, and recovery; post-incident activity) | ir-lifecycle card, all IR ordering tasks | confirmed by official wording | Objectives 3.2 and 3.3 use these phase names; SP 800-61r2 figure 3-1 gives the order. |
| Contain before eradicate, eradicate before recover | IR-1, IR-2 | confirmed by official wording | Same phase list (3.2) and SP 800-61r2 section 3.3. |
| Isolation (host kept powered) before memory capture when the threat is active | IR-3, IR-4: ir-p0, ir-cloud, mal-ransom, win-service, malware-sandbox | consistent with common practice but not in official wording | SP 800-61r2 Appendix G (stop the incident by disconnecting, then preserve evidence); 3.3.2 asks for an early as-is snapshot. Objective 3.2 lists isolation and evidence preservation without an order. (B-5) |
| Order of volatility | ir-p0 volatility task | confirmed by primary source (RFC 3227), not in the objectives | The objectives do not list volatility; RFC 3227 section 2.1 gives the tiers (A-5). |
| Chain of custody, legal hold, preservation as evidence-acquisition steps | ir-p0 custody task | confirmed by official wording | Objective 3.2, evidence acquisitions. |
| Compensating control as a stand-in for a fix that cannot be applied yet | vuln-controls, vuln-triage, web-remed (CT-1, VM-6) | confirmed by official wording (term) and NIST definition | Objectives 2.5 and 3.2 list compensating controls; NIST glossary: controls in lieu of the baseline ones that give comparable protection (https://csrc.nist.gov/glossary/term/compensating_controls). |
| Awareness training is an operational control | vuln-controls (CT-3) | consistent with common practice but not in official wording | NIST SP 800-53r3 and SP 800-12 (B-4); the objectives list the control types without examples. |
| Government CERT advisory is open source | intel-feed sources task | confirmed by official wording | Objective 1.4 (B-10). |
| Strategic / operational / tactical intelligence | intel-feed types task | unconfirmed | Not in the objectives; no primary source fetched (B-11). |
| Capability tiers (tooling, aim, tradecraft) used to order incidents | intel-actor capability task | convention stated in the exhibit | The objectives list the actor types but do not rank them (B-15); intel-actor v6 defines the tiers in Exhibit C. |
| Dwell time = first attacker activity to detection | ir-metrics | unconfirmed (stated in the exhibit, so no outside knowledge needed) | Not in the objectives (B-16). |
| Phishing response order: preserve, contain (block and purge), reset, then training | phish-headers order task | consistent with common practice but not in official wording | Purge destroys the copies in mailboxes, so evidence comes first (IR-3, SP 800-61r2 3.3.2); disabling or resetting breached accounts is eradication (3.3.4, B-54). |
| CNAME as a tunnelling tell next to label length and uniqueness | siem-dns signals task | confirmed by tool documentation | iodine and dnscat2 (B-6). |
| First match wins, implicit deny | fw-rules, fw-egress, fw-segment | consistent with common practice but not in official wording | No CompTIA public material on firewall evaluation was found; the prompts state the rule. |

Not confirmed (for the human list): isolation-before-memory order, training as operational, the three intelligence
levels, dwell time, the phishing response order, first-match evaluation.

### B4: log-format realism

| Format | Used in | Result | Source |
|---|---|---|---|
| Linux auth.log sshd lines | siem-auth | confirmed | B-45 (OpenSSH auth.c) |
| sudo lines | siem-auth | not checked (no reachable primary source found quickly); low risk, no key depends on the layout | — |
| Apache/nginx combined | web-attacks, web-idor | confirmed | B-46 |
| Nmap normal and grepable output, smb-protocols | recon-nmap | confirmed | B-40, B-41, A-7 |
| iptables LOG (trimmed, labelled) | recon-scan | confirmed | B-57 |
| tcpdump one-line | recon-scan | confirmed | B-58 |
| RFC 5322 headers, Received chain, Authentication-Results | phish-headers | confirmed | A-6, B-30 |
| Windows event display, Sysmon, firewall tables, proxy logs, cloud audit, EDR, sandbox reports | win-*, siem-*, fw-*, ir-cloud, malware-* | already clearly labelled generic SIEM/console tables (no product imitation), so nothing to switch | content review, "Output formats imitated" |

### D: objectives and exam facts (help page)

| Id | Claim (short) | Where used | Source | Accessed | Result | Note (paraphrase) |
|---|---|---|---|---|---|---|
| D-1 | CS0-003 has four domains: Security Operations, Vulnerability Management, Incident Response and Management, Reporting and Communication | howTo.ts "What this is"; coverage matrix | docs/cs0-003-objectives.pdf (CompTIA, objectives v3.0) | 2026-12-03 | verified | The objectives list these four domains with weights 33/30/20/17%. |
| D-2 | Exam format: up to 85 questions, multiple-choice and performance-based, 165 minutes | not stated in the lab (checked as background for D3) | docs/cs0-003-objectives.pdf | 2026-12-03 | verified | Test details table gives these three values. |
| D-3 | "A real exam result … is scaled" | howTo.ts "What the scores mean" | https://www.comptia.org/en-us/certifications/cybersecurity-analyst/ (renders exam details by script; static page has none) | 2026-12-03 | removed | Not confirmable from any CompTIA page the audit could read. Replaced with D-4. |
| D-4 | CompTIA compares candidates' scores against a set cut score (criterion-referenced) | howTo.ts "What the scores mean" | https://www.comptia.org/en-us/resources/test-policies/exam-development/ | 2026-12-03 | verified | Exam-development policy says exams are criterion-referenced and scores are compared with an established cut score; pass rates are not published. |
| D-5 | CySA+ PBQs are simulations (restricted approximations of a tool or environment such as a firewall, network diagram or terminal), can be skipped and returned to, accept multiple approaches and give partial credit | D3 comparison | https://www.comptia.org/en-us/resources/test-policies/exam-development/performance-based-questions-explained/ | 2026-12-03 | verified | CompTIA lists CySA+ among certifications with simulation PBQs; simulations save work when you move on, have a reset button, and scoring allows different approaches with partial credit. |
| D-6 | CompTIA mixes knowledge-based and performance-based items by objective, rather than one style only | D3 comparison | https://www.comptia.org/en-us/resources/test-policies/exam-development/approach-to-performance-based-testing/ | 2026-12-03 | verified | Item type is chosen from the job-task analysis for each objective. |
| D-7 | help.comptia.org PBQ article | D3 | https://help.comptia.org/hc/en-us/articles/13923899954196-What-is-a-performance-based-question | 2026-12-03 | unverified (source unavailable) | HTTP 403 from the site; D-5 covers the same ground. |

### E: Phase E decisions (3 December 2026)

| Id | Claim (short) | Where used | Source URL | Accessed | Result | Note |
|---|---|---|---|---|---|---|
| E-a | ProgramData subfolders inherit an ACL that lets standard users create and write files | win-service (earlier reason text only) | https://learn.microsoft.com/en-us/answers/questions/1841814/cannot-load-file-from-c-programdata-folder | 2026-12-03 | unverified (no Microsoft documentation found) | Only a community Q&A thread was found; its icacls output shows BUILTIN\Users with inherited create and write rights on a ProgramData subfolder, which is consistent with the claim. No Microsoft Learn page states the default. win-service v7 no longer keys or explains anything with this claim. |
| E-b | Threat actor categories used by intel-actor (nation-state, organized crime, hacktivist, insider, script kiddie) appear in CS0-003 | intel-actor | docs/cs0-003-objectives.pdf (objective 1.4) | 2026-12-03 | verified | Every category the lab uses is listed under threat actors in 1.4. Gap: the objectives also list APT, supply chain and unintentional insider, which the lab does not cover. |

### F: Review 3, Phases 2 and 3 (4 December 2026)

The review-3 retrofit put a reference exhibit (register, inventory, runbook, exception list) into every template. Facts
that only the reference states (which servers are ours, which scanner is approved, when a log export paused, which
exception is in force) need no outside source: the exhibit states them, and the solver reads them from it. The
conventions below are the ones a task's key depends on beyond its exhibits. They were checked against the sources quoted
below on 4 December 2026 (human-review items 16-20).

| Convention | Where | Classification | Basis |
|---|---|---|---|
| Close an alert as benign only when every flagged event is explained by documented, approved activity (BN-1, BN-3) | every template's benign `verdict` variant | consistent with official guidance, not verbatim (checked) | SP 800-61r2 3.2.4 (p. 28-29) [S-1]: IDPSs "may produce false positives—incorrect indicators"; under "Understand Normal Behaviors", handlers "should be able to focus on unexplained entries, which are usually more important to investigate". CS0-003 objective 2.3 lists "Validation: True/false positives" [S-5] (under vulnerability prioritization, so it applies here by analogy). "Every event explained by documented approved activity" is the lab's stricter reading of these, not NIST's words. |
| A collection gap is reported as a gap, not as "nothing happened" (AN-1), and is filled from an independent source (AN-2) | every template's L3 gap variant and `gap` task | consistent with official guidance, not verbatim (checked) | SP 800-61r2 3.2.4 [S-1]: handlers analyse "ambiguous, contradictory, and incomplete symptoms"; "Correlating events among multiple indicator sources can be invaluable in validating whether a particular incident occurred." SP 800-92 [S-2] 2.3.2 (p. 2-9): a full log may "stop logging altogether"; 4.1 (p. 4-2): monitor "failures of local systems to transfer their log data"; 5.1.2 (p. 5-3): stopping logging "permits operations to continue without allowing monitoring of related security events". No source names a "cannot tell yet" verdict; that wording is the lab's. |
| Mail-gateway link scanners fetch every link before delivery, so a request for a recipient's link is not always a click | phish-headers clicked and benign verdict, phish-url | confirmed for one vendor (Microsoft) | Microsoft Learn, Safe Links in Defender for Office 365 [S-3]: "As long as Safe Links protection is turned on, URLs are scanned prior to message delivery"; with "Wait for URL scanning to complete before delivering the message" on, "Messages that contain URLs are held until scanning is finished." Other vendors were not checked. The lab's register also states it for its own gateway (user agent url-scanner), so the answer does not depend on outside knowledge. |
| X-Originating-IP is written by the sending side and verified by nothing the recipient runs | phish-headers origin task (near-miss distractor) | first half confirmed; second half inferred | Wikipedia, X-Originating-IP [S-4]: "a de facto standard email header field for identifying the originating IP address of a client connecting to a mail service's HTTP frontend", so the sender's service writes it. No source fetched says outright that the recipient cannot trust it; that follows from A-6 and B-13 (only the own MX's Received line is trustworthy). Wikipedia is a secondary source. |
| Timestamps in local time without a zone must be converted before events are ordered | fw-egress, fw-segment, phish-attach first (L3); web-attacks, web-idor (L3) | confirmed by official wording (time synchronization) | CS0-003 objective 1.1 [S-5], log ingestion: "Time synchronization". SP 800-92 3.2, footnote 24 (p. 3-4) [S-2]: "Organizations with systems in multiple time zones often need to convert all logged times to a single time zone." SP 800-61r2 3.2.4 [S-1]: "Keep All Host Clocks Synchronized". Each reference exhibit states the device's clock, so the conversion needs no outside fact. |
| A form POST to a phishing page means the credentials were sent; loading the page alone does not | phish-headers, phish-url | consistent with common practice | HTTP form submission semantics (RFC 9110 POST); already used before review 3. |

Sources fetched 4 December 2026:

- [S-1] NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* (2012), section 3.2.4, pages 28-30:
  https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf. NIST withdrew it on 3 April 2025 in favour
  of SP 800-61 Rev. 3 (a CSF 2.0 community profile), which was not checked here. CS0-003 study material still teaches the
  r2 life cycle.
- [S-2] NIST SP 800-92, *Guide to Computer Security Log Management* (2006), sections 2.3.1-2.3.2, 3.2, 4.1 and 5.1.2:
  https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-92.pdf (archived; Rev. 1 is a planning guide that
  leaves log analysis out of scope).
- [S-3] Microsoft Learn, *Safe Links in Microsoft Defender for Office 365* (page dated 14 October 2026):
  https://learn.microsoft.com/en-us/defender-office-365/safe-links-about
- [S-4] Wikipedia, *X-Originating-IP* (edited 2 November 2026): https://en.wikipedia.org/wiki/X-Originating-IP
- [S-5] CompTIA CySA+ CS0-003 Exam Objectives, version 3.0, objectives 1.1 and 2.3: `docs/cs0-003-objectives.pdf` (the
  same text as the copies found online).

### H: Review 3, Phase 4 templates (4 December 2026)

Facts the new templates rely on beyond their own exhibits. Rules, thresholds, registers, product names and windows are
stated in each scenario and are fictional. Access date 2026-12-04 for every row.

| Id | Fact | Where | Source | Status | Notes |
|---|---|---|---|---|---|
| H-1 | Ports and names the OT monitor shows: 502 Modbus/TCP, 102 S7comm (ISO-TSAP), 44818 EtherNet/IP, 20000 DNP3 | recon-ot Exhibit A | https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.txt | verified | IANA: 102 iso-tsap; 502 mbap "Modbus Application Protocol"; 20000 dnp "DNP"; 44818 EtherNet-IP-2 "EtherNet/IP messaging". S7comm is Siemens' protocol over ISO-TSAP on 102 (the monitor's label, not IANA's). |
| H-2 | Active scans can disrupt OT devices; OT discovery leans on passive monitoring; active scanning only with caution, tested first and scheduled | recon-ot `ot-scanning` card, register wording ("passive monitoring only (crash history)") | NIST SP 800-82r3 (September 2023), sections 6.3.2.4, C.3.4 and E.2.2-E.2.3: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-82r3.pdf | verified | E.2.3: "OT network owners should exercise extreme caution when permitting active scanning"; active scans "may cause device instability"; schedule them for planned outages. C.3.4: a ping sweep moved a robotic arm and hung a fab controller. |
| H-3 | AXFR is the full zone transfer and runs over TCP only; servers should restrict AXFR to specific clients | recon-dns Exhibit A, `zone-transfer` card, follow and scope decoys | RFC 1035 section 4.2.1 (https://www.rfc-editor.org/rfc/rfc1035.txt); RFC 5936 sections 4 and 5 (https://www.rfc-editor.org/rfc/rfc5936.txt) | verified | RFC 1035: "UDP is not acceptable for zone transfers"; AXFR is QTYPE 252. RFC 5936: AXFR sessions use TCP; implementations "SHOULD provide means to restrict AXFR sessions to specific clients". |
| H-4 | IXFR is the incremental transfer secondaries use for changes | recon-dns secondaries' rows, source explanations | RFC 1995 (https://www.rfc-editor.org/rfc/rfc1995.txt) | verified | IXFR transfers only the changes since a given serial. |
| H-5 | Event 4769 records Ticket Encryption Type; 0x17 is RC4-HMAC, 0x12 AES256-CTS-HMAC-SHA1-96 | win-kerberoast Exhibit A, rule, `enc` decoy | Microsoft Learn, *4769(S, F): A Kerberos service ticket was requested* (https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769) | verified | The encryption-type table lists 0x11 AES128, 0x12 AES256, 0x17 RC4-HMAC. |
| H-6 | Kerberoasting is ATT&CK T1558.003; detection names many 4769 requests with RC4 (0x17) | win-kerberoast card, concept | https://attack.mitre.org/techniques/T1558/003/ (ATT&CK v20.1) | verified | Title "Steal or Forge Kerberos Tickets: Kerberoasting"; the detection text names event 4769 and RC4 (type 0x17) tickets. |
| H-7 | A honeypot is a decoy system with no production value, so any contact with it is suspect | siem-honeypot `deception` card | NIST CSRC glossary, *honeypot* (CNSSI 4009-2022, RFC 4949): https://csrc.nist.gov/glossary/term/honeypot | verified | The glossary's honeytoken page returns 404; the honeytoken wording in the card is the lab's own. |
| H-8 | certutil can download files (T1105) and decode them (T1140); bitsadmin queues BITS jobs (T1197); mshta runs remote HTA content (T1218.005) | win-lolbin structures, `lolbins` card | https://attack.mitre.org/techniques/T1105/, https://attack.mitre.org/techniques/T1140/, https://attack.mitre.org/techniques/T1197/, https://attack.mitre.org/techniques/T1218/005/ (ATT&CK v20.1) | verified | T1105 names certutil as a download utility; T1140 names certutil -decode; T1197 names bitsadmin; T1218.005 is Mshta. |

### G: Re-check of human-review items 1-15 (4 December 2026)

Each item was checked again against the source named, fetched on 4 December 2026. Rows B-4 to B-16 hold the
3 December results. Two of those were open, and this pass settles them: B-16 is now confirmed, and B-11 has a source
for both readings.

| Item | Claim (short) | Ledger | Result 4 Dec 2026 | Source and what it says |
|---|---|---|---|---|
| 1 | ATT&CK names, ids and tactics | A-1..A-4, B-1..B-3 | confirmed | [G-1] attack.mitre.org, ATT&CK v20.1 (current since 13 October 2026): the 15 enterprise tactics in `constants/attack.ts` match by id, name and order (TA0005 Stealth, TA0112 Defense Impairment). All 23 techniques there match by name and tactic, and so do T1036 Masquerading (Stealth) and T1505.003 Web Shell (Persistence), which win-proc names. |
| 2 | Awareness training is operational | B-4 | confirmed | [G-2] NIST SP 800-53 Rev. 3, Table 1-1: "AT Awareness and Training ... Operational" (https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-53r3.pdf). Rev. 4 and later drop the classes; CS0-003 2.5 lists the types without examples. |
| 3 | EDR isolation before memory capture | B-5 | supported; no source states the order | [G-3] SP 800-61r2 [S-1]: "Capture volatile data from systems as evidence ... and the contents of memory." CISA Federal IR playbooks (2021): "Isolating impacted systems" and "Capturing forensic images" are both containment activities, and courses of action must weigh "impact on the collection, preservation ... of evidence". Microsoft Learn (respond-machine-alerts): isolation stops the attacker "controlling the compromised device" and can also be run from live response. The order is stated in the exhibits (IR-1, IR-3). |
| 4 | Order of volatility | A-5 | confirmed | [G-4] RFC 3227 2.1: registers, cache; routing table, arp cache, process table, kernel statistics, memory; temporary file systems; disk; remote logging and monitoring data; physical configuration, network topology; archival media. `VOLATILITY` in `rules/ir.ts` follows it. The packet's earlier wording mentioned swap, which neither names. |
| 5 | CNAME as a tunneling tell | B-6 | confirmed | [G-5] iodine(8) (manpages.debian.org, trixie): "In (expected) decreasing bandwidth order, the supported DNS request types are: NULL, PRIVATE, TXT, SRV, MX, CNAME and A (returning CNAME)." |
| 6 | TLP 2.0 audiences | B-7 | confirmed | [G-6] https://www.first.org/tlp/: RED "individual recipients only"; AMBER+STRICT "restricts sharing to the organization only"; AMBER "within their organization and its clients" on a need-to-know basis; GREEN "within their community"; CLEAR "to the world". |
| 7 | Capability order of actor types | B-15 | no official ranking (unchanged) | CS0-003 1.4 [S-5] lists the actor types and no order. Training material agrees on the ends, not on hacktivists. The task reads the tiers from Exhibit C and its reason says the order is a team convention. |
| 8 | FIDO2, not number matching | B-8 | confirmed | [G-7] NIST SP 800-63B-4 (https://pages.nist.gov/800-63-4/sp800-63b.html): "Out-of-band authentication is not phishing-resistant"; authenticators that need manual entry "SHALL NOT be considered phishing-resistant"; "Phishing resistance requires single- or multi-factor cryptographic authentication." |
| 9 | comsvcs.dll MiniDump command | B-9 | confirmed | [G-1] T1003.001: "rundll32.exe C:\Windows\System32\comsvcs.dll MiniDump PID lsass.dmp full". The lab adds a comma (rundll32's `dll,entry` form). |
| 10 | Dwell time definition | B-16 | **confirmed** (was unverified) | [G-8] Mandiant M-Trends 2024 (https://services.google.com/fh/files/misc/m-trends-2024.pdf): "dwell time is the number of days an attacker is on a system from compromise to detection". Not in the CS0-003 objectives (4.2 lists MTTD, MTTR, mean time to remediate, alert volume); ir-metrics states the definition in Exhibit B. |
| 11 | Strategic / operational / tactical | B-11 | **contested convention**; not in CS0-003 | [G-9] The objectives do not list these types. Vendor three-tier models (Palo Alto Networks, IBM) put IOCs under tactical and campaigns under operational, as the lab does. The CPNI/MWR report *Threat Intelligence: Collecting, Analysing, Evaluating* (2015) uses four types: tactical for TTPs and technical for IOC feeds. ENISA's CTI-EU slides map the audiences differently again. The six products in `feedTriage.ts` have one answer each among the three choices offered; the concept card already says "models differ on where TTPs belong". |
| 12 | Government CERT advisory = open source | B-10 | confirmed | CS0-003 1.4 [S-5]: open source includes "Government bulletins" and "Computer emergency response team (CERT)". |
| 13 | Ubuntu backported fixes keep the upstream version | B-12 | confirmed | [G-10] Ubuntu Security Team FAQ (wiki.ubuntu.com/SecurityTeam/FAQ): "external security vendors doing software version scanning against Ubuntu systems do not check actual package versions, leading to false positives". Debian security FAQ: "we backport security fixes to the version that was shipped in the stable release". |
| 14 | Own MX's Received line is the trust boundary | A-6, B-13 | supported (inference from two rules) | [G-11] RFC 5321 4.4: "SMTP servers MUST prepend Received lines"; "MUST NOT change or delete a Received: line that was previously added". 7.1: "SMTP mail inherently cannot be authenticated, or integrity checks provided, at the transport level." |
| 15 | iptables LOG and tcpdump formats | B-14, B-57, B-58 | confirmed | [G-12] Linux `net/netfilter/nf_log_syslog.c` (git.kernel.org) prints IN= OUT= ... SRC= DST= LEN= TOS= PREC= TTL= ID= ... PROTO=TCP SPT= DPT= WINDOW= RES= flags URGP=; the lab keeps the order and drops fields, and the exhibit says "some fields trimmed". tcpdump(1): "src > dst: Flags [tcpflags], seq data-seqno, ack ackno, win window, urg urgent, options [opts], length len", which matches the generator in `scanDetect.ts`. |

## Open questions

Everything below is a judgment call or a known limitation, not a known error. Every fact the human-review packets listed
(items 1-20) was checked on 4 December 2026 (ledger sections F and G). Three conventions have no single official answer:

- **Intelligence types** (intel-feed): the CS0-003 objectives do not list them, and published models disagree on where indicators and TTPs belong (ledger G item 11). The six products shown have one fitting answer among the three choices.
- **Actor capability tiers** (intel-actor): no official ranking exists; the task reads the tiers from Exhibit C, a stated team convention (ledger G item 7).
- **Isolate before memory capture** (IR-1, IR-3): supported by NIST, CISA and EDR documentation, but no source states the order; the exhibits state the rule (ledger G item 3).

### Judgment calls on wording and difficulty (4 December 2026)

1. **ir-p0 L3** sorts its timeline by local-time string, not by event time, which a real console export would not do; it is
   what makes the UTC conversion necessary. Kept.
2. **Walkthroughs are not filtered to the tasks shown.** At some seeds a walkthrough step mentions a task or exhibit
   that has no task at that seed (intel-attack's Kill Chain step, intel-actor's Exhibit B steps, fw-segment's
   violations step, vuln-controls' risk-register step). Low severity, left open (backlog).
3. **Exhibits with no task at some seeds** (intel-actor Exhibit B at L2): extra reading, not extra difficulty. Kept.
4. **"Slightly easy" at L2**: fw-segment (three concept questions), vuln-cvss (single-vector reads), vuln-cred (one
   comparison), mal-static (single-line reads). Not changed: making them harder would mean new content.
5. **fw-egress culprit task** can be answered from Exhibit B's rule column; the explanation calls that column
   confirmation. Kept as intended.
6. **phish-headers spf-fail hint 2** ("DMARC needs at least one of SPF or DKIM to pass for the From domain") comes close
   to the answer; chosen over the old hint, which was misleading for that variant.
7. **fw-rules fix prompt** now carries a parenthetical ("The incident ticket's containment lines are a separate task.").
   Wordier, but it removes the literal reading under which no option was correct.
8. **recon-scan** puts servers on the client subnet's third octet + 100 (for example 192.168.50.x clients, 192.168.150.x
   servers). Any separate subnet would do.
9. **intel-attack technique explanations** repeat the row label before the reason. Redundant in the UI; left (low).
10. **Concept questions without exhibit evidence** (vuln-cred agent and account, intel-actor hunt and detect, and others)
    are premise questions on purpose; they cite no evidence lines rather than a header row.
11. **Review 3 L1 blind scores** have no limit and some stay high: phish-headers L1 is 47% (the true origin address is
    on the most exhibit lines), mal-ransom L1 is about 53%. L2 and L3 are under their limits for every template.
12. **Review 3 near misses that remain** (left after attempts; see the build log): vuln-cvss group and advdead evidence,
    fw-rules culprit evidence, phish-attach's malicious task answered by option length in about half of L2 PBQs, and
    phish-headers' verdict evidence sharing an hour token with other proxy lines (one mutation miss in 80).

### Judgment calls from the second audit (3 December 2026)

- Log-line mark buttons are 24 px tall: this meets WCAG 2.2 AA (2.5.8) but not the brief's 44 px target. 44 px rows would
  roughly double the length of every log on a phone. Keep, or enlarge on touch screens only?
- E-1 (ir-cloud benign task): the old distractor was keyed wrong only because the alert "never fired". It is replaced by
  an alert from an undocumented city. Is the new wording clear enough?
- Low wording backlog, not changed (see the log): ir-p0 L1 hints mention approved alerts that L1 lacks; the fw-rules
  overpermissive variant reuses an "outage" takeaway; the siem-auth sshd-exploit distractor says "dozens of password
  failures" where the L3 exhibit has eight.
- Key review (Phase E) and D3 proposals: decided on 3 December 2026 and implemented (build log, "Decisions on Phase E
  review items"): vuln-triage states a varied policy in Exhibit C (E-12); win-service keys only distinguishing signals
  (E-13; the ProgramData permissions claim stays unverified, ledger E-a, and no key depends on it); intel-actor orders
  incidents by tiers stated in Exhibit C (E-14); web-remed keys the WAF-blocked finding as unconfirmed, retest with the
  scanner allow-listed (E-10); vuln-controls asks for a defined correct set (E-11). D3: whole-PBQ reset implemented,
  operate-the-tool tasks in the backlog, two defensible answers not accepted. Worth a glance: the new wording in the
  vuln-triage and win-service PBQs below.
- The app shell around the lab (header buttons 36 px, sidebar links 36 px) is outside the PBQ scope and was not changed.

### Low findings accepted in the first audit (3 December 2026, before review 3)

Recorded before the review-3 retrofit; some templates have changed since, so an item may no longer apply.

| Id | Template / task | Why it stays |
|---|---|---|
| FW-A4 | fw-egress / culprit | The session log's rule column names the rule, so the task is a lookup; kept as a log-reading item. |
| FW-A7 | fw-rules / reach | The hotspot key has the same shape every seed (every node except SQL); each PBQ is correct. |
| INTEL-A15 | intel-actor / capability | Hacktivists between script kiddies and organized crime is the usual teaching; some groups are capable. |
| INTEL-A16 | intel-actor / actors | BEC keyed organized crime; "mule accounts abroad" supports it and no other choice fits. |
| INTEL-A22 | intel-attack / killchain | Hidden PowerShell explained as Exploitation; some would say Installation. |
| IR-A8 | ir-p0 / custody | A one-off hash mismatch could be argued to be a clerical error. |
| IR-A9 | ir-p0 / volatility | No exhibit line answers the ordering (knowledge item). |
| IR-A10 | ir-metrics | Measures time to contain; CS0-003 names mean time to detect, respond and remediate. |
| IR-A11 | ir-cloud / control | Number matching would also help but is not offered; FIDO2 is the single best answer. |
| PHISH-O1 | phish-attach / malicious | `.pdf.exe` and `.iso` are answerable from the name; inherent to the technique. |
| PHISH-O2 | phish-headers / Exhibit A | Authentication-Results mixes two vendors' comment styles (labelled generic). |
| RECON-A10 | recon-nmap / insecure | Telnet and SNMP on the printer appear every time. |
| RECON-A12 | recon-scan / reached | The capture necessarily shows the accepted host and port. |
| SIEM-A13 | siem-beacon / benign | The CDN is documented but not periodic; the prompt asks for periodic flows. |
| VULN-A8 | vuln-cred / Exhibit B | Kernel package versions are simplified. |
| VULN-A13 | vuln-cvss / metrics | AV:A wording covers the usual case only. |
| WEB-O1 | web-remed / falsepos | Superseded: since decision E-10 the WAF-blocked finding is keyed as unconfirmed, retest with the scanner allow-listed. |
| WEB-O2 | web-attacks / xss | The prompt asserts the reflection the log cannot show. |
| WEB-O3 | web-idor / benign | An absent decoy is answered by searching the log. |
| WIN-A17 | win-ps / persist | The demand-start 7045 service is not offered as persistence; key still unique. |
| WIN-A18 | win-proc / parents | taskhostw.exe parent simplified to svchost.exe (still right). |
| VC-1 | vuln-controls (new) | Control classifications follow the rule table CT-1..3; CompTIA material may classify some differently; NIST SP 800-53 Rev. 3 supports the operational class for training (ledger G item 2). |
