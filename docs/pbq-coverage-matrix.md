# PBQ coverage matrix (CS0-003 objectives)

Source for the objective list: `docs/cs0-003-objectives.pdf` (CompTIA CySA+ CS0-003 Exam Objectives, version 3.0). The
objective numbers and bullet names below are taken from that document and used only for mapping; descriptions are not
copied. Mapping by the PBQ lab maintainers (audit, December 2026; 31 templates) from every task each template can build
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

## 1.0 Security Operations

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
| 1.1 | Sensitive data protection: DLP, PII, CHD | P | ir-metrics comms (customer data breach) | Y |
| 1.2 | Network: bandwidth consumption / unusual traffic spikes | P | siem-beacon exfil (bytes out) | Y |
| 1.2 | Network: beaconing | C | siem-beacon host/interval/signal, malware-sandbox conn | Y |
| 1.2 | Network: irregular peer-to-peer communication | P | win-ps lateral, mal-ransom source (SMB from a client) | Y |
| 1.2 | Network: rogue devices on the network | P | recon-nmap rogue (rogue service, not device) | Y |
| 1.2 | Network: scans/sweeps | C | recon-scan source/shape/reached | Y |
| 1.2 | Network: activity on unexpected ports | C | fw-egress violations/spam, recon-nmap rogue | Y |
| 1.2 | Host: processor / memory / drive capacity consumption | — | | Y |
| 1.2 | Host: unauthorized software, malicious processes | C | win-proc process/technique, win-service service | Y |
| 1.2 | Host: unauthorized changes / privileges | C | win-ps persist, win-service installer, win-ps order (account + group) | Y |
| 1.2 | Host: data exfiltration | C | siem-beacon exfil, siem-dns, malware-sandbox (infostealer) | Y |
| 1.2 | Host: abnormal OS process behavior | C | win-proc parents/technique | Y |
| 1.2 | Host: file system changes or anomalies | C | mal-ransom first/source, mal-static disguised | Y |
| 1.2 | Host: registry changes or anomalies | C | win-ps persist (Run key variant) | Y |
| 1.2 | Host: unauthorized scheduled tasks | C | win-ps persist (task variant), intel-actor hunt | Y |
| 1.2 | Application: anomalous activity, application logs | C | web-attacks, web-idor client | Y |
| 1.2 | Application: introduction of new accounts | C | win-ps order (account created), ir-cloud eradicate | Y |
| 1.2 | Application: unexpected output / unexpected outbound communication | P | web-attacks sqli (response size), fw-egress | Y |
| 1.2 | Application: service interruption | P | fw-rules culprit (outage variant) | Y |
| 1.2 | Other: social engineering attacks | C | phish-headers, phish-attach | Y |
| 1.2 | Other: obfuscated links | C | phish-url malicious/technique/mismatch | Y |
| 1.3 | Tools: packet capture (Wireshark, tcpdump) | C | recon-scan pcap (tcpdump flags) | Y |
| 1.3 | Tools: SIEM log analysis/correlation | C | siem-auth, siem-dns regex, ir-p0 | Y |
| 1.3 | Tools: SOAR | — | | ~ |
| 1.3 | Tools: EDR | C | win-proc, win-ps (EDR / Sysmon style exhibits) | Y |
| 1.3 | Tools: DNS and IP reputation (WHOIS, AbuseIPDB) | P | intel-feed (feed confidence), recon-surface (passive DNS / CT) | Y |
| 1.3 | Tools: file analysis (strings, VirusTotal) | C | mal-static iocs/hunt (strings, hash) | Y |
| 1.3 | Tools: sandboxing (Joe Sandbox, Cuckoo) | C | malware-sandbox (generic sandbox report), mal-static dynamic | Y |
| 1.3 | Techniques: pattern recognition, command and control | C | siem-beacon, siem-dns | Y |
| 1.3 | Techniques: interpreting suspicious commands | C | win-ps exec/ioc (encoded PowerShell) | Y |
| 1.3 | Techniques: email header analysis, impersonation | C | phish-headers origin/dmarc | Y |
| 1.3 | Techniques: SPF, DKIM, DMARC | C | phish-headers dmarc | Y |
| 1.3 | Techniques: embedded links | C | phish-url | Y |
| 1.3 | Techniques: file analysis, hashing | C | mal-static hunt, ir-p0 custody (hash) | Y |
| 1.3 | Techniques: user behavior analysis (abnormal account activity, impossible travel) | C | ir-cloud account/first, intel-actor insider | Y |
| 1.3 | Programming/scripting: JSON, XML, Python, shell script | P | terminal tasks (siem-dns count, web-idor count: shell-style pipelines) | Y |
| 1.3 | Programming/scripting: PowerShell | C | win-ps exec | Y |
| 1.3 | Programming/scripting: regular expressions | C | siem-dns regex | Y |
| 1.4 | Threat actors (APT, hacktivists, organized crime, nation-state, script kiddie, insider, supply chain) | P | intel-actor actors/motive/capability (no APT, supply chain or unintentional insider) | Y |
| 1.4 | TTP | C | intel-attack tactic/technique, intel-actor detect | Y |
| 1.4 | Confidence levels (timeliness, relevancy, accuracy) | C | intel-feed block (confidence, age) | Y |
| 1.4 | Collection methods and sources (open/closed source, ISACs, internal, CERT/CSIRT, deep/dark web) | C | intel-feed sources | ~ |
| 1.4 | Threat intelligence sharing | C | intel-feed tlp | ~ |
| 1.4 | Threat hunting: IoC collection/analysis/application, focus areas | C | intel-actor hunt, malware-sandbox hunt, intel-feed host | Y |
| 1.4 | Threat hunting: active defense, honeypot | — | | ~ |
| 1.5 | Standardize processes, automation, SOAR, enrichment, feed combination, API, webhooks, plugins, single pane of glass | — | | ~ |

## 2.0 Vulnerability Management

| Obj. | Bullet | Cov. | Templates / tasks | PBQ-suitable |
|---|---|---|---|---|
| 2.1 | Asset discovery: map scans, device fingerprinting | C | recon-nmap db (service/OS identification), recon-surface | Y |
| 2.1 | Special considerations (scheduling, operations, performance, sensitivity, segmentation, regulatory) | P | vuln-cred agent (laptops off-site), vuln-triage interim (change freeze) | Y |
| 2.1 | Internal vs external scanning | P | recon-scan (external/internal variants) | Y |
| 2.1 | Agent vs agentless | C | vuln-cred agent | Y |
| 2.1 | Credentialed vs non-credentialed | C | vuln-cred localonly/whymiss/account, recon-nmap cred | Y |
| 2.1 | Passive vs active | C | recon-scan activepassive, recon-surface sources/authorize | Y |
| 2.1 | Static vs dynamic (reverse engineering, fuzzing) | P | mal-static (static vs dynamic analysis of malware, not of applications) | Y |
| 2.1 | Critical infrastructure (OT, ICS, SCADA) | — | | Y |
| 2.1 | Security baseline scanning | P | recon-nmap rogue (approved baseline) | Y |
| 2.1 | Industry frameworks (PCI DSS, CIS, OWASP, ISO 27000) | P | web-remed owasp | ~ |
| 2.2 | Output of network scanning/mapping tools (Nmap) | C | recon-nmap | Y |
| 2.2 | Output of web application scanners (Burp, ZAP, Arachni, Nikto) | C | web-remed (generic web scanner findings, false positives) | Y |
| 2.2 | Output of vulnerability scanners (Nessus, OpenVAS) | C | vuln-triage, vuln-cred (generic scanner tables) | Y |
| 2.2 | Debuggers (Immunity, GDB) | — | | N |
| 2.2 | Multipurpose (Metasploit, Recon-ng) | — | | ~ |
| 2.2 | Cloud infrastructure assessment tools (Scout Suite, Prowler, Pacu) | — | | Y |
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
| 2.4 | Insecure design / security misconfiguration | P | web-remed (framing, cookie), recon-surface takeover | Y |
| 2.4 | End-of-life or outdated components | P | vuln-triage (outdated components), vuln-cred | Y |
| 2.4 | Identification and authentication failures | P | siem-auth, ir-cloud | Y |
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

## 3.0 Incident Response and Management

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
| 3.3 | Preparation (IR plan, tools, playbooks, tabletop, training, BC/DR) | P | ir-p0 phases (lifecycle assignment) | ~ |
| 3.3 | Post-incident: forensic analysis, root cause analysis, lessons learned | C | ir-metrics report, ir-p0 phases | Y |

## 4.0 Reporting and Communication

Out of scope by design (see the lab's "How to use this lab"). ir-metrics touches incident metrics and stakeholder
communication (4.2 territory) only as context for incident response tasks.

## Gaps ranked by likely exam relevance and PBQ suitability

Ranking judgement: how often the topic appears in CS0-003 study material as a scenario (our estimate, not CompTIA
data) and whether an exhibit-based task can test it.

| Rank | Gap | Why it matters | PBQ idea | Status |
|---|---|---|---|---|
| 1 | 2.5 Control types (preventative, detective, corrective, compensating, managerial / operational / technical) | Frequent classification question; the brief names it | Dropdown: classify each control from an incident's remediation list | **Filled**: new template vuln-controls |
| 2 | 1.2 Host resource consumption (CPU, memory, disk) | Common indicator scenario | EDR / performance table: pick the host whose spike matches a cryptominer or a ransomware burst | Open |
| 3 | 2.4 LFI / RFI and overflow indicators in logs | Web-log PBQs often mix LFI/RFI with traversal | Extend web-attacks with an `include=` / `?page=http://` request class | Open |
| 4 | 2.2 Cloud assessment output (Prowler / Scout Suite style) | Cloud misconfiguration scenarios | Generic cloud posture findings table: prioritize, spot false positives | Open |
| 5 | 2.1 OT / ICS / SCADA scanning considerations | Special-considerations questions | Choose a safe scanning approach for an OT segment (passive, scheduled, agentless) | Open |
| 6 | 2.5 Risk responses (accept, transfer, avoid, mitigate) | Classic classification | Dropdown per finding with a stated business constraint | **Filled**: vuln-controls risk |
| 7 | 1.5 Automation / SOAR playbooks | Process-improvement questions | Order a SOAR playbook, pick the step that needs a human | Open |
| 8 | 1.4 Honeypot / active defense | Hunting questions | Read honeypot logs: which hits are scans vs targeted | Open |
| 9 | 1.1 Logging levels, encryption/SSL inspection, DLP | Architecture questions, mostly recall | Limited PBQ value | Open (low) |
| 10 | 2.2 Debuggers, Metasploit, Recon-ng; 3.1 OSSTMM / OWASP Testing Guide; 2.4 data poisoning | Mostly recall | Not PBQ-suitable | Not planned |

## D3: comparison with CompTIA's public description of PBQs (second audit)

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
   rule row scored by the rule simulator) are in the backlog (`docs/pbq-build-log.md`), not implemented yet.
2. Two defensible answers are not accepted. A task that could be read two ways is given a defined correct set or a
   stated policy instead (vuln-controls v4, vuln-triage v5).
3. Whole-PBQ reset with confirmation is implemented ("Reset PBQ" in the run bar).

Objective 1.4 gap: intel-actor uses nation-state, organized crime, hacktivist, intentional insider and script kiddie.
APT, supply chain and unintentional insider are listed in the objectives but not exercised (ledger E-b).
3. A whole-PBQ "Reset all tasks" control next to the per-task reset, matching the simulation reset CompTIA describes.
4. Keep the help page free of exam numbers the lab does not need. If any are added later, cite the objectives PDF
   (D-2), not memory.
