# PBQ audit: topic recon

Templates: `recon-nmap` (shared/pbq/templates/recon/nmapBaseline.ts), `recon-scan` (scanDetect.ts) and
`recon-surface` (surface.ts). I reviewed them with `scripts/pbq-review.ts` (50 seeds × 3 levels) and read full PBQs,
including recon-nmap 6/3 (mixed output) and recon-surface 9/3. I ran the automated audit with the stricter checker from
`claude/kind-franklin-xc09kf`: `npx tsx scripts/pbq-audit.ts --template recon-nmap,recon-scan,recon-surface --seeds 100 --no-write`
reports 0 findings.

## Ambiguity findings

| ID | Template / task | Severity | Finding | Fix | Status |
|---|---|---|---|---|---|
| RECON-A1 | recon-nmap / db, insecure | medium | Keys are IPs, but the evidence pointed only at port lines, which carry no IP. | The evidence now includes the host's "Nmap scan report for … (IP)" line, plus the SMBv1 dialect line for SMB. | fixed |
| RECON-A2 | recon-nmap / filtered | medium | Hint 1 always said "Find 3389/tcp", even when the filtered port was 22 or 443, which misled the candidate. | The hint uses the actual port. | fixed |
| RECON-A3 | recon-nmap / insecure | medium | Distractors could be 25/tcp SMTP and 135/tcp MSRPC. SMTP on 25 is clear text unless STARTTLS is used, so a skeptic could defend selecting it. | Distractors are limited to 22, 443, 1433 and 3389, each with a specific reason it is encrypted. | fixed |
| RECON-A4 | recon-nmap / cred | medium | The prompt asserted "vendor backports" for any host, including SQL Server or a printer when no Linux host exists. | The task now uses the Linux web or mail host when present, else the SQL Server. The prompt is generic ("version strings look old"), and the reason gives backports as one example. | fixed |
| RECON-A5 | recon-nmap / exhibit | medium | smb-protocols output was printed under 445/tcp. It is a host script, so Nmap prints it under "Host script results:". | The template now moves script output under "Host script results:", and the solver reads SMBv1 at host level. | fixed |
| RECON-A6 | recon-nmap / rogue | low | "Unusual but approved" decoys could put PostgreSQL or MySQL on a network printer, which is implausible. | Servers get decoys first. A printer gets one only when no other host is left, and then only the 8080 web console. | fixed |
| RECON-A7 | recon-nmap / filtered | low | The fallback filtered port was RDP even on printers and Linux hosts. | The fallback is RDP on Windows roles and SSH or HTTPS elsewhere. | fixed |
| RECON-A8 | recon-nmap / db | low | "typical of a admin workstation" (wrong article). | Uses `withArticle`. | fixed |
| RECON-A9 | recon-nmap / replace | low | "SMBv3 adds signing and encryption": SMB 2 already has signing. | Now reads "SMBv1 is deprecated and lacks the protections of SMB 2 and 3 (SMB 3 adds encryption)". | fixed |
| RECON-A10 | recon-nmap / insecure | low | Telnet and SNMP on the printer are present in every PBQ, so part of the key is predictable. | Kept: the task still needs the port table read and the SMB and TFTP cases vary. Noted. | open |
| RECON-A11 | recon-scan / reached, source | medium | Exhibit C's title (`tcpdump -nn host DST`) and the pcap prompt named the accepted probe's host, which answers "reached". | Generic title ("filtered to one server"), and the prompt and hint no longer name hosts. | fixed |
| RECON-A12 | recon-scan / reached | low | Exhibit C's packet lines necessarily show the accepted host and port, so a candidate who reads C first gets "reached" for free. | Kept: C exists to analyse that exchange. Noted for human review. | open |
| RECON-A13 | recon-scan / respond | low | The prompt "What is the best next step?" did not say whose step. | Now reads "…for the scanning source?". | fixed |
| RECON-A14 | recon-scan / activepassive | low | Explanations had a grammar error ("The port probes … sends"). | Rewritten as "Active: this technique (…) sends traffic to the target…". | fixed |
| RECON-A15 | recon-scan / exhibit | low | The L3 IDS lines said "inbound probe sequence" even for an internal scanner. | Now reads "port probe sequence". | fixed |
| RECON-A16 | recon-surface / thirdparty | medium | Fillers were vendor names absent from Exhibit A (e.g. status.<domain>), so they could be eliminated without analysis. | Fillers are now hostnames in Exhibit A that are A records, not third-party CNAMEs: shadow hosts first, then production hosts. | fixed |
| RECON-A17 | recon-surface / takeover | medium | The shadow-IT explanation said "resolves to our own range", but no exhibit states the organization's range. | Rewritten: the host is missing from the inventory but resolves to a live address instead of an unclaimed third-party resource. | fixed |
| RECON-A18 | recon-surface / shadow | low | Shadow hosts always came from "CT log" while production hosts were mixed, a weak pattern. The explanation claimed "has a certificate". | Source is now mixed. The explanation says "publicly visible and resolves". | fixed |

Totals: high 0; medium 8 (fixed 8); low 10 (fixed 8, open 2).

## Consistency and realism fixes

The first audit run (60 seeds) reported:
- **Solver disagreements**: recon-nmap `replace`, recon-scan `shape`/`pcap`/`activepassive`/`respond`, and recon-surface `sources`. The solvers returned semantic ids such as `rp-ssh` or `sh-vertical`. See Solver changes.
- **Evidence gaps**: recon-nmap `db` and `insecure` had keys not on any evidence line. Fixed (RECON-A1).
- **Values in no exhibit**: recon-surface `thirdparty` had options that appear in no exhibit. Fixed (RECON-A16).
- **Stricter checker**: it flagged recon-scan `reached` because the answer was named in an exhibit title. Fixed (RECON-A11).
- **Exhibit length**: one regression, Exhibit A at 41 lines (limit 40) after adding "Host script results:". Fixed by showing the SMBv1 server's dialect list ending at 3.0.2 (a 2012 R2-era server).

Realism changes:
- The printer SNMP banner is now `SNMPv1 server (public)`, without net-snmp.
- The iptables exhibit source is labelled "(some fields trimmed)". The engine line omits MAC, TOS, PREC, ID, WINDOW, RES and URGP.

## Solver changes

None of the solvers read option or row ids.

**recon-nmap**
- The solver parses Nmap normal and grepable output.
- `db`: the single host with 1433 open and a SQL Server banner.
- `insecure`: clear-text ports, plus SMB on hosts whose host-script output offers SMBv1.
- `rogue`: diff against the CMDB baseline.
- `replace`: port → `REPLACEMENT` text → `choiceByLabel`.
- `filtered` and `cred`: the option whose wording states Nmap's definition of "filtered", and the option that runs an authenticated check.

**recon-scan**
- The scanner is the undocumented source with 6 or more distinct targets.
- `shape`: compares the number of distinct destinations, then picks `SHAPE_TEXT`.
- `reached`: the ACCEPT line.
- `pcap`: reads the TCP flags (SYN-ACK = open; scanner ACK = connect; data length) and picks the matching `PC` text.
- `activepassive`: maps "sends traffic to the target" to `choiceByLabel('Active'|'Passive')`.
- `respond`: a template-local `RESPOND_WORDING` table classifies each option. The rule is: internal source → investigate the host; external → edge block.

**recon-surface**
- `takeover`: the CNAME with NXDOMAIN.
- `shadow`: hosts in A but not in B.
- `thirdparty`: CNAMEs that resolve and are in the inventory.
- `fix` and `authorize`: wording of the DNS-record removal and of the only step that sends traffic.
- `sources`: what each question needs → `choiceByLabel`.

## Content review

| Item | Where used | Confidence | Check against | Action |
|---|---|---|---|---|
| Nmap service names (ftp, ssh, telnet, smtp, tftp, http, msrpc, netbios-ssn, snmp, https, microsoft-ds, ms-sql-s, ms-wbt-server, vnc, http-proxy, postgresql, mysql) | recon-nmap | certain | nmap-services | keep |
| 4444/tcp = krb524, 8888/tcp = sun-answerbook in nmap-services | recon-nmap rogue | likely | nmap-services | To verify |
| "Not shown: N closed tcp ports (reset)" line | recon-nmap | likely | Nmap ≥ 7.92 output | To verify |
| smb-protocols is a host script; dialect formatting ("2.0.2", "3.1.1") | recon-nmap | likely / unsure (format) | NSE docs, smb-protocols.nse | To verify |
| Grepable `Ports: p/state/proto//service//version/` and `Ignored State: closed (N)` | recon-nmap L3 | likely | Nmap -oG docs | keep |
| Version banners (OpenSSH 8.9p1 Ubuntu 3ubuntu0.6, nginx 1.24.0, vsftpd 3.0.5, SQL Server 2019 15.00.2000, HP-ChaiSOE 1.0) | recon-nmap | likely | vendor / Nmap probes | keep |
| Nmap "filtered" definition | recon-nmap | certain | Nmap reference guide | keep |
| SNMPv1/v2c clear-text community strings; SNMPv3 authPriv | recon-nmap | certain | RFC 3414 | keep |
| SMBv1 deprecated; SMB 3 encryption | recon-nmap | certain | Microsoft docs | keep |
| SQL Server encrypts the login packet even without forced encryption | recon-nmap insecure explanation | likely | Microsoft docs | To verify |
| RDP encrypted with TLS / NLA | recon-nmap | certain | Microsoft docs | keep |
| TFTP has no authentication; SFTP/FTPS as replacement | recon-nmap | certain / likely | RFC 1350 | keep |
| Credentialed scans and backported fixes | recon-nmap cred | certain (concept) | CompTIA 2.1 | keep |
| iptables LOG line fields | recon-scan | likely (trimmed) | netfilter docs | relabelled as trimmed |
| SYN scan: SYN, SYN-ACK, RST; connect scan: ACK then RST-ACK; window 1024 on SYN probes | recon-scan pcap | certain / likely / likely | Nmap reference guide | To verify (window, RST-ACK) |
| tcpdump flag notation [S] [S.] [.] [P.] [R] [R.] | recon-scan | certain | tcpdump man page | keep |
| TTL 64 / 128 defaults | recon-scan exhibit only | likely | OS defaults | keep (no task uses it) |
| Active vs passive (WHOIS, CT logs, search engine cache, job postings passive; banner grab, ICMP sweep active) | recon-scan, recon-surface | certain | CompTIA 2.1 | keep |
| Vertical vs horizontal scan | recon-scan | certain | common usage | keep |
| Dangling CNAME and subdomain takeover; fix by removing the record | recon-surface | certain | OWASP / vendor guidance | keep |
| CT logs, WHOIS, passive DNS and search engines as passive sources | recon-surface | certain | CompTIA 1.3 / 2.1 | keep |

## Wording, absolute statements and terminology

- "is encrypted or not inherently clear-text" was replaced with a per-service reason, for example "SSH encrypts the session and the credentials".
- The cred prompt no longer asserts backports. Its hint asks "Does a service banner always change when a fix is installed?" instead of stating that backports happened.
- "shadow IT that nobody patches or monitors" now reads "…nobody may be patching or monitoring".
- Terminology used: credentialed vs non-credentialed, and active vs passive. The distractor "Trust the banner, since services always report patch levels" keeps its absolute wording on purpose, because it is a wrong option.

## Added tasks

None. The templates already include a remediation-choice dropdown (replace), a "select the evidence" style multi (benign), and a classification dropdown (activepassive / sources).

## To verify

1. The nmap-services names for 4444/tcp (krb524) and 8888/tcp (sun-answerbook).
2. The current Nmap normal-output line "Not shown: N closed tcp ports (reset)".
3. smb-protocols output: printed under "Host script results:", and the dialect formatting (2.0.2 / 2.02 / 2:0:2).
4. That SQL Server always encrypts the login packet, even when encryption is not forced.
5. The Nmap -sT teardown: a client ACK followed by RST-ACK. Also whether Nmap SYN-scan probes use window 1024.
6. The nmap -sV version string for SQL Server 2019 RTM. The exhibit shows "15.00.2000"; Nmap may print "15.00.2000.00; RTM".

## Proposed shared changes

- `shared/pbq/engines/net.ts` `nmapNormal`: render host-rule script output (`ScanHost.hostScripts?: string[]`) under "Host script results:", so templates do not have to post-process the output (recon-nmap's `hostScripts()` does this today). `parseNmapNormal` would collect those lines on the host rather than on the last port.
- `shared/pbq/engines/log.ts` `iptablesLine`: emit the full LOG field set (`MAC= … TOS=0x00 PREC=0x00 TTL= ID= DF PROTO=TCP SPT= DPT= WINDOW= RES=0x00 SYN URGP=0`). The "(some fields trimmed)" label could then be dropped.
- `shared/pbq/constants/ports.ts` entry 69/udp: the `secure` value says "SFTP or SCP", while recon-nmap offers "SFTP or FTPS". Align them if desired.

## Version bumps

- recon-nmap: 3 → 4
- recon-scan: 3 → 4
- recon-surface: 3 → 4

(Bumped in the templates and in shared/pbq/manifest.ts.)

## Objective coverage notes

Exercised:
- 1.2 Network-related: Scans/sweeps; Rogue devices on the network (rogue service); Activity on unexpected ports.
- 1.3 Packet capture (tcpdump); Log analysis/correlation; DNS and IP reputation (WHOIS).
- 2.1 Asset discovery (map scans, device fingerprinting); Credentialed vs. non-credentialed; Passive vs. active; Internal vs. external scanning; Security baseline scanning.
- 2.2 Network scanning and mapping (Nmap).
- 2.4 Controls: replacing insecure protocols.

Gaps that would suit a PBQ:
- 2.1 Special considerations: scheduling, performance and sensitivity levels when scanning OT/ICS (choose safe scan settings).
- 2.1 Agent vs. agentless (choose the method per asset).
- 2.2 Angry IP Scanner / Maltego-style output.
- 1.2 Irregular peer-to-peer communication.
