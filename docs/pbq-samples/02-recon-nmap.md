# 2. Network Reconnaissance & Security Analysis: Server subnet service review

Code: `recon-nmap@1/20251/2` · template recon-nmap@1 · variant no-mail · self-check: passed

After a merger, the inherited server subnet was scanned for the first time. Larkspur County Services must remove clear-text management protocols before its next audit.

## Exhibit A: Nmap service scan of the server subnet

```text
 1  # nmap -sS -sU -sV --script smb-protocols -p T:1-65535,U:69,161 172.16.8.0/24
 2  Nmap scan report for adm03.corp.example (172.16.8.243)
 3  Host is up (0.0075s latency).
 4  Not shown: 65530 closed tcp ports (reset)
 5  PORT      STATE     SERVICE        VERSION
 6  22/tcp    filtered  ssh
 7  135/tcp   open      msrpc          Microsoft Windows RPC
 8  445/tcp   open      microsoft-ds
 9  3389/tcp  open      ms-wbt-server  Microsoft Terminal Services
10  8080/tcp  open      http-proxy     Jetty 10.0.18
11  
12  Nmap scan report for prn01.corp.example (172.16.8.127)
13  Host is up (0.0088s latency).
14  Not shown: 65532 closed tcp ports (reset)
15  PORT      STATE     SERVICE        VERSION
16  23/tcp    open      telnet         Linux telnetd
17  80/tcp    open      http           HP-ChaiSOE 1.0
18  5900/tcp  open      vnc            VNC (protocol 3.8)
19  161/udp   open      snmp           SNMPv1 server; net-snmp SNMPv3 server (public)
20  
21  Nmap scan report for sql09.corp.example (172.16.8.93)
22  Host is up (0.0088s latency).
23  Not shown: 65532 closed tcp ports (reset)
24  PORT      STATE     SERVICE        VERSION
25  135/tcp   open      msrpc          Microsoft Windows RPC
26  1433/tcp  open      ms-sql-s       Microsoft SQL Server 2019 15.00.2000
27  3389/tcp  open      ms-wbt-server  Microsoft Terminal Services
28  
29  Nmap done: 256 IP addresses (3 hosts up) scanned in 335.59 seconds
```

## Exhibit B: Approved service baseline (CMDB)

```text
 1  Host                IP            Role               Approved services
 2  ------------------  ------------  -----------------  ------------------------------------
 3  adm03.corp.example  172.16.8.243  admin workstation  135/tcp, 445/tcp, 3389/tcp, 8080/tcp
 4  prn01.corp.example  172.16.8.127  network printer    80/tcp, 23/tcp, 161/udp
 5  sql09.corp.example  172.16.8.93   database server    1433/tcp, 135/tcp, 3389/tcp
```

## Task 1 (single, 1 pt, Reading Nmap output)

Based on the scan output alone, which host is the database server?

- 172.16.8.93
- 172.16.8.127
- 172.16.8.243

**Key:** 172.16.8.93

**Why:** Port 1433/tcp with the service ms-sql-s and a SQL Server version banner identifies 172.16.8.93 as the database server. Read the open ports and VERSION column, not the hostname.

**Per option / row:**
- 172.16.8.93: Correct: 172.16.8.93 exposes 1433/tcp with a Microsoft SQL Server version string.
- 172.16.8.127: 172.16.8.127 shows 80/tcp http, 23/tcp telnet and 161/udp snmp, typical of a network printer.
- 172.16.8.243: 172.16.8.243 shows 135/tcp msrpc, 445/tcp microsoft-ds and 3389/tcp ms-wbt-server, typical of a admin workstation.

**Hints:** 1) Which well-known port belongs to Microsoft SQL Server? 2) Check the VERSION column for each host.

**Takeaway:** Identify roles from open ports and version banners.

Evidence: A:26

## Task 2 (multi, 1 pt, Insecure protocols)

Which services use insecure protocols that should be replaced or disabled? Select 2.

- 172.16.8.93 1433/tcp (ms-sql-s)
- 172.16.8.127 161/udp (snmp)
- 172.16.8.93 3389/tcp (ms-wbt-server)
- 172.16.8.243 135/tcp (msrpc)
- 172.16.8.127 23/tcp (telnet)
- 172.16.8.243 3389/tcp (ms-wbt-server)

**Key:** 172.16.8.127 23/tcp (telnet), 172.16.8.127 161/udp (snmp)

**Why:** TELNET on 172.16.8.127 and SNMP on 172.16.8.127 send credentials or data without protection or rely on deprecated protocol versions. SSH, HTTPS, SQL with TLS and RDP are not clear-text by design.

**Per option / row:**
- 172.16.8.93 1433/tcp (ms-sql-s): ms-sql-s on 1433/tcp at 172.16.8.93 is encrypted or not inherently clear-text.
- 172.16.8.127 161/udp (snmp): Correct: SNMP v1/v2c uses clear-text community strings.
- 172.16.8.93 3389/tcp (ms-wbt-server): ms-wbt-server on 3389/tcp at 172.16.8.93 is encrypted or not inherently clear-text.
- 172.16.8.243 135/tcp (msrpc): msrpc on 135/tcp at 172.16.8.243 is encrypted or not inherently clear-text.
- 172.16.8.127 23/tcp (telnet): Correct: Telnet sends credentials and sessions in clear text.
- 172.16.8.243 3389/tcp (ms-wbt-server): ms-wbt-server on 3389/tcp at 172.16.8.243 is encrypted or not inherently clear-text.

**Hints:** 1) Look for well-known clear-text services in the PORT column. 2) Read the smb-protocols script output for the dialects offered.

**Takeaway:** Telnet, FTP, TFTP, SNMP v1/v2c and SMBv1 are the classic insecure protocols.

Evidence: A:16 · A:19

## Task 3 (single, 1 pt, Rogue services)

Comparing the scan with Exhibit B, which open service is not approved?

- 172.16.8.93 1433/tcp
- 172.16.8.243 8080/tcp
- 172.16.8.243 135/tcp
- 172.16.8.127 5900/tcp

**Key:** 172.16.8.127 5900/tcp

**Why:** Only 172.16.8.127 5900/tcp is open without appearing in the approved baseline. Unusual ports that are on the baseline are expected; a service missing from it may be an unauthorized install or persistence.

**Per option / row:**
- 172.16.8.93 1433/tcp: 1433/tcp on 172.16.8.93 is listed as approved in Exhibit B.
- 172.16.8.243 8080/tcp: 8080/tcp on 172.16.8.243 is listed as approved in Exhibit B, even though it looks unusual.
- 172.16.8.243 135/tcp: 135/tcp on 172.16.8.243 is listed as approved in Exhibit B.
- 172.16.8.127 5900/tcp: Correct: 5900/tcp is open on 172.16.8.127 but is not in that host’s approved services in Exhibit B.

**Hints:** 1) Compare each host’s open ports with its row in Exhibit B. 2) An odd port can still be approved.

**Takeaway:** Rogue = not on the approved baseline, not just "unusual".

Evidence: A:18 · B:4

## Task 4 (dropdown, 1 pt, Insecure protocols)

Choose the secure replacement for each insecure service.

Rows:
- 172.16.8.127 23/tcp (telnet)
- 172.16.8.127 161/udp (snmp)

Choices:
- SSH
- SFTP or FTPS
- SNMPv3 with authPriv
- SMBv3 only (disable SMBv1)

**Key:** 172.16.8.127 23/tcp (telnet) -> SSH; 172.16.8.127 161/udp (snmp) -> SNMPv3 with authPriv

**Why:** Each clear-text protocol has an encrypted, authenticated successor: SSH for Telnet, SFTP/FTPS for FTP and TFTP, SNMPv3 with authentication and privacy, and SMBv3 instead of SMBv1.

**Per option / row:**
- 172.16.8.127 23/tcp (telnet): telnet → SSH: Telnet sends credentials and sessions in clear text.
- 172.16.8.127 161/udp (snmp): snmp → SNMPv3 with authPriv: SNMP v1/v2c uses clear-text community strings.

**Hints:** 1) Think about which protocol encrypts the same job. 2) SNMP has a version with authentication and privacy.

**Takeaway:** Replace, do not just filter, clear-text management protocols.

Evidence: A:16 · A:19

## Walkthrough

1. Skim each host block for open ports and the VERSION column to assign roles.
2. Flag clear-text protocols: 172.16.8.127 23/tcp (telnet) and 172.16.8.127 161/udp (snmp).
3. Diff the scan against Exhibit B: only 172.16.8.127 5900/tcp is unapproved.
4. Unusual but approved ports (false positives for "rogue") should be ignored.
5. Candidates lose points by reading "filtered" as closed, or by trusting banners over a credentialed scan.
