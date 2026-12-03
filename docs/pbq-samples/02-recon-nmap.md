# 2. Network Reconnaissance & Security Analysis: Server subnet service review

Code: `recon-nmap@5/20251/2` · template recon-nmap@5 · variant with-mail · self-check: passed

After a merger, the inherited server subnet was scanned for the first time. Pinecrest University had an incident last year that started from an unmanaged remote-access tool.

## Exhibit A: Nmap service scan of the server subnet

```text
 1  # nmap -sS -sU -sV --script smb-protocols -p T:1-65535,U:69,161 172.20.4.0/24
 2  Nmap scan report for mail03.corp.example (172.20.4.182)
 3  Host is up (0.0027s latency).
 4  Not shown: 65530 closed tcp ports (reset)
 5  PORT      STATE     SERVICE        VERSION
 6  22/tcp    open      ssh            OpenSSH 9.2p1 Debian 2 (protocol 2.0)
 7  25/tcp    open      smtp           Postfix smtpd
 8  443/tcp   open      https          nginx 1.24.0
 9  3389/tcp  filtered  ms-wbt-server
10  8080/tcp  open      http-proxy     Jetty 10.0.18
11  69/udp    open      tftp
12  
13  Nmap scan report for sql08.corp.example (172.20.4.40)
14  Host is up (0.0042s latency).
15  Not shown: 65532 closed tcp ports (reset)
16  PORT      STATE     SERVICE        VERSION
17  135/tcp   open      msrpc          Microsoft Windows RPC
18  1433/tcp  open      ms-sql-s       Microsoft SQL Server 2019 15.00.2000
19  3389/tcp  open      ms-wbt-server  Microsoft Terminal Services
20  
21  Nmap scan report for prn04.corp.example (172.20.4.101)
22  Host is up (0.0022s latency).
23  Not shown: 65532 closed tcp ports (reset)
24  PORT      STATE     SERVICE        VERSION
25  23/tcp    open      telnet         Linux telnetd
26  80/tcp    open      http           HP-ChaiSOE 1.0
27  5900/tcp  open      vnc            VNC (protocol 3.8)
28  161/udp   open      snmp           SNMPv1 server (public)
29  
30  Nmap done: 256 IP addresses (3 hosts up) scanned in 659.63 seconds
```

## Exhibit B: Approved service baseline (CMDB)

```text
 1  Host                 IP            Role             Approved services
 2  -------------------  ------------  ---------------  -----------------------------------------
 3  mail03.corp.example  172.20.4.182  mail server      25/tcp, 443/tcp, 22/tcp, 69/udp, 8080/tcp
 4  sql08.corp.example   172.20.4.40   database server  1433/tcp, 135/tcp, 3389/tcp
 5  prn04.corp.example   172.20.4.101  network printer  80/tcp, 23/tcp, 161/udp
```

## Task 1 (single, 1 pt, Reading Nmap output)

Based on the scan output alone, which host is the database server?

- 172.20.4.40
- 172.20.4.182
- 172.20.4.101

**Key:** 172.20.4.40

**Why:** Port 1433/tcp with the service ms-sql-s and a SQL Server version banner identifies 172.20.4.40 as the database server. Read the open ports and VERSION column, not the hostname.

**Per option / row:**
- 172.20.4.40: Correct: 172.20.4.40 exposes 1433/tcp with a Microsoft SQL Server version string.
- 172.20.4.182: 172.20.4.182 shows 25/tcp smtp, 443/tcp https and 22/tcp ssh, typical of a mail server.
- 172.20.4.101: 172.20.4.101 shows 80/tcp http, 23/tcp telnet and 161/udp snmp, typical of a network printer.

**Hints:** 1) Which well-known port belongs to Microsoft SQL Server? 2) Check the VERSION column for each host.

**Takeaway:** Identify roles from open ports and version banners.

Evidence: A:13,18

## Task 2 (multi, 1 pt, Insecure protocols)

Which services use insecure protocols that should be replaced or disabled? Select 3.

- 172.20.4.182 69/udp (tftp)
- 172.20.4.40 1433/tcp (ms-sql-s)
- 172.20.4.101 23/tcp (telnet)
- 172.20.4.182 443/tcp (https)
- 172.20.4.101 161/udp (snmp)
- 172.20.4.182 22/tcp (ssh)

**Key:** 172.20.4.182 69/udp (tftp), 172.20.4.101 23/tcp (telnet), 172.20.4.101 161/udp (snmp)

**Why:** TFTP on 172.20.4.182, TELNET on 172.20.4.101 and SNMP on 172.20.4.101 send credentials or data without protection or rely on deprecated protocol versions. SSH, HTTPS, SQL Server logins and RDP are encrypted by design.

**Per option / row:**
- 172.20.4.182 69/udp (tftp): Correct: TFTP has no authentication at all.
- 172.20.4.40 1433/tcp (ms-sql-s): ms-sql-s on 1433/tcp at 172.20.4.40 is not a clear-text protocol: SQL Server encrypts the login exchange and supports TLS for the whole session.
- 172.20.4.101 23/tcp (telnet): Correct: Telnet sends credentials and sessions in clear text.
- 172.20.4.182 443/tcp (https): https on 443/tcp at 172.20.4.182 is not a clear-text protocol: HTTPS wraps the traffic in TLS.
- 172.20.4.101 161/udp (snmp): Correct: SNMP v1/v2c uses clear-text community strings.
- 172.20.4.182 22/tcp (ssh): ssh on 22/tcp at 172.20.4.182 is not a clear-text protocol: SSH encrypts the session and the credentials.

**Hints:** 1) Look for well-known clear-text services in the PORT column. 2) Read the smb-protocols output under "Host script results" for the dialects offered.

**Takeaway:** Telnet, FTP, TFTP, SNMP v1/v2c and SMBv1 are the classic insecure protocols.

Evidence: A:2,11 · A:21,25 · A:21,28

## Task 3 (dropdown, 1 pt, Insecure protocols)

Choose the secure replacement for each insecure service.

Rows:
- 172.20.4.101 23/tcp (telnet)
- 172.20.4.182 69/udp (tftp)
- 172.20.4.101 161/udp (snmp)

Choices:
- SSH
- SFTP or FTPS
- SNMPv3 with authPriv
- SMBv3 only (disable SMBv1)

**Key:** 172.20.4.101 23/tcp (telnet) -> SSH; 172.20.4.182 69/udp (tftp) -> SFTP or FTPS; 172.20.4.101 161/udp (snmp) -> SNMPv3 with authPriv

**Why:** Each clear-text protocol has an encrypted, authenticated successor: SSH for Telnet, SFTP/FTPS for FTP and TFTP, SNMPv3 with authentication and privacy, and SMBv3 instead of SMBv1.

**Per option / row:**
- 172.20.4.101 23/tcp (telnet): telnet → SSH: Telnet sends credentials and sessions in clear text.
- 172.20.4.182 69/udp (tftp): tftp → SFTP or FTPS: TFTP has no authentication at all.
- 172.20.4.101 161/udp (snmp): snmp → SNMPv3 with authPriv: SNMP v1/v2c uses clear-text community strings.

**Hints:** 1) Think about which protocol encrypts the same job. 2) SNMP has a version with authentication and privacy.

**Takeaway:** Replace, do not just filter, clear-text management protocols.

Evidence: A:2,11 · A:21,25 · A:21,28

## Task 4 (single, 1 pt, Scanner false positives)

The server team says 172.20.4.182 is fully patched, although the version strings in the scan look old. What is the best way to confirm?

- Run a credentialed scan of the installed packages
- Trust the banner, since services always report patch levels
- Search public DNS and certificate logs for the host instead
- Repeat the same scan faster with -T5 to reduce noise

**Key:** Run a credentialed scan of the installed packages

**Why:** The scan of 172.20.4.182 only shows version banners. Banners are inferred evidence and can lag behind the installed fixes (Linux distributions, for example, often backport security fixes without changing the upstream version number). A credentialed (authenticated) scan reads the installed software and settles it.

**Per option / row:**
- Run a credentialed scan of the installed packages: Correct: a credentialed scan checks the software actually installed, so fixes that did not change the banner are recognized.
- Trust the banner, since services always report patch levels: Banners often keep the upstream version number even after a backported fix.
- Search public DNS and certificate logs for the host instead: Passive sources do not show installed package versions on an internal server.
- Repeat the same scan faster with -T5 to reduce noise: Timing changes speed, not what the banner says; the result would be the same.

**Hints:** 1) What can an authenticated scan see that a network scan cannot? 2) Does a service banner always change when a fix is installed?

**Takeaway:** Banner says old, admin says patched: run a credentialed scan.

Evidence: A:2

## Walkthrough

1. Skim each host block for open ports and the VERSION column to assign roles.
2. Flag clear-text protocols: 172.20.4.182 69/udp (tftp), 172.20.4.101 23/tcp (telnet) and 172.20.4.101 161/udp (snmp).
3. Diff the scan against Exhibit B: only 172.20.4.101 5900/tcp is unapproved.
4. Unusual but approved ports (false positives for "rogue") should be ignored.
5. Candidates lose points by reading "filtered" as closed, or by trusting banners over a credentialed scan.
