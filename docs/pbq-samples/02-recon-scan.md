# 2. Network Reconnaissance & Security Analysis: Port scan alert triage

Code: `recon-scan@2/20251/2` · template recon-scan@2 · variant horizontal-external · self-check: passed

A weekly review of dropped traffic turned up a cluster of probes. Meridian Retail Group backs up servers with agents that listen on a fixed port.

## Exhibit A: Firewall kernel log (UTC)

```text
 1  Mar  3 11:10:14 fw-core kernel: DROP: IN=eth0 OUT= SRC=198.51.100.166 DST=172.20.4.217 LEN=60 TTL=48 PROTO=TCP SPT=50286 DPT=22 SYN
 2  Mar  3 11:10:15 fw-core kernel: ACCEPT: IN=eth0 OUT= SRC=172.20.4.97 DST=172.20.4.70 LEN=60 TTL=128 PROTO=TCP SPT=60282 DPT=80 SYN
 3  Mar  3 11:10:16 fw-core kernel: DROP: IN=eth0 OUT= SRC=198.51.100.166 DST=172.20.4.104 LEN=60 TTL=48 PROTO=TCP SPT=50286 DPT=22 SYN
 4  Mar  3 11:10:17 fw-core kernel: DROP: IN=eth0 OUT= SRC=198.51.100.166 DST=172.20.4.183 LEN=60 TTL=48 PROTO=TCP SPT=50286 DPT=22 SYN
 5  Mar  3 11:10:20 fw-core kernel: ACCEPT: IN=eth0 OUT= SRC=198.51.100.166 DST=172.20.4.99 LEN=60 TTL=48 PROTO=TCP SPT=50286 DPT=22 SYN
 6  Mar  3 11:10:21 fw-core kernel: ACCEPT: IN=eth0 OUT= SRC=172.20.4.41 DST=172.20.4.99 LEN=60 TTL=64 PROTO=TCP SPT=36128 DPT=80 SYN
 7  Mar  3 11:10:22 fw-core kernel: DROP: IN=eth0 OUT= SRC=198.51.100.166 DST=172.20.4.44 LEN=60 TTL=48 PROTO=TCP SPT=50286 DPT=22 SYN
 8  Mar  3 11:10:22 fw-core kernel: ACCEPT: IN=eth0 OUT= SRC=172.20.4.159 DST=172.20.4.99 LEN=60 TTL=128 PROTO=TCP SPT=52895 DPT=443 SYN
 9  Mar  3 11:10:23 fw-core kernel: DROP: IN=eth0 OUT= SRC=198.51.100.166 DST=172.20.4.202 LEN=60 TTL=48 PROTO=TCP SPT=50286 DPT=22 SYN
10  Mar  3 11:10:24 fw-core kernel: DROP: IN=eth0 OUT= SRC=198.51.100.166 DST=172.20.4.73 LEN=60 TTL=48 PROTO=TCP SPT=50286 DPT=22 SYN
11  Mar  3 11:10:26 fw-core kernel: DROP: IN=eth0 OUT= SRC=198.51.100.166 DST=172.20.4.70 LEN=60 TTL=48 PROTO=TCP SPT=50286 DPT=22 SYN
12  Mar  3 11:10:30 fw-core kernel: ACCEPT: IN=eth0 OUT= SRC=172.20.4.24 DST=172.20.4.73 LEN=60 TTL=128 PROTO=TCP SPT=46209 DPT=9102 SYN
13  Mar  3 11:10:31 fw-core kernel: ACCEPT: IN=eth0 OUT= SRC=172.20.4.97 DST=172.20.4.70 LEN=60 TTL=128 PROTO=TCP SPT=60282 DPT=443 SYN
14  Mar  3 11:10:31 fw-core kernel: ACCEPT: IN=eth0 OUT= SRC=172.20.4.24 DST=172.20.4.70 LEN=60 TTL=128 PROTO=TCP SPT=57497 DPT=9102 SYN
15  Mar  3 11:10:36 fw-core kernel: ACCEPT: IN=eth0 OUT= SRC=172.20.4.97 DST=172.20.4.70 LEN=60 TTL=128 PROTO=TCP SPT=60282 DPT=445 SYN
16  Mar  3 11:10:41 fw-core kernel: ACCEPT: IN=eth0 OUT= SRC=172.20.4.159 DST=172.20.4.99 LEN=60 TTL=128 PROTO=TCP SPT=53802 DPT=443 SYN
17  Mar  3 11:10:43 fw-core kernel: ACCEPT: IN=eth0 OUT= SRC=172.20.4.41 DST=172.20.4.67 LEN=60 TTL=64 PROTO=TCP SPT=36011 DPT=80 SYN
18  Mar  3 11:10:44 fw-core kernel: ACCEPT: IN=eth0 OUT= SRC=172.20.4.41 DST=172.20.4.99 LEN=60 TTL=64 PROTO=TCP SPT=47545 DPT=80 SYN
```

## Exhibit B: Documented internal sources

```text
 1  Source                     Purpose
 2  -------------------------  -----------------------------------------------------------
 3  172.20.4.97                Approved vulnerability scanner (weekly authenticated scans)
 4  172.20.4.181               Monitoring: HTTPS health checks of the servers
 5  172.20.4.24                Backup server: connects to agents on TCP 9102
 6  172.20.4.159, 172.20.4.41  Staff workstations
```

## Task 1 (single, 1 pt, Detecting port scans)

Which source is performing an unauthorized scan?

- 198.51.100.166
- 172.20.4.97
- 172.20.4.24
- 172.20.4.159

**Key:** 198.51.100.166

**Why:** 198.51.100.166 makes 8 probes in a few seconds, mostly dropped, and Exhibit B does not list it. The approved scanner and the health checks touch several ports or hosts too, but they are documented.

**Per option / row:**
- 198.51.100.166: Correct: 198.51.100.166 probes port 22 on many hosts within seconds and is not documented.
- 172.20.4.97: This is the documented, approved vulnerability scanner.
- 172.20.4.24: The backup server reaching agents on 9102 is documented.
- 172.20.4.159: 172.20.4.159 is a staff workstation making ordinary web connections.

**Hints:** 1) Count the destinations and ports per source. 2) Remove every source listed in Exhibit B.

**Takeaway:** Rapid probes from an undocumented source are a scan; rule out approved scanners first.

Evidence: A:1,3,4,5,7,9,10,11

## Task 2 (single, 1 pt, Detecting port scans)

What kind of scan does Exhibit A show from that source?

- Vertical: many ports on a single host
- Retries: one blocked connection repeated
- Horizontal: one port across many hosts
- Ping sweep: ICMP echo to the subnet

**Key:** Horizontal: one port across many hosts

**Why:** The source tries port 22 on 8 hosts: a horizontal sweep looking for one service across the network.

**Per option / row:**
- Vertical: many ports on a single host: The probes all use one port, spread across hosts.
- Retries: one blocked connection repeated: Each probe has a different destination or port, so these are not retries.
- Horizontal: one port across many hosts: Correct: every probe uses port 22, each to a different host.
- Ping sweep: ICMP echo to the subnet: There is no ICMP in the log; every probe is a TCP SYN.

**Hints:** 1) Do the DST values change, or the DPT values? 2) Check the PROTO field too.

**Takeaway:** Vertical = many ports on one host; horizontal = one port on many hosts.

Evidence: A:1,3,4,5,7,9,10,11

## Task 3 (single, 1 pt, Detecting port scans)

Which probe from the scanning source did the firewall accept?

- 172.20.4.217 port 22
- 172.20.4.99 port 22
- 172.20.4.183 port 22
- 172.20.4.104 port 22

**Key:** 172.20.4.99 port 22

**Why:** An accepted probe means the scanner can reach that service, so it is the follow-up priority: check its logs and its patch level.

**Per option / row:**
- 172.20.4.217 port 22: This probe to port 22 on 172.20.4.217 was dropped.
- 172.20.4.99 port 22: Correct: the only probe logged with ACCEPT, so that service is reachable from the scanner and needs a look.
- 172.20.4.183 port 22: This probe to port 22 on 172.20.4.183 was dropped.
- 172.20.4.104 port 22: This probe to port 22 on 172.20.4.104 was dropped.

**Hints:** 1) Look at the prefix before IN= on the scanner’s lines. 2) Only one scanner line has ACCEPT.

**Takeaway:** After a scan, check what was reachable.

Evidence: A:5

## Task 4 (multi, 1 pt, True vs false positive)

A scan rule also fired on other sources. Which appear in Exhibit A and are expected? Select 2.

- 172.20.4.97: connections to several ports on one server
- 198.51.100.166: one port on many hosts
- 172.20.4.24: TCP 9102 to several servers
- 172.20.4.181: HTTPS to several servers

**Key:** 172.20.4.97: connections to several ports on one server, 172.20.4.24: TCP 9102 to several servers

**Why:** Approved scanners, monitoring and backup agents all touch many hosts or ports by design. When they are documented and their traffic matches the documented purpose, the alert is a false positive.

**Per option / row:**
- 172.20.4.97: connections to several ports on one server: Correct: Exhibit B documents 172.20.4.97, and its traffic matches that purpose.
- 198.51.100.166: one port on many hosts: 198.51.100.166 is not documented anywhere; this is the scan.
- 172.20.4.24: TCP 9102 to several servers: Correct: Exhibit B documents 172.20.4.24, and its traffic matches that purpose.
- 172.20.4.181: HTTPS to several servers: 172.20.4.181 does not appear in Exhibit A at all.

**Hints:** 1) Match each source to Exhibit B. 2) Confirm the activity is really in Exhibit A.

**Takeaway:** Documented scanners and agents explain many scan-like alerts.

Evidence: A:2,12,13,14,15

## Walkthrough

1. Group lines by SRC and count the distinct destinations and ports.
2. Remove documented sources using Exhibit B (vscan, backup).
3. 198.51.100.166: horizontal scan, one probe accepted.
4. Candidates lose points by flagging the approved scanner or blocking an internal address at the edge.
