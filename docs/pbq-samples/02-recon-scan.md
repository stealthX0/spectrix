# 2. Network Reconnaissance & Security Analysis: Port scan alert triage

Code: `recon-scan@5/20251/2` · template recon-scan@5 · variant horizontal-external · self-check: passed

A weekly review of dropped traffic turned up a cluster of probes. Meridian Retail Group backs up servers with agents that listen on a fixed port.

## Exhibit A: Firewall kernel log (UTC)

```text
 1  Mar  3 11:10:14 fw-core kernel: DROP: IN=eth0 OUT=eth2 SRC=198.51.100.166 DST=172.20.104.217 LEN=60 TTL=47 PROTO=TCP SPT=50197 DPT=22 SYN
 2  Mar  3 11:10:15 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=172.20.4.97 DST=172.20.104.70 LEN=60 TTL=128 PROTO=TCP SPT=41313 DPT=80 SYN
 3  Mar  3 11:10:16 fw-core kernel: DROP: IN=eth0 OUT=eth2 SRC=198.51.100.166 DST=172.20.104.104 LEN=60 TTL=47 PROTO=TCP SPT=60275 DPT=22 SYN
 4  Mar  3 11:10:17 fw-core kernel: DROP: IN=eth0 OUT=eth2 SRC=198.51.100.166 DST=172.20.104.183 LEN=60 TTL=47 PROTO=TCP SPT=56628 DPT=22 SYN
 5  Mar  3 11:10:20 fw-core kernel: ACCEPT: IN=eth0 OUT=eth2 SRC=198.51.100.166 DST=172.20.104.99 LEN=60 TTL=47 PROTO=TCP SPT=36128 DPT=22 SYN
 6  Mar  3 11:10:21 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=172.20.4.41 DST=172.20.104.99 LEN=60 TTL=64 PROTO=TCP SPT=45461 DPT=80 SYN
 7  Mar  3 11:10:22 fw-core kernel: DROP: IN=eth0 OUT=eth2 SRC=198.51.100.166 DST=172.20.104.44 LEN=60 TTL=47 PROTO=TCP SPT=52895 DPT=22 SYN
 8  Mar  3 11:10:22 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=172.20.4.159 DST=172.20.104.99 LEN=60 TTL=64 PROTO=TCP SPT=47730 DPT=443 SYN
 9  Mar  3 11:10:23 fw-core kernel: DROP: IN=eth0 OUT=eth2 SRC=198.51.100.166 DST=172.20.104.202 LEN=60 TTL=47 PROTO=TCP SPT=46209 DPT=22 SYN
10  Mar  3 11:10:24 fw-core kernel: DROP: IN=eth0 OUT=eth2 SRC=198.51.100.166 DST=172.20.104.73 LEN=60 TTL=47 PROTO=TCP SPT=59605 DPT=22 SYN
11  Mar  3 11:10:26 fw-core kernel: DROP: IN=eth0 OUT=eth2 SRC=198.51.100.166 DST=172.20.104.70 LEN=60 TTL=47 PROTO=TCP SPT=57497 DPT=22 SYN
12  Mar  3 11:10:30 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=172.20.4.24 DST=172.20.104.73 LEN=60 TTL=64 PROTO=TCP SPT=53802 DPT=9102 SYN
13  Mar  3 11:10:31 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=172.20.4.97 DST=172.20.104.70 LEN=60 TTL=128 PROTO=TCP SPT=41313 DPT=443 SYN
14  Mar  3 11:10:31 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=172.20.4.24 DST=172.20.104.70 LEN=60 TTL=64 PROTO=TCP SPT=36011 DPT=9102 SYN
15  Mar  3 11:10:36 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=172.20.4.97 DST=172.20.104.70 LEN=60 TTL=128 PROTO=TCP SPT=41313 DPT=445 SYN
16  Mar  3 11:10:41 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=172.20.4.159 DST=172.20.104.99 LEN=60 TTL=64 PROTO=TCP SPT=47545 DPT=443 SYN
17  Mar  3 11:10:43 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=172.20.4.41 DST=172.20.104.67 LEN=60 TTL=64 PROTO=TCP SPT=57731 DPT=80 SYN
18  Mar  3 11:10:44 fw-core kernel: ACCEPT: IN=eth1 OUT=eth2 SRC=172.20.4.41 DST=172.20.104.99 LEN=60 TTL=64 PROTO=TCP SPT=33719 DPT=80 SYN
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

## Exhibit C: Packet capture on the server segment, filtered to one server (tcpdump -nn, UTC)

```text
 1  11:09:38.000942 IP 172.20.4.159.63575 > 172.20.104.99.443: Flags [S], seq 2389776232, win 64240, options [mss 1460], length 0
 2  11:09:38.001550 IP 172.20.104.99.443 > 172.20.4.159.63575: Flags [S.], seq 685256358, ack 2389776233, win 64240, options [mss 1460], length 0
 3  11:09:38.002930 IP 172.20.4.159.63575 > 172.20.104.99.443: Flags [.], ack 1, win 1026, length 0
 4  11:09:38.003699 IP 172.20.4.159.63575 > 172.20.104.99.443: Flags [P.], seq 1:518, ack 1, win 1026, length 517
 5  11:09:38.005000 IP 172.20.104.99.443 > 172.20.4.159.63575: Flags [P.], seq 1:1449, ack 518, win 501, length 1448
 6  11:09:38.006319 IP 172.20.4.159.63575 > 172.20.104.99.443: Flags [.], ack 1449, win 1020, length 0
 7  11:10:20.000872 IP 198.51.100.166.36128 > 172.20.104.99.22: Flags [S], seq 1237630530, win 64240, options [mss 1460], length 0
 8  11:10:20.001327 IP 172.20.104.99.22 > 198.51.100.166.36128: Flags [S.], seq 758647809, ack 1237630531, win 64240, options [mss 1460], length 0
 9  11:10:20.002049 IP 198.51.100.166.36128 > 172.20.104.99.22: Flags [.], ack 1, win 502, length 0
10  11:10:20.003116 IP 198.51.100.166.36128 > 172.20.104.99.22: Flags [R.], seq 1, ack 1, win 502, length 0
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

## Task 3 (multi, 1 pt, True vs false positive)

A scan rule also fired on other sources. Which appear in Exhibit A and are expected? Select 2.

- 172.20.4.24: TCP 9102 to several servers
- 172.20.4.181: HTTPS to several servers
- 198.51.100.166: one port on many hosts
- 172.20.4.97: connections to several ports on one server

**Key:** 172.20.4.97: connections to several ports on one server, 172.20.4.24: TCP 9102 to several servers

**Why:** Approved scanners, monitoring and backup agents all touch many hosts or ports by design. When they are documented and their traffic matches the documented purpose, the alert is a false positive.

**Per option / row:**
- 172.20.4.24: TCP 9102 to several servers: Correct: Exhibit B documents 172.20.4.24, and its traffic matches that purpose.
- 172.20.4.181: HTTPS to several servers: 172.20.4.181 does not appear in Exhibit A at all.
- 198.51.100.166: one port on many hosts: 198.51.100.166 is not documented anywhere; this is the scan.
- 172.20.4.97: connections to several ports on one server: Correct: Exhibit B documents 172.20.4.97, and its traffic matches that purpose.

**Hints:** 1) Match each source to Exhibit B. 2) Confirm the activity is really in Exhibit A.

**Takeaway:** Documented scanners and agents explain many scan-like alerts.

Evidence: A:2,12,13,14,15

## Task 4 (single, 1 pt, Detecting port scans)

What is the best next step for the scanning source?

- Block 198.51.100.166 at the edge; check the open service
- Close the alert: scans are routine background noise
- Shut down the server at 172.20.104.99 until the review next week
- Investigate and isolate the host at 198.51.100.166

**Key:** Block 198.51.100.166 at the edge; check the open service

**Why:** The scanner is external: blocking it at the edge stops further probing, and the accepted probe shows which service to check for follow-up activity.

**Per option / row:**
- Block 198.51.100.166 at the edge; check the open service: Correct: stops further probing from outside and checks the one service the scanner reached.
- Close the alert: scans are routine background noise: One probe was accepted, so the scan found something; it needs follow-up.
- Shut down the server at 172.20.104.99 until the review next week: Taking a production server down is disproportionate before checking whether anything happened.
- Investigate and isolate the host at 198.51.100.166: 198.51.100.166 is an external address; there is no internal host to isolate.

**Hints:** 1) Is the scanning address inside or outside the network? 2) Which service did the scan reach?

**Takeaway:** External scanner: block and check exposure. Internal scanner: investigate the host.

Evidence: A:1,3,4,5,7,9,10,11

## Walkthrough

1. Group lines by SRC and count the distinct destinations and ports.
2. Remove documented sources using Exhibit B (vscan, backup).
3. 198.51.100.166: horizontal scan, one probe accepted.
4. Candidates lose points by flagging the approved scanner or blocking an internal address at the edge.
