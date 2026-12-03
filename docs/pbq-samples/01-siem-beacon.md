# 1. SIEM & Log Correlation: Suspected C2 beaconing

Code: `siem-beacon@5/20251/2` · template siem-beacon@5 · variant iv-60 · self-check: passed

Intel warned about a loader that checks in at fixed intervals. Arcadia Software has staff in two offices with separate firewalls.

## Exhibit A: Firewall session log (times UTC)

```text
 1  start                sensor   src           dst             dport  proto  bytes_out  bytes_in
 2  -------------------  -------  ------------  --------------  -----  -----  ---------  --------
 3  2025-11-10 14:07:12  fw-edge  172.20.4.73   192.0.2.17      443    TCP    1158       466
 4  2025-11-10 14:07:34  fw-edge  172.20.4.73   203.0.113.132   443    TCP    38480      2362263
 5  2025-11-10 14:07:56  fw-edge  172.20.4.210  203.0.113.225   443    TCP    30356      229233
 6  2025-11-10 14:08:09  fw-edge  172.20.4.73   192.0.2.17      443    TCP    1280       522
 7  2025-11-10 14:08:41  fw-edge  172.20.4.210  203.0.113.79    123    UDP    76         76
 8  2025-11-10 14:08:55  fw-edge  172.20.4.73   203.0.113.225   443    TCP    5494       304521
 9  2025-11-10 14:09:13  fw-edge  172.20.4.73   192.0.2.17      443    TCP    1113       388
10  2025-11-10 14:10:14  fw-edge  172.20.4.73   192.0.2.17      443    TCP    1243       410
11  2025-11-10 14:11:16  fw-edge  172.20.4.210  203.0.113.132   443    TCP    35775      789851
12  2025-11-10 14:11:17  fw-edge  172.20.4.73   192.0.2.17      443    TCP    1215       444
13  2025-11-10 14:12:12  fw-edge  172.20.4.73   192.0.2.17      443    TCP    1245       475
14  2025-11-10 14:12:44  fw-edge  172.20.4.73   203.0.113.225   443    TCP    13282      2437932
15  2025-11-10 14:13:17  fw-edge  172.20.4.73   192.0.2.17      443    TCP    1101       526
16  2025-11-10 14:13:26  fw-edge  172.20.4.73   203.0.113.225   443    TCP    35936      1433180
17  2025-11-10 14:13:46  fw-edge  172.20.4.73   198.51.100.158  443    TCP    44783965   1399499
18  2025-11-10 14:25:45  fw-edge  172.20.4.210  203.0.113.79    123    UDP    76         76
19  2025-11-10 14:42:49  fw-edge  172.20.4.210  203.0.113.79    123    UDP    76         76
```

## Exhibit B: Hosts and documented destinations

```text
 1  Address                       Description
 2  ----------------------------  ----------------------------------------------
 3  172.20.4.101                  WS-HR-101 (staff workstation)
 4  172.20.4.73                   WS-ENG-073 (staff workstation)
 5  172.20.4.210                  WS-HR-210 (staff workstation)
 6  172.20.4.99                   WS-ENG-099 (staff workstation)
 7  172.20.4.78                   Monitoring server: agents check in every 60 s
 8  203.0.113.79                  Public NTP pool server (time.example.com)
 9  172.20.4.179                  Backup server: agent heartbeat every 5 minutes
10  203.0.113.132, 203.0.113.225  Content delivery network used by many sites
```

## Task 1 (single, 1 pt, C2 beaconing)

Which host shows command-and-control beaconing?

- WS-HR-101 (172.20.4.101)
- WS-ENG-073 (172.20.4.73)
- WS-HR-210 (172.20.4.210)
- WS-ENG-099 (172.20.4.99)

**Key:** WS-ENG-073 (172.20.4.73)

**Why:** 172.20.4.73 contacts 192.0.2.17 on 443 again and again at nearly the same interval, with small, similar request and response sizes, and the destination is not documented. Regularity to an unknown external address is the beacon signature.

**Per option / row:**
- WS-HR-101 (172.20.4.101): 172.20.4.101 only shows irregular CDN downloads, which is browsing.
- WS-ENG-073 (172.20.4.73): Correct: 172.20.4.73 connects to 192.0.2.17:443 at a steady interval with nearly identical small byte counts.
- WS-HR-210 (172.20.4.210): 172.20.4.210’s periodic UDP 123 traffic is NTP to a documented time server.
- WS-ENG-099 (172.20.4.99): 172.20.4.99 only shows irregular CDN downloads, which is browsing.

**Hints:** 1) Group rows by source and destination, then look at the spacing between starts. 2) Check each regular destination against Exhibit B.

**Takeaway:** Beacons are regular, small and repetitive; browsing is bursty.

Evidence: A:3,6,9,10,12,13,15 · B:4

## Task 2 (single, 1 pt, C2 beaconing)

Roughly how often does the beaconing host call out to 192.0.2.17?

- About every 1 minute
- About every 10 minutes
- About every 2 minutes
- About every 5 minutes

**Key:** About every 1 minute

**Why:** Subtracting consecutive start times for 172.20.4.73 to 192.0.2.17 gives gaps close to 60 seconds. Many implants add jitter (here up to about 8%), so the interval is not exact.

**Per option / row:**
- About every 1 minute: Correct: the start times are about this far apart, with a little jitter.
- About every 10 minutes: The gaps between the beacon’s connections are not close to 10 minutes.
- About every 2 minutes: The gaps between the beacon’s connections are not close to 2 minutes.
- About every 5 minutes: The gaps between the beacon’s connections are not close to 5 minutes.

**Hints:** 1) Subtract consecutive start times for the beacon rows. 2) Ignore small differences: jitter is expected.

**Takeaway:** Measure the gaps; jitter blurs but does not hide the interval.

Evidence: A:3,6,9,10,12,13,15

## Task 3 (single, 1 pt, C2 beaconing)

Which characteristic in Exhibit A best separates the beacon from normal web browsing?

- Large downloads from a single destination
- Connections to many different destinations
- Use of TCP port 443 to an external address
- Small sessions at a steady interval

**Key:** Small sessions at a steady interval

**Why:** Browsing creates bursts of variable-size sessions to many destinations. The beacon creates evenly spaced, small, similar sessions to one address.

**Per option / row:**
- Large downloads from a single destination: Large downloads here are CDN browsing; beacons move little data per check-in.
- Connections to many different destinations: The beacon talks to one destination; many destinations suggests browsing.
- Use of TCP port 443 to an external address: Port 443 is used by most legitimate traffic too; it does not distinguish anything.
- Small sessions at a steady interval: Correct: regular timing and consistent small sizes are the beacon fingerprint.

**Hints:** 1) Compare bytes and spacing of the beacon rows with the CDN rows. 2) Which property does the CDN traffic lack?

**Takeaway:** Look at timing and size consistency, not the port.

Evidence: A:3,6,9,10,12,13,15

## Task 4 (single, 1 pt, Containment vs eradication)

The implant on WS-ENG-073 is still checking in. What should happen first?

- Isolate WS-ENG-073 with the EDR agent
- Reimage WS-ENG-073 before anything else
- Watch WS-ENG-073 for another day first
- Unplug WS-ENG-073 and power it off

**Key:** Isolate WS-ENG-073 with the EDR agent

**Why:** Isolation cuts the C2 channel while preserving memory for analysis; blocking the C2 address and hunting for other beaconing hosts follow.

**Per option / row:**
- Isolate WS-ENG-073 with the EDR agent: Correct: stops the C2 channel and keeps memory for analysis (IR-1, IR-3).
- Reimage WS-ENG-073 before anything else: Violates IR-3: evidence is wiped and other infected hosts may be missed.
- Watch WS-ENG-073 for another day first: Violates IR-4: the implant is active and can receive commands at any check-in.
- Unplug WS-ENG-073 and power it off: Violates IR-3: memory evidence of the implant is lost.

**Hints:** 1) Which option keeps volatile evidence? 2) Is waiting acceptable with an active implant?

**Takeaway:** Isolate the beaconing host, then hunt for others.

Evidence: A:3,6,9,10,12,13,15 · rules IR-1, IR-3, IR-4

## Walkthrough

1. Group sessions by source and destination and look at spacing and sizes.
2. Explain the documented periodic flows first using Exhibit B (ntp).
3. 172.20.4.73 to 192.0.2.17: about 60 s apart, small and similar: a beacon.
4. Candidates lose points by flagging the monitoring check-ins or by blocking the CDN.
