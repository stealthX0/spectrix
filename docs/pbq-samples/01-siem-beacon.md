# 1. SIEM & Log Correlation: Suspected C2 beaconing

Code: `siem-beacon@1/20251/2` · template siem-beacon@1 · variant iv-600 · self-check: passed

Intel warned about a loader that checks in at fixed intervals. Arcadia Software documents every approved periodic destination in its asset notes.

## Exhibit A: Firewall session log (times UTC)

```text
 1  start                sensor     src           dst           dport  proto  bytes_out  bytes_in
 2  -------------------  ---------  ------------  ------------  -----  -----  ---------  --------
 3  2025-01-02 08:04:58  fw-edge    172.16.8.36   203.0.113.87  443    TCP    1318       589
 4  2025-01-02 08:05:52  fw-edge    172.16.8.93   192.0.2.91    123    UDP    76         76
 5  2025-01-02 08:06:19  fw-branch  172.16.8.154  172.16.8.234  9102   TCP    390        316
 6  2025-01-02 08:11:19  fw-branch  172.16.8.154  172.16.8.234  9102   TCP    426        450
 7  2025-01-02 08:11:58  fw-branch  172.16.8.36   192.0.2.180   443    TCP    4454       1497195
 8  2025-01-02 08:14:42  fw-branch  172.16.8.93   192.0.2.208   443    TCP    9294       511606
 9  2025-01-02 08:15:34  fw-edge    172.16.8.36   203.0.113.87  443    TCP    1117       511
10  2025-01-02 08:16:19  fw-branch  172.16.8.154  172.16.8.234  9102   TCP    500        345
11  2025-01-02 08:21:19  fw-branch  172.16.8.154  172.16.8.234  9102   TCP    341        413
12  2025-01-02 08:22:56  fw-edge    172.16.8.93   192.0.2.91    123    UDP    76         76
13  2025-01-02 08:25:02  fw-edge    172.16.8.36   203.0.113.87  443    TCP    1114       540
14  2025-01-02 08:26:19  fw-branch  172.16.8.154  172.16.8.234  9102   TCP    432        415
15  2025-01-02 08:35:09  fw-edge    172.16.8.36   203.0.113.87  443    TCP    1236       480
16  2025-01-02 08:35:42  fw-edge    172.16.8.154  192.0.2.208   443    TCP    9978       2392712
17  2025-01-02 08:35:49  fw-edge    172.16.8.93   192.0.2.208   443    TCP    6567       1191022
18  2025-01-02 08:40:00  fw-edge    172.16.8.93   192.0.2.91    123    UDP    76         76
19  2025-01-02 08:41:11  fw-edge    172.16.8.93   192.0.2.208   443    TCP    37919      2256296
20  2025-01-02 08:43:50  fw-branch  172.16.8.154  192.0.2.180   443    TCP    12112      1471880
21  2025-01-02 08:44:04  fw-edge    172.16.8.179  192.0.2.208   443    TCP    20263      412184
22  2025-01-02 08:44:28  fw-edge    172.16.8.36   203.0.113.87  443    TCP    1120       596
23  2025-01-02 08:50:42  fw-branch  172.16.8.36   192.0.2.208   443    TCP    34491      1775090
24  2025-01-02 08:54:07  fw-edge    172.16.8.36   203.0.113.87  443    TCP    1223       524
```

## Exhibit B: Hosts and documented destinations

```text
 1  Address                   Description
 2  ------------------------  ----------------------------------------------
 3  172.16.8.179              WS-HR-179 (staff workstation)
 4  172.16.8.93               WS-HR-093 (staff workstation)
 5  172.16.8.154              WS-FIN-154 (staff workstation)
 6  172.16.8.36               WS-ENG-036 (staff workstation)
 7  172.16.8.139              Monitoring server: agents check in every 60 s
 8  192.0.2.91                Public NTP pool server (time.example.com)
 9  172.16.8.234              Backup server: agent heartbeat every 5 minutes
10  192.0.2.180, 192.0.2.208  Content delivery network used by many sites
```

## Task 1 (single, 1 pt, C2 beaconing)

Which host shows command-and-control beaconing?

- WS-HR-179 (172.16.8.179)
- WS-HR-093 (172.16.8.93)
- WS-ENG-036 (172.16.8.36)
- WS-FIN-154 (172.16.8.154)

**Key:** WS-ENG-036 (172.16.8.36)

**Why:** 172.16.8.36 contacts 203.0.113.87 on 443 again and again at nearly the same interval, with small, similar request and response sizes, and the destination is not documented. Regularity to an unknown external address is the beacon signature.

**Per option / row:**
- WS-HR-179 (172.16.8.179): 172.16.8.179 only shows irregular CDN downloads, which is browsing.
- WS-HR-093 (172.16.8.93): 172.16.8.93’s periodic UDP 123 traffic is NTP to a documented time server.
- WS-ENG-036 (172.16.8.36): Correct: 172.16.8.36 connects to 203.0.113.87:443 at a steady interval with nearly identical small byte counts.
- WS-FIN-154 (172.16.8.154): 172.16.8.154’s heartbeat goes to the documented backup server.

**Hints:** 1) Group rows by source and destination, then look at the spacing between starts. 2) Check each regular destination against Exhibit B.

**Takeaway:** Beacons are regular, small and repetitive; browsing is bursty.

Evidence: A:3,9,13,15,22,24

## Task 2 (single, 1 pt, C2 beaconing)

Roughly how often does the beaconing host call out to 203.0.113.87?

- About every 10 minutes
- About every 1 minute
- About every 5 minutes
- About every 2 minutes

**Key:** About every 10 minutes

**Why:** Subtracting consecutive start times for 172.16.8.36 to 203.0.113.87 gives gaps close to 600 seconds. Malware adds jitter (here up to about 8%) so the interval is not exact.

**Per option / row:**
- About every 10 minutes: Correct: the start times are about this far apart, with a little jitter.
- About every 1 minute: The gaps between the beacon’s connections are not close to 1 minute.
- About every 5 minutes: The gaps between the beacon’s connections are not close to 5 minutes.
- About every 2 minutes: The gaps between the beacon’s connections are not close to 2 minutes.

**Hints:** 1) Subtract consecutive start times for the beacon rows. 2) Ignore small differences: jitter is expected.

**Takeaway:** Measure the gaps; jitter blurs but does not hide the interval.

Evidence: A:3,9,13,15,22,24

## Task 3 (single, 1 pt, Extracting IOCs)

Which destination should be blocked at the perimeter?

- 192.0.2.180
- 192.0.2.91
- 203.0.113.87
- 172.16.8.139

**Key:** 203.0.113.87

**Why:** 203.0.113.87 receives the regular check-ins and is not documented anywhere in Exhibit B, so it is the C2 address to block and hunt for elsewhere.

**Per option / row:**
- 192.0.2.180: This CDN serves many legitimate sites; the traffic to it is irregular browsing.
- 192.0.2.91: This is the documented public NTP server; blocking it breaks time sync.
- 203.0.113.87: Correct: the undocumented external destination of the beacon.
- 172.16.8.139: An internal monitoring server cannot be blocked at the perimeter and is documented.

**Hints:** 1) Which destination of the regular traffic is external and undocumented? 2) Check Exhibit B for every candidate.

**Takeaway:** Block the C2 destination, not shared or documented services.

Evidence: A:3,9,13,15,22,24

## Task 4 (multi, 1 pt, True vs false positive)

Which periodic flows are documented, expected activity? Select 2.

- 172.16.8.154 to 172.16.8.234:9102 every 5 min
- 172.16.8.93 to 192.0.2.91:123/UDP
- 172.16.8.36 to 203.0.113.87:443 at a steady interval
- Several hosts to 192.0.2.180:443 in bursts

**Key:** 172.16.8.93 to 192.0.2.91:123/UDP, 172.16.8.154 to 172.16.8.234:9102 every 5 min

**Why:** Regularity alone is not malicious: monitoring agents, NTP and backup heartbeats are periodic by design. They are explained by Exhibit B; the beacon is not.

**Per option / row:**
- 172.16.8.154 to 172.16.8.234:9102 every 5 min: Correct: the documented backup agent heartbeat.
- 172.16.8.93 to 192.0.2.91:123/UDP: Correct: NTP to the documented time server.
- 172.16.8.36 to 203.0.113.87:443 at a steady interval: This is the beacon: regular traffic to an undocumented external address.
- Several hosts to 192.0.2.180:443 in bursts: This traffic is irregular, not periodic: ordinary browsing rather than a documented periodic job.

**Hints:** 1) List every destination that shows regular spacing. 2) Which of them does Exhibit B explain?

**Takeaway:** Rule out documented periodic jobs before calling a beacon.

Evidence: B:7,8,9

## Walkthrough

1. Group sessions by source and destination and look at spacing and sizes.
2. Explain the documented periodic flows first using Exhibit B (ntp, backup).
3. 172.16.8.36 to 203.0.113.87: about 600 s apart, small and similar: a beacon.
4. Candidates lose points by flagging the monitoring check-ins or by blocking the CDN.
