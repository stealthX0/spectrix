# 1. SIEM & Log Correlation: Suspected C2 beaconing

Code: `siem-beacon@1/20251/2` · template siem-beacon@1 · variant iv-300 · self-check: passed

Intel warned about a loader that checks in at fixed intervals. Arcadia Software has staff in two offices with separate firewalls.

## Exhibit A: Firewall session log (times UTC)

```text
 1  start                sensor     src           dst            dport  proto  bytes_out  bytes_in
 2  -------------------  ---------  ------------  -------------  -----  -----  ---------  --------
 3  2025-08-22 10:45:07  fw-edge    172.20.4.73   192.0.2.17     443    TCP    1158       466
 4  2025-08-22 10:46:36  fw-branch  172.20.4.99   172.20.4.179   9102   TCP    415        311
 5  2025-08-22 10:46:59  fw-branch  172.20.4.101  203.0.113.194  443    TCP    37838      1424126
 6  2025-08-22 10:49:50  fw-edge    172.20.4.73   192.0.2.17     443    TCP    1280       522
 7  2025-08-22 10:51:36  fw-branch  172.20.4.99   172.20.4.179   9102   TCP    316        337
 8  2025-08-22 10:53:44  fw-edge    172.20.4.73   203.0.113.194  443    TCP    5494       304521
 9  2025-08-22 10:55:12  fw-edge    172.20.4.73   192.0.2.17     443    TCP    1113       388
10  2025-08-22 10:56:36  fw-branch  172.20.4.99   172.20.4.179   9102   TCP    371        478
11  2025-08-22 10:56:45  fw-branch  172.20.4.99   203.0.113.160  443    TCP    6426       1809596
12  2025-08-22 10:59:42  fw-edge    172.20.4.101  203.0.113.194  443    TCP    8417       1500836
13  2025-08-22 11:00:17  fw-edge    172.20.4.73   192.0.2.17     443    TCP    1243       410
14  2025-08-22 11:01:36  fw-branch  172.20.4.99   172.20.4.179   9102   TCP    349        384
15  2025-08-22 11:02:04  fw-edge    172.20.4.210  203.0.113.194  443    TCP    35286      1883038
16  2025-08-22 11:04:17  fw-edge    172.20.4.210  203.0.113.160  443    TCP    39507      1885823
17  2025-08-22 11:05:33  fw-edge    172.20.4.73   192.0.2.17     443    TCP    1215       444
18  2025-08-22 11:06:36  fw-branch  172.20.4.99   172.20.4.179   9102   TCP    476        428
19  2025-08-22 11:10:10  fw-edge    172.20.4.73   192.0.2.17     443    TCP    1245       475
20  2025-08-22 11:15:33  fw-edge    172.20.4.73   192.0.2.17     443    TCP    1101       526
21  2025-08-22 11:16:36  fw-edge    172.20.4.210  203.0.113.160  443    TCP    8414       2021365
22  2025-08-22 11:16:46  fw-branch  172.20.4.101  203.0.113.160  443    TCP    12870      1957271
23  2025-08-22 11:19:49  fw-branch  172.20.4.73   203.0.113.194  443    TCP    6522       1168055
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
 8  203.0.113.56                  Public NTP pool server (time.example.com)
 9  172.20.4.179                  Backup server: agent heartbeat every 5 minutes
10  203.0.113.160, 203.0.113.194  Content delivery network used by many sites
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
- WS-HR-210 (172.20.4.210): 172.20.4.210 only shows irregular CDN downloads, which is browsing.
- WS-ENG-099 (172.20.4.99): 172.20.4.99’s heartbeat goes to the documented backup server.

**Hints:** 1) Group rows by source and destination, then look at the spacing between starts. 2) Check each regular destination against Exhibit B.

**Takeaway:** Beacons are regular, small and repetitive; browsing is bursty.

Evidence: A:3,6,9,13,17,19,20

## Task 2 (single, 1 pt, C2 beaconing)

Roughly how often does the beaconing host call out to 192.0.2.17?

- About every 1 minute
- About every 10 minutes
- About every 2 minutes
- About every 5 minutes

**Key:** About every 5 minutes

**Why:** Subtracting consecutive start times for 172.20.4.73 to 192.0.2.17 gives gaps close to 300 seconds. Malware adds jitter (here up to about 8%) so the interval is not exact.

**Per option / row:**
- About every 1 minute: The gaps between the beacon’s connections are not close to 1 minute.
- About every 10 minutes: The gaps between the beacon’s connections are not close to 10 minutes.
- About every 2 minutes: The gaps between the beacon’s connections are not close to 2 minutes.
- About every 5 minutes: Correct: the start times are about this far apart, with a little jitter.

**Hints:** 1) Subtract consecutive start times for the beacon rows. 2) Ignore small differences: jitter is expected.

**Takeaway:** Measure the gaps; jitter blurs but does not hide the interval.

Evidence: A:3,6,9,13,17,19,20

## Task 3 (single, 1 pt, Extracting IOCs)

Which destination should be blocked at the perimeter?

- 203.0.113.56
- 192.0.2.17
- 172.20.4.78
- 203.0.113.160

**Key:** 192.0.2.17

**Why:** 192.0.2.17 receives the regular check-ins and is not documented anywhere in Exhibit B, so it is the C2 address to block and hunt for elsewhere.

**Per option / row:**
- 203.0.113.56: This is the documented public NTP server; blocking it breaks time sync.
- 192.0.2.17: Correct: the undocumented external destination of the beacon.
- 172.20.4.78: An internal monitoring server cannot be blocked at the perimeter and is documented.
- 203.0.113.160: This CDN serves many legitimate sites; the traffic to it is irregular browsing.

**Hints:** 1) Which destination of the regular traffic is external and undocumented? 2) Check Exhibit B for every candidate.

**Takeaway:** Block the C2 destination, not shared or documented services.

Evidence: A:3,6,9,13,17,19,20

## Task 4 (multi, 1 pt, True vs false positive)

Which periodic flows are documented, expected activity? Select 1.

- 172.20.4.99 to 172.20.4.179:9102 every 5 min
- Several hosts to 203.0.113.160:443 in bursts
- 172.20.4.73 to 192.0.2.17:443 at a steady interval
- None of the periodic flows can be explained

**Key:** 172.20.4.99 to 172.20.4.179:9102 every 5 min

**Why:** Regularity alone is not malicious: monitoring agents, NTP and backup heartbeats are periodic by design. They are explained by Exhibit B; the beacon is not.

**Per option / row:**
- 172.20.4.99 to 172.20.4.179:9102 every 5 min: Correct: the documented backup agent heartbeat.
- Several hosts to 203.0.113.160:443 in bursts: This traffic is irregular, not periodic: ordinary browsing rather than a documented periodic job.
- 172.20.4.73 to 192.0.2.17:443 at a steady interval: This is the beacon: regular traffic to an undocumented external address.
- None of the periodic flows can be explained: Exhibit B documents at least one periodic flow, so this is not true.

**Hints:** 1) List every destination that shows regular spacing. 2) Which of them does Exhibit B explain?

**Takeaway:** Rule out documented periodic jobs before calling a beacon.

Evidence: B:7,8,9

## Walkthrough

1. Group sessions by source and destination and look at spacing and sizes.
2. Explain the documented periodic flows first using Exhibit B (backup).
3. 172.20.4.73 to 192.0.2.17: about 300 s apart, small and similar: a beacon.
4. Candidates lose points by flagging the monitoring check-ins or by blocking the CDN.
