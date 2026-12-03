# 7. Firewall Rules & Network Segmentation: Egress filtering review

Code: `fw-egress@4/20251/2` · template fw-egress@4 · variant viol-smtp-smb-irc · self-check: passed

The SOC saw workstations talking to the internet on unusual ports. Brightwater Credit Union backs up nightly to a cloud provider over HTTPS.

## Exhibit A: Egress rules (outbound, first match; implicit deny after the last rule)

```text
 1  #   Action  Source          Destination    Port    Proto  Comment
 2  --  ------  --------------  -------------  ------  -----  --------------------
 3  10  ALLOW   172.16.8.44/32  ANY            25      TCP    Mail relay
 4  20  ALLOW   172.16.8.8/32   ANY            53      UDP    Internal resolver
 5  25  ALLOW   172.16.8.25/32  ANY            123     UDP    Time server
 6  30  ALLOW   10.60.5.0/24    ANY            80,443  TCP    Staff web
 7  35  ALLOW   172.16.8.39/32  192.0.2.53/32  443     TCP    Cloud backup
 8  40  ALLOW   ANY             ANY            ANY     ANY    Temporary: migration
```

## Exhibit B: Outbound sessions (UTC)

```text
 1  start                 fw     src          dst             dport  proto  bytes   rule
 2  --------------------  -----  -----------  --------------  -----  -----  ------  ----
 3  2025-03-07T15:33:02Z  fw-hq  10.60.5.93   198.51.100.48   443    TCP    46365   30
 4  2025-03-07T15:36:04Z  fw-hq  10.60.5.93   198.51.100.215  80     TCP    428749  30
 5  2025-03-07T15:39:26Z  fw-hq  10.60.5.48   192.0.2.76      25     TCP    5547    40
 6  2025-03-07T15:39:26Z  fw-hq  10.60.5.70   198.51.100.215  6667   TCP    8017    40
 7  2025-03-07T15:43:05Z  fw-dc  172.16.8.25  198.51.100.192  123    UDP    76      25
 8  2025-03-07T15:43:42Z  fw-hq  10.60.5.48   192.0.2.76      80     TCP    49113   30
 9  2025-03-07T15:49:21Z  fw-hq  10.60.5.48   192.0.2.76      25     TCP    4552    40
10  2025-03-07T15:51:03Z  fw-hq  10.60.5.180  198.51.100.48   445    TCP    437     40
11  2025-03-07T15:57:02Z  fw-hq  10.60.5.93   198.51.100.215  80     TCP    472505  30
12  2025-03-07T15:59:08Z  fw-hq  10.60.5.70   198.51.100.215  6667   TCP    1096    40
13  2025-03-07T16:00:33Z  fw-hq  10.60.5.48   192.0.2.76      25     TCP    7640    40
14  2025-03-07T16:01:02Z  fw-hq  10.60.5.48   192.0.2.76      25     TCP    715     40
15  2025-03-07T16:01:47Z  fw-hq  10.60.5.180  198.51.100.48   445    TCP    6669    40
16  2025-03-07T16:19:22Z  fw-hq  10.60.5.98   198.51.100.215  443    TCP    269329  30
17  2025-03-07T16:19:43Z  fw-hq  10.60.5.191  198.51.100.192  443    TCP    485711  30
18  2025-03-07T16:24:55Z  fw-hq  10.60.5.48   198.51.100.48   443    TCP    478404  30
```

## Exhibit C: Egress policy: only these outbound services are permitted

```text
 1  Source          Destination    Service     Purpose
 2  --------------  -------------  ----------  -----------------------------------------------
 3  172.16.8.44/32  ANY            TCP 25      Mail relay sends all outbound mail
 4  172.16.8.8/32   ANY            UDP 53      Only the internal resolver queries the internet
 5  172.16.8.25/32  ANY            UDP 123     Time server syncs with public NTP
 6  10.60.5.0/24    ANY            TCP 80,443  Staff web browsing
 7  172.16.8.39/32  192.0.2.53/32  TCP 443     Nightly backup to the cloud provider
```

## Task 1 (multi, 1 pt, Egress filtering)

Which sessions break the egress policy? Select 3.

- 10.60.5.48 → 192.0.2.76:25/TCP
- 10.60.5.180 → 198.51.100.48:445/TCP
- 10.60.5.70 → 198.51.100.215:6667/TCP
- 172.16.8.25 → 198.51.100.192:123/UDP
- 10.60.5.93 → 198.51.100.48:443/TCP

**Key:** 10.60.5.48 → 192.0.2.76:25/TCP, 10.60.5.180 → 198.51.100.48:445/TCP, 10.60.5.70 → 198.51.100.215:6667/TCP

**Why:** Egress policy is an allow list: anything not listed is a violation. Here workstations have no approved reason to send mail, SMB, IRC or DNS directly to the internet, so those flows suggest malware or misuse.

**Per option / row:**
- 10.60.5.48 → 192.0.2.76:25/TCP: Correct: a workstation sending SMTP straight to the internet; only the services in Exhibit C may leave.
- 10.60.5.180 → 198.51.100.48:445/TCP: Correct: a workstation sending SMB to the internet; only the services in Exhibit C may leave.
- 10.60.5.70 → 198.51.100.215:6667/TCP: Correct: a workstation sending IRC to the internet; only the services in Exhibit C may leave.
- 172.16.8.25 → 198.51.100.192:123/UDP: Exhibit C permits this: the time server syncs with public NTP.
- 10.60.5.93 → 198.51.100.48:443/TCP: Staff web browsing on 80/443 is permitted.

**Hints:** 1) Check each session’s source and service against Exhibit C. 2) A server sending its own listed service is permitted; a workstation doing it is not.

**Takeaway:** Outbound traffic needs an allow list too.

Evidence: B:5,6,9,10,12,13,14,15

## Task 2 (single, 1 pt, First-match rule processing)

Which rule lets the violating sessions out?

- Rule 40
- Rule 30
- Rule 20
- Rule 10

**Key:** Rule 40

**Why:** Each violating session matches no specific rule, so first match falls through to rule 40, which allows any source to any destination on any port. The rule column in Exhibit B confirms it.

**Per option / row:**
- Rule 40: Correct: the temporary allow-all rule matches everything the earlier rules did not, so the violations hit it.
- Rule 30: Rule 30 only allows staff web on 80 and 443.
- Rule 20: Rule 20 only covers the internal resolver.
- Rule 10: Rule 10 only covers the mail relay’s own address.

**Hints:** 1) Walk the rules top-down for one violating session. 2) Check the rule column in Exhibit B.

**Takeaway:** A forgotten allow-all at the bottom defeats the allow list above it.

Evidence: A:8 · B:5,6,9,10,12,13,14,15

## Task 3 (single, 1 pt, Egress filtering)

Which host is most likely infected with a spam bot?

- 10.60.5.93
- 10.60.5.48
- 10.60.5.191
- 172.16.8.44

**Key:** 10.60.5.48

**Why:** 10.60.5.48 sends SMTP directly to several outside servers, bypassing the relay and its filtering: the classic sign of a spam bot.

**Per option / row:**
- 10.60.5.93: 10.60.5.93 only browses the web.
- 10.60.5.48: Correct: a workstation opening SMTP sessions to several outside mail servers; only the relay should send mail.
- 10.60.5.191: 10.60.5.191 only browses the web.
- 172.16.8.44: This is the mail relay; sending on port 25 is its job.

**Hints:** 1) Who sends on port 25? 2) Which of them is supposed to?

**Takeaway:** Workstation SMTP to the internet usually means a spam bot.

Evidence: B:5,9,13,14

## Task 4 (multi, 1 pt, True vs false positive)

Before tuning an outbound anomaly rule, you review the items below. Which both appear in Exhibit B and are permitted by Exhibit C? Select 1.

- 172.16.8.39 uploading several GB to 192.0.2.53
- 172.16.8.25 sending on UDP 123
- 172.16.8.44 sending on TCP 25
- 10.60.5.48 sending on TCP 25

**Key:** 172.16.8.25 sending on UDP 123

**Why:** Servers with a documented purpose use ports that would be suspicious from a workstation, and backups move large volumes. Exhibit C explains them.

**Per option / row:**
- 172.16.8.39 uploading several GB to 192.0.2.53: Exhibit C would permit it, but Exhibit B has no such session from 172.16.8.39.
- 172.16.8.25 sending on UDP 123: Correct: Exhibit C lists 172.16.8.25 with this service, and Exhibit B shows it.
- 172.16.8.44 sending on TCP 25: Exhibit C would permit it, but Exhibit B has no such session from 172.16.8.44.
- 10.60.5.48 sending on TCP 25: Only the relay may send mail; this is a workstation.

**Hints:** 1) Find each source in Exhibit C. 2) Make sure the session appears in Exhibit B.

**Takeaway:** Judge outbound traffic by source and documented purpose.

Evidence: B:7

## Walkthrough

1. Check every session in Exhibit B against the allow list in Exhibit C.
2. The violations all match rule 40, the temporary allow-all.
3. Deleting rule 40 enforces the policy; every permitted service has its own rule above it.
4. Candidates lose points by flagging the backup upload or blocking port 25 for everyone.
