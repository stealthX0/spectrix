# 1. SIEM & Log Correlation: Authentication anomaly on SRV-RDS-05

Code: `siem-auth@4/20251/2` · template siem-auth@4 · variant bruteforce-windows · self-check: passed

Your on-call shift starts with an authentication anomaly alert on SRV-RDS-05. Meridian Retail Group has a change freeze this week, so any new privileged activity is unexpected.

## Exhibit A: SIEM search: EventCode IN (4624, 4625) host=SRV-RDS-05 (times UTC)

```text
 1  _time                host        EventCode  Account_Name   Source_Network_Address  Logon_Type
 2  -------------------  ----------  ---------  -------------  ----------------------  ----------
 3  2025-02-20 09:45:29  SRV-RDS-05  4624       quinn.tanaka   10.20.30.104            10
 4  2025-02-20 09:51:04  SRV-RDS-05  4624       uma.castillo   10.20.30.44             3
 5  2025-02-20 10:16:09  SRV-RDS-05  4624       quinn.tanaka   203.0.113.66            10
 6  2025-02-20 10:24:16  SRV-RDS-05  4624       uma.castillo   10.20.30.44             10
 7  2025-02-20 10:24:55  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
 8  2025-02-20 10:24:58  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
 9  2025-02-20 10:25:00  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
10  2025-02-20 10:25:03  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
11  2025-02-20 10:25:06  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
12  2025-02-20 10:25:10  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
13  2025-02-20 10:25:12  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
14  2025-02-20 10:25:14  SRV-RDS-05  4624       ines.petrov    198.51.100.62           10
15  2025-02-20 10:32:21  SRV-RDS-05  4625       viktor.nguyen  10.20.30.217            10
16  2025-02-20 10:32:39  SRV-RDS-05  4624       viktor.nguyen  10.20.30.217            10
17  2025-02-20 10:44:27  SRV-RDS-05  4624       priya.mensah   10.20.30.202            3
18  2025-02-20 10:56:07  SRV-RDS-05  4624       quinn.tanaka   10.20.30.104            3
```

## Exhibit B: EDR process timeline for SRV-RDS-05 (times UTC)

```text
 1  time                 host        user          activity
 2  -------------------  ----------  ------------  ---------------------------------
 3  2025-02-20 09:30:46  SRV-RDS-05  ines.petrov   Teams.exe
 4  2025-02-20 10:12:56  SRV-RDS-05  quinn.tanaka  OUTLOOK.EXE
 5  2025-02-20 10:26:09  SRV-RDS-05  ines.petrov   whoami /all
 6  2025-02-20 10:26:31  SRV-RDS-05  ines.petrov   nltest /dclist:
 7  2025-02-20 10:28:01  SRV-RDS-05  ines.petrov   net group "Domain Admins" /domain
 8  2025-02-20 10:38:58  SRV-RDS-05  uma.castillo  OUTLOOK.EXE
 9  2025-02-20 11:03:49  SRV-RDS-05  priya.mensah  whoami
```

## Task 1 (single, 1 pt, Brute force followed by success)

Based on Exhibit A, which source IP address is responsible for the attack against SRV-RDS-05?

- 198.51.100.62
- 10.20.30.217
- 10.20.30.44
- 203.0.113.66

**Key:** 198.51.100.62

**Why:** 198.51.100.62 generated the failed attempts and then succeeded as ines.petrov. Many failures followed by a success from the same source is the pattern of guessed credentials.

**Per option / row:**
- 198.51.100.62: Correct: 198.51.100.62 produced the burst of failures and then the successful logon for ines.petrov.
- 10.20.30.217: 10.20.30.217 is internal and shows only viktor.nguyen mistyping a password before signing in, a false positive.
- 10.20.30.44: 10.20.30.44 is the internal workstation of uma.castillo with clean successful logons.
- 203.0.113.66: 203.0.113.66 is external, but it shows one successful logon by quinn.tanaka with no failures: ordinary remote access, not an attack.

**Hints:** 1) Group the failures in Exhibit A by source address. 2) Which source has both failures and a later success?

**Takeaway:** Group failures by source address, then look for a success from that same source.

Evidence: A:7,8,9,10,11,12,13,14

## Task 2 (single, 1 pt, Brute force followed by success)

Which technique best describes the activity from the attacking source in Exhibit A?

- Password spraying across many accounts
- Kerberoasting of service account tickets
- Brute-force guessing against one account
- Pass-the-hash with a stolen NTLM hash

**Key:** Brute-force guessing against one account

**Why:** Every failure from the attacking source names the same account, ines.petrov, in quick succession. Many attempts against one account is brute-force password guessing.

**Per option / row:**
- Password spraying across many accounts: Spraying tries many accounts a few times each; here one account (ines.petrov) was tried repeatedly.
- Kerberoasting of service account tickets: Kerberoasting shows up as service ticket requests (4769), not as 4625 logon failures.
- Brute-force guessing against one account: Correct: 7 rapid failures all name ines.petrov before the success.
- Pass-the-hash with a stolen NTLM hash: Pass-the-hash produces successful network logons without a run of password failures before them.

**Hints:** 1) Look at the account names on the attacking source’s failures. 2) Count attempts per account, not just the total.

**Takeaway:** Many accounts, few tries each: spraying. One account, many tries: brute force.

Evidence: A:7,8,9,10,11,12,13,14

## Task 3 (single, 1 pt, Correlating across log sources)

At what time (UTC) did the attacker first gain access?

- 10:24:55 UTC
- 10:25:12 UTC
- 10:26:09 UTC
- 10:25:14 UTC

**Key:** 10:25:14 UTC

**Why:** Access begins with the first successful logon from the attacking source, at 10:25:14 UTC. Earlier failures are attempts, and later commands happen after access.

**Per option / row:**
- 10:24:55 UTC: 10:24:55 is the first failed attempt; the attacker had no access yet.
- 10:25:12 UTC: 10:25:12 UTC is the attacker’s last failed attempt; that logon was refused.
- 10:26:09 UTC: 10:26:09 UTC is the first post-logon command, after access had already begun.
- 10:25:14 UTC: Correct: the successful logon from 198.51.100.62 at 10:25:14 UTC is when unauthorized access began.

**Hints:** 1) Check the time zone in each exhibit title. 2) Access starts at a success, not at the first attempt.

**Takeaway:** The first success from the attacking source starts the incident timeline.

Evidence: A:14

## Task 4 (multi, 1 pt, Correlating across log sources)

Which entries in Exhibit B are the attacker’s activity after gaining access? Select 3.

- 2025-02-20 10:26:31 ines.petrov: nltest /dclist:
- 2025-02-20 10:28:01 ines.petrov: net group "Domain Admins" /domain
- 2025-02-20 09:30:46 ines.petrov: Teams.exe
- 2025-02-20 11:03:49 priya.mensah: whoami
- 2025-02-20 10:12:56 quinn.tanaka: OUTLOOK.EXE
- 2025-02-20 10:26:09 ines.petrov: whoami /all
- 2025-02-20 10:38:58 uma.castillo: OUTLOOK.EXE

**Key:** 2025-02-20 10:26:09 ines.petrov: whoami /all, 2025-02-20 10:26:31 ines.petrov: nltest /dclist:, 2025-02-20 10:28:01 ines.petrov: net group "Domain Admins" /domain

**Why:** The attacker controls ines.petrov from 10:25:14 UTC onward, so ines.petrov’s commands after that time are the attacker’s. ines.petrov’s earlier activity is the real user. Other users’ entries are unrelated.

**Per option / row:**
- 2025-02-20 10:26:31 ines.petrov: nltest /dclist:: Correct: ines.petrov ran “nltest /dclist:” at 2025-02-20 10:26:31, after the attacker’s logon at 10:25:14 UTC.
- 2025-02-20 10:28:01 ines.petrov: net group "Domain Admins" /domain: Correct: ines.petrov ran “net group "Domain Admins" /domain” at 2025-02-20 10:28:01, after the attacker’s logon at 10:25:14 UTC.
- 2025-02-20 09:30:46 ines.petrov: Teams.exe: 2025-02-20 09:30:46 is before the compromise, so “Teams.exe” was the legitimate user.
- 2025-02-20 11:03:49 priya.mensah: whoami: priya.mensah is not the compromised account and has no logon from the attacking source, so “whoami” is that user’s own activity.
- 2025-02-20 10:12:56 quinn.tanaka: OUTLOOK.EXE: quinn.tanaka is not the compromised account and has no logon from the attacking source, so “OUTLOOK.EXE” is that user’s own activity.
- 2025-02-20 10:26:09 ines.petrov: whoami /all: Correct: ines.petrov ran “whoami /all” at 2025-02-20 10:26:09, after the attacker’s logon at 10:25:14 UTC.
- 2025-02-20 10:38:58 uma.castillo: OUTLOOK.EXE: uma.castillo is not the compromised account and has no logon from the attacking source, so “OUTLOOK.EXE” is that user’s own activity.

**Hints:** 1) Find the compromised account’s rows in Exhibit B. 2) Compare each row’s time with the successful logon time.

**Takeaway:** Follow the compromised account forward in time from the first success.

Evidence: B:5,6,7

## Walkthrough

1. Start with Exhibit A and group failures by source. 198.51.100.62 stands out with 7 failures in seconds.
2. The success for ines.petrov from the same source at 10:25:14 UTC is the key line: access, not just an attempt.
3. Ignore 10.20.30.217: internal users mistyping before a normal sign-in (false positives).
4. Pivot to Exhibit B and follow ines.petrov forward from the success.
5. Candidates lose points by picking the first failure as the access time, or by reimaging before containing the stolen account.
