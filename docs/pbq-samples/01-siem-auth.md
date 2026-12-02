# 1. SIEM & Log Correlation: Authentication anomaly on SRV-RDS-05

Code: `siem-auth@3/20251/2` · template siem-auth@3 · variant bruteforce-windows · self-check: passed

Your on-call shift starts with an authentication anomaly alert on SRV-RDS-05. Meridian Retail Group has a change freeze this week, so any new privileged activity is unexpected.

## Exhibit A: SIEM search: EventCode IN (4624, 4625) host=SRV-RDS-05 (times UTC)

```text
 1  _time                host        EventCode  Account_Name   Source_Network_Address  Logon_Type
 2  -------------------  ----------  ---------  -------------  ----------------------  ----------
 3  2025-02-20 09:59:14  SRV-RDS-05  4624       quinn.tanaka   10.20.30.104            10
 4  2025-02-20 10:04:18  SRV-RDS-05  4624       priya.mensah   10.20.30.202            10
 5  2025-02-20 10:05:53  SRV-RDS-05  4624       uma.castillo   10.20.30.44             3
 6  2025-02-20 10:17:51  SRV-RDS-05  4624       quinn.tanaka   10.20.30.104            2
 7  2025-02-20 10:24:55  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
 8  2025-02-20 10:24:58  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
 9  2025-02-20 10:25:00  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
10  2025-02-20 10:25:03  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
11  2025-02-20 10:25:06  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
12  2025-02-20 10:25:10  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
13  2025-02-20 10:25:12  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
14  2025-02-20 10:25:14  SRV-RDS-05  4624       ines.petrov    198.51.100.62           10
15  2025-02-20 10:30:56  SRV-RDS-05  4624       uma.castillo   10.20.30.44             2
16  2025-02-20 10:32:21  SRV-RDS-05  4625       viktor.nguyen  10.20.30.217            10
17  2025-02-20 10:32:39  SRV-RDS-05  4624       viktor.nguyen  10.20.30.217            10
18  2025-02-20 10:34:35  SRV-RDS-05  4624       priya.mensah   10.20.30.202            3
```

## Exhibit B: EDR process timeline for SRV-RDS-05 (times UTC)

```text
 1  time                 host        user          activity
 2  -------------------  ----------  ------------  ---------------------------------
 3  2025-02-20 09:02:00  SRV-RDS-05  ines.petrov   chrome.exe
 4  2025-02-20 09:57:56  SRV-RDS-05  quinn.tanaka  WINWORD.EXE
 5  2025-02-20 10:00:58  SRV-RDS-05  uma.castillo  Teams.exe
 6  2025-02-20 10:26:00  SRV-RDS-05  ines.petrov   net user /domain
 7  2025-02-20 10:27:30  SRV-RDS-05  ines.petrov   whoami /all
 8  2025-02-20 10:28:41  SRV-RDS-05  ines.petrov   net group "Domain Admins" /domain
 9  2025-02-20 11:01:26  SRV-RDS-05  priya.mensah  EXCEL.EXE Q3-forecast.xlsx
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
- 203.0.113.66: 203.0.113.66 never appears in Exhibit A, so nothing links it to the logon activity.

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
- 09:25:14 UTC
- 10:26:00 UTC
- 10:25:14 UTC

**Key:** 10:25:14 UTC

**Why:** Access begins with the first successful logon from the attacking source, at 10:25:14 UTC. Earlier failures are attempts, and later commands happen after access.

**Per option / row:**
- 10:24:55 UTC: 10:24:55 is the first failed attempt; the attacker had no access yet.
- 09:25:14 UTC: 09:25:14 UTC has no event in either exhibit.
- 10:26:00 UTC: 10:26:00 UTC is the first post-logon command, after access had already begun.
- 10:25:14 UTC: Correct: the successful logon from 198.51.100.62 at 10:25:14 UTC is when unauthorized access began.

**Hints:** 1) Check the time zone in each exhibit title. 2) Access starts at a success, not at the first attempt.

**Takeaway:** The first success from the attacking source starts the incident timeline.

Evidence: A:14

## Task 4 (multi, 1 pt, Correlating across log sources)

Which entries in Exhibit B are the attacker’s activity after gaining access? Select 3.

- 2025-02-20 10:26:00 ines.petrov: net user /domain
- 2025-02-20 10:27:30 ines.petrov: whoami /all
- 2025-02-20 09:02:00 ines.petrov: chrome.exe
- 2025-02-20 11:01:26 priya.mensah: EXCEL.EXE Q3-forecast.xlsx
- 2025-02-20 09:57:56 quinn.tanaka: WINWORD.EXE
- 2025-02-20 10:00:58 uma.castillo: Teams.exe
- 2025-02-20 10:28:41 ines.petrov: net group "Domain Admins" /domain

**Key:** 2025-02-20 10:26:00 ines.petrov: net user /domain, 2025-02-20 10:27:30 ines.petrov: whoami /all, 2025-02-20 10:28:41 ines.petrov: net group "Domain Admins" /domain

**Why:** The attacker controls ines.petrov from 10:25:14 UTC onward, so ines.petrov’s commands after that time are the attacker’s. ines.petrov’s earlier activity is the real user. Other users’ entries are unrelated.

**Per option / row:**
- 2025-02-20 10:26:00 ines.petrov: net user /domain: Correct: ines.petrov ran “net user /domain” at 2025-02-20 10:26:00, after the attacker’s logon at 10:25:14 UTC.
- 2025-02-20 10:27:30 ines.petrov: whoami /all: Correct: ines.petrov ran “whoami /all” at 2025-02-20 10:27:30, after the attacker’s logon at 10:25:14 UTC.
- 2025-02-20 09:02:00 ines.petrov: chrome.exe: 2025-02-20 09:02:00 is before the compromise, so “chrome.exe” was the legitimate user.
- 2025-02-20 11:01:26 priya.mensah: EXCEL.EXE Q3-forecast.xlsx: priya.mensah is not the compromised account; “EXCEL.EXE Q3-forecast.xlsx” is routine activity.
- 2025-02-20 09:57:56 quinn.tanaka: WINWORD.EXE: quinn.tanaka is not the compromised account; “WINWORD.EXE” is routine activity.
- 2025-02-20 10:00:58 uma.castillo: Teams.exe: uma.castillo is not the compromised account; “Teams.exe” is routine activity.
- 2025-02-20 10:28:41 ines.petrov: net group "Domain Admins" /domain: Correct: ines.petrov ran “net group "Domain Admins" /domain” at 2025-02-20 10:28:41, after the attacker’s logon at 10:25:14 UTC.

**Hints:** 1) Find the compromised account’s rows in Exhibit B. 2) Compare each row’s time with the successful logon time.

**Takeaway:** Follow the compromised account forward in time from the first success.

Evidence: B:6,7,8

## Walkthrough

1. Start with Exhibit A and group failures by source. 198.51.100.62 stands out with 7 failures in seconds.
2. The success for ines.petrov from the same source at 10:25:14 UTC is the key line: access, not just an attempt.
3. Ignore 10.20.30.217: internal users mistyping before a normal sign-in (false positives).
4. Pivot to Exhibit B and follow ines.petrov forward from the success.
5. Candidates lose points by picking the first failure as the access time, or by reimaging before containing the stolen account.
