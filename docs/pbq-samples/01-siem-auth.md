# 1. SIEM & Log Correlation: Authentication anomaly on SRV-RDS-05

Code: `siem-auth@1/20251/2` · template siem-auth@1 · variant bruteforce-windows · self-check: passed

Your on-call shift starts with an authentication anomaly alert on SRV-RDS-05. Meridian Retail Group has a change freeze this week, so any new privileged activity is unexpected.

## Exhibit A: SIEM search: EventCode IN (4624, 4625) host=SRV-RDS-05 (times UTC)

```text
 1  _time                host        EventCode  Account_Name   Source_Network_Address  Logon_Type
 2  -------------------  ----------  ---------  -------------  ----------------------  ----------
 3  2025-02-20 09:45:29  SRV-RDS-05  4624       priya.mensah   10.20.30.202            3
 4  2025-02-20 09:51:04  SRV-RDS-05  4624       quinn.tanaka   10.20.30.104            3
 5  2025-02-20 10:16:09  SRV-RDS-05  4624       uma.castillo   10.20.30.44             2
 6  2025-02-20 10:24:16  SRV-RDS-05  4624       quinn.tanaka   10.20.30.104            10
 7  2025-02-20 10:24:55  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
 8  2025-02-20 10:24:58  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
 9  2025-02-20 10:25:00  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
10  2025-02-20 10:25:03  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
11  2025-02-20 10:25:06  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
12  2025-02-20 10:25:10  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
13  2025-02-20 10:25:12  SRV-RDS-05  4625       ines.petrov    198.51.100.62           10
14  2025-02-20 10:25:14  SRV-RDS-05  4624       ines.petrov    198.51.100.62           10
15  2025-02-20 10:30:25  SRV-RDS-05  4624       quinn.tanaka   10.20.30.104            2
16  2025-02-20 10:31:53  SRV-RDS-05  4625       viktor.nguyen  10.20.30.217            10
17  2025-02-20 10:31:59  SRV-RDS-05  4624       viktor.nguyen  10.20.30.217            10
18  2025-02-20 10:44:27  SRV-RDS-05  4624       uma.castillo   10.20.30.44             2
19  2025-02-20 10:55:31  SRV-RDS-05  4624       uma.castillo   10.20.30.44             10
20  2025-02-20 10:56:07  SRV-RDS-05  4624       priya.mensah   10.20.30.202            3
21  2025-02-20 11:04:37  SRV-RDS-05  4624       priya.mensah   10.20.30.202            2
```

## Exhibit B: EDR process timeline for SRV-RDS-05 (times UTC)

```text
 1  time                 host        user          activity
 2  -------------------  ----------  ------------  --------------------------
 3  2025-02-20 08:27:14  SRV-RDS-05  ines.petrov   WINWORD.EXE
 4  2025-02-20 09:57:53  SRV-RDS-05  quinn.tanaka  WINWORD.EXE
 5  2025-02-20 10:14:53  SRV-RDS-05  priya.mensah  Teams.exe
 6  2025-02-20 10:25:53  SRV-RDS-05  ines.petrov   quser
 7  2025-02-20 10:26:27  SRV-RDS-05  ines.petrov   net user /domain
 8  2025-02-20 10:26:45  SRV-RDS-05  ines.petrov   whoami /all
 9  2025-02-20 10:33:53  SRV-RDS-05  uma.castillo  EXCEL.EXE Q3-forecast.xlsx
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

## Task 3 (single, 1 pt, Brute force followed by success)

Which account should be treated as compromised?

- quinn.tanaka
- ines.petrov
- viktor.nguyen
- priya.mensah

**Key:** ines.petrov

**Why:** ines.petrov is the account in the successful logon from 198.51.100.62. Accounts that were only tried and failed are targeted, not compromised.

**Per option / row:**
- quinn.tanaka: quinn.tanaka logs on from its usual internal address; no attempt from the attacker names it.
- ines.petrov: Correct: the only successful logon from 198.51.100.62 is for ines.petrov.
- viktor.nguyen: viktor.nguyen signed in from an internal address after a typo, not from the attacking source.
- priya.mensah: priya.mensah only appears in ordinary internal logons.

**Hints:** 1) Find the successful logons in Exhibit A. 2) Which success shares its source with the failures?

**Takeaway:** Targeted is not compromised: look for the success.

Evidence: A:14

## Task 4 (single, 1 pt, Prioritizing alerts)

The attacker’s session is still active. What should the analyst do first?

- Disable ines.petrov and block 198.51.100.62
- Reimage SRV-RDS-05 from the gold image before collecting anything
- Leave the session open and monitor SRV-RDS-05 for more activity
- Disconnect the whole office network from the internet now

**Key:** Disable ines.petrov and block 198.51.100.62

**Why:** Disabling ines.petrov and blocking 198.51.100.62 contains the intrusion without wider disruption. Containment comes before eradication and recovery, and volatile evidence on SRV-RDS-05 is preserved.

**Per option / row:**
- Disable ines.petrov and block 198.51.100.62: Correct (containment): it stops the attacker using the stolen credentials with minimal disruption (IR-5).
- Reimage SRV-RDS-05 from the gold image before collecting anything: Violates IR-3: reimaging destroys volatile evidence and skips containment of the stolen credentials.
- Leave the session open and monitor SRV-RDS-05 for more activity: Violates IR-4: the attacker holds working credentials and is active, so monitoring alone lets the intrusion continue.
- Disconnect the whole office network from the internet now: Violates IR-5: cutting a whole site off is far more disruptive than disabling one account and blocking one address.

**Hints:** 1) Which phase of the IR lifecycle are you in? 2) Pick the least disruptive action that fully stops the active session.

**Takeaway:** Contain stolen credentials first: disable the account and block the source.

Evidence: A:14 · rules IR-4, IR-5, IR-3

## Walkthrough

1. Start with Exhibit A and group failures by source. 198.51.100.62 stands out with 7 failures in seconds.
2. The success for ines.petrov from the same source at 10:25:14 UTC is the key line: access, not just an attempt.
3. Ignore 10.20.30.217: internal users mistyping before a normal sign-in (false positives).
4. Pivot to Exhibit B and follow ines.petrov forward from the success.
5. Candidates lose points by picking the first failure as the access time, or by reimaging before containing the stolen account.
