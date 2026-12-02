# 1. SIEM & Log Correlation: Authentication anomaly on app-07

Code: `siem-auth@1/20251/2` · template siem-auth@1 · variant spray-linux · self-check: passed

Your on-call shift starts with an authentication anomaly alert on app-07. Pinecrest University recently moved remote staff onto this system, and failed logons are common after password resets.

## Exhibit A: /var/log/auth.log on app-07 (times UTC)

```text
 1  Dec 16 14:15:29 app-07 sshd[7529]: Failed password for zoe.nguyen from 10.40.12.156 port 40185 ssh2
 2  Dec 16 14:15:31 app-07 sshd[7531]: Accepted publickey for ben.lindqvist from 10.40.12.87 port 40444 ssh2
 3  Dec 16 14:15:42 app-07 sshd[7542]: Failed password for zoe.nguyen from 10.40.12.156 port 40222 ssh2
 4  Dec 16 14:15:53 app-07 sshd[7553]: Accepted password for zoe.nguyen from 10.40.12.156 port 40259 ssh2
 5  Dec 16 14:29:53 app-07 sshd[8393]: Accepted password for elif.petrov from 10.40.12.130 port 40370 ssh2
 6  Dec 16 14:35:50 app-07 sshd[8750]: Accepted password for amara.lindqvist from 10.40.12.96 port 40629 ssh2
 7  Dec 16 14:41:29 app-07 sshd[1089]: Failed password for farid.haddad from 10.40.12.28 port 40296 ssh2
 8  Dec 16 14:41:34 app-07 sshd[1094]: Accepted password for farid.haddad from 10.40.12.28 port 40333 ssh2
 9  Dec 16 14:41:51 app-07 sshd[1111]: Accepted password for amara.lindqvist from 10.40.12.96 port 40407 ssh2
10  Dec 16 14:43:33 app-07 sshd[1213]: Accepted password for elif.petrov from 10.40.12.130 port 40481 ssh2
11  Dec 16 14:47:42 app-07 sshd[1462]: Failed password for ubuntu from 192.0.2.129 port 40000 ssh2
12  Dec 16 14:47:56 app-07 sshd[1476]: Failed password for admin from 192.0.2.129 port 40037 ssh2
13  Dec 16 14:48:10 app-07 sshd[1490]: Failed password for root from 192.0.2.129 port 40074 ssh2
14  Dec 16 14:48:16 app-07 sshd[1496]: Failed password for elif.olsen from 192.0.2.129 port 40111 ssh2
15  Dec 16 14:48:29 app-07 sshd[1509]: Accepted password for zoe.moreau from 192.0.2.129 port 40148 ssh2
16  Dec 16 14:50:17 app-07 sshd[1617]: Accepted publickey for elif.petrov from 10.40.12.130 port 40592 ssh2
17  Dec 16 15:01:03 app-07 sshd[2263]: Accepted password for ben.lindqvist from 10.40.12.87 port 40555 ssh2
18  Dec 16 15:24:22 app-07 sshd[3662]: Accepted publickey for ben.lindqvist from 10.40.12.87 port 40666 ssh2
19  Dec 16 15:27:42 app-07 sshd[3862]: Accepted publickey for amara.lindqvist from 10.40.12.96 port 40518 ssh2
```

## Exhibit B: Shell audit (auditd) summary for app-07 (times UTC)

```text
 1  time                 host    user             activity
 2  -------------------  ------  ---------------  -----------------------------------
 3  2025-12-16 12:58:29  app-07  zoe.moreau       tail -n 50 /var/log/nginx/error.log
 4  2025-12-16 14:21:29  app-07  ben.lindqvist    df -h
 5  2025-12-16 14:25:29  app-07  amara.lindqvist  git pull origin main
 6  2025-12-16 14:49:16  app-07  zoe.moreau       id
 7  2025-12-16 14:50:41  app-07  zoe.moreau       crontab -l
 8  2025-12-16 14:51:55  app-07  zoe.moreau       sudo -l
 9  2025-12-16 15:17:29  app-07  elif.petrov      vim /etc/app/app.conf
```

## Task 1 (single, 1 pt, Brute force followed by success)

Based on Exhibit A, which source IP address is responsible for the attack against app-07?

- 192.0.2.129
- 10.40.12.156
- 203.0.113.232
- 10.40.12.130

**Key:** 192.0.2.129

**Why:** 192.0.2.129 generated the failed attempts and then succeeded as zoe.moreau. Many failures followed by a success from the same source is the pattern of guessed credentials.

**Per option / row:**
- 192.0.2.129: Correct: 192.0.2.129 produced the burst of failures and then the successful logon for zoe.moreau.
- 10.40.12.156: 10.40.12.156 is internal and shows only zoe.nguyen mistyping a password before signing in, a false positive.
- 203.0.113.232: 203.0.113.232 never appears in Exhibit A, so nothing links it to the logon activity.
- 10.40.12.130: 10.40.12.130 is the internal workstation of elif.petrov with clean successful logons.

**Hints:** 1) Group the failures in Exhibit A by source address. 2) Which source has both failures and a later success?

**Takeaway:** Group failures by source address, then look for a success from that same source.

Evidence: A:11,12,13,14,15

## Task 2 (single, 1 pt, Password spraying)

Which technique best describes the activity from the attacking source in Exhibit A?

- Exploitation of an sshd vulnerability
- Password spraying across many accounts
- Reuse of a stolen SSH private key
- Brute-force guessing against one account

**Key:** Password spraying across many accounts

**Why:** The attacking source tried 4 different usernames with one attempt each before one succeeded. Few attempts per account across many accounts is password spraying.

**Per option / row:**
- Exploitation of an sshd vulnerability: An sshd exploit would not need dozens of password failures or end in a normal password login.
- Password spraying across many accounts: Correct: 192.0.2.129 tried 4 different accounts once each, which stays under lockout thresholds.
- Reuse of a stolen SSH private key: A stolen key would show "Accepted publickey" with no password failures before it.
- Brute-force guessing against one account: Brute force hammers one account; here each failure names a different account.

**Hints:** 1) Look at the account names on the attacking source’s failures. 2) Count attempts per account, not just the total.

**Takeaway:** Many accounts, few tries each: spraying. One account, many tries: brute force.

Evidence: A:11,12,13,14,15

## Task 3 (single, 1 pt, Brute force followed by success)

Which account should be treated as compromised?

- admin
- ubuntu
- zoe.moreau
- zoe.nguyen

**Key:** zoe.moreau

**Why:** zoe.moreau is the account in the successful logon from 192.0.2.129. Accounts that were only tried and failed are targeted, not compromised.

**Per option / row:**
- admin: admin was also tried once and failed.
- ubuntu: ubuntu was targeted by the spray but its attempt failed.
- zoe.moreau: Correct: the only successful logon from 192.0.2.129 is for zoe.moreau.
- zoe.nguyen: zoe.nguyen signed in from an internal address after a typo, not from the attacking source.

**Hints:** 1) Find the successful logons in Exhibit A. 2) Which success shares its source with the failures?

**Takeaway:** Targeted is not compromised: look for the success.

Evidence: A:15

## Task 4 (single, 1 pt, Prioritizing alerts)

The attacker’s session is still active. What should the analyst do first?

- Leave the session open and monitor app-07 for more activity
- Disable zoe.moreau, reset its password and block 192.0.2.129
- Reimage app-07 from the gold image before collecting anything
- Disconnect the whole office network from the internet now

**Key:** Disable zoe.moreau, reset its password and block 192.0.2.129

**Why:** Disabling zoe.moreau and blocking 192.0.2.129 contains the intrusion without wider disruption. Containment comes before eradication and recovery, and volatile evidence on app-07 is preserved.

**Per option / row:**
- Leave the session open and monitor app-07 for more activity: Violates IR-4: the attacker holds working credentials and is active, so monitoring alone lets the intrusion continue.
- Disable zoe.moreau, reset its password and block 192.0.2.129: Correct (containment): it stops the attacker using the stolen credentials with minimal disruption (IR-5).
- Reimage app-07 from the gold image before collecting anything: Violates IR-3: reimaging destroys volatile evidence and skips containment of the stolen credentials.
- Disconnect the whole office network from the internet now: Violates IR-5: cutting a whole site off is far more disruptive than disabling one account and blocking one address.

**Hints:** 1) Which phase of the IR lifecycle are you in? 2) Pick the least disruptive action that fully stops the active session.

**Takeaway:** Contain stolen credentials first: disable the account and block the source.

Evidence: A:15 · rules IR-4, IR-5, IR-3

## Walkthrough

1. Start with Exhibit A and group failures by source. 192.0.2.129 stands out with 4 failures in seconds.
2. The success for zoe.moreau from the same source at 14:48:29 UTC is the key line: access, not just an attempt.
3. Ignore 10.40.12.156 and 10.40.12.28: internal users mistyping before a normal sign-in (false positives).
4. Pivot to Exhibit B and follow zoe.moreau forward from the success.
5. Candidates lose points by picking the first failure as the access time, or by reimaging before containing the stolen account.
