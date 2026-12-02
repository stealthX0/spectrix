# 6. Incident Response & Containment: Cloud account takeover

Code: `ir-cloud@4/20251/2` · template ir-cloud@4 · variant far-lagos · self-check: passed

A user said mail they never saw was answered from their account. Larkspur County Services has staff in several offices and some on travel this week.

## Exhibit A: Cloud sign-in log (UTC)

```text
 1  time                  user           ip              location       app           result
 2  --------------------  -------------  --------------  -------------  ------------  ---------------------------
 3  2025-03-03T09:50:18Z  dana.nguyen    198.51.100.153  Madrid, ES     Web mail      Success (MFA)
 4  2025-03-03T09:59:13Z  dana.nguyen    198.51.100.153  Madrid, ES     File storage  Success (MFA)
 5  2025-03-03T11:07:37Z  grace.olsen    198.51.100.48   London, GB     File storage  Success (MFA)
 6  2025-03-03T11:10:14Z  viktor.nguyen  198.51.100.166  Chicago, US    Web mail      Success (MFA)
 7  2025-03-03T11:28:16Z  jonas.silva    198.51.100.116  Toronto, CA    Web mail      Success (MFA)
 8  2025-03-03T11:30:56Z  grace.olsen    198.51.100.48   London, GB     File storage  Success (MFA)
 9  2025-03-03T11:36:07Z  dana.nguyen    198.51.100.153  Madrid, ES     Chat          Success (MFA)
10  2025-03-03T11:48:51Z  jonas.silva    198.51.100.215  Frankfurt, DE  File storage  Success (MFA)
11  2025-03-03T11:49:14Z  viktor.nguyen  198.51.100.192  Lagos, NG      Web mail      MFA denied
12  2025-03-03T11:49:38Z  viktor.nguyen  198.51.100.192  Lagos, NG      Web mail      MFA denied
13  2025-03-03T11:50:30Z  viktor.nguyen  198.51.100.192  Lagos, NG      Web mail      MFA denied
14  2025-03-03T11:51:08Z  viktor.nguyen  198.51.100.192  Lagos, NG      Web mail      MFA denied
15  2025-03-03T11:52:59Z  viktor.nguyen  198.51.100.192  Lagos, NG      Web mail      Success (MFA push approved)
16  2025-03-03T12:12:37Z  grace.olsen    198.51.100.48   London, GB     Web mail      Success (MFA)
17  2025-03-03T12:20:28Z  grace.olsen    198.51.100.48   London, GB     Chat          Success (MFA)
```

## Exhibit B: Audit log for viktor.nguyen (UTC)

```text
 1  time                  ip              action
 2  --------------------  --------------  ----------------------------------------------------------
 3  2025-03-03T11:14:29Z  198.51.100.166  Joined a video meeting
 4  2025-03-03T11:26:19Z  198.51.100.166  Sent mail to a colleague
 5  2025-03-03T11:55:02Z  198.51.100.192  Created an API access key for the account
 6  2025-03-03T12:05:33Z  198.51.100.192  Granted consent to a third-party app with mail read access
 7  2025-03-03T12:05:55Z  198.51.100.192  Registered a new MFA authenticator device
 8  2025-03-03T12:23:01Z  198.51.100.192  Searched mailbox for "invoice" and "payment"
 9  2025-03-03T12:28:52Z  198.51.100.166  Viewed calendar
```

## Exhibit C: Known egress points and travel

```text
 1  Item            Note
 2  --------------  ---------------------------------------------------------------------
 3  198.51.100.215  Corporate VPN egress (Frankfurt, DE)
 4  198.51.100.91   Cloud security proxy egress (Singapore, SG)
 5  dana.nguyen     Approved travel to Tokyo this week; home desktop runs the sync client
 6  jonas.silva     Works from Toronto, CA office
 7  viktor.nguyen   Works from Chicago, US office
 8  grace.olsen     Works from London, GB office
 9  dana.nguyen     Works from Madrid, ES office
```

## Task 1 (single, 1 pt, Impossible travel and MFA fatigue)

Which account shows impossible travel that nothing in Exhibit C explains?

- jonas.silva
- viktor.nguyen
- grace.olsen
- dana.nguyen

**Key:** viktor.nguyen

**Why:** About 9600 km in under two hours is impossible by any transport, and neither address is a documented egress point. The MFA denials just before the success point to push fatigue.

**Per option / row:**
- jonas.silva: jonas.silva’s second location is a documented egress point in Exhibit C.
- viktor.nguyen: Correct: viktor.nguyen signs in from Chicago, US and then from Lagos, NG, about 9600 km away, within the hour.
- grace.olsen: grace.olsen only signs in from the London, GB office.
- dana.nguyen: dana.nguyen only signs in from the Madrid, ES office.

**Hints:** 1) For each user, compare consecutive locations and times. 2) Remove pairs explained by Exhibit C.

**Takeaway:** Impossible travel + undocumented location = likely account takeover.

Evidence: A:6,15

## Task 2 (single, 1 pt, Impossible travel and MFA fatigue)

Which sign-in for viktor.nguyen is the attacker’s first successful access?

- 11:52:59 from 198.51.100.192
- 11:48:51 from 198.51.100.215
- 11:49:14 from 198.51.100.192
- 11:10:14 from 198.51.100.166

**Key:** 11:52:59 from 198.51.100.192

**Why:** The attacker tried repeatedly until the user approved a push. Scoping starts at the first successful sign-in from the attacker’s address, which is when access began.

**Per option / row:**
- 11:52:59 from 198.51.100.192: Correct: the first success from the remote address, right after the run of MFA denials.
- 11:48:51 from 198.51.100.215: This sign-in belongs to jonas.silva, not viktor.nguyen.
- 11:49:14 from 198.51.100.192: This attempt was denied at MFA, so it did not give access.
- 11:10:14 from 198.51.100.166: This is viktor.nguyen’s own sign-in from the Chicago, US office.

**Hints:** 1) Look for the change from denied to success on the same address. 2) Denied attempts gave no access.

**Takeaway:** Scope from the first successful unauthorized sign-in.

Evidence: A:11,12,13,14,15

## Task 3 (multi, 1 pt, Containment vs eradication)

Which changes must be reversed during eradication? Select 3.

- Created an API access key for the account
- Joined a video meeting
- Registered a new MFA authenticator device
- New inbox rule: forward all mail to an external address
- Granted consent to a third-party app with mail read access

**Key:** Created an API access key for the account, Registered a new MFA authenticator device, Granted consent to a third-party app with mail read access

**Why:** A password reset alone does not remove what the attacker added. Rules, registered MFA devices, keys and app consents each keep access or data flowing, so each must be removed.

**Per option / row:**
- Created an API access key for the account: Correct: made from the attacker’s address 198.51.100.192; it gives access without the password.
- Joined a video meeting: viktor.nguyen did this from the office address; it is normal activity.
- Registered a new MFA authenticator device: Correct: made from the attacker’s address 198.51.100.192; it lets the attacker pass MFA again.
- New inbox rule: forward all mail to an external address: Exhibit B shows no “new inbox rule: forward all mail to an external address” entry, so there is nothing to reverse.
- Granted consent to a third-party app with mail read access: Correct: made from the attacker’s address 198.51.100.192; it lets the app read mail without the password.

**Hints:** 1) Filter Exhibit B by the attacker’s address 198.51.100.192. 2) Which changes survive a password reset?

**Takeaway:** Reset the password and remove every persistence the attacker added.

Evidence: B:5,6,7

## Task 4 (multi, 1 pt, True vs false positive)

The impossible-travel rule also fired on other users. Which alerts are explained? Select 1.

- dana.nguyen: Tokyo and home office within an hour
- jonas.silva: sign-in from Frankfurt, DE
- grace.olsen: sign-in from Singapore, SG
- viktor.nguyen: sign-in from Lagos, NG

**Key:** jonas.silva: sign-in from Frankfurt, DE

**Why:** VPN and proxy egress points move a user’s apparent location, and sync clients keep signing in from home while the user travels. Documented egress and travel explain those alerts.

**Per option / row:**
- dana.nguyen: Tokyo and home office within an hour: Exhibit A has no sign-in matching “dana.nguyen: Tokyo and home office within an hour”, so there is no alert to explain.
- jonas.silva: sign-in from Frankfurt, DE: Correct: the address is the corporate VPN egress (Exhibit C).
- grace.olsen: sign-in from Singapore, SG: Exhibit A has no sign-in matching “grace.olsen: sign-in from Singapore, SG”, so there is no alert to explain.
- viktor.nguyen: sign-in from Lagos, NG: Nothing in Exhibit C explains this address or location.

**Hints:** 1) Look up each address in Exhibit C. 2) An address listed as an egress point explains the location it shows.

**Takeaway:** Check egress points and travel before calling impossible travel.

Evidence: A:10

## Walkthrough

1. Pair each user’s consecutive sign-ins and check distance against time.
2. Rule out documented egress points and approved travel with Exhibit C.
3. viktor.nguyen: MFA denials then an approved push from 198.51.100.192 in Lagos, NG.
4. In Exhibit B, everything from 198.51.100.192 must be reversed.
5. Candidates lose points by flagging VPN or proxy egress, or by resetting the password without removing persistence.
