# PBQ human review, part 2 (second audit, 3 December 2026)

About 30 minutes. This lists only what the second audit could not settle: unverified facts, conventions that official
wording does not confirm, and judgement calls. Ten PBQs from the final template versions follow, one per topic, so you
can sanity-check them. Ledger ids refer to `docs/pbq-sources.md`; fixes are in `docs/pbq-build-log.md`.

## 1. Unverified facts (source unavailable or not found)

Update 3 December 2026, after all sites were allowed: B-27 (event 7036) and B-34 (TCP 9102) are now verified
(Microsoft Learn, IANA) and are no longer listed. cisa.gov, nvd.nist.gov, help.comptia.org and techcommunity.microsoft.com
still answer 403 to automated requests from the sites themselves.

| Ledger | Claim | Used in | Why unverified | Suggested check |
|---|---|---|---|---|
| A-8 | wininit.exe and winlogon.exe show a parent PID that matches no running process (their smss.exe parent exits) | win-proc parents task and explanations | Partly verified (2026-12-03): Microsoft's Old New Thing confirms an exited parent leaves an orphaned PPID; the "smss child exits" half is only in a Microsoft Tech Community article that refuses automated requests, and the SANS poster needs a registration form | Open the Tech Community article "WS2008: Startup Processes and Delayed Automatic Start" in a browser, or check with Process Explorer on a test VM |
| B-11 | Strategic, operational and tactical intelligence differ by audience and content | intel-feed types task | Not in the objectives; no primary source fetched | A CTI textbook or vendor framework you trust |
| B-15 | Actor capability: script kiddie < hacktivist < organized crime < nation-state | intel-actor capability task | Objectives list the types without ranking them | Accept as common study-guide convention, or rework the task so no ranking is needed |
| B-16 | Dwell time = first attacker activity to detection | ir-metrics (the policy exhibit states the definition) | Not in the objectives; the exhibit defines it, so the key does not depend on outside knowledge | Confirm the exhibit wording is enough |
| D-7 | CompTIA help-centre article on PBQs | D3 comparison only | HTTP 403 from help.comptia.org | Not needed: ledger D-5 covers the same points |

## 2. Conventions not confirmed by official wording (B3)

The lab keys each of these one way. They match common practice, but neither the CS0-003 objectives nor NIST SP 800-61
states them in these terms.

1. Isolate the host (kept powered on) before capturing memory when the threat is active (IR-3, IR-4).
2. Security awareness training is an operational control (NIST 800-53r3 and 800-12 support it; the objectives give no examples).
3. The three intelligence levels (B-11).
4. The actor capability order (B-15).
5. The dwell-time definition (B-16; the exhibit states it).
6. Phishing response order: preserve, then contain (block and purge), then reset, then training.
7. Firewall evaluation is first match wins with an implicit deny (every prompt states the rule).

## 3. Judgement calls

- Log-line mark buttons are 24 px tall: this meets WCAG 2.2 AA (2.5.8) but not the brief's 44 px target. 44 px rows would
  roughly double the length of every log on a phone. Keep, or enlarge on touch screens only?
- E-1 (ir-cloud benign task): the old distractor was keyed wrong only because the alert "never fired". It is replaced by
  an alert from an undocumented city. Is the new wording clear enough?
- Low wording backlog, not changed (see the log): ir-p0 L1 hints mention approved alerts that L1 lacks; the fw-rules
  overpermissive variant reuses an "outage" takeaway; the siem-auth sshd-exploit distractor says "dozens of password
  failures" where the L3 exhibit has eight.
- Key review (Phase E), defensible but worth a look:
  - vuln-triage L2: an internet-facing local kernel privilege escalation ranks above an internal CVSS 10.0 only because
    the written policy puts exposure first. Is that policy what you want to teach?
  - win-service L2: the approved BkAgent also sits under ProgramData, yet "user-writable folder" is one of the keyed
    signals for the rogue service. The reason text says a writable location can be innocent and that the signals work
    together. Is that enough?
  - intel-actor: the capability order behind the actor-type answers (B-15) has no single authoritative source.
  - web-remed L3 (vendor-frame/vendor-sqli): a CVSS 9.8 SQL injection whose probe got the WAF block page is keyed as a
    false positive. A stricter reading calls it unconfirmed and retests with the scanner allow-listed.
  - vuln-controls 3 (E-5): each incident now maps to the detectors that watch its gap (VPN: failed-sign-in alert or
    VPN log review; web: file integrity monitoring or IDS; ransomware: EDR mass-encryption alert). Agree with the map?
- D3 proposals (coverage matrix): operate-the-tool tasks, accepting two defensible answers, and a whole-PBQ reset. They
  are not implemented: decide whether any belong in the backlog.
- The app shell around the lab (header buttons 36 px, sidebar links 36 px) is outside the PBQ scope and was not changed.

## 4. One PBQ per topic (final versions)

Rendered with `npx tsx scripts/pbq-audit-render.ts show <id> <seed> <level>`: exhibits and tasks come first, then the key.

### ir-cloud@8 L2 seed 7007 (variant far-lagos): Mailbox compromise response

Code `ir-cloud@8/7007/2`. The identity provider raised several impossible-travel alerts this morning. Meridian Retail Group has staff in several offices and some on travel this week.

**Exhibit A: Cloud sign-in log (UTC)** (Identity provider sign-in export)

```text
 1  time                  user           ip             location       app           result
 2  --------------------  -------------  -------------  -------------  ------------  ---------------------------
 3  2025-01-23T14:20:31Z  tariq.tanaka   203.0.113.3    Toronto, CA    Chat          Success (MFA)
 4  2025-01-23T14:49:38Z  sam.okafor     203.0.113.143  Madrid, ES     Chat          Success (MFA)
 5  2025-01-23T14:50:22Z  tariq.tanaka   203.0.113.3    Toronto, CA    Chat          Success (MFA)
 6  2025-01-23T14:51:10Z  rosa.ferreira  203.0.113.252  London, GB     Web mail      Success (MFA)
 7  2025-01-23T15:04:58Z  sam.okafor     203.0.113.133  Singapore, SG  Web mail      Success (MFA)
 8  2025-01-23T15:46:55Z  nadia.rahman   203.0.113.216  Chicago, US    Chat          Success (MFA)
 9  2025-01-23T16:02:00Z  nadia.rahman   203.0.113.216  Chicago, US    Web mail      Success (MFA)
10  2025-01-23T16:07:10Z  rosa.ferreira  203.0.113.201  Lagos, NG      Web mail      MFA denied
11  2025-01-23T16:07:50Z  rosa.ferreira  203.0.113.201  Lagos, NG      Web mail      MFA denied
12  2025-01-23T16:08:00Z  rosa.ferreira  203.0.113.201  Lagos, NG      Web mail      MFA denied
13  2025-01-23T16:09:04Z  rosa.ferreira  203.0.113.201  Lagos, NG      Web mail      MFA denied
14  2025-01-23T16:10:55Z  rosa.ferreira  203.0.113.201  Lagos, NG      Web mail      Success (MFA push approved)
15  2025-01-23T16:17:04Z  nadia.rahman   203.0.113.216  Chicago, US    File storage  Success (MFA)
```

**Exhibit B: Tenant audit log for the account under review (UTC)** (Cloud tenant audit log)

```text
 1  time                  ip             action
 2  --------------------  -------------  -----------------------------------------------------------------------------------
 3  2025-01-23T15:03:33Z  203.0.113.252  Viewed calendar
 4  2025-01-23T15:04:12Z  203.0.113.252  Sent mail to a colleague
 5  2025-01-23T16:15:32Z  203.0.113.201  Created an API access key for the account
 6  2025-01-23T16:17:22Z  203.0.113.201  New inbox rule: forward all mail to an external address (relay@data-update.example)
 7  2025-01-23T16:17:25Z  203.0.113.201  Granted consent to a third-party app with mail read access
 8  2025-01-23T16:40:58Z  203.0.113.201  Searched mailbox for "invoice" and "payment"
 9  2025-01-23T16:45:57Z  203.0.113.252  Joined a video meeting
```

**Exhibit C: Known egress points and travel** (Network and HR notes)

```text
 1  Item           Note
 2  -------------  ---------------------------------------------------------------------
 3  203.0.113.222  Corporate VPN egress (Frankfurt, DE)
 4  203.0.113.133  Cloud security proxy egress (Singapore, SG)
 5  nadia.rahman   Approved travel to Tokyo this week; home desktop runs the sync client
 6  tariq.tanaka   Works from Toronto, CA office
 7  rosa.ferreira  Works from London, GB office
 8  sam.okafor     Works from Madrid, ES office
 9  nadia.rahman   Works from Chicago, US office
```

**Task 1** (single, id account): Which account shows impossible travel that nothing in Exhibit C explains?

- tariq.tanaka
- rosa.ferreira
- sam.okafor
- nadia.rahman

**Task 2** (single, id first): Which sign-in for rosa.ferreira is the attacker’s first successful access?

- 16:10:55 from 203.0.113.201
- 15:04:58 from 203.0.113.133
- 16:07:10 from 203.0.113.201
- 14:51:10 from 203.0.113.252

**Task 3** (multi, id benign): The impossible-travel rule also fired on other users. Which alerts are explained? Select 1.

- tariq.tanaka: sign-in from Nairobi, KE
- nadia.rahman: sign-in from Jakarta, ID
- sam.okafor: sign-in from Singapore, SG
- rosa.ferreira: sign-in from Lagos, NG

**Task 4** (order, id order, rules IR-4, IR-3, IR-2, IR-6): The attacker still holds a valid session, and revoking it changes nothing in the sign-in or audit logs. Put the response steps in order.

- Review push-MFA approvals and update the policy
- Remove everything the attacker added to the account
- Export rosa.ferreira’s sign-in and audit logs
- Re-enable the account with new MFA and watch it
- Revoke all sessions, reset the password and block sign-in

**Task 5** (single, id control): Which control would most directly have stopped this sign-in without blocking the travel and egress points documented in Exhibit C?

- Phishing-resistant MFA (FIDO2 keys)
- Shorter password expiry for all users
- Keep sign-in logs for longer than 90 days
- Block sign-ins from every country except the home office’s

**Key and explanations**

- Task 1 key: rosa.ferreira
  - Why: About 5000 km in 80 minutes is far faster than any commercial flight, and neither address is a documented egress point. The MFA denials just before the success point to push fatigue.
  - tariq.tanaka: tariq.tanaka only signs in from the Toronto, CA office.
  - rosa.ferreira: Correct: rosa.ferreira signs in from London, GB and then from Lagos, NG, about 5000 km away, 80 minutes later.
  - sam.okafor: sam.okafor’s second location is a documented egress point in Exhibit C.
  - nadia.rahman: nadia.rahman only signs in from the Chicago, US office.
  - Hints: 1) For each user, compare consecutive locations and times. 2) Remove pairs explained by Exhibit C.
  - Takeaway: Impossible travel + undocumented location = likely account takeover.
  - Evidence: A:6,14
- Task 2 key: 16:10:55 from 203.0.113.201
  - Why: The attacker tried repeatedly until the user approved a push. Scoping starts at the first successful sign-in from the attacker’s address, which is when access began.
  - 16:10:55 from 203.0.113.201: Correct: the first success from the remote address, right after the run of MFA denials.
  - 15:04:58 from 203.0.113.133: This sign-in belongs to sam.okafor, not rosa.ferreira.
  - 16:07:10 from 203.0.113.201: This attempt was denied at MFA, so it did not give access.
  - 14:51:10 from 203.0.113.252: This is rosa.ferreira’s own sign-in from the London, GB office.
  - Hints: 1) Look for the change from denied to success on the same address. 2) Denied attempts gave no access.
  - Takeaway: Scope from the first successful unauthorized sign-in.
  - Evidence: A:10,11,12,13,14
- Task 3 key: sam.okafor: sign-in from Singapore, SG
  - Why: VPN and proxy egress points move a user’s apparent location, and sync clients keep signing in from home while the user travels. Documented egress and travel explain those alerts.
  - tariq.tanaka: sign-in from Nairobi, KE: Nothing in Exhibit C explains Nairobi, KE for tariq.tanaka, and Exhibit A shows no such sign-in.
  - nadia.rahman: sign-in from Jakarta, ID: Nothing in Exhibit C explains Jakarta, ID for nadia.rahman, and Exhibit A shows no such sign-in.
  - sam.okafor: sign-in from Singapore, SG: Correct: the address is the cloud security proxy egress (Exhibit C).
  - rosa.ferreira: sign-in from Lagos, NG: Nothing in Exhibit C explains this address or location.
  - Hints: 1) Look up each address in Exhibit C. 2) An address listed as an egress point explains the location it shows.
  - Takeaway: Check egress points and travel before calling impossible travel.
  - Evidence: A:7
- Task 4 key: Revoke all sessions, reset the password and block sign-in > Export rosa.ferreira’s sign-in and audit logs > Remove everything the attacker added to the account > Re-enable the account with new MFA and watch it > Review push-MFA approvals and update the policy
  - Why: The attacker is active, so revoking sessions and blocking sign-in come first; that changes no log entries. Export the logs next, before remediation adds noise or they age out, then remove persistence, restore the account and improve the process.
  - Revoke all sessions, reset the password and block sign-in: Step 1: contain: cut the attacker’s sessions now (IR-4).
  - Export rosa.ferreira’s sign-in and audit logs: Step 2: preserve the logs before remediation adds noise or they age out.
  - Remove everything the attacker added to the account: Step 3: eradicate the persistence (IR-2).
  - Re-enable the account with new MFA and watch it: Step 4: recover the account once it is clean.
  - Review push-MFA approvals and update the policy: Step 5: lessons learned last (IR-6).
  - Hints: 1) Does cutting the attacker’s sessions destroy any evidence? 2) Re-enabling before removing persistence lets the attacker back in.
  - Takeaway: Contain, preserve, eradicate, recover, learn.
  - Evidence: B:5,6,7,8
- Task 5 key: Phishing-resistant MFA (FIDO2 keys)
  - Why: The repeated denials then an approval show MFA fatigue. Phishing-resistant MFA, or at least number matching, removes the blind push approval that let the attacker in.
  - Phishing-resistant MFA (FIDO2 keys): Correct: there is no push to approve, and the key will not authenticate to a site or session the user did not start.
  - Shorter password expiry for all users: The attacker already had the password; expiry would not have stopped the approved push.
  - Keep sign-in logs for longer than 90 days: Longer retention helps investigations but prevents nothing.
  - Block sign-ins from every country except the home office’s: It would break travel, VPN and proxy access, and attackers can use local addresses.
  - Hints: 1) How did the attacker get past MFA? 2) Which option removes that weakness?
  - Takeaway: MFA fatigue is beaten by phishing-resistant MFA.
  - Evidence: A:10,11,12,13,14

**Walkthrough**

1. Pair each user’s consecutive sign-ins and check distance against time.
2. Rule out documented egress points and approved travel with Exhibit C.
3. rosa.ferreira: MFA denials then an approved push from 203.0.113.201 in Lagos, NG.
4. In Exhibit B, everything from 203.0.113.201 must be reversed.
5. Candidates lose points by flagging VPN or proxy egress, or by resetting the password without removing persistence.

### intel-feed@7 L3 seed 7007 (variant tlp-amber+strict): Indicators to action

Code `intel-feed@7/7007/3`. The firewall team asked which feed indicators they should block today. Northwind Health shares intelligence with clients only where TLP allows.

**Exhibit A: Indicators from the partner feed (report date 2025-06-04)** (Threat intelligence platform)

```text
 1  Indicator                                                         Type    Confidence  Last seen   Tag
 2  ----------------------------------------------------------------  ------  ----------  ----------  --------------------
 3  198.51.100.214                                                    ipv4    Medium      2025-05-31  shared hosting / CDN
 4  203.0.113.231                                                     ipv4    Medium      2025-03-22  scanner
 5  files-service.test                                                domain  Low         2025-05-31  phishing
 6  ce79407e7d64f4f2626689a4bb740ef7f26c8524e67cec5d52129ad125315dc4  sha256  High        2025-06-02  loader
 7  login-link.test                                                   domain  High        2025-06-02  C2
 8  198.51.100.188                                                    ipv4    Medium      2025-05-22  C2
 9  secure-service.test                                               domain  High        2024-09-19  C2
```

**Exhibit B: Proxy log and DNS log, merged (both UTC)** (Proxy and DNS servers)

```text
 1  2025-06-04T09:54:28Z proxy01 client=WS-OPS-080 CONNECT share-verify.test:443 status=200
 2  2025-06-04T09:58:01Z proxy01 client=WS-ENG-041 CONNECT 198.51.100.214:443 status=200
 3  Jun  4 10:05:12 dns01 query files-drive.invalid A from client=WS-ENG-041
 4  2025-06-04T10:06:27Z proxy01 client=WS-ENG-052 CONNECT assets-docs.test:443 status=200
 5  2025-06-04T10:16:01Z proxy01 client=WS-ENG-052 CONNECT secure-service.test:443 status=200
 6  2025-06-04T10:16:03Z proxy01 client=WS-OPS-054 CONNECT acct-update.example:443 status=200
 7  Jun  4 10:17:59 dns01 query login-link.test A from client=WS-ENG-041
 8  2025-06-04T10:18:01Z proxy01 client=WS-ENG-041 CONNECT login-link.test:443 status=200
 9  2025-06-04T10:18:57Z proxy01 client=WS-ENG-041 CONNECT login-link.test:443 status=200
10  2025-06-04T10:19:11Z proxy01 client=WS-HR-084 CONNECT portal.example.net:443 status=200
11  2025-06-04T10:20:07Z proxy01 client=WS-ENG-041 CONNECT login-link.test:443 status=200
12  2025-06-04T10:23:01Z proxy01 client=WS-OPS-054 CONNECT 198.51.100.214:443 status=200
13  2025-06-04T10:24:01Z proxy01 client=WS-HR-084 CONNECT 198.51.100.214:443 status=200
14  Jun  4 10:39:36 dns01 query sync-center.invalid A from client=WS-HR-084
15  2025-06-04T10:45:02Z proxy01 client=WS-HR-084 CONNECT sync-share.invalid:443 status=200
16  2025-06-04T10:51:46Z proxy01 client=WS-OPS-054 CONNECT api-host.invalid:443 status=200
```

**Exhibit C: Feed policy and sharing note** (Intel team wiki)

```text
 1  Blocking policy for feed indicators:
 2  - Block only indicators with High or Medium confidence.
 3  - Block only indicators last seen in the 30 days before the report date.
 4  - Never block indicators tagged as shared infrastructure; monitor them instead.
 5  Sharing: the analyst report that came with this feed is marked TLP:AMBER+STRICT.
```

**Task 1** (multi, id block): Under the policy in Exhibit C, which indicators should be blocked? Select 3.

- 198.51.100.214
- ce79407e7d64f4f2… (sha256)
- 203.0.113.231
- files-service.test
- secure-service.test
- login-link.test
- 198.51.100.188

**Task 2** (single, id host): Which host contacted an indicator that the policy says to block?

- WS-ENG-052
- WS-ENG-041
- WS-HR-084
- WS-OPS-054

**Task 3** (order, id pyramid): Order these indicator types by how much pain blocking them causes the adversary, least first.

- IP addresses
- Network and host artifacts
- Hash values
- Tools

**Task 4** (single, id tlp): Under TLP 2.0, who may you share the analyst report described in Exhibit C with?

- Only within your own organization
- Anyone, including public posts
- Only the people who received it directly
- Your organization and its clients, need-to-know

**Task 5** (dropdown, id types): Classify each product as strategic, operational or tactical intelligence.

- row: A briefing on a campaign’s lures, timing and targeted teams
- row: Snort and YARA rules for a new loader
- row: A warning that a named group is running a phishing campaign against hospitals this month
- choices: Strategic / Operational / Tactical

**Task 6** (dropdown, id sources): Classify each intelligence source.

- row: A government CERT advisory posted on its website
- row: Indicators taken from your own incident tickets
- row: A security researcher’s public blog post
- row: A members-only alert from your industry’s sharing and analysis center
- choices: Open source / Information-sharing community (ISAC) / Commercial / Internal

**Key and explanations**

- Task 1 key: ce79407e7d64f4f2… (sha256), login-link.test, 198.51.100.188
  - Why: Indicators decay: addresses and domains get reused, and shared infrastructure hosts many innocent sites. A policy on confidence, age and sharing keeps the block list from breaking business traffic.
  - 198.51.100.214: Tagged shared hosting / CDN: blocking it would cut off legitimate sites, so monitor it instead.
  - ce79407e7d64f4f2… (sha256): Correct: the hash has High confidence, was last seen 2 days before the report and is not shared infrastructure.
  - 203.0.113.231: Last seen 74 days before the report, outside the 30-day window: the indicator has likely moved on.
  - files-service.test: Low confidence: the policy does not allow blocking it.
  - secure-service.test: Last seen 258 days before the report, outside the 30-day window: the indicator has likely moved on.
  - login-link.test: Correct: login-link.test has High confidence, was last seen 2 days before the report and is not shared infrastructure.
  - 198.51.100.188: Correct: 198.51.100.188 has Medium confidence, was last seen 13 days before the report and is not shared infrastructure.
  - Hints: 1) Check confidence, then the last-seen date against the report date. 2) Look for the shared-infrastructure tag.
  - Takeaway: Block fresh, confident, specific indicators; monitor the rest.
  - Evidence: A:6,7,8
- Task 2 key: WS-ENG-041
  - Why: WS-ENG-041 made repeated connections to login-link.test. That indicator passes every policy test, so this is the sighting to escalate; the others match stale or shared indicators.
  - WS-ENG-052: WS-ENG-052 reached secure-service.test, but that indicator is stale.
  - WS-ENG-041: Correct: WS-ENG-041 connected to login-link.test, an actionable domain indicator.
  - WS-HR-084: WS-HR-084 only reached 198.51.100.214, which is shared infrastructure.
  - WS-OPS-054: WS-OPS-054 only reached 198.51.100.214, which is shared infrastructure.
  - Hints: 1) List the actionable indicators first. 2) Then search Exhibit B for each.
  - Takeaway: A sighting matters when the indicator is actionable.
  - Evidence: B:7,8,9,11
- Task 3 key: Hash values > IP addresses > Network and host artifacts > Tools
  - Why: Hashes change with one recompile and addresses with a new server, but tools and especially TTPs take real effort to replace. Detections higher on the pyramid last longer.
  - Hash values: Level 1 of 6 on the Pyramid of Pain: the easiest of these for an attacker to change.
  - IP addresses: Level 2 of 6 on the Pyramid of Pain: between the others.
  - Network and host artifacts: Level 4 of 6 on the Pyramid of Pain: between the others.
  - Tools: Level 5 of 6 on the Pyramid of Pain: the hardest of these to change.
  - Hints: 1) Which is trivial for an attacker to change? 2) Behaviour (TTPs) is the hardest to change.
  - Takeaway: Hash < IP < domain < artifacts < tools < TTPs.
  - Evidence: none
- Task 4 key: Only within your own organization
  - Why: The report is TLP:AMBER+STRICT. TLP 2.0: RED = named recipients only; AMBER+STRICT = own organization; AMBER = own organization and its clients; GREEN = community; CLEAR = public.
  - Only within your own organization: Correct: that is the TLP:AMBER+STRICT audience.
  - Anyone, including public posts: That is the audience for TLP:CLEAR, not TLP:AMBER+STRICT.
  - Only the people who received it directly: That is the audience for TLP:RED, not TLP:AMBER+STRICT.
  - Your organization and its clients, need-to-know: That is the audience for TLP:AMBER, not TLP:AMBER+STRICT.
  - Hints: 1) Find the TLP label in Exhibit C. 2) AMBER+STRICT is narrower than AMBER.
  - Takeaway: RED < AMBER+STRICT < AMBER < GREEN < CLEAR.
  - Evidence: C:5
- Task 5 key: A briefing on a campaign’s lures, timing and targeted teams -> Operational; Snort and YARA rules for a new loader -> Tactical; A warning that a named group is running a phishing campaign against hospitals this month -> Operational
  - Why: Strategic intelligence informs leadership about trends and risk; operational intelligence describes specific campaigns and actor behaviour; tactical intelligence is indicators and signatures for tools.
  - A briefing on a campaign’s lures, timing and targeted teams: “A briefing on a campaign’s lures, timing and targeted teams” is operational: how a specific campaign or actor operates.
  - Snort and YARA rules for a new loader: “Snort and YARA rules for a new loader” is tactical: machine-usable indicators and rules for defenders.
  - A warning that a named group is running a phishing campaign against hospitals this month: “A warning that a named group is running a phishing campaign against hospitals this month” is operational: how a specific campaign or actor operates.
  - Hints: 1) Who is the audience of each product? 2) Indicators and rules are tactical.
  - Takeaway: Strategic = why/who for leaders; operational = how a campaign works; tactical = indicators.
  - Evidence: none
- Task 6 key: A government CERT advisory posted on its website -> Open source; Indicators taken from your own incident tickets -> Internal; A security researcher’s public blog post -> Open source; A members-only alert from your industry’s sharing and analysis center -> Information-sharing community (ISAC)
  - Why: Open-source intelligence is public; ISACs share within a trusted sector; commercial feeds are paid; internal intelligence comes from your own incidents and telemetry and is often the most relevant.
  - A government CERT advisory posted on its website: Publicly available to anyone, so “A government CERT advisory posted on its website” is open source.
  - Indicators taken from your own incident tickets: Produced from your own environment: internal.
  - A security researcher’s public blog post: Publicly available to anyone, so “A security researcher’s public blog post” is open source.
  - A members-only alert from your industry’s sharing and analysis center: Shared among members of a sector community: ISAC.
  - Hints: 1) Is it public, paid, shared among members or your own? 2) A government website is public.
  - Takeaway: Know the source type: it affects trust, cost and sharing rules.
  - Evidence: none

**Walkthrough**

1. Apply the three policy tests in Exhibit C to every indicator in Exhibit A.
2. Actionable: the hash ce79407e7d64f4f2…, login-link.test, 198.51.100.188.
3. WS-ENG-041 contacted login-link.test.
4. Candidates lose points by blocking stale or shared indicators or by over-sharing a TLP-marked report.

### fw-egress@5 L2 seed 7007 (variant viol-smtp-dns-smb): Temporary rule audit

Code `fw-egress@5/7007/2`. An audit compared outbound sessions with the egress standard. Hollis Manufacturing backs up nightly to a cloud provider over HTTPS.

**Exhibit A: Egress rules (outbound, first match; implicit deny after the last rule)** (Perimeter firewall policy)

```text
 1  #   Action  Source           Destination      Port    Proto  Comment
 2  --  ------  ---------------  ---------------  ------  -----  --------------------
 3  10  ALLOW   172.18.22.45/32  ANY              25      TCP    Mail relay
 4  20  ALLOW   172.18.22.18/32  ANY              53      UDP    Internal resolver
 5  25  ALLOW   172.18.22.14/32  ANY              123     UDP    Time server
 6  30  ALLOW   10.20.30.0/24    ANY              80,443  TCP    Staff web
 7  35  ALLOW   172.18.22.9/32   198.51.100.3/32  443     TCP    Cloud backup
 8  40  ALLOW   ANY              ANY              ANY     ANY    Temporary: migration
```

**Exhibit B: Outbound sessions (UTC)** (Firewall session log)

```text
 1  start                 fw     src           dst             dport  proto  bytes       rule
 2  --------------------  -----  ------------  --------------  -----  -----  ----------  ----
 3  2025-11-10T13:39:24Z  fw-hq  10.20.30.98   203.0.113.222   443    TCP    333075      30
 4  2025-11-10T13:48:31Z  fw-hq  10.20.30.129  198.51.100.60   25     TCP    3209        40
 5  2025-11-10T13:48:49Z  fw-hq  10.20.30.99   203.0.113.143   445    TCP    2139        40
 6  2025-11-10T13:49:46Z  fw-hq  10.20.30.129  203.0.113.222   25     TCP    8754        40
 7  2025-11-10T13:52:48Z  fw-hq  10.20.30.70   198.51.100.60   443    TCP    349162      30
 8  2025-11-10T13:54:50Z  fw-hq  10.20.30.98   203.0.113.222   443    TCP    866991      30
 9  2025-11-10T13:55:01Z  fw-hq  10.20.30.99   203.0.113.143   445    TCP    7304        40
10  2025-11-10T13:56:23Z  fw-hq  10.20.30.129  198.51.100.201  443    TCP    215743      30
11  2025-11-10T14:00:55Z  fw-hq  10.20.30.129  192.0.2.3       25     TCP    666         40
12  2025-11-10T14:04:20Z  fw-dc  172.18.22.9   198.51.100.3    443    TCP    7909638862  35
13  2025-11-10T14:13:20Z  fw-dc  172.18.22.14  198.51.100.201  123    UDP    76          25
14  2025-11-10T14:17:10Z  fw-hq  10.20.30.144  192.0.2.3       53     UDP    562         40
15  2025-11-10T14:17:38Z  fw-hq  10.20.30.129  203.0.113.143   25     TCP    1945        40
16  2025-11-10T14:18:05Z  fw-hq  10.20.30.144  192.0.2.3       53     UDP    4727        40
17  2025-11-10T14:18:50Z  fw-hq  10.20.30.86   198.51.100.60   443    TCP    36747       30
18  2025-11-10T14:20:14Z  fw-hq  10.20.30.86   203.0.113.222   443    TCP    294421      30
```

**Exhibit C: Egress policy: only these outbound services are permitted** (Network security standard)

```text
 1  Source           Destination      Service     Purpose
 2  ---------------  ---------------  ----------  -----------------------------------------------
 3  172.18.22.45/32  ANY              TCP 25      Mail relay sends all outbound mail
 4  172.18.22.18/32  ANY              UDP 53      Only the internal resolver queries the internet
 5  172.18.22.14/32  ANY              UDP 123     Time server syncs with public NTP
 6  10.20.30.0/24    ANY              TCP 80,443  Staff web browsing
 7  172.18.22.9/32   198.51.100.3/32  TCP 443     Nightly backup to the cloud provider
```

**Task 1** (multi, id violations): Which sessions break the egress policy? Select 3.

- 10.20.30.99 → 203.0.113.143:445/TCP
- 10.20.30.129 → 198.51.100.60:25/TCP
- 10.20.30.144 → 192.0.2.3:53/UDP
- 10.20.30.98 → 203.0.113.222:443/TCP
- 172.18.22.14 → 198.51.100.201:123/UDP
- 172.18.22.9 → 198.51.100.3:443/TCP

**Task 2** (single, id culprit): Which rule lets the violating sessions out?

- Rule 40
- Rule 20
- Rule 30
- Rule 10

**Task 3** (single, id spam): Which host is most likely infected with a spam bot?

- 10.20.30.70
- 10.20.30.86
- 172.18.22.45
- 10.20.30.129

**Task 4** (single, id dns): Why does the policy let only the internal resolver send DNS to the internet?

- So all lookups are logged and filtered internally
- The provider charges per DNS query sent
- Outside resolvers are slower than the internal one
- DNS over UDP cannot cross a firewall

**Task 5** (multi, id benign): Before tuning an outbound anomaly rule, you review the items below. Which items appear in Exhibit B and are also permitted by Exhibit C? Select 2.

- 172.18.22.14 sending on UDP 123
- 172.18.22.9 uploading several GB to 198.51.100.3
- 172.18.22.45 sending on TCP 25
- 10.20.30.129 sending on TCP 25

**Key and explanations**

- Task 1 key: 10.20.30.129 → 198.51.100.60:25/TCP, 10.20.30.144 → 192.0.2.3:53/UDP, 10.20.30.99 → 203.0.113.143:445/TCP
  - Why: Egress policy is an allow list: anything not listed is a violation. Here workstations have no approved reason to send mail, DNS or SMB directly to the internet, so those flows suggest malware or misuse.
  - 10.20.30.99 → 203.0.113.143:445/TCP: Correct: a workstation sending SMB to the internet; only the services in Exhibit C may leave.
  - 10.20.30.129 → 198.51.100.60:25/TCP: Correct: a workstation sending SMTP straight to the internet; only the services in Exhibit C may leave.
  - 10.20.30.144 → 192.0.2.3:53/UDP: Correct: a workstation sending DNS to an outside resolver; only the services in Exhibit C may leave.
  - 10.20.30.98 → 203.0.113.222:443/TCP: Staff web browsing on 80/443 is permitted.
  - 172.18.22.14 → 198.51.100.201:123/UDP: Exhibit C permits this: the time server syncs with public NTP.
  - 172.18.22.9 → 198.51.100.3:443/TCP: Exhibit C permits this: the backup server uploads to the cloud provider.
  - Hints: 1) Check each session’s source and service against Exhibit C. 2) Large is not the same as forbidden: check the backup row.
  - Takeaway: Outbound traffic needs an allow list too.
  - Evidence: B:4,5,6,9,11,14,15,16
- Task 2 key: Rule 40
  - Why: Each violating session matches no specific rule, so first match falls through to rule 40, which allows any source to any destination on any port. The rule column in Exhibit B confirms it.
  - Rule 40: Correct: the temporary allow-all rule matches everything the earlier rules did not, so the violations hit it.
  - Rule 20: Rule 20 only covers the internal resolver.
  - Rule 30: Rule 30 only allows staff web on 80 and 443.
  - Rule 10: Rule 10 only covers the mail relay’s own address.
  - Hints: 1) Walk the rules top-down for one violating session. 2) Check the rule column in Exhibit B.
  - Takeaway: A forgotten allow-all at the bottom defeats the allow list above it.
  - Evidence: A:8 B:4,5,6,9,11,14,15,16
- Task 3 key: 10.20.30.129
  - Why: 10.20.30.129 sends SMTP directly to outside mail servers, bypassing the relay and its filtering: the classic sign of a spam bot.
  - 10.20.30.70: 10.20.30.70 only browses the web.
  - 10.20.30.86: 10.20.30.86 only browses the web.
  - 172.18.22.45: This is the mail relay; sending on port 25 is its job.
  - 10.20.30.129: Correct: a workstation opening SMTP sessions straight to outside mail servers; only the relay should send mail.
  - Hints: 1) Who sends on port 25? 2) Which of them is supposed to?
  - Takeaway: Workstation SMTP to the internet usually means a spam bot.
  - Evidence: B:4,6,11,15
- Task 4 key: So all lookups are logged and filtered internally
  - Why: Forcing DNS through the resolver keeps every lookup visible, lets sinkholes and filtering work, and removes an easy tunneling path.
  - So all lookups are logged and filtered internally: Correct: clients that query outside resolvers bypass logging, sinkholes and filtering, and can tunnel data.
  - The provider charges per DNS query sent: There is no per-query charge in the scenario; this is about control.
  - Outside resolvers are slower than the internal one: Speed is not a security reason; the concern is visibility and control.
  - DNS over UDP cannot cross a firewall: UDP crosses firewalls when a rule allows it, as rule 20 shows.
  - Hints: 1) What is lost if a client uses an outside resolver? 2) Think logging and sinkholes.
  - Takeaway: Force DNS through internal resolvers.
  - Evidence: C:4
- Task 5 key: 172.18.22.14 sending on UDP 123, 172.18.22.9 uploading several GB to 198.51.100.3
  - Why: Servers with a documented purpose use ports that would be suspicious from a workstation, and backups move large volumes. Exhibit C explains them.
  - 172.18.22.14 sending on UDP 123: Correct: Exhibit C lists 172.18.22.14 with this service, and Exhibit B shows it.
  - 172.18.22.9 uploading several GB to 198.51.100.3: Correct: Exhibit C lists 172.18.22.9 with this service, and Exhibit B shows it. Size alone is not a violation.
  - 172.18.22.45 sending on TCP 25: Exhibit C would permit it, but Exhibit B has no such session from 172.18.22.45.
  - 10.20.30.129 sending on TCP 25: Only the relay may send mail; this is a workstation.
  - Hints: 1) Find each source in Exhibit C. 2) Make sure the session appears in Exhibit B.
  - Takeaway: Judge outbound traffic by source and documented purpose.
  - Evidence: B:12,13

**Walkthrough**

1. Check every session in Exhibit B against the allow list in Exhibit C.
2. The violations all match rule 40, the temporary allow-all.
3. Deleting rule 40 enforces the policy; every permitted service has its own rule above it.
4. Candidates lose points by flagging the backup upload or blocking port 25 for everyone.

### vuln-triage@4 L1 seed 7007 (variant no-kev): Disputed scan results

Code `vuln-triage@4/7007/1`. Your manager asks which scanner findings the team should fix first this week. Calder Freight had an auditor flag stale findings that were never verified.

**Exhibit A: Scanner findings (network scan, plus endpoint agents where installed)** (Nessus-style export)

```text
 1  ID    Host         Finding                                         CVSS v3.1 vector                              Score  Detection       Exploited in wild
 2  ----  -----------  ----------------------------------------------  --------------------------------------------  -----  --------------  -----------------
 3  F-01  SRV-VPN-16   Outdated OpenSSL library (version banner)       CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N  ?      Version banner  No
 4  F-02  SRV-API-10   Insecure deserialization in application server  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H  10.0   Remote check    No
 5  F-03  SRV-LAB-01   Outdated Apache httpd (version banner)          CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L  7.3    Version banner  No
 6  F-04  SRV-DB-18    Outdated OpenSSH server (version banner)        CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H  8.1    Version banner  No
 7  F-05  SRV-MAIL-17  Weak TLS protocol versions enabled              CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N  3.7    Remote check    No
```

**Exhibit B: Asset inventory** (CMDB export)

```text
 1  Host         Role             Exposure         Criticality  Patch window
 2  -----------  ---------------  ---------------  -----------  -----------------------
 3  SRV-API-10   Payment API      Internet-facing  Critical     Available now
 4  SRV-DB-18    Database server  Internal only    High         Available now
 5  SRV-LAB-01   Lab test VM      Isolated lab     Low          Available now
 6  SRV-MAIL-17  Mail relay       Internal only    High         Available now
 7  SRV-VPN-16   VPN gateway      Internet-facing  Low          Change freeze (2 weeks)
```

**Exhibit C: Credentialed re-check of banner-based findings** (Authenticated scan)

```text
 1  Authenticated scan of 3 hosts; package versions read locally.
 2  F-01 SRV-VPN-16: installed version is affected and unpatched. Result: VULNERABLE
 3  F-03 SRV-LAB-01: installed package includes the vendor backported fix. Result: NOT VULNERABLE
 4  F-04 SRV-DB-18: installed version is affected and unpatched. Result: VULNERABLE
```

**Task 1** (single, id first, rules VM-1, VM-2, VM-3, VM-4, VM-5): Team policy: false positives are not remediated; rank exploited-in-the-wild findings on internet-facing hosts first, then by exposure (internet-facing, internal, isolated), then exploited in the wild, then asset criticality, then CVSS base score. Using Exhibits A, B and C, which finding should be remediated first?

- F-02 Insecure deserialization in application server on SRV-API-10
- F-04 Outdated OpenSSH server on SRV-DB-18
- F-01 Outdated OpenSSL library on SRV-VPN-16
- F-03 Outdated Apache httpd on SRV-LAB-01

**Task 2** (order, id rank, rules VM-2, VM-3, VM-4, VM-5): Team policy: false positives are not remediated; rank exploited-in-the-wild findings on internet-facing hosts first, then by exposure (internet-facing, internal, isolated), then exploited in the wild, then asset criticality, then CVSS base score. Put these findings in remediation order, highest priority first.

- F-02 Insecure deserialization in application server on SRV-API-10
- F-05 Weak TLS protocol versions enabled on SRV-MAIL-17
- F-01 Outdated OpenSSL library on SRV-VPN-16
- F-04 Outdated OpenSSH server on SRV-DB-18

**Task 3** (single, id cvss): The score for F-01 is missing in Exhibit A. What is its CVSS v3.1 base score?

- 6.5
- 8.6
- 7.5
- 6.2

**Task 4** (single, id interim, rules VM-6, VM-7, VM-8): SRV-VPN-16 (F-01) is in a change freeze according to Exhibit B. What should the team do now?

- Mark F-01 as accepted and close it without an exception record
- Lower F-01’s score in the scanner to match the freeze
- Leave F-01 open and check it again in the next monthly scan
- Restrict network access to SRV-VPN-16 until the fix is applied

**Key and explanations**

- Task 1 key: F-02 Insecure deserialization in application server on SRV-API-10
  - Why: F-02: internet-facing, asset criticality Critical, CVSS 10.0. Under the stated policy, exploitation in the wild on an internet-facing asset, then exposure, known exploitation and criticality, outrank a higher base score on a less exposed system.
  - F-02 Insecure deserialization in application server on SRV-API-10: Correct (VM-2 to VM-5): F-02: internet-facing, asset criticality Critical, CVSS 10.0.
  - F-04 Outdated OpenSSH server on SRV-DB-18: F-04: internal only, asset criticality High, CVSS 8.1; it ranks below F-02 under the priority rules.
  - F-01 Outdated OpenSSL library on SRV-VPN-16: F-01: internet-facing, asset criticality Low, CVSS 7.5; it ranks below F-02 under the priority rules.
  - F-03 Outdated Apache httpd on SRV-LAB-01: F-03 is a false positive: the credentialed re-check in Exhibit C shows the backported fix (VM-1).
  - Hints: 1) Look up each finding’s host in Exhibit B. 2) Known exploitation on an internet-facing asset comes before raw score.
  - Takeaway: Priority = severity + exploitability + exposure + asset criticality, not CVSS alone.
  - Evidence: A:4 B:3
- Task 2 key: F-02 Insecure deserialization in application server on SRV-API-10 > F-01 Outdated OpenSSL library on SRV-VPN-16 > F-04 Outdated OpenSSH server on SRV-DB-18 > F-05 Weak TLS protocol versions enabled on SRV-MAIL-17
  - Why: Apply the rules in order: exploited and internet-facing first, then exposure, then known exploitation, then asset criticality, then CVSS. That gives F-02, F-01, F-04 and F-05.
  - F-02 Insecure deserialization in application server on SRV-API-10: Position 1: F-02: internet-facing, asset criticality Critical, CVSS 10.0.
  - F-01 Outdated OpenSSL library on SRV-VPN-16: Position 2: F-01: internet-facing, asset criticality Low, CVSS 7.5.
  - F-04 Outdated OpenSSH server on SRV-DB-18: Position 3: F-04: internal only, asset criticality High, CVSS 8.1.
  - F-05 Weak TLS protocol versions enabled on SRV-MAIL-17: Position 4: F-05: internal only, asset criticality High, CVSS 3.7.
  - Hints: 1) Start with anything exploited in the wild on an internet-facing host. 2) Break ties with exposure, then known exploitation, then criticality, then score.
  - Takeaway: Rank with an explicit, repeatable rule order so the list is defensible.
  - Evidence: A:4,3,6,7 B:3,7,4,6
- Task 3 key: 7.5
  - Why: F-01 has the vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N. Exploitability and impact sub-scores combine to 7.5; changing any one metric gives one of the other values.
  - 6.5: 6.5 is what the vector would score with privileges required Low, which is not what F-01 states.
  - 8.6: 8.6 is what the vector would score with scope Changed, which is not what F-01 states.
  - 7.5: Correct: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N computes to 7.5 with the CVSS v3.1 formula.
  - 6.2: 6.2 is what the vector would score with attack vector Local, which is not what F-01 states.
  - Hints: 1) Find F-01’s vector in Exhibit A. 2) Compare it with similar vectors whose scores are shown.
  - Takeaway: Read the vector metric by metric; one changed metric moves the score noticeably.
  - Evidence: A:3
- Task 4 key: Restrict network access to SRV-VPN-16 until the fix is applied
  - Why: The fix cannot be applied for two weeks, so the team applies a compensating control (restricting access and filtering traffic to SRV-VPN-16) and tracks it. That reduces exposure without breaking the freeze. A change freeze is one of the usual inhibitors to remediation, along with business process interruption, degraded functionality, legacy or proprietary systems, and MOUs or SLAs that limit maintenance windows.
  - Mark F-01 as accepted and close it without an exception record: Violates VM-6: risk acceptance needs a documented, approved exception and usually a compensating control.
  - Lower F-01’s score in the scanner to match the freeze: Violates VM-7: editing the score hides the risk instead of reducing it.
  - Leave F-01 open and check it again in the next monthly scan: Violates VM-8: a month with no action leaves a known, reachable vulnerability open.
  - Restrict network access to SRV-VPN-16 until the fix is applied: Correct (VM-6): a compensating control reduces the risk while the freeze blocks the patch, and it is tracked until the fix lands.
  - Hints: 1) Find SRV-VPN-16’s patch window in Exhibit B. 2) Which option reduces risk without changing the frozen system itself?
  - Takeaway: Cannot patch yet? Compensate and track; never hide or ignore the finding.
  - Evidence: B:7

**Walkthrough**

1. Read Exhibit C first: it removes the false positives before you rank anything.
2. Join each remaining finding to its host in Exhibit B for exposure and criticality. Top priority: F-02: internet-facing, asset criticality Critical, CVSS 10.0.
3. Apply the rule order: exploited and internet-facing, then exposure, then known exploitation, then criticality, then CVSS.
4. Candidates often pick the highest CVSS first (F-04, 8.1) and lose the ranking points.
5. SRV-VPN-16 is frozen: compensate and track rather than wait or rescore.

### phish-url@7 L2 seed 7007 (variant tech-subdomain-short-combo): URL triage from the report button

Code `phish-url@7/7007/2`. A look-alike domain rule fired on links in inbound mail. Arcadia Software hosts web images on a content delivery network.

**Exhibit A: Links from reported messages** (Phishing report mailbox)

```text
 1  Link  Display text                           Target URL
 2  ----  -------------------------------------  ----------------------------------------------------
 3  L-1   https://sso.arcadiasoft.example/login  https://arcadiasoft-support.test/reset
 4  L-2   Track your delivery                    https://arcadiasoft.example.update-drive.invalid/sso
 5  L-3   View the shared file                   https://s.shortlink.test/Kd565
 6  L-4   https://www.arcadiasoft.example/news   https://www.arcadiasoft.example/news
 7  L-5   (company logo image)                   https://arcadiasoft.cdnvendor.test/assets/logo.png
 8  L-6   Read our newsletter                    https://click.mailvendor.test/r/c565dK7
```

**Exhibit B: Approved domains** (Mail and web security allow list)

```text
 1  Domain               Owner / use
 2  -------------------  --------------------------------------------------
 3  arcadiasoft.example  Arcadia Software (all subdomains, including sso)
 4  mailvendor.test      Newsletter platform click tracking
 5  cdnvendor.test       Content delivery network for our web assets
 6  example.com          Partner site (does not vouch for redirect targets)
```

**Task 1** (multi, id malicious): Which links lead somewhere other than an approved domain? Select 3.

- L-1
- L-3
- L-2
- L-6
- L-4
- L-5

**Task 2** (dropdown, id technique): Name the technique each malicious link uses.

- row: L-2
- row: L-3
- row: L-1
- choices: Typosquatting / Combosquatting (brand plus a word) / Brand used as a subdomain of another domain / Punycode look-alike / Open redirect on a trusted site / URL shortener hiding the target

**Task 3** (single, id mismatch): Which link shows one address in its text but goes to another?

- L-1
- L-4
- L-3
- L-2

**Task 4** (multi, id benign): A look-alike rule also flagged links that use approved domains. Which flagged links are legitimate? Select 2.

- Newsletter click-tracking link
- Logo image from arcadiasoft.cdnvendor.test
- Link to arcadiasoft-support.test
- Link to arcadiasoft.example.update-drive.invalid

**Task 5** (single, id handle): How should you share and check a suspicious link?

- Open it on a personal phone to see what loads
- Defang it, then check it in a URL sandbox
- Paste the live link into the team chat
- Open it in a private browser window

**Key and explanations**

- Task 1 key: L-1, L-2, L-3
  - Why: Read each URL right to left to find the registered domain, then check it against the allow list. Brand names in a subdomain, extra words or swapped characters do not make a domain the company’s.
  - L-1: Correct: L-1 really goes to arcadiasoft-support.test, which is not approved (combosquatting (brand plus a word)).
  - L-3: Correct: L-3 really goes to shortlink.test, which is not approved (URL shortener hiding the target).
  - L-2: Correct: L-2 really goes to update-drive.invalid, which is not approved (brand used as a subdomain of another domain).
  - L-6: L-6 goes to mailvendor.test, which Exhibit B approves.
  - L-4: L-4 goes to arcadiasoft.example, which Exhibit B approves.
  - L-5: L-5 goes to cdnvendor.test, which Exhibit B approves.
  - Hints: 1) Find the last two labels of each host name. 2) For redirects, look at the url= parameter.
  - Takeaway: The registered domain decides who controls a link.
  - Evidence: A:3,4,5
- Task 2 key: L-2 -> Brand used as a subdomain of another domain; L-3 -> URL shortener hiding the target; L-1 -> Combosquatting (brand plus a word)
  - Why: Typosquats swap characters, combosquats add words, subdomain tricks put the brand on the left of someone else’s domain, punycode uses look-alike Unicode, redirects borrow a trusted site, and shorteners hide the target.
  - L-2: L-2 (update-drive.invalid): brand used as a subdomain of another domain.
  - L-3: L-3 (shortlink.test): URL shortener hiding the target.
  - L-1: L-1 (arcadiasoft-support.test): combosquatting (brand plus a word).
  - Hints: 1) Compare each host with the real company domain character by character. 2) Look for xn--, url= and very short paths.
  - Takeaway: Name the trick to explain it to users and to block it.
  - Evidence: A:3,4,5
- Task 3 key: L-1
  - Why: Display text can say anything. When it shows a URL, compare it with the real target; a mismatch is a strong phishing sign.
  - L-1: Correct: the text shows the company SSO address, but the target is arcadiasoft-support.test.
  - L-4: L-4’s display text is a URL, but it is the same address as the target, so nothing is hidden.
  - L-3: L-3’s display text is a phrase, not an address, so there is nothing to contradict.
  - L-2: L-2’s display text is a phrase, not an address, so there is nothing to contradict.
  - Hints: 1) Which display texts are themselves URLs? 2) Does each one match its target?
  - Takeaway: Hover: the display text is not the destination.
  - Evidence: A:3
- Task 4 key: Logo image from arcadiasoft.cdnvendor.test, Newsletter click-tracking link
  - Why: A company name in a vendor’s host name, a tracking redirect or a real company subdomain can all trip look-alike rules. The registered domain and the allow list settle it.
  - Newsletter click-tracking link: Correct: it resolves under mailvendor.test, which Exhibit B approves.
  - Logo image from arcadiasoft.cdnvendor.test: Correct: it resolves under cdnvendor.test, which Exhibit B approves.
  - Link to arcadiasoft-support.test: The registered domain is arcadiasoft-support.test, which is not in Exhibit B.
  - Link to arcadiasoft.example.update-drive.invalid: The registered domain is update-drive.invalid, not arcadiasoft.example.
  - Hints: 1) Find each link’s registered domain. 2) Is that domain in Exhibit B?
  - Takeaway: Check the registered domain against the allow list before blocking.
  - Evidence: A:7,8
- Task 5 key: Defang it, then check it in a URL sandbox
  - Why: Defanged URLs can be shared without becoming clickable, and an isolated URL sandbox renders the page without exposing a workstation.
  - Open it on a personal phone to see what loads: Phones get phished too, and personal devices are outside your controls.
  - Defang it, then check it in a URL sandbox: Correct: defanging (hxxps, [.]) stops accidental clicks, and a sandbox visits the page safely.
  - Paste the live link into the team chat: Live links in chat invite accidental clicks and previews.
  - Open it in a private browser window: Private browsing does not isolate the device from the page.
  - Hints: 1) Which option prevents accidental clicks? 2) Which option keeps your device away from the page?
  - Takeaway: Defang to share, sandbox to visit.
  - Evidence: A:3,4,5

**Walkthrough**

1. Find each link’s registered domain by reading the host right to left (and the url= parameter for redirects).
2. Compare it with the allow list in Exhibit B.
3. L-2 is update-drive.invalid, not arcadiasoft.example.
4. Candidates lose points by blocking approved vendor links that carry the company name, or by trusting a brand name in a subdomain.

### win-service@6 L2 seed 7007 (variant dir-1): Server autostart review

Code `win-service@6/7007/2`. A weekly autostart diff for SRV-SQL-09 shows new entries. Meridian Retail Group lets service desk staff use RDP to reach servers.

**Exhibit A: Services on SRV-SQL-09** (Service inventory (name, start mode, account, path, signer))

```text
 1  Name         StartMode  Account                 Signer                 PathName
 2  -----------  ---------  ----------------------  ---------------------  -------------------------------------------------------------------------------------------------
 3  MSSQLSERVER  Auto       NT Service\MSSQLSERVER  Microsoft Corporation  "C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\Binn\sqlservr.exe" -sMSSQLSERVER
 4  Spooler      Auto       LocalSystem             Microsoft Windows      C:\Windows\System32\spoolsv.exe
 5  wuauserv     Manual     LocalSystem             Microsoft Windows      C:\Windows\system32\svchost.exe -k netsvcs -p
 6  W32Time      Manual     LocalService            Microsoft Windows      C:\Windows\system32\svchost.exe -k LocalService
 7  EventLog     Auto       LocalService            Microsoft Windows      C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p
 8  MonAgent     Auto       LocalSystem             MonVendor Ltd          "C:\Program Files\MonVendor\monagent.exe"
 9  PrintHubSvc  Auto       LocalSystem             PrintHub Ltd           C:\Program Files\Print Hub\Queue Service\phsvc.exe
10  UpdHelper    Auto       LocalSystem             (unsigned)             C:\Windows\Temp\updhelper.exe
```

**Exhibit B: Events from SRV-SQL-09 (UTC)** (Security and System event logs)

```text
 1  time                 EventID  detail
 2  -------------------  -------  -------------------------------------------------------------------------------------------------
 3  2025-04-20 23:22:25  4624     Logon type 3 | Account: svc_backup
 4  2025-04-21 03:19:27  4624     Logon type 3 | Account: svc_backup
 5  2025-04-21 05:06:54  4697     Service installed: MonAgent | File: C:\Program Files\MonVendor\monagent.exe | Subject: dana.olsen
 6  2025-04-21 05:16:39  4624     Logon type 3 | Account: svc_sql
 7  2025-04-21 06:43:53  7036     The Print Spooler service entered the stopped state
 8  2025-04-21 09:10:05  4624     Logon type 10 (RDP) | Account: tariq.petrov
 9  2025-04-21 09:10:50  4624     Logon type 3 | Account: svc_backup
10  2025-04-21 09:17:40  4697     Service installed: UpdHelper | File: C:\Windows\Temp\updhelper.exe | Subject: tariq.petrov
11  2025-04-21 09:22:06  7036     The Windows Update Helper service entered the running state
```

**Exhibit C: Approved changes this month** (Change management)

```text
 1  Change    Description                                        Implementer
 2  --------  -------------------------------------------------  -----------
 3  CHG-4239  Install MonAgent (Monitoring Agent) on SRV-SQL-09  dana.olsen
 4  CHG-4246  Monthly OS patching, all servers                   dana.olsen
```

**Task 1** (single, id service): Which service on SRV-SQL-09 is unauthorized persistence?

- UpdHelper
- PrintHubSvc
- MonAgent
- MSSQLSERVER

**Task 2** (multi, id signals): Which observations make that service suspicious? Select 3.

- It starts automatically
- It runs as LocalSystem
- Its binary sits in a user-writable folder
- No approved change covers its install
- Its name is a single word
- Its binary is unsigned

**Task 3** (single, id unquoted): Which service has an unquoted service path that a local user could abuse to escalate privileges?

- MSSQLSERVER
- PrintHubSvc
- UpdHelper
- Spooler

**Task 4** (multi, id benign): A new-service alert fires on every service install. Which services on SRV-SQL-09 are covered by an approved change in Exhibit C, so their alerts are false positives? Select 1.

- UpdHelper
- MonAgent
- PrintHubSvc
- MSSQLSERVER

**Task 5** (order, id order, rules IR-4, IR-3, IR-2, IR-6): Put the response steps in order.

- Isolate SRV-SQL-09 and disable tariq.petrov
- Review how the RDP access was obtained and update controls
- Capture memory and copy UpdHelper’s binary with its hash
- Stop and delete the UpdHelper service and its binary
- Return SRV-SQL-09 to service and watch it closely

**Key and explanations**

- Task 1 key: UpdHelper
  - Why: UpdHelper borrows a Windows-sounding name but runs an unsigned binary from a user-writable folder, and Exhibit B shows tariq.petrov installing it minutes after an RDP logon. No change in Exhibit C covers it.
  - UpdHelper: Correct: an unsigned binary in C:\Windows\Temp, auto-start as LocalSystem, installed by tariq.petrov right after an RDP logon, with no change record.
  - PrintHubSvc: PrintHubSvc is a signed vendor agent; its unquoted path is a weakness, not an intrusion.
  - MonAgent: MonAgent was installed by dana.olsen under an approved change in Exhibit C.
  - MSSQLSERVER: MSSQLSERVER is signed by Microsoft Corporation and runs from Program Files: a standard installed service.
  - Hints: 1) Check each service’s signer and folder. 2) Which recent install has no matching change in Exhibit C?
  - Takeaway: Unsigned binary + writable folder + no change record = suspect service.
  - Evidence: A:10 B:10
- Task 2 key: Its binary sits in a user-writable folder, Its binary is unsigned, No approved change covers its install
  - Why: Start mode and account are shared with legitimate services. A writable location or a missing signature can each have an innocent explanation (some vendors install under ProgramData, in-house tools are often unsigned); together, and with no change record, they set it apart.
  - It starts automatically: 5 other services in Exhibit A also start automatically.
  - It runs as LocalSystem: Legitimate services in Exhibit A also run as LocalSystem (Spooler, wuauserv, MonAgent).
  - Its binary sits in a user-writable folder: Correct: service binaries normally sit in folders only administrators can change, such as Program Files or System32; C:\Windows\Temp lets ordinary users create files.
  - No approved change covers its install: Correct: every other recent service install has a change record.
  - Its name is a single word: Service names are often single words; this says nothing.
  - Its binary is unsigned: Correct: Windows and vendor service binaries are normally signed; an unsigned one needs a documented reason.
  - Hints: 1) Which properties does it share with Windows services? 2) Which properties does only this service have?
  - Takeaway: Look at location, signature and change records, not start mode.
  - Evidence: A:10
- Task 3 key: PrintHubSvc
  - Why: When a service path contains spaces and is not quoted, Windows tries each space-separated prefix as an executable. Anyone who can write one of those locations gets code run as the service account (LocalSystem here); whether a standard user can depends on the folder permissions, which by default protect the drive root and Program Files.
  - MSSQLSERVER: Its path has spaces but is quoted, so Windows reads it as one path.
  - PrintHubSvc: Correct: the path has spaces and no quotes, so Windows tries C:\Program.exe and C:\Program Files\Print.exe first.
  - UpdHelper: Its path has no spaces; its problem is that it should not exist.
  - Spooler: The executable part of its path has no spaces, so quoting does not matter.
  - Hints: 1) Look for paths with spaces. 2) Which of those is not wrapped in quotes?
  - Takeaway: Spaces + no quotes in a service path = privilege escalation risk.
  - Evidence: A:9
- Task 4 key: MonAgent
  - Why: An unsigned in-house tool or an agent in ProgramData can look suspicious, but an approved change explains it. Confirm against change records before escalating.
  - UpdHelper: No change covers UpdHelper; it is the unauthorized service.
  - MonAgent: Correct: MonAgent appears in Exhibit A and an approved change in Exhibit C covers it.
  - PrintHubSvc: PrintHubSvc is a signed vendor agent already on the host, but no change in Exhibit C covers it.
  - MSSQLSERVER: MSSQLSERVER is the long-standing SQL Server service; no change in Exhibit C covers it.
  - Hints: 1) Find each name in Exhibit C. 2) Check that the change names this host.
  - Takeaway: Change records turn odd-looking services into expected ones.
  - Evidence: A:8
- Task 5 key: Isolate SRV-SQL-09 and disable tariq.petrov > Capture memory and copy UpdHelper’s binary with its hash > Stop and delete the UpdHelper service and its binary > Return SRV-SQL-09 to service and watch it closely > Review how the RDP access was obtained and update controls
  - Why: Isolating the host and disabling the account stop the attacker without destroying anything; capture memory and the binary before deleting the service, which would destroy the sample; restoring before removal would leave the persistence in place.
  - Isolate SRV-SQL-09 and disable tariq.petrov: Step 1: contain the host and the compromised account; isolation keeps memory intact (IR-4).
  - Capture memory and copy UpdHelper’s binary with its hash: Step 2: volatile evidence and the sample before anything is deleted (IR-3).
  - Stop and delete the UpdHelper service and its binary: Step 3: remove the persistence (IR-2).
  - Return SRV-SQL-09 to service and watch it closely: Step 4: recover once the cause is gone.
  - Review how the RDP access was obtained and update controls: Step 5: lessons learned last (IR-6).
  - Hints: 1) What is lost if the service is deleted before anything else? 2) Recovery comes after the cause is removed.
  - Takeaway: Contain, capture, eradicate, recover, learn.
  - Evidence: A:10

**Walkthrough**

1. Scan Exhibit A for unsigned binaries and paths outside Program Files and System32.
2. Match each recent install in Exhibit B to a change in Exhibit C.
3. UpdHelper has no change and was installed by tariq.petrov: persistence and a compromised account.
4. PrintHubSvc is a separate weakness: unquoted path with spaces.
5. Candidates lose points by flagging documented in-house or vendor services.

### malware-sandbox@4 L3 seed 7007 (variant downloader): Malware behaviour and IOC hunt

Code `malware-sandbox@4/7007/3`. EDR quarantined an executable and the SOC detonated a copy. Pinecrest University must report any data theft to regulators within 72 hours.

**Exhibit A: Sandbox report for invoice_0412.exe** (Sandbox / multi-engine report)

```text
 1  Sample: invoice_0412.exe (from Invoice_0412.zip)    Analysis VM: SBX-01 (10.60.5.140)
 2  SHA256: 2b8a16035c243ac00c300123fda78f73d939dea984b6c9d076840168d9cbd302
 3  MD5: dd232d443874da7c4aa9b17685dd5615    Engines detecting: 37/70
 4  -- Process activity --
 5  invoice_0412.exe (PID 2412) started from the user's Downloads folder
 6    svhelper.exe (PID 2620) launched, then invoice_0412.exe exited
 7  -- File activity --
 8  Created C:\Users\Public\svhelper.exe (SHA256 09c5f11bfd265ba89d0f618479e9a8548dac4c672b7869636d029f9fd3c6d063)
 9  -- Registry activity --
10  Set HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SyncAgent = C:\Users\Public\svhelper.exe
11  Read HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName
12  Mutex created: Global\mtx_cb3550
13  -- Network activity --
14  DNS query time.example.com -> 203.0.113.81 (connectivity check)
15  DNS query www.example.com -> 198.51.100.47 (connectivity check)
16  DNS query update-portal.test -> 198.51.100.63
17  TCP 198.51.100.63:443 GET /static/p.bin  sent 1 KB, received 624 KB
18  TCP 198.51.100.47:443 GET /  sent 1 KB, received 2 KB
19  UDP time.example.com:123 NTP  sent 48 B, received 48 B
20  TCP 10.60.5.1:445 (sandbox file share)  sent 4 KB, received 6 KB
```

**Exhibit B: Internal DNS resolver log (times UTC)** (DNS query log)

```text
 1  2025-05-14 05:58:20 client 10.60.5.172 (WS-HR-172) query A api-service.example
 2  2025-05-14 06:04:27 client 10.60.5.189 (WS-ENG-189) query A cdn-docs.invalid
 3  2025-05-14 06:28:20 client 10.60.5.189 (WS-ENG-189) query A update-portal.test
 4  2025-05-14 06:57:10 client 10.60.5.54 (WS-HR-054) query A update-portal.test
 5  2025-05-14 07:30:32 client 10.60.5.54 (WS-HR-054) query A cdn-metrics.test
 6  2025-05-14 08:10:28 client 10.60.5.178 (WS-HR-178) query A update-portal.test
 7  2025-05-14 08:12:41 client 10.60.5.172 (WS-HR-172) query A media-desk.invalid
 8  2025-05-14 08:14:02 client 10.60.5.172 (WS-HR-172) query A acct-check.test
 9  2025-05-14 08:24:53 client 10.60.5.184 (WS-HR-184) query A assets-drive.test
10  2025-05-14 08:25:38 client 10.60.5.178 (WS-HR-178) query A media-review.invalid
11  2025-05-14 08:51:46 client 10.60.5.189 (WS-ENG-189) query A sync-check.test
12  2025-05-14 09:31:31 client 10.60.5.189 (WS-ENG-189) query A sync-link.example
13  2025-05-14 09:53:43 client 10.60.5.184 (WS-HR-184) query A login-store.test
14  2025-05-14 10:07:30 client 10.60.5.172 (WS-HR-172) query A files-box.example
15  2025-05-14 10:12:21 client 10.60.5.140 (SBX-01) query A update-portal.test
16  2025-05-14 10:19:48 client 10.60.5.140 (SBX-01) query A update-portal.test
17  2025-05-14 10:24:51 client 10.60.5.54 (WS-HR-054) query A media-box.invalid
18  2025-05-14 10:42:09 client 10.60.5.189 (WS-ENG-189) query A cdn-verify.invalid
19  2025-05-14 10:52:54 client 10.60.5.140 (SBX-01) query A update-portal.test
```

**Task 1** (single, id type): Based on the behaviour in Exhibit A, which type of malware is this?

- Ransomware
- Infostealer
- Remote access trojan (RAT)
- Downloader (loader)

**Task 2** (multi, id ioc): Which items are useful IOCs to block or hunt for? Select 4.

- HKLM\...\CurrentVersion\ProductName
- SHA256 of svhelper.exe
- update-portal.test
- Global\mtx_cb3550
- 198.51.100.63
- 10.60.5.140
- time.example.com

**Task 3** (multi, id hunt): Which hosts need investigation because they resolved the C2 domain? Select 3.

- WS-HR-054
- WS-HR-178
- WS-HR-172
- SBX-01
- WS-HR-184
- WS-ENG-189

**Task 4** (single, id persist): Which entry in Exhibit A shows how the malware survives a reboot?

- Line 10: Run key value pointing to svhelper.exe
- Line 12: mutex Global\mtx_cb3550
- Line 8: svhelper.exe written to C:\Users\Public
- Line 11: read of the Windows product name

**Task 5** (single, id conn): Which connection retrieved the second-stage payload?

- Line 17: TCP to 198.51.100.63:443
- Line 16: DNS lookup of update-portal.test
- Line 18: TCP to 198.51.100.47:443
- Line 19: UDP NTP to time.example.com

**Task 6** (single, id respond, rules IR-1, IR-3, IR-4): What should be done first with the hosts that resolved the C2 domain?

- Leave the hosts online and watch for more C2 traffic
- Pull the power on every host that resolved the C2 domain
- Reimage the affected hosts from the gold image right now
- Isolate those hosts from the network with the EDR agent

**Key and explanations**

- Task 1 key: Downloader (loader)
  - Why: It fetches a large second-stage binary, launches it and exits: a downloader (loader). Classify by what the sample does, not by its file name or detection count.
  - Ransomware: Not ransomware: the report shows no file encryption or shadow-copy deletion.
  - Infostealer: Not infostealer: the report shows no credential database theft or upload.
  - Remote access trojan (RAT): Not a RAT: the report shows no commands arriving over a persistent C2 channel.
  - Downloader (loader): Correct: It fetches a large second-stage binary, launches it and exits: a downloader (loader).
  - Hints: 1) Read the process and file activity sections first. 2) What is the end goal of the actions you see?
  - Takeaway: Behaviour, not names, decides the malware type.
  - Evidence: A:6,17
- Task 2 key: update-portal.test, 198.51.100.63, SHA256 of svhelper.exe, Global\mtx_cb3550
  - Why: Useful IOCs are specific to the malware: its C2 domain and IP, the hash of the dropped file and its mutex. Connectivity checks to public services, the sandbox itself and generic registry reads are noise.
  - HKLM\...\CurrentVersion\ProductName: Reading the Windows product name is generic system discovery that legitimate software does too.
  - SHA256 of svhelper.exe: Correct: the dropped file’s hash is a host IOC for hunting.
  - update-portal.test: Correct: the sample resolved and contacted update-portal.test.
  - Global\mtx_cb3550: Correct: a unique mutex name identifies infected hosts.
  - 198.51.100.63: Correct: 198.51.100.63 is the C2 address the sample connected to.
  - 10.60.5.140: 10.60.5.140 is the sandbox VM itself, not an attacker indicator.
  - time.example.com: time.example.com is a public time or update service used as a connectivity check; blocking it would only cause outages.
  - Hints: 1) Which network contacts only exist because of the malware? 2) Is the item unique to this sample?
  - Takeaway: Extract specific indicators; leave out legitimate services the sample also touched.
  - Evidence: A:16,8,12
- Task 3 key: WS-HR-178, WS-ENG-189, WS-HR-054
  - Why: WS-HR-178, WS-ENG-189, WS-HR-054 resolved update-portal.test. The sandbox VM resolved it during analysis.
  - WS-HR-054: Correct: WS-HR-054 queried update-portal.test.
  - WS-HR-178: Correct: WS-HR-178 queried update-portal.test.
  - WS-HR-172: WS-HR-172 only resolved ordinary domains.
  - SBX-01: SBX-01 is the analysis VM from Exhibit A; its lookups happened during the detonation, a false positive.
  - WS-HR-184: WS-HR-184 only resolved ordinary domains.
  - WS-ENG-189: Correct: WS-ENG-189 queried update-portal.test.
  - Hints: 1) Search Exhibit B for the exact domain update-portal.test. 2) Is any client your own analysis machine?
  - Takeaway: Hunt the IOC across the environment, excluding your own analysis systems.
  - Evidence: B:3,4,6
- Task 4 key: Line 10: Run key value pointing to svhelper.exe
  - Why: The Run key value makes Windows launch C:\Users\Public\svhelper.exe at every logon. The dropped file is the payload, but the Run key is the persistence mechanism.
  - Line 10: Run key value pointing to svhelper.exe: Correct: a Run key value starts the dropped binary at every logon.
  - Line 12: mutex Global\mtx_cb3550: A mutex prevents double infection while running; it does not survive a reboot.
  - Line 8: svhelper.exe written to C:\Users\Public: Dropping a file alone does not make it run again; something must launch it.
  - Line 11: read of the Windows product name: Reading a registry value changes nothing; this is system discovery.
  - Hints: 1) Look in the registry section. 2) Which entry causes code to start again later?
  - Takeaway: Persistence is whatever relaunches the payload, not the payload file itself.
  - Evidence: A:10
- Task 5 key: Line 17: TCP to 198.51.100.63:443
  - Why: Compare direction and size: a large download from the C2 delivered the next stage. Sandbox, NTP and connectivity-check traffic are background.
  - Line 17: TCP to 198.51.100.63:443: Correct: hundreds of KB received from the C2 address, the size of a second-stage binary like the one that was then launched.
  - Line 16: DNS lookup of update-portal.test: The DNS lookup only resolves the address; the data moves in the TCP session that follows.
  - Line 18: TCP to 198.51.100.47:443: This session goes to 198.51.100.47, which the report resolved for www.example.com, a connectivity check; it is not the C2 address.
  - Line 19: UDP NTP to time.example.com: 48-byte NTP exchanges are time synchronization, a common connectivity check.
  - Hints: 1) Which address did the sample resolve from its own C2 domain? 2) Read the sent and received sizes on that connection.
  - Takeaway: Bytes sent vs received tells you whether data is arriving or leaving.
  - Evidence: A:16,17
- Task 6 key: Isolate those hosts from the network with the EDR agent
  - Why: Network isolation through EDR cuts the hosts off from the C2 while keeping them running for memory capture. Eradication and reimaging follow once evidence is preserved and scope is known.
  - Leave the hosts online and watch for more C2 traffic: Violates IR-4: the hosts are actively infected; watching alone allows harm to continue.
  - Pull the power on every host that resolved the C2 domain: Violates IR-3: pulling power loses memory evidence such as decrypted payloads and keys.
  - Reimage the affected hosts from the gold image right now: Violates IR-1 and IR-3: recovery before containment and evidence collection; the scope may still be growing.
  - Isolate those hosts from the network with the EDR agent: Correct: isolation contains the infection and keeps memory evidence (IR-1, IR-3).
  - Hints: 1) Which phase comes first? 2) Which option keeps volatile evidence?
  - Takeaway: Isolate, preserve, then eradicate.
  - Evidence: B:3,4,6

**Walkthrough**

1. Start with process and file activity to decide what the sample is for.
2. Pull specific IOCs: update-portal.test, 198.51.100.63, the dropped file hash and Global\mtx_cb3550.
3. Hunt update-portal.test in Exhibit B and drop your own sandbox VM from the results.
4. Read bytes sent and received to tell downloads from exfiltration.
5. Candidates lose points by listing time servers as IOCs or by reimaging before isolating.

### siem-beacon@6 L2 seed 7007 (variant iv-120): Flow log anomaly review

Code `siem-beacon@6/7007/2`. The network team noticed steady small connections from a workstation. Hollis Manufacturing has staff in two offices with separate firewalls.

**Exhibit A: Firewall session log (times UTC)** (Flow / session export)

```text
 1  start                sensor     src          dst             dport  proto  bytes_out  bytes_in
 2  -------------------  ---------  -----------  --------------  -----  -----  ---------  --------
 3  2025-11-14 14:27:00  fw-edge    10.60.5.189  203.0.113.63    443    TCP    1375       455
 4  2025-11-14 14:27:07  fw-edge    10.60.5.178  198.51.100.119  123    UDP    76         76
 5  2025-11-14 14:28:00  fw-edge    10.60.5.189  198.51.100.243  443    TCP    29640      1352939
 6  2025-11-14 14:29:03  fw-edge    10.60.5.189  203.0.113.63    443    TCP    1154       520
 7  2025-11-14 14:31:05  fw-edge    10.60.5.189  203.0.113.63    443    TCP    1242       387
 8  2025-11-14 14:31:38  fw-branch  10.60.5.172  198.51.100.243  443    TCP    5014       2340546
 9  2025-11-14 14:33:02  fw-edge    10.60.5.189  203.0.113.63    443    TCP    1157       423
10  2025-11-14 14:33:04  fw-edge    10.60.5.189  198.51.100.154  443    TCP    34131      1309371
11  2025-11-14 14:34:59  fw-edge    10.60.5.189  203.0.113.63    443    TCP    1207       486
12  2025-11-14 14:35:55  fw-edge    10.60.5.189  198.51.100.154  443    TCP    19459      214243
13  2025-11-14 14:36:05  fw-edge    10.60.5.178  198.51.100.243  443    TCP    31502      2410946
14  2025-11-14 14:36:44  fw-edge    10.60.5.189  192.0.2.23      443    TCP    77127499   2084527
15  2025-11-14 14:37:05  fw-edge    10.60.5.189  203.0.113.63    443    TCP    1392       598
16  2025-11-14 14:38:10  fw-edge    10.60.5.178  198.51.100.154  443    TCP    16558      1216326
17  2025-11-14 14:38:25  fw-edge    10.60.5.189  198.51.100.243  443    TCP    11012      1115180
18  2025-11-14 14:39:10  fw-edge    10.60.5.189  203.0.113.63    443    TCP    1251       593
19  2025-11-14 14:39:15  fw-branch  10.60.5.54   198.51.100.243  443    TCP    34319      1983094
20  2025-11-14 14:44:11  fw-edge    10.60.5.178  198.51.100.119  123    UDP    76         76
21  2025-11-14 15:01:15  fw-edge    10.60.5.178  198.51.100.119  123    UDP    76         76
```

**Exhibit B: Hosts and documented destinations** (Asset notes)

```text
 1  Address                         Description
 2  ------------------------------  ----------------------------------------------
 3  10.60.5.189                     WS-OPS-189 (staff workstation)
 4  10.60.5.54                      WS-HR-054 (staff workstation)
 5  10.60.5.178                     WS-HR-178 (staff workstation)
 6  10.60.5.172                     WS-HR-172 (staff workstation)
 7  10.60.5.184                     Monitoring server: agents check in every 60 s
 8  198.51.100.119                  Public NTP pool server (time.example.com)
 9  10.60.5.29                      Backup server: agent heartbeat every 5 minutes
10  198.51.100.154, 198.51.100.243  Content delivery network used by many sites
```

**Task 1** (single, id host): Which host shows command-and-control beaconing?

- WS-OPS-189 (10.60.5.189)
- WS-HR-054 (10.60.5.54)
- WS-HR-178 (10.60.5.178)
- WS-HR-172 (10.60.5.172)

**Task 2** (single, id interval): Roughly how often does the beaconing host call out to 203.0.113.63?

- About every 1 minute
- About every 10 minutes
- About every 2 minutes
- About every 5 minutes

**Task 3** (multi, id benign): Which periodic flows are documented, expected activity? Select 1.

- 10.60.5.189 to 203.0.113.63:443 at a steady interval
- Several hosts to 198.51.100.154:443 in bursts
- 10.60.5.178 to 198.51.100.119:123/UDP
- None of the periodic flows can be explained

**Task 4** (single, id signal): Which characteristic in Exhibit A best separates the beacon from normal web browsing?

- Connections to many different destinations
- Large downloads from a single destination
- Small sessions at a steady interval
- Use of TCP port 443 to an external address

**Task 5** (single, id exfil): Which session in Exhibit A most likely carried data out of the network?

- 10.60.5.189 → 192.0.2.23:443 (sent 77.1 MB, received 2.1 MB)
- 10.60.5.178 → 198.51.100.243:443 (sent 31.5 KB, received 2.4 MB)
- 10.60.5.178 → 198.51.100.119:123 (sent 0.1 KB, received 0.1 KB)
- 10.60.5.189 → 203.0.113.63:443 (sent 1.4 KB, received 0.5 KB)

**Key and explanations**

- Task 1 key: WS-OPS-189 (10.60.5.189)
  - Why: 10.60.5.189 contacts 203.0.113.63 on 443 again and again at nearly the same interval, with small, similar request and response sizes, and the destination is not documented. Regularity to an unknown external address is the beacon signature.
  - WS-OPS-189 (10.60.5.189): Correct: 10.60.5.189 connects to 203.0.113.63:443 at a steady interval with nearly identical small byte counts.
  - WS-HR-054 (10.60.5.54): 10.60.5.54 only shows irregular CDN downloads, which is browsing.
  - WS-HR-178 (10.60.5.178): 10.60.5.178’s periodic UDP 123 traffic is NTP to a documented time server.
  - WS-HR-172 (10.60.5.172): 10.60.5.172 only shows irregular CDN downloads, which is browsing.
  - Hints: 1) Group rows by source and destination, then look at the spacing between starts. 2) Check each regular destination against Exhibit B.
  - Takeaway: Beacons are regular, small and repetitive; browsing is bursty.
  - Evidence: A:3,6,7,9,11,15,18 B:3
- Task 2 key: About every 2 minutes
  - Why: Subtracting consecutive start times for 10.60.5.189 to 203.0.113.63 gives gaps close to 120 seconds. Many implants add jitter (here up to about 8%), so the interval is not exact.
  - About every 1 minute: The gaps between the beacon’s connections are not close to 1 minute.
  - About every 10 minutes: The gaps between the beacon’s connections are not close to 10 minutes.
  - About every 2 minutes: Correct: the start times are about this far apart, with a little jitter.
  - About every 5 minutes: The gaps between the beacon’s connections are not close to 5 minutes.
  - Hints: 1) Subtract consecutive start times for the beacon rows. 2) Ignore small differences: jitter is expected.
  - Takeaway: Measure the gaps; jitter blurs but does not hide the interval.
  - Evidence: A:3,6,7,9,11,15,18
- Task 3 key: 10.60.5.178 to 198.51.100.119:123/UDP
  - Why: Regularity alone is not malicious: monitoring agents, NTP and backup heartbeats are periodic by design. They are explained by Exhibit B; the beacon is not.
  - 10.60.5.189 to 203.0.113.63:443 at a steady interval: This is the beacon: regular traffic to an undocumented external address.
  - Several hosts to 198.51.100.154:443 in bursts: This traffic is irregular, not periodic: ordinary browsing rather than a documented periodic job.
  - 10.60.5.178 to 198.51.100.119:123/UDP: Correct: NTP to the documented time server.
  - None of the periodic flows can be explained: Exhibit B documents at least one periodic flow, so this is not true.
  - Hints: 1) List every destination that shows regular spacing. 2) Which of them does Exhibit B explain?
  - Takeaway: Rule out documented periodic jobs before calling a beacon.
  - Evidence: A:4,20,21 B:7,8,9
- Task 4 key: Small sessions at a steady interval
  - Why: Browsing creates bursts of variable-size sessions to many destinations. The beacon creates evenly spaced, small, similar sessions to one address.
  - Connections to many different destinations: The beacon talks to one destination; many destinations suggests browsing.
  - Large downloads from a single destination: Large downloads here are CDN browsing; beacons move little data per check-in.
  - Small sessions at a steady interval: Correct: regular timing and consistent small sizes are the beacon fingerprint.
  - Use of TCP port 443 to an external address: Port 443 is used by most legitimate traffic too; it does not distinguish anything.
  - Hints: 1) Compare bytes and spacing of the beacon rows with the CDN rows. 2) Which property does the CDN traffic lack?
  - Takeaway: Look at timing and size consistency, not the port.
  - Evidence: A:3,6,7,9,11,15,18
- Task 5 key: 10.60.5.189 → 192.0.2.23:443 (sent 77.1 MB, received 2.1 MB)
  - Why: Direction matters: bytes_out is what the internal host sent. 10.60.5.189 uploaded about 77 MB to 192.0.2.23, which Exhibit B does not document, while the large CDN sessions are downloads (bytes_in). A big outbound transfer from a host that is already beaconing points to exfiltration.
  - 10.60.5.189 → 192.0.2.23:443 (sent 77.1 MB, received 2.1 MB): Correct: about 77 MB left the network in one session to an undocumented address; what came back is little more than acknowledgements.
  - 10.60.5.178 → 198.51.100.243:443 (sent 31.5 KB, received 2.4 MB): Most of the bytes came in (bytes_in): a download from the CDN, which is ordinary browsing.
  - 10.60.5.178 → 198.51.100.119:123 (sent 0.1 KB, received 0.1 KB): A small periodic flow to a documented service in Exhibit B.
  - 10.60.5.189 → 203.0.113.63:443 (sent 1.4 KB, received 0.5 KB): A beacon check-in moves a few hundred bytes each way; it controls the implant but carries little data.
  - Hints: 1) bytes_out counts what the internal host sent; bytes_in what it received. 2) Is the destination documented in Exhibit B?
  - Takeaway: Compare bytes_out with bytes_in: big uploads to unknown destinations are exfiltration candidates.
  - Evidence: A:14

**Walkthrough**

1. Group sessions by source and destination and look at spacing and sizes.
2. Explain the documented periodic flows first using Exhibit B (ntp).
3. 10.60.5.189 to 203.0.113.63: about 120 s apart, small and similar: a beacon.
4. Candidates lose points by flagging the monitoring check-ins or by blocking the CDN.

### recon-nmap@6 L3 seed 7007 (variant mixed-output): Unexpected services on the server VLAN

Code `recon-nmap@6/7007/3`. The audit team asked for proof that only approved services are exposed internally. Larkspur County Services had an incident last year that started from an unmanaged remote-access tool.

**Exhibit A: Nmap service scan of the server subnet** (Nmap (normal output))

```text
 1  # nmap -sS -sU -sV --script smb-protocols -p T:1-65535,U:69,161 10.60.5.0/24
 2  Nmap scan report for prn07.corp.example (10.60.5.139)
 3  Host is up (0.0092s latency).
 4  Not shown: 65533 closed tcp ports (reset)
 5  PORT      STATE     SERVICE        VERSION
 6  23/tcp    open      telnet         Linux telnetd
 7  80/tcp    open      http           HP-ChaiSOE 1.0
 8  161/udp   open      snmp           SNMPv1 server (public)
 9  
10  Nmap scan report for sql03.corp.example (10.60.5.157)
11  Host is up (0.0038s latency).
12  Not shown: 65531 closed tcp ports (reset)
13  PORT      STATE     SERVICE        VERSION
14  135/tcp   open      msrpc          Microsoft Windows RPC
15  1433/tcp  open      ms-sql-s       Microsoft SQL Server 2019 15.00.2000
16  3389/tcp  open      ms-wbt-server  Microsoft Terminal Services
17  5900/tcp  open      vnc            VNC (protocol 3.8)
18  
19  Nmap scan report for fs02.corp.example (10.60.5.102)
20  Host is up (0.0068s latency).
21  Not shown: 65530 closed tcp ports (reset)
22  PORT      STATE     SERVICE        VERSION
23  135/tcp   open      msrpc          Microsoft Windows RPC
24  139/tcp   open      netbios-ssn    Microsoft Windows netbios-ssn
25  445/tcp   open      microsoft-ds
26  3389/tcp  filtered  ms-wbt-server  Microsoft Terminal Services
27  5432/tcp  open      postgresql     PostgreSQL DB 15.4
28  
29  Host script results:
30  | smb-protocols:
31  |   dialects:
32  |     NT LM 0.12 (SMBv1) [dangerous, but default]
33  |     2.0.2
34  |     2.1
35  |     3.0
36  |_    3.0.2
37  
38  Nmap done: 256 IP addresses (3 hosts up) scanned in 649.63 seconds
```

**Exhibit B: Approved service baseline (CMDB)** (CMDB export)

```text
 1  Host                 IP           Role                 Approved services
 2  -------------------  -----------  -------------------  ---------------------------------------------
 3  prn07.corp.example   10.60.5.139  network printer      80/tcp, 23/tcp, 161/udp
 4  sql03.corp.example   10.60.5.157  database server      1433/tcp, 135/tcp, 3389/tcp
 5  fs02.corp.example    10.60.5.102  Windows file server  135/tcp, 139/tcp, 445/tcp, 3389/tcp, 5432/tcp
 6  mail01.corp.example  10.60.5.100  mail server          25/tcp, 443/tcp, 22/tcp, 69/udp, 8080/tcp
```

**Exhibit C: Second scan run saved as grepable output (-oG)** (Nmap (grepable output))

```text
 1  # Nmap -oG output, host 10.60.5.100
 2  Host: 10.60.5.100 (mail01.corp.example)	Status: Up
 3  Host: 10.60.5.100 (mail01.corp.example)	Ports: 22/open/tcp//ssh//OpenSSH 9.2p1 Debian 2 (protocol 2.0)/, 25/open/tcp//smtp//Postfix smtpd/, 443/open/tcp//https//nginx 1.24.0/, 8080/open/tcp//http-proxy//Jetty 10.0.18/, 69/open/udp//tftp///	Ignored State: closed (65531)
```

**Task 1** (single, id db): Based on the scan output alone, which host is the database server?

- 10.60.5.157
- 10.60.5.139
- 10.60.5.102
- 10.60.5.100

**Task 2** (multi, id insecure): Which services use insecure protocols that should be replaced or disabled? Select 4.

- 10.60.5.100 22/tcp (ssh)
- 10.60.5.139 23/tcp (telnet)
- 10.60.5.102 445/tcp (SMB)
- 10.60.5.139 161/udp (snmp)
- 10.60.5.157 1433/tcp (ms-sql-s)
- 10.60.5.100 69/udp (tftp)

**Task 3** (single, id rogue): Comparing the scan with Exhibit B, which open service is not approved?

- 10.60.5.102 5432/tcp
- 10.60.5.139 80/tcp
- 10.60.5.100 8080/tcp
- 10.60.5.157 5900/tcp

**Task 4** (dropdown, id replace): Choose the secure replacement for each insecure service.

- row: 10.60.5.139 23/tcp (telnet)
- row: 10.60.5.102 445/tcp (SMB)
- row: 10.60.5.139 161/udp (snmp)
- row: 10.60.5.100 69/udp (tftp)
- choices: SSH / SFTP or FTPS / SNMPv3 with authPriv / SMBv3 only (disable SMBv1)

**Task 5** (single, id filtered): What does "filtered" for 3389/tcp on 10.60.5.102 tell the analyst?

- A filter dropped the probes, so the state is unknown
- The service is running but requires authentication first
- The host itself was down during that part of the scan
- The host answered with a reset, so nothing is listening there

**Task 6** (single, id cred): The server team says 10.60.5.100 is fully patched, although the version strings in the scan look old. What is the best way to confirm?

- Run a credentialed scan of the installed packages
- Search public DNS and certificate logs for the host instead
- Trust the banner, since services always report patch levels
- Repeat the same scan faster with -T5 to reduce noise

**Key and explanations**

- Task 1 key: 10.60.5.157
  - Why: Port 1433/tcp with the service ms-sql-s and a SQL Server version banner identifies 10.60.5.157 as the database server. Read the open ports and VERSION column, not the hostname.
  - 10.60.5.157: Correct: 10.60.5.157 exposes 1433/tcp with a Microsoft SQL Server version string.
  - 10.60.5.139: 10.60.5.139 shows 80/tcp http, 23/tcp telnet and 161/udp snmp, typical of a network printer.
  - 10.60.5.102: 10.60.5.102 shows 135/tcp msrpc, 139/tcp netbios-ssn and 445/tcp microsoft-ds, typical of a Windows file server; its 5432/tcp postgresql is a supporting database on that host, while 10.60.5.157 is built around database services and exposes SQL Server.
  - 10.60.5.100: 10.60.5.100 shows 25/tcp smtp, 443/tcp https and 22/tcp ssh, typical of a mail server.
  - Hints: 1) Which well-known port belongs to Microsoft SQL Server? 2) Check the VERSION column for each host.
  - Takeaway: Identify roles from open ports and version banners.
  - Evidence: A:10,15
- Task 2 key: 10.60.5.139 23/tcp (telnet), 10.60.5.139 161/udp (snmp), 10.60.5.102 445/tcp (SMB), 10.60.5.100 69/udp (tftp)
  - Why: TELNET on 10.60.5.139, SNMP on 10.60.5.139, SMBv1 on 10.60.5.102 and TFTP on 10.60.5.100 send credentials or data without protection or rely on deprecated protocol versions. SSH, HTTPS, SQL Server logins and RDP are encrypted by design.
  - 10.60.5.100 22/tcp (ssh): ssh on 22/tcp at 10.60.5.100 is not a clear-text protocol: SSH encrypts the session and the credentials.
  - 10.60.5.139 23/tcp (telnet): Correct: Telnet sends credentials and sessions in clear text.
  - 10.60.5.102 445/tcp (SMB): Correct: the smb-protocols script shows the SMBv1 dialect enabled.
  - 10.60.5.139 161/udp (snmp): Correct: SNMP v1/v2c uses clear-text community strings.
  - 10.60.5.157 1433/tcp (ms-sql-s): ms-sql-s on 1433/tcp at 10.60.5.157 is not a clear-text protocol: SQL Server encrypts the login exchange and supports TLS for the whole session.
  - 10.60.5.100 69/udp (tftp): Correct: TFTP has no authentication at all.
  - Hints: 1) Look for well-known clear-text services in the PORT column. 2) Read the smb-protocols output under "Host script results" for the dialects offered.
  - Takeaway: Telnet, FTP, TFTP, SNMP v1/v2c and SMBv1 are the classic insecure protocols.
  - Evidence: A:2,6 A:2,8 A:19,25,32 C:3
- Task 3 key: 10.60.5.157 5900/tcp
  - Why: Only 10.60.5.157 5900/tcp is open without appearing in the approved baseline. Unusual ports that are on the baseline are expected; a service missing from it may be an unauthorized install or persistence.
  - 10.60.5.102 5432/tcp: 5432/tcp on 10.60.5.102 is listed as approved in Exhibit B, even though it looks unusual.
  - 10.60.5.139 80/tcp: 80/tcp on 10.60.5.139 is listed as approved in Exhibit B.
  - 10.60.5.100 8080/tcp: 8080/tcp on 10.60.5.100 is listed as approved in Exhibit B, even though it looks unusual.
  - 10.60.5.157 5900/tcp: Correct: 5900/tcp is open on 10.60.5.157 but is not in that host’s approved services in Exhibit B.
  - Hints: 1) Compare each host’s open ports with its row in Exhibit B. 2) An odd port can still be approved.
  - Takeaway: Rogue = not on the approved baseline, not just "unusual".
  - Evidence: A:10,17 B:4
- Task 4 key: 10.60.5.139 23/tcp (telnet) -> SSH; 10.60.5.102 445/tcp (SMB) -> SMBv3 only (disable SMBv1); 10.60.5.139 161/udp (snmp) -> SNMPv3 with authPriv; 10.60.5.100 69/udp (tftp) -> SFTP or FTPS
  - Why: Each clear-text protocol has an encrypted, authenticated successor: SSH for Telnet, SFTP/FTPS for FTP and TFTP, SNMPv3 with authentication and privacy, and SMBv3 instead of SMBv1.
  - 10.60.5.139 23/tcp (telnet): telnet → SSH: Telnet sends credentials and sessions in clear text.
  - 10.60.5.102 445/tcp (SMB): SMBv1 → SMBv3 only (disable SMBv1): SMBv1 is deprecated and lacks the protections of SMB 2 and 3 (SMB 3 adds encryption).
  - 10.60.5.139 161/udp (snmp): snmp → SNMPv3 with authPriv: SNMP v1/v2c uses clear-text community strings.
  - 10.60.5.100 69/udp (tftp): tftp → SFTP or FTPS: TFTP has no authentication at all.
  - Hints: 1) Think about which protocol encrypts the same job. 2) SNMP has a version with authentication and privacy.
  - Takeaway: Replace, do not just filter, clear-text management protocols.
  - Evidence: A:2,6 A:2,8 A:19,25,32 C:3
- Task 5 key: A filter dropped the probes, so the state is unknown
  - Why: Nmap reports 3389/tcp on 10.60.5.102 as filtered: probes were dropped or blocked, so it cannot determine the state. It does not prove the service is absent: it may still be listening behind a host firewall.
  - A filter dropped the probes, so the state is unknown: Correct: filtered means Nmap could not tell whether the port is open because packets were dropped.
  - The service is running but requires authentication first: Authentication happens after a connection; Nmap would report the port as open.
  - The host itself was down during that part of the scan: The same host block reports other open ports, so 10.60.5.102 was up.
  - The host answered with a reset, so nothing is listening there: A reset means closed, which Nmap reports separately from filtered.
  - Hints: 1) Find 3389/tcp in 10.60.5.102’s block. 2) How do closed and filtered differ in what the scanner received?
  - Takeaway: Filtered = no answer (blocked), not closed and not proven absent.
  - Evidence: A:19,26
- Task 6 key: Run a credentialed scan of the installed packages
  - Why: The scan of 10.60.5.100 only shows version banners. Banners are inferred evidence and can lag behind the installed fixes (Linux distributions, for example, often backport security fixes without changing the upstream version number). A credentialed (authenticated) scan reads the installed software and settles it.
  - Run a credentialed scan of the installed packages: Correct: a credentialed scan checks the software actually installed, so fixes that did not change the banner are recognized.
  - Search public DNS and certificate logs for the host instead: Passive sources do not show installed package versions on an internal server.
  - Trust the banner, since services always report patch levels: Banners often keep the upstream version number even after a backported fix.
  - Repeat the same scan faster with -T5 to reduce noise: Timing changes speed, not what the banner says; the result would be the same.
  - Hints: 1) What can an authenticated scan see that a network scan cannot? 2) Does a service banner always change when a fix is installed?
  - Takeaway: Banner says old, admin says patched: run a credentialed scan.
  - Evidence: C:3

**Walkthrough**

1. Skim each host block for open ports and the VERSION column to assign roles.
2. Flag clear-text protocols: 10.60.5.139 23/tcp (telnet), 10.60.5.139 161/udp (snmp), 10.60.5.102 445/tcp (SMB) and 10.60.5.100 69/udp (tftp).
3. Diff the scan against Exhibit B: only 10.60.5.157 5900/tcp is unapproved.
4. Unusual but approved ports (false positives for "rogue") should be ignored.
5. Candidates lose points by reading "filtered" as closed, or by trusting banners over a credentialed scan.

### web-attacks@5 L2 seed 7007 (variant traversal-success): Injection attempts on the web app

Code `web-attacks@5/7007/2`. A customer reported odd behaviour on the search page. Meridian Retail Group's download page returns its custom error page with HTTP 200 when a file is missing.

**Exhibit A: Access log for shop.example.com** (Apache/nginx combined log format)

```text
 1  203.0.113.198 - - [07/May/2025:10:15:18 +0000] "GET /download.php?file=catalog-2025.pdf HTTP/1.1" 200 376391 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
 2  203.0.113.45 - - [07/May/2025:10:32:33 +0000] "GET /search?q=o%27brien%20hiking%20boots HTTP/1.1" 200 3107 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
 3  203.0.113.45 - - [07/May/2025:10:33:36 +0000] "GET /download.php?file=catalog-2025.pdf HTTP/1.1" 200 192284 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
 4  203.0.113.198 - - [07/May/2025:10:37:44 +0000] "GET /products.php?id=39 HTTP/1.1" 200 5409 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
 5  203.0.113.130 - - [07/May/2025:10:40:17 +0000] "GET /products.php?id=4 HTTP/1.1" 200 5420 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
 6  203.0.113.198 - - [07/May/2025:10:40:55 +0000] "GET /products.php?id=49 HTTP/1.1" 200 5402 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
 7  192.0.2.176 - - [07/May/2025:10:43:54 +0000] "GET /products.php?id=7%27 HTTP/1.1" 500 634 "-" "sqlmap/1.7.2"
 8  192.0.2.176 - - [07/May/2025:10:43:58 +0000] "GET /products.php?id=7%27%20OR%20%271%27=%271 HTTP/1.1" 403 199 "-" "sqlmap/1.7.2"
 9  192.0.2.176 - - [07/May/2025:10:44:04 +0000] "GET /products.php?id=7%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 200 16743 "-" "sqlmap/1.7.2"
10  198.51.100.189 - - [07/May/2025:10:50:14 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 403 199 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
11  198.51.100.189 - - [07/May/2025:10:50:26 +0000] "GET /search?q=%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E HTTP/1.1" 200 3056 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
12  198.51.100.189 - - [07/May/2025:10:50:36 +0000] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 200 1755 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
13  10.20.30.202 - - [07/May/2025:11:03:12 +0000] "GET /backup.zip HTTP/1.1" 404 1192 "-" "internal-vuln-scanner/4.2"
14  203.0.113.130 - - [07/May/2025:11:11:44 +0000] "GET / HTTP/1.1" 200 8271 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
15  203.0.113.130 - - [07/May/2025:11:13:08 +0000] "GET / HTTP/1.1" 200 8541 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
16  203.0.113.130 - - [07/May/2025:11:15:04 +0000] "GET /search?q=tent HTTP/1.1" 200 3102 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
```

**Exhibit B: Normal response sizes and known sources** (Web team runbook)

```text
 1  Page or source                    Normal response
 2  --------------------------------  -----------------------------------------------------
 3  /products.php?id=<n>              200, 5100-5500 bytes
 4  /search?q=<text>                  200, 3000-3300 bytes
 5  /download.php?file=<name>         200, PDFs of 180000-450000 bytes
 6  Custom error page (missing file)  1192 bytes: 404 for pages, but 200 from /download.php
 7  WAF block page                    403, 199 bytes
 8  10.20.30.202                      Approved internal vulnerability scanner (weekly)
```

**Task 1** (single, id sqli): Which request most likely returned data from the database to the attacker?

- Line 9 (192.0.2.176)
- Line 7 (192.0.2.176)
- Line 8 (192.0.2.176)
- Line 2 (203.0.113.45)

**Task 2** (dropdown, id classify): Classify each request from Exhibit A (payloads shown decoded).

- row: Line 8: /products.php?id=7' OR '1'='1
- row: Line 2: /search?q=o'brien hiking boots
- row: Line 11: /search?q="><img src=x onerror=alert(1)>
- row: Line 12: /download.php?file=../../../../etc/passwd
- choices: SQL injection / Cross-site scripting / Directory traversal / Benign

**Task 3** (single, id fix): Which action fixes the root cause of the vulnerability exploited on /products.php?

- Add a WAF signature that blocks the word UNION
- HTML-encode all output from the products page
- Use parameterized queries for the id parameter
- Hide database error messages from users

**Task 4** (multi, id sources): Which source addresses should be treated as hostile? Select 2.

- 203.0.113.45
- 198.51.100.189
- 203.0.113.130
- 192.0.2.176
- 10.20.30.202

**Task 5** (single, id xss): The payload on line 11 was reflected in the search page. What is the most effective fix?

- Context-aware output encoding of the q parameter
- Use parameterized queries for the search
- Add a Content-Security-Policy header and change nothing else
- Limit the search box to 40 characters

**Key and explanations**

- Task 1 key: Line 9 (192.0.2.176)
  - Why: Only the UNION SELECT request returned 200 with a response far larger than the normal product page range in Exhibit B. The extra bytes are the injected query results.
  - Line 9 (192.0.2.176): Correct: a 200 response roughly three times the normal product page size (Exhibit B) means the UNION query added rows to the page.
  - Line 7 (192.0.2.176): The single quote caused a 500 error: it shows the parameter is injectable, but no data came back.
  - Line 8 (192.0.2.176): A 403 with 199 bytes is the WAF block page, so this attempt never reached the application.
  - Line 2 (203.0.113.45): This is a customer search containing an apostrophe; status and size are normal for the search page.
  - Hints: 1) Compare each response size with the normal ranges in Exhibit B. 2) A 500 or a 403 tells you something different from a large 200.
  - Takeaway: Success = expected status AND an abnormal size compared with the page baseline.
  - Evidence: A:9
- Task 2 key: Line 8: /products.php?id=7' OR '1'='1 -> SQL injection; Line 2: /search?q=o'brien hiking boots -> Benign; Line 11: /search?q="><img src=x onerror=alert(1)> -> Cross-site scripting; Line 12: /download.php?file=../../../../etc/passwd -> Directory traversal
  - Why: Recognize the payload family from its syntax: quotes and SQL keywords, HTML or script injection, and ../ path sequences. A lone apostrophe in a natural-language search is not an attack.
  - Line 8: /products.php?id=7' OR '1'='1: A quote plus OR '1'='1' is a boolean SQL injection test.
  - Line 2: /search?q=o'brien hiking boots: An apostrophe inside a normal product search is ordinary input, a false positive for naive SQLi rules.
  - Line 11: /search?q="><img src=x onerror=alert(1)>: An injected img tag with an onerror handler is a cross-site scripting payload.
  - Line 12: /download.php?file=../../../../etc/passwd: Repeated ../ sequences try to escape the web root: directory traversal.
  - Hints: 1) Decode %27 (quote), %20 (space), %3C and %3E (angle brackets). 2) Which line contains an apostrophe but no SQL syntax?
  - Takeaway: Decode the URL first, then classify by payload syntax, not by keywords alone.
  - Evidence: A:8,11,12,2
- Task 3 key: Use parameterized queries for the id parameter
  - Why: SQL injection exists because input is concatenated into the query. Parameterized queries (prepared statements) remove that root cause; WAF rules and hidden errors only make exploitation harder.
  - Add a WAF signature that blocks the word UNION: A WAF rule is a compensating control that attackers can often bypass with encoding or other keywords; the flaw stays in the code.
  - HTML-encode all output from the products page: Output encoding fixes cross-site scripting, not SQL injection.
  - Use parameterized queries for the id parameter: Correct: prepared statements keep user input as data, so it cannot change the SQL structure.
  - Hide database error messages from users: Suppressing errors only removes a clue; blind injection still works.
  - Hints: 1) Remediation removes the flaw; a compensating control reduces risk. 2) Which option changes how the query is built?
  - Takeaway: Remediate SQLi in code with parameterized queries; WAF rules are compensating.
  - Evidence: A:7,8,9
- Task 4 key: 192.0.2.176, 198.51.100.189
  - Why: 192.0.2.176 and 198.51.100.189 sent attack payloads. Scanner probes from an approved, documented source and a customer’s apostrophe are false positives.
  - 203.0.113.45: 203.0.113.45 searched for a product name with an apostrophe; nothing hostile.
  - 198.51.100.189: Correct: 198.51.100.189 sent XSS and traversal payloads.
  - 203.0.113.130: 203.0.113.130 only requested normal pages with normal responses.
  - 192.0.2.176: Correct: 192.0.2.176 ran SQL injection with an automated tool and extracted data.
  - 10.20.30.202: 10.20.30.202 is the approved internal vulnerability scanner listed in Exhibit B: expected, not hostile.
  - Hints: 1) Which addresses sent decoded payloads? 2) Is any source documented in Exhibit B?
  - Takeaway: Check known-good sources (approved scanners) before escalating.
  - Evidence: A:7,8,9,10,11,12
- Task 5 key: Context-aware output encoding of the q parameter
  - Why: Reflected XSS happens because user input is written into HTML without encoding. Context-aware output encoding fixes it; CSP and input limits only reduce impact.
  - Context-aware output encoding of the q parameter: Correct: encoding on output makes the browser render the payload as text instead of markup.
  - Use parameterized queries for the search: Parameterized queries stop SQL injection, not script injection into HTML.
  - Add a Content-Security-Policy header and change nothing else: CSP is valuable defense in depth but a compensating control; the reflection flaw remains.
  - Limit the search box to 40 characters: Short payloads still fit; length limits do not remove the injection point.
  - Hints: 1) Where does the payload end up: in SQL or in HTML? 2) Which option changes how the page writes the input back out?
  - Takeaway: XSS: encode output for its context; CSP is defense in depth.
  - Evidence: A:11

**Walkthrough**

1. Decode the payloads and group requests by source address.
2. For each attack, compare status and size with Exhibit B: 403/199 bytes is the WAF; 500 is an error; a large 200 on the product page is data.
3. The traversal returned 1755 bytes: not a PDF and not the error page, so it likely leaked /etc/passwd.
4. Ignore the approved scanner and the apostrophe search: false positives.
5. Candidates lose points by trusting status codes alone and by choosing WAF rules as the fix.
