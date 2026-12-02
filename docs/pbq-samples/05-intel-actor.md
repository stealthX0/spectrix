# 5. Threat Intelligence & Framework Mapping: Threat actor profiling

Code: `intel-actor@4/20251/2` · template intel-actor@4 · variant set-uinc · self-check: passed

You are preparing a threat briefing and a hunt plan. Arcadia Software has staff at a head office and a branch in another time zone.

## Exhibit A: Incident summaries from the sector sharing group

```text
 1  I-1: A public proof-of-concept was run unchanged against the VPN, with the tool’s default user agent; every attempt failed on a patched system.
 2  I-2: An administrator deleted backup jobs and changed shared passwords hours after a disciplinary meeting.
 3  I-3: Mail of the policy team was read for a year through a stolen token; the tools were bespoke and the operators worked to a fixed office-hours schedule.
 4  I-4: Servers were encrypted overnight and a note demanded payment in cryptocurrency, threatening to publish stolen files on a leak site.
```

## Exhibit B: User activity flagged by analytics (UTC)

```text
 1  time                  site    user           role                  activity                                                 approval or context
 2  --------------------  ------  -------------  --------------------  -------------------------------------------------------  -------------------
 3  2025-03-03T02:04:16Z  Branch  lena.ferreira  Sales manager         Stopped the DLP agent service on their laptop            -
 4  2025-03-03T05:04:35Z  HQ      priya.moreau   Account executive     Emailed the customer list to a personal webmail address  -
 5  2025-03-03T10:41:21Z  Branch  elif.rahman    HR business partner   Opened 60 employee records                               Annual review cycle
 6  2025-03-03T13:08:49Z  Branch  hiro.mensah    Warehouse supervisor  Opened 40 payroll files; role is warehouse supervisor    -
```

## Task 1 (dropdown, 1 pt, Threat actor types)

Classify the likely actor type behind each incident in Exhibit A.

Rows:
- I-1
- I-2
- I-3
- I-4

Choices:
- Nation-state
- Organized crime
- Hacktivist
- Insider threat
- Script kiddie

**Key:** I-1 -> Script kiddie; I-2 -> Insider threat; I-3 -> Nation-state; I-4 -> Organized crime

**Why:** Actor types differ in motivation and capability: nation-states seek intelligence with bespoke tools and patience, organized crime seeks money, hacktivists want publicity for a cause, insiders abuse trusted access, and script kiddies run public tools as-is.

**Per option / row:**
- I-1: I-1 shows an unmodified public tool that failed against a patched system: script kiddie.
- I-2: I-2 shows misuse of legitimate, trusted access: insider threat.
- I-3: I-3 shows bespoke tools, long dwell time and theft of strategic information without any payment demand: nation-state.
- I-4: I-4 shows a direct money motive and an organized operation: organized crime.

**Hints:** 1) Ask what each attacker wanted. 2) Custom tools and long, quiet access suggest the most capable actor.

**Takeaway:** Motive plus capability points to the actor type.

Evidence: A:1,2,3,4

## Task 2 (single, 1 pt, Threat actor types)

What was the most likely motivation behind I-2?

- Espionage
- Revenge or grievance
- Financial gain
- Ideology or a cause

**Key:** Revenge or grievance

**Why:** Motivation is read from what the actor did and did not do: deliberate damage right after a disciplinary meeting.

**Per option / row:**
- Espionage: No strategic information was the aim here.
- Revenge or grievance: Correct: in I-2, deliberate damage right after a disciplinary meeting.
- Financial gain: Nothing here points to an attempt to make money.
- Ideology or a cause: No cause was claimed or publicized.

**Hints:** 1) Reread I-2: what did the actor get? 2) Was there a payment demand or a public claim?

**Takeaway:** Look at what was taken, demanded or claimed.

Evidence: A:2

## Task 3 (order, 1 pt, Threat actor types)

Order these actor types by typical capability and resources, lowest first.

- Script kiddie
- Organized crime
- Hacktivist
- Nation-state

**Key:** Script kiddie > Hacktivist > Organized crime > Nation-state

**Why:** Script kiddies run what they find; hacktivists usually use simple, visible attacks (capable groups exist, but this is the typical case); organized crime is well resourced; nation-states have the most resources and patience.

**Per option / row:**
- Script kiddie: Position 1: uses public tools with little skill.
- Hacktivist: Position 2: often relies on simple attacks such as defacement and DDoS.
- Organized crime: Position 3: well funded, with specialist tools and services.
- Nation-state: Position 4: state resources, bespoke tools and long-term operations.

**Hints:** 1) Who writes their own tools? 2) Who runs public exploits unchanged?

**Takeaway:** Typically: script kiddie < hacktivist < organized crime < nation-state.

Evidence: A:1,2,3,4

## Task 4 (single, 1 pt, Pyramid of Pain)

Intel says Group 14 creates scheduled tasks named like updaters that launch HTTPS beacons. Which detection is most likely to keep working after the group changes its servers, domains and malware builds?

- Alert on new scheduled tasks that start HTTPS beacons
- Sinkhole the C2 domain named in the last Group 14 report
- Block the group’s C2 address from last month’s report at the firewall
- Block the SHA-256 hash of the latest sample on every endpoint

**Key:** Alert on new scheduled tasks that start HTTPS beacons

**Why:** Hashes, addresses and domains sit low on the Pyramid of Pain and change with each campaign. Behavioural detections cover the technique itself.

**Per option / row:**
- Alert on new scheduled tasks that start HTTPS beacons: Correct: it detects behaviour (a TTP), which the group cannot change as easily as servers or files.
- Sinkhole the C2 domain named in the last Group 14 report: Domains are cheap to replace.
- Block the group’s C2 address from last month’s report at the firewall: New infrastructure means a new address; the block stops working.
- Block the SHA-256 hash of the latest sample on every endpoint: A recompiled sample has a new hash.

**Hints:** 1) Which option does not depend on a specific server or file? 2) Think Pyramid of Pain.

**Takeaway:** Detect behaviour to survive infrastructure changes.

Evidence: none

## Walkthrough

1. For each incident, note what the actor took, demanded or claimed, and how capable they looked.
2. In Exhibit B, rule out activity that the role or an approval explains.
3. Insider indicators: activity outside role, collection before leaving, disabling controls, data to personal channels.
4. Candidates lose points by calling every money-related incident organized crime, or flagging activity that the user’s role or an approval explains.
