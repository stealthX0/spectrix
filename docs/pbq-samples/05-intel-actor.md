# 5. Threat Intelligence & Framework Mapping: Threat actor profiling

Code: `intel-actor@1/20251/2` · template intel-actor@1 · variant set-uinc · self-check: passed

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
 3  2025-03-03T02:04:14Z  HQ      elif.rahman    HR business partner   Opened 60 employee records                               Annual review cycle
 4  2025-03-03T04:02:14Z  Branch  hiro.mensah    Warehouse supervisor  Opened 40 payroll files; role is warehouse supervisor    -
 5  2025-03-03T05:04:14Z  HQ      priya.moreau   Account executive     Emailed the customer list to a personal webmail address  -
 6  2025-03-03T13:02:14Z  Branch  lena.ferreira  Sales manager         Stopped the DLP agent service on their laptop            -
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
- Unskilled attacker

**Key:** I-1 -> Unskilled attacker; I-2 -> Insider threat; I-3 -> Nation-state; I-4 -> Organized crime

**Why:** Actor types differ in motivation and capability: nation-states seek intelligence with bespoke tools and patience, organized crime seeks money, hacktivists want publicity for a cause, insiders abuse trusted access, and unskilled attackers run public tools as-is.

**Per option / row:**
- I-1: I-1 shows an unmodified public tool that failed against a patched system: unskilled attacker.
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

**Why:** Motivation is read from what the actor did and did not do: misuse of legitimate, trusted access.

**Per option / row:**
- Espionage: No strategic information was the aim here.
- Revenge or grievance: Correct: I-2 shows misuse of legitimate, trusted access.
- Financial gain: Nothing here points to an attempt to make money.
- Ideology or a cause: No cause was claimed or publicized.

**Hints:** 1) Reread I-2: what did the actor get? 2) Was there a payment demand or a public claim?

**Takeaway:** Look at what was taken, demanded or claimed.

Evidence: A:2

## Task 3 (multi, 1 pt, Insider threat indicators)

Which flagged activities are real insider-risk indicators? Select 3.

- Opened 40 payroll files; role is warehouse supervisor
- Emailed the customer list to a personal webmail address
- Opened 60 employee records
- Stopped the DLP agent service on their laptop

**Key:** Emailed the customer list to a personal webmail address, Opened 40 payroll files; role is warehouse supervisor, Stopped the DLP agent service on their laptop

**Why:** Insider risk shows as access that does not fit the role, collection before departure, evading controls and moving data out. Late work, HR staff reading HR records and backups are normal when the role or an approval explains them.

**Per option / row:**
- Opened 40 payroll files; role is warehouse supervisor: Correct: access to data far outside the person’s role, with no approval.
- Emailed the customer list to a personal webmail address: Correct: sending company data to a personal account, with no approval.
- Opened 60 employee records: Annual review cycle explains this, and it fits the hr business partner role.
- Stopped the DLP agent service on their laptop: Correct: deliberately disabling a monitoring control, with no approval.

**Hints:** 1) Does the activity fit the person’s role? 2) Is there an approval or business reason in the last column?

**Takeaway:** Role, context and approvals separate insider risk from normal work.

Evidence: B:4,5,6

## Task 4 (order, 1 pt, Threat actor types)

Order these actor types by typical capability and resources, lowest first.

- Unskilled attacker
- Organized crime
- Hacktivist
- Nation-state

**Key:** Unskilled attacker > Hacktivist > Organized crime > Nation-state

**Why:** Unskilled attackers run what they find; hacktivists usually use simple, visible attacks; organized crime is well resourced; nation-states have the most resources and patience.

**Per option / row:**
- Unskilled attacker: Position 1: uses public tools with little skill.
- Hacktivist: Position 2: often relies on simple attacks such as defacement and DDoS.
- Organized crime: Position 3: well funded, with specialist tools and services.
- Nation-state: Position 4: state resources, bespoke tools and long-term operations.

**Hints:** 1) Who writes their own tools? 2) Who runs public exploits unchanged?

**Takeaway:** Unskilled < hacktivist < organized crime < nation-state.

Evidence: A:1,2,3,4

## Walkthrough

1. For each incident, note what the actor took, demanded or claimed, and how capable they looked.
2. In Exhibit B, rule out activity that the role or an approval explains.
3. Insider indicators: activity outside role, collection before leaving, disabling controls, data to personal channels.
4. Candidates lose points by calling every money-related incident organized crime, or flagging approved quarter-end work.
