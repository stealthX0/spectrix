# 6. Incident Response & Containment: Incident metrics review

Code: `ir-metrics@5/20251/2` · template ir-metrics@5 · variant fp-2 · self-check: passed

You are checking the incident tracker before the monthly report. Pinecrest University must notify a regulator when customer data is exposed.

## Exhibit A: Incident tracker (times UTC)

```text
 1  ID        Severity  Status                  First malicious activity  Detected              Contained / closed    Resolved
 2  --------  --------  ----------------------  ------------------------  --------------------  --------------------  --------------------
 3  INC-2404  Critical  Resolved                2025-05-07T15:38:00Z      2025-05-07T16:08:00Z  2025-05-07T17:54:00Z  2025-05-08T10:49:00Z
 4  INC-2405  High      Closed: false positive  -                         2025-05-12T23:54:00Z  2025-05-13T00:30:00Z  -
 5  INC-2408  Medium    Resolved                2025-05-12T16:11:00Z      2025-05-13T21:08:00Z  2025-05-14T09:53:00Z  2025-05-15T16:17:00Z
 6  INC-2412  Critical  Resolved                2025-05-13T16:48:00Z      2025-05-15T11:48:00Z  2025-05-15T13:41:00Z  2025-05-16T06:29:00Z
 7  INC-2414  Medium    Resolved                2025-05-17T15:32:00Z      2025-05-17T20:40:00Z  2025-05-18T22:24:00Z  2025-05-19T11:16:00Z
 8  INC-2418  High      Closed: false positive  -                         2025-05-22T17:16:00Z  2025-05-22T17:46:00Z  -
```

## Exhibit B: IR metrics policy

```text
 1  Metric definitions:
 2  - Time to detect (dwell time): first malicious activity to detection.
 3  - Time to contain: detection to containment.
 4  - Tickets closed as false positives are excluded from all metrics.
 5  Containment targets, measured from detection: Critical 4 h, High 8 h, Medium 24 h.
```

## Task 1 (single, 1 pt, Incident response metrics)

What was the time to detect for INC-2408?

- 28 h 57 min
- 12 h 45 min
- 41 h 42 min
- 0 h 30 min

**Key:** 28 h 57 min

**Why:** Time to detect runs from the first malicious activity to detection: 28 h 57 min for INC-2408.

**Per option / row:**
- 28 h 57 min: Correct: INC-2408’s detection minus its first malicious activity, after converting both to UTC.
- 12 h 45 min: That is INC-2408’s time to contain (detection to containment).
- 41 h 42 min: That runs from first activity to containment for INC-2408, which is longer than time to detect.
- 0 h 30 min: That is the time to detect of INC-2404, not INC-2408.

**Hints:** 1) Use the definition in Exhibit B. 2) Subtract the two timestamps on that row.

**Takeaway:** Time to detect = detection minus first malicious activity.

Evidence: A:5 · B:2

## Task 2 (single, 1 pt, Incident response metrics)

Which incident had the longest dwell time?

- INC-2404
- INC-2414
- INC-2408
- INC-2412

**Key:** INC-2412

**Why:** Dwell time is how long the attacker was present before detection. INC-2412 had 43 h 00 min, more than any other real incident.

**Per option / row:**
- INC-2404: INC-2404’s dwell time was 0 h 30 min.
- INC-2414: INC-2414’s dwell time was 5 h 08 min.
- INC-2408: INC-2408’s dwell time was 28 h 57 min.
- INC-2412: Correct: 43 h 00 min from first activity to detection, the longest of the real incidents.

**Hints:** 1) Compute first activity to detection for each real incident. 2) False-positive tickets have no dwell time.

**Takeaway:** Dwell time = undetected time in the environment.

Evidence: A:3,5,6,7

## Task 3 (single, 1 pt, Incident response metrics)

Which incident missed its containment target?

- INC-2404
- INC-2412
- INC-2408
- INC-2414

**Key:** INC-2414

**Why:** Targets depend on severity and run from detection. INC-2414 is Medium (24 h 00 min) but took 25 h 44 min to contain.

**Per option / row:**
- INC-2404: INC-2404 (Critical) was contained in 1 h 46 min, inside its 4 h 00 min target.
- INC-2412: INC-2412 (Critical) was contained in 1 h 53 min, inside its 4 h 00 min target.
- INC-2408: INC-2408 (Medium) was contained in 12 h 45 min, inside its 24 h 00 min target.
- INC-2414: Correct: Medium target 24 h 00 min, actual 25 h 44 min.

**Hints:** 1) Find each incident’s target from its severity. 2) Measure from detection, not from first activity.

**Takeaway:** Compare each incident with the target for its own severity.

Evidence: A:7 · B:5

## Task 4 (multi, 1 pt, Incident communication and reporting)

What belongs in the lessons-learned report for INC-2414? Select 3.

- Speculation about who the attacker was
- Root cause and contributing factors
- Timeline of detection and response
- Every raw log export from the case
- Recommendations with owners and dates
- Names of staff to discipline

**Key:** Root cause and contributing factors, Timeline of detection and response, Recommendations with owners and dates

**Why:** A post-incident report records what happened, why, how the response went and what will change. It is blameless and evidence-based.

**Per option / row:**
- Speculation about who the attacker was: Unsupported attribution misleads readers; report only what evidence shows.
- Root cause and contributing factors: Correct: the report explains why it happened so it does not happen again.
- Timeline of detection and response: Correct: the timeline shows where time was lost, such as the missed target.
- Every raw log export from the case: Raw evidence stays in the case file; the report summarizes it.
- Recommendations with owners and dates: Correct: actionable improvements with accountability.
- Names of staff to discipline: Lessons learned is blameless; naming people discourages honest reporting.

**Hints:** 1) What helps prevent a repeat? 2) Would naming people improve future reporting?

**Takeaway:** Root cause, timeline, recommendations; blameless.

Evidence: A:7

## Walkthrough

1. Drop the false-positive tickets, as Exhibit B requires.
2. Subtract timestamps on each row for each metric.
3. Mean time to contain: 10 h 32 min; INC-2414 missed its Medium target.
4. Candidates lose points by averaging in false positives or measuring targets from first activity.
