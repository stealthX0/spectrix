# 6. Incident Response & Containment: Incident metrics review

Code: `ir-metrics@1/20251/2` · template ir-metrics@1 · variant fp-2 · self-check: passed

You are checking the incident tracker before the monthly report. Northwind Health must notify a regulator when customer data is exposed.

## Exhibit A: Incident tracker (times UTC)

```text
 1  ID        Severity  Status                  First malicious activity  Detected              Contained / closed    Resolved
 2  --------  --------  ----------------------  ------------------------  --------------------  --------------------  --------------------
 3  INC-2404  High      Closed: false positive  -                         2025-05-12T23:54:15Z  2025-05-13T00:30:15Z  -
 4  INC-2406  Critical  Resolved                2025-05-07T15:38:15Z      2025-05-07T16:08:15Z  2025-05-07T17:54:15Z  2025-05-08T10:49:15Z
 5  INC-2409  Critical  Resolved                2025-05-13T16:48:15Z      2025-05-15T11:48:15Z  2025-05-15T13:41:15Z  2025-05-16T06:29:15Z
 6  INC-2413  Medium    Resolved                2025-05-17T15:32:15Z      2025-05-17T20:40:15Z  2025-05-18T22:24:15Z  2025-05-19T11:16:15Z
 7  INC-2417  Medium    Resolved                2025-05-12T16:11:15Z      2025-05-13T21:08:15Z  2025-05-14T09:53:15Z  2025-05-15T16:17:15Z
 8  INC-2420  High      Closed: false positive  -                         2025-05-22T17:16:15Z  2025-05-22T17:46:15Z  -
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

What was the time to detect for INC-2409?

- 43 h 00 min
- 1 h 53 min
- 44 h 53 min
- 0 h 30 min

**Key:** 43 h 00 min

**Why:** Time to detect runs from the first malicious activity to detection: 43 h 00 min for INC-2409.

**Per option / row:**
- 43 h 00 min: Correct: INC-2409’s detection minus its first malicious activity, after converting both to UTC.
- 1 h 53 min: That is INC-2409’s time to contain (detection to containment).
- 44 h 53 min: That runs from first activity to containment for INC-2409, which is longer than time to detect.
- 0 h 30 min: That is the time to detect of INC-2406, not INC-2409.

**Hints:** 1) Use the definition in Exhibit B. 2) Subtract the two timestamps on that row.

**Takeaway:** Time to detect = detection minus first malicious activity.

Evidence: A:5 · B:2

## Task 2 (single, 1 pt, Incident response metrics)

Which incident had the longest dwell time?

- INC-2406
- INC-2417
- INC-2409
- INC-2413

**Key:** INC-2409

**Why:** Dwell time is how long the attacker was present before detection. INC-2409 had 43 h 00 min, more than any other real incident.

**Per option / row:**
- INC-2406: INC-2406’s dwell time was 0 h 30 min.
- INC-2417: INC-2417’s dwell time was 28 h 57 min.
- INC-2409: Correct: 43 h 00 min from first activity to detection, the longest of the real incidents.
- INC-2413: INC-2413’s dwell time was 5 h 08 min.

**Hints:** 1) Compute first activity to detection for each real incident. 2) False-positive tickets have no dwell time.

**Takeaway:** Dwell time = undetected time in the environment.

Evidence: A:4,5,6,7

## Task 3 (single, 1 pt, Incident response metrics)

What is the mean time to contain for the period?

- 7 h 12 min
- 10 h 32 min
- 29 h 47 min
- 19 h 24 min

**Key:** 10 h 32 min

**Why:** Average detection-to-containment over the 4 real incidents: 10 h 32 min. Including the false-positive tickets would make the team look faster than it is.

**Per option / row:**
- 7 h 12 min: This average wrongly includes the false-positive tickets, which Exhibit B excludes.
- 10 h 32 min: Correct: the average of detection-to-containment over the real incidents only.
- 29 h 47 min: This averages detection to full resolution, not to containment.
- 19 h 24 min: This is the mean time to detect, not to contain.

**Hints:** 1) Use only rows with status Resolved. 2) Containment minus detection, then average.

**Takeaway:** Exclude false positives from response metrics.

Evidence: A:4,5,6,7 · B:3,4

## Task 4 (single, 1 pt, Incident response metrics)

Which incident missed its containment target?

- INC-2406
- INC-2413
- INC-2409
- INC-2417

**Key:** INC-2413

**Why:** Targets depend on severity and run from detection. INC-2413 is Medium (24 h 00 min) but took 25 h 44 min to contain.

**Per option / row:**
- INC-2406: INC-2406 (Critical) was contained in 1 h 46 min, inside its 4 h 00 min target.
- INC-2413: Correct: Medium target 24 h 00 min, actual 25 h 44 min.
- INC-2409: INC-2409 (Critical) was contained in 1 h 53 min, inside its 4 h 00 min target.
- INC-2417: INC-2417 (Medium) was contained in 12 h 45 min, inside its 24 h 00 min target.

**Hints:** 1) Find each incident’s target from its severity. 2) Measure from detection, not from first activity.

**Takeaway:** Compare each incident with the target for its own severity.

Evidence: A:6 · B:5

## Walkthrough

1. Drop the false-positive tickets, as Exhibit B requires.
2. Subtract timestamps on each row for each metric.
3. Mean time to contain: 10 h 32 min; INC-2413 missed its Medium target.
4. Candidates lose points by averaging in false positives or measuring targets from first activity.
