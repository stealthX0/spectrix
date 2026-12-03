# PBQ rule tables and scoring

Judgment tasks take their keys from these tables (`shared/pbq/rules/`). The explanation of each option cites the rule it
follows or violates; solvers re-evaluate every option against the same table and require exactly one correct option.

## Incident response (`rules/ir.ts`)

| Id | Rule |
|---|---|
| IR-1 | Contain before you eradicate. |
| IR-2 | Eradicate before you recover (restoring a host with persistence reinfects it). |
| IR-3 | Preserve volatile evidence before any action that destroys it (power off, reimage, purge). Non-destructive containment such as EDR isolation keeps it, so it can come first. |
| IR-4 | An active threat requires containment now; monitoring alone is not enough. |
| IR-5 | Prefer the least disruptive containment that fully stops the threat. |
| IR-6 | Lessons learned and reporting belong to post-incident activity, after recovery. |
| IR-7 | Collect evidence in order of volatility. |
| IR-8 | Every evidence transfer records who, when and a matching hash (chain of custody). |

`bestContainment(candidates, { activeThreat })` marks power-off/reimage as IR-3, eradicate/recover actions as IR-1, monitoring
during an active threat as IR-4, disruptive actions as IR-5; the single remaining containment action is the key.
`lifecycleOrder` sorts contain → evidence → eradicate → recover → post (non-destructive containment first, IR-4); with `evidenceFirst` (the containment step would destroy the evidence, e.g. purging a message) evidence comes first. Lifecycle terms: Preparation; Detection and
analysis; Containment, eradication, and recovery; Post-incident activity.

## Vulnerability management (`rules/vuln.ts`)

| Id | Rule |
|---|---|
| VM-1 | A confirmed false positive (credentialed check shows the fix) is documented and suppressed, not remediated. |
| VM-2 | Known exploitation on an internet-facing asset outranks everything else. |
| VM-3 | Then exposure: internet-facing, internal, isolated; at the same exposure, known exploitation in the wild (e.g. CISA KEV) first. |
| VM-4 | Then asset criticality: critical, high, low. |
| VM-5 | Then CVSS base score. |
| VM-6 | If a patch cannot be applied yet, apply and track a compensating control. A WAF virtual patch suits injection-style flaws; it cannot enforce authorization (IDOR) or CSRF tokens, so those take segmentation or disabling the feature. |
| VM-7 | Never edit scanner results to hide a finding. |
| VM-8 | Doing nothing until the next scan leaves a known risk open; acceptance needs a documented exception. |

`priorityScore` implements VM-1..VM-5 lexicographically. CVSS v3.1 base scores come from `engines/cvss.ts` (FIRST
specification weights and Roundup), tested against published vectors.

## Control and risk-response rules (`rules/controls.ts`, template vuln-controls)

| Id | Rule |
|---|---|
| CT-1 | Classify a control by the role it plays in the scenario: one that stands in for a required control that cannot be applied yet is compensating, even if it also blocks or detects. |
| CT-2 | Preventative stops an event before it happens; detective identifies or alerts on it; corrective repairs or restores afterwards. |
| CT-3 | Managerial = policies, plans and risk decisions; operational = carried out by people as routine work; technical = enforced by hardware or software. |
| RR-1 | Accept (documented owner decision), transfer (another party bears the loss), avoid (stop the activity), mitigate (add or improve controls). |
| RR-2 | Closing or ignoring a finding without a documented, approved decision is not risk acceptance. |
| RR-3 | An acceptance counts only while its exception record is approved and unexpired; one that cites a rejected, pending or expired exception, or none, is not a valid risk response. |

The control pool lists only controls whose function and/or type is unambiguous under these rules; a control is used
only in the dimension it is unambiguous in (for example awareness training is used for type, not function). The
classifications are on the "to verify" list in `docs/pbq-content-review.md`.

## Alert triage, benign outcomes and messy evidence (`rules/triage.ts`, review 3)

| Id | Rule |
|---|---|
| BN-1 | Close an alert as benign (a false positive for this detection) only when every flagged event is explained by documented, approved activity; record the reason and the supporting evidence. |
| BN-2 | Tune a noisy detection narrowly: scope it, exclude only the approved source for its documented purpose, or adjust the threshold. Do not disable the rule or suppress every alert for the host. |
| BN-3 | Evidence that justifies closing: the source matches an approved entry in the reference exhibit, the activity stays inside that entry's documented scope (window, target, tool), and nothing after it indicates compromise. |
| BN-4 | Do not contain documented, approved activity (disabling the account, isolating the host or blocking an approved source). |
| BN-5 | An approval covers only its stated scope: activity outside the window, from another host, by another account or with another tool is not covered. |
| AN-1 | A collection gap is reported as a gap: no events while a sensor was offline is not evidence that nothing happened. |
| AN-2 | Fill a gap from an independent source that recorded the same period and activity. |
| AN-3 | When two explanations fit, decide by the stated governing assumption or by the evidence that tells them apart, never by which is more alarming. |
| AN-4 | Confidence: high when independent sources agree; moderate when one source shows it and a corroborating source is missing; low when only circumstantial evidence supports it. |

`bestDisposition(candidates, { benign })` keys the alert disposition (benign: close as a false positive with the reason
recorded; otherwise escalate and contain) and names the rule each other candidate violates; `classifyTriage` reads an
option's wording as a disposition. Benign PBQs set `SegmentMeta.outcome = 'benign'` and a `verdict` that the debrief
shows (`outcomeText`). Benign variants are never drawn in a Mixed chain (a benign segment cannot provide a compromised
host or an attacker address to the next segment); `tests/pbq-benign.test.ts` checks both, and `audit/tells.ts` checks
that benign and malicious PBQs of one template share one skeleton (title, intro, exhibit titles, task list and order,
prompts, option counts).

## Rule wording classifiers

Solvers read judgment options by their wording: `classifyAction` (rules/ir.ts) maps option text to an IR action and
`classifyInterim` (rules/vuln.ts) to an interim action; `tests/pbq-audit.test.ts` checks that every generated judgment
option reads as the action the generator intended. "Reset passwords …" currently reads as the eradicate-phase action
`remove-persist` (a dedicated `reset-creds` action is an open proposal).

## Firewall simulator (`engines/firewall.ts`)

Rules are evaluated top-down; the first rule whose source CIDR, destination CIDR, port list/range and protocol all match
decides; no match means default deny. Fix and containment options are encoded as edits ("Move rule X below rule Y",
"Change rule X to …", "Insert at the top: …"), applied to the parsed rule table and checked against the MUST ALLOW /
MUST BLOCK lines in the exhibit. Exactly one option must satisfy every requirement.

## Scoring (`shared/pbq/scoring.ts`)

- Single select: all or nothing.
- Multi select and hotspot: max(0, (correct selected − wrong selected) / number correct).
- Dropdown rows and matching: fraction of rows correct (unanswered rows are wrong).
- Ordering: fraction of the n−1 adjacent key pairs (key[i], key[i+1]) that appear adjacent and in order in the answer.
- Task score = fraction × points; hints cost 10% of the task's points each, floor 0, Practice only. Percentages are
  rounded only for display. Scores are practice scores and do not predict a scaled exam result.
