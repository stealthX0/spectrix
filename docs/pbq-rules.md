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

The control pool lists only controls whose function and/or type is unambiguous under these rules; a control is used
only in the dimension it is unambiguous in (for example awareness training is used for type, not function). The
classifications are on the "to verify" list in `docs/pbq-content-review.md`.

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
