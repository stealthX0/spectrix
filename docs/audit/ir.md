# PBQ audit: topic ir

Templates: `ir-p0` (shared/pbq/templates/ir/patientZero.ts), `ir-cloud` (cloudAccount.ts), `ir-metrics` (metrics.ts).
Checks run at the end: `npx tsx scripts/pbq-audit.ts --template ir-cloud,ir-metrics,ir-p0 --seeds 100 --no-write` gives 0 findings, and `PBQ_SEEDS=150 npx tsx --test --test-name-pattern "template (ir-…)" tests/pbq-templates.test.ts` passes. All three tsconfigs typecheck. In `tests/pbq-mixed-guard.test.ts` the only failures left are other topics' templates (fw, malware, phish, siem) and a test fixture. None are ir templates. The review used `scripts/pbq-review.ts` (50 seeds × 3 levels, plus full PBQs at L1, L2 and L3 including the mixed-zones variants).

## Ambiguity findings

| ID | Template / task | Severity | Finding | Fix | Status |
|---|---|---|---|---|---|
| IR-A1 | ir-p0 / sequence | medium | The key puts "Isolate all affected hosts" before "Capture memory …". A candidate taught "preserve volatile evidence first" can defend the reverse. The deciding facts (the threat is active, and EDR isolation keeps memory) were not in the prompt. | The prompt now says: "The affected hosts are still beaconing, and EDR isolation keeps a host powered on with its memory intact." The key is unchanged and follows IR-4/IR-3. | fixed |
| IR-A2 | ir-cloud / order | medium | Same issue: "Revoke all sessions …" comes before "Export … sign-in and audit logs", and the prompt did not say that the attacker is active or that revocation alters no logs. | The prompt now says: "The attacker still holds a valid session, and revoking it changes nothing in the sign-in or audit logs." | fixed |
| IR-A3 | ir-cloud / account | medium | The explanation said the two sign-ins were "within the hour". The real gap is about 30 to 85 minutes, so the claim was false in many seeds. | Uses the computed gap ("… about 12500 km away, 83 minutes later"). | fixed |
| IR-A4 | ir-cloud / account | low | The reason said "impossible by any transport". | Now "far faster than any commercial flight". | fixed |
| IR-A5 | ir-metrics / comms | medium | The row "Customers and the public" was keyed "An approved statement through PR". Breach-notification laws often require direct formal notice to affected customers, so "Formal notification within the legal deadline" was defensible. | The row is now "News media and the general public" and the choice "An approved statement through public relations". CS0-003 4.2 lists public relations: customer communication and media. | fixed |
| IR-A6 | ir-metrics / ttd | low | At L3 (mixed time zones), the likeliest error was missing from the options: subtracting raw clock readings without converting. | At L3 that value replaces the "other incident's TTD" distractor when it is positive. | fixed |
| IR-A7 | ir-metrics / comms | low | Evidence pointed at "Metric definitions:" in Exhibit B, which says nothing about communication. | Evidence is now empty (the answer comes from a rule, not an exhibit). | fixed |
| IR-A8 | ir-p0 / custody (break-hash) | low | Entry 2 records a different hash and entry 3 matches the original again. A skeptic could call entry 2 a clerical error. | Entry 2 is still the entry that breaks the chain, since integrity cannot be shown for that transfer. | open (accepted) |
| IR-A9 | ir-p0 / volatility | low | Evidence lines point at custody entries 1 and 4 (memory and disk image). No exhibit line answers the ordering. | none: it is a definitional task under IR-7 | open (accepted) |
| IR-A10 | ir-metrics / all | low | The template measures "time to contain". CS0-003 4.2 lists mean time to detect, respond and remediate. | Exhibit B defines every metric it uses, so the answers are unambiguous. A "mean time to respond" variant is noted as a gap. | open (accepted) |
| IR-A11 | ir-cloud / control | low | Number matching would also stop push fatigue but is not offered, so FIDO2 is the single best answer. The reason mentions number matching. | none | open (accepted) |

## Consistency and realism fixes

- First audit run (before any change): the ir-p0 solver threw in every PBQ ("Cannot read properties of undefined (reading 'destroysVolatile')"), because it mapped opaque option ids to IR actions. The ir-metrics comms solver disagreed in every PBQ because it returned meaningful ids. ir-cloud was clean.
- Now: 0 findings over 100 seeds × 3 levels for all three templates.
- Realism change from review: the impossible-travel time gap in the explanation (IR-A3).

## Solver changes

- **ir-p0**: Patient Zero is the host of the earliest initial-access line (times parsed with their offsets), found with `optionByText`. Containment reads each option with `classifyAction` and applies `bestContainment` (IR-1/IR-3/IR-5). The sequence reads each step with `classifyAction` and orders it with `lifecycleOrder`. Volatility uses the `VOLATILITY` table. Custody finds the one memory-image entry whose hash differs, is unsigned or has no previous custodian, then picks "Entry n" by text. Phases come from reading each activity's wording, mapped to the phase name with `choiceByLabel`. Unreadable wording and a non-unique custody break are reported as problems.
- **ir-cloud**: the response order now uses `classifyAction` and `lifecycleOrder` instead of a first-word rank. The control key is the option described as phishing-resistant MFA (push fatigue is visible as denials followed by an approval). The other tasks were already derived from the sign-in, audit and egress exhibits.
- **ir-metrics**: SLA targets are parsed from the policy text in Exhibit B ("Critical 4 h, High 8 h, Medium 24 h") instead of the template constant. Stakeholder rows go through the solver's own audience-to-message table (CS0-003 4.2) and are found by option text. TTD, dwell and MTTC are computed from the tracker timestamps, which keep their offsets.

## Content review

| Item | Where used | Confidence | Check against | Action |
|---|---|---|---|---|
| IR lifecycle phase names: Preparation; Detection and analysis; Containment, eradication, and recovery; Post-incident activity | ir-p0 phases | certain | NIST SP 800-61r2; CS0-003 3.2/3.3 | kept |
| Order of volatility tiers (registers/cache; memory with routing/ARP/process table; temporary files; disk; remote logs/monitoring; archival media) | ir-p0 volatility, rules/ir.ts | certain | RFC 3227 §2.1 | kept (the "physical configuration, network topology" tier is not used) |
| Chain-of-custody elements (who, when, signature, matching hash) | ir-p0 custody | certain | NIST SP 800-86; CS0-003 3.2 | kept |
| Windows "Type 3" logon = network logon | ir-p0 Exhibit A | certain | Microsoft docs (event 4624 logon types) | kept |
| Isolate first when the threat is active and isolation preserves memory | ir-p0, ir-cloud (rules IR-3/IR-4) | likely (practice varies; CISA ransomware guide says isolate first) | CISA #StopRansomware guide; NIST SP 800-61 | kept; deciding facts now stated in the prompts |
| Impossible-travel distances (haversine over city coordinates) | ir-cloud | certain (rounded to 100 km) | geographic coordinates | kept |
| MFA fatigue beaten by phishing-resistant MFA (FIDO2) or number matching | ir-cloud control | certain | CISA phishing-resistant MFA fact sheet | kept |
| Persistence after account takeover (inbox forwarding rule, new MFA device, API key, OAuth consent) | ir-cloud eradicate | certain | Microsoft and CISA cloud-compromise guidance | kept |
| Time to detect = dwell time; time to contain = detection to containment | ir-metrics Exhibit B | likely (organizations define dwell time differently; the exhibit defines it) | CS0-003 4.2 metrics | kept, defined in the exhibit |
| Stakeholder communication (executives, technical staff, PR/media, regulators, legal) | ir-metrics comms | certain | CS0-003 4.2 | media row reworded (IR-A5) |
| Lessons-learned report contents (root cause, timeline, recommendations; blameless) | ir-metrics report | certain | CS0-003 3.3/4.2; NIST SP 800-61 | kept |

## Wording, absolute statements and terminology

- ir-cloud: "impossible by any transport" became "far faster than any commercial flight"; "within the hour" became the real minute count.
- ir-metrics: "PR" is now written as "public relations" (CS0-003 wording), and "the public gets an approved statement" became "the media and public get an approved statement through public relations".
- ir-p0 and ir-cloud ordering prompts now state the facts the rules rely on, instead of leaving them implicit.
- IR phase names were already the CompTIA/NIST names. No change.

## Added tasks

None. The three templates already include an IR-step ordering, a containment choice from a rule table, a custody-log hotspot-style pick, a phase dropdown, select-the-evidence (eradication changes) and metric computation.

## To verify

1. CS0-003 4.2 metric names: whether exam items use "mean time to respond" for the interval this template calls "time to contain" (both are defined in Exhibit B, so no key depends on it).
2. RFC 3227 §2.1 tier list as worded in `VOLATILITY` (rules/ir.ts): memory, process table and network state share one tier.

## Proposed shared changes

- `shared/pbq/concepts.ts`, card `ir-reporting`: replace "the public gets an approved statement through PR" with "the media and the public get an approved statement through public relations; affected customers and regulators may also need formal notice under breach laws". This matches the IR-A5 fix and CS0-003 4.2.
- `shared/pbq/concepts.ts`, card `ir-metrics`: add "CS0-003 names mean time to detect, respond and remediate; check how the organization defines each interval."
- `shared/pbq/rules/ir.ts` `classifyAction`: no change needed. The ir-p0 and ir-cloud wordings all classify as intended ("Isolate …", "Power off …", "Reimage …", "Cut the entire …", "Capture memory …", "Remove …", "Restore …", "Hold a lessons-learned …", "Revoke all sessions …", "Export … sign-in and audit logs", "Re-enable …", "Review push-MFA …").

## Version bumps

- ir-p0: 5 → 6
- ir-cloud: 5 → 6
- ir-metrics: 4 → 5

## Objective coverage notes

Exercised: 1.2 Impossible travel, Beaconing (context); 1.3 IoC analysis on timelines; 2.3/3.2 true/false positives (approved activity, VPN/proxy egress, travel); 3.2 Detection and analysis (IoC, evidence acquisition: chain of custody, validating data integrity through hashes, preservation; data and log analysis); 3.2 Containment, eradication, and recovery (scope, isolation, remediation, re-imaging as a distractor); 3.3 Preparation (tools, playbooks) and Post-incident activity (root cause analysis, lessons learned); 4.2 Stakeholder identification and communication (legal, public relations, regulatory reporting), incident response reporting (timeline, recommendations), metrics (mean time to detect; time to contain).

Gaps that would suit a PBQ: 3.2 Legal hold (a task deciding which data must be preserved under hold); compensating controls during containment; 3.3 Tabletop exercises and BC/DR; 4.2 Incident declaration and escalation (a severity/escalation matrix task); law enforcement and customer communication as distinct rows; mean time to respond and remediate, and alert volume as a KPI.
