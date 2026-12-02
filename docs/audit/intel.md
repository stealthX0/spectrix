# PBQ audit: topic intel

Templates: `intel-attack` (shared/pbq/templates/intel/attackMap.ts), `intel-feed` (feedTriage.ts), `intel-actor` (actors.ts).
Checks run at the end: `npx tsx scripts/pbq-audit.ts --template intel-actor,intel-attack,intel-feed --seeds 100 --no-write` gives 0 findings, and `PBQ_SEEDS=150 npx tsx --test --test-name-pattern "template (intel-…)" tests/pbq-templates.test.ts` passes (includes the answer-leak tests). All three tsconfigs typecheck. The review used `scripts/pbq-review.ts` (50 seeds × 3 levels, plus full PBQs at L1, L2 and L3 and for both intel-attack variants).

## Ambiguity findings

| ID | Template / task | Severity | Finding | Fix | Status |
|---|---|---|---|---|---|
| INTEL-A1 | intel-actor / motive | high | When the question fell on the script-kiddie summary (public PoC run unchanged, every attempt failed), the key was "Financial gain", but the summary shows no motive at all. | That catalog entry has no motive (`motive: null`), and the question moves to the next incident. Each motive explanation now quotes its own cue instead of the actor clue. | fixed |
| INTEL-A2 | intel-attack / technique | high | "A finance clerk opened a macro-enabled invoice attachment" was keyed T1566.001. T1204.002 User Execution: Malicious File was in the distractor pool and fits "opened" just as well. | The behaviour now reads "An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk" (delivery, which is also its Kill Chain phase). T1204.002 is never offered as a distractor. | fixed |
| INTEL-A3 | intel-attack / technique | high | "Word launched hidden PowerShell that downloaded a script" was keyed T1059.001, and T1105 Ingress Tool Transfer (also in the pool) is a defensible match for "downloaded". | T1105 is never offered as a distractor. | fixed |
| INTEL-A4 | intel-attack / technique | medium | The external port-scan row (T1595) could be offered alongside T1046 Network Service Discovery. Telling them apart depends on a fine pre-compromise vs. internal distinction. | T1046 is never offered as a distractor. | fixed |
| INTEL-A5 | intel-attack / tactic, technique | high | Keys for the event-log-clearing step depended on ATT&CK v20 names (TA0005 "Stealth", TA0112 "Defense Impairment", T1685.005). These conflict with the Defense Evasion / T1070.001 naming in CS0-003 material and cannot be confirmed here. | The step stays in Exhibit A as context but is never a tactic or technique row. TA0005 and TA0112 are not offered as tactic choices, and T1685.005 is never a distractor. The "older material" sentence was removed. See To verify. | fixed (neutralized) |
| INTEL-A6 | intel-attack / ioc | medium | "Actionable" relied on unstated thresholds (not Low confidence, last seen within 90 days). | The prompt now states the rule. The solver reads the day count from the prompt. | fixed |
| INTEL-A7 | intel-attack / diamond | medium | The adversary row named a group (e.g. TA-Kestrel) that appears in no exhibit. | The feed tag of the C2 domain now reads "<group> loader C2", and the diamond evidence cites that feed line. | fixed |
| INTEL-A8 | intel-attack / tactic, technique, priority | medium | "Files … are being renamed with a .lock extension" was keyed T1486 Data Encrypted for Impact. Renaming alone is not encryption. | Now reads "are being encrypted and renamed with a .lock extension". | fixed |
| INTEL-A9 | intel-attack / tactic | low | The scheduled task is keyed Persistence, but ATT&CK lists Execution, Persistence and Privilege Escalation for T1053.005. | The prompt asks for the goal "at that step". The explanation now says that ATT&CK lists all three and that relaunching at logon makes Persistence the goal here. The hint no longer names the scheduled task when it is not a row. | fixed |
| INTEL-A10 | intel-actor / insider | medium | When fewer than four options existed, decoy activities that nobody in Exhibit B performed were added. They could be eliminated without analysis. | Every decoy that is offered is now also a row in Exhibit B, with its role and approval. | fixed |
| INTEL-A11 | intel-actor / insider | medium | The activity text carried clock times ("at 23:10", "at 23:40") that contradicted the row's time column. The USB explanation said "late at night". | Times were removed from the activity text ("Ran bulk ledger exports from the finance system"; "Copied 3,000 files to an unregistered USB drive"), and the explanations were adjusted to match. | fixed |
| INTEL-A12 | intel-actor / detect | medium | The keyed behavioural detection ("Office apps launching hidden PowerShell") was not the group's behaviour. The detect prompt did not carry the intel, so the TTP option was right only in general. | The prompt now quotes the intel (updater-named scheduled tasks launching HTTPS beacons) and asks what survives changes of servers, domains and builds. The key is "Alert on new scheduled tasks that start HTTPS beacons". Option lengths were balanced, because the answer-leak test caught the key being the longest option. | fixed |
| INTEL-A13 | intel-actor / hunt | low | The key ("Updater-named tasks with beacons exist on our hosts") was the only option that echoed the prompt, and "disable every scheduled task" was a weak distractor. | A realistic wrong hypothesis was added ("<group> may already be present somewhere in our network environment": not testable). Option lengths were balanced. | fixed |
| INTEL-A14 | intel-actor / actors, capability | low | "Unskilled attacker" is the Security+ term. CS0-003 1.4 lists "Script kiddie". | Renamed to Script kiddie in choices, reasons and takeaway. | fixed |
| INTEL-A15 | intel-actor / capability | low | Placing hacktivists below organized crime and above script kiddies is the typical teaching, but some hacktivist groups are highly capable. | The prompt already says "typical". The reason now says that capable groups exist and that this is the typical case. | open (accepted) |
| INTEL-A16 | intel-actor / actors | low | The BEC summary is keyed Organized crime. A lone fraudster is possible, but "mule accounts abroad" supports an organized operation and no other choice fits. | none | open (accepted) |
| INTEL-A17 | intel-feed / host | medium | A distractor host could appear in no exhibit (audit finding). | The first five noise proxy lines cycle through every host, so all four options appear in Exhibit B. | fixed |
| INTEL-A18 | intel-feed / types | medium | "Details of how an actor is currently gaining access to hospitals" was keyed Operational. Several intel models call TTP descriptions *tactical*, so Tactical was defensible. | The row now reads "A warning that a named group is running a phishing campaign against hospitals this month" (campaign-specific, operational in every model). | fixed |
| INTEL-A19 | intel-feed / sources | low | "A sector ISAC bulletin shared with members" echoed the choice label "(ISAC)". | Now reads "A members-only alert from your industry's sharing and analysis center". | fixed |
| INTEL-A20 | intel-feed / tlp | low | The prompt did not say which TLP version defines the audiences. | "Under TLP 2.0, who may you share the analyst report described in Exhibit C with?" | fixed |
| INTEL-A21 | intel-feed / types, sources | low | Evidence pointed at Exhibit A line 1, which is unrelated: these are definitional tasks. | Evidence is now empty, as in the Pyramid task. | fixed |
| INTEL-A22 | intel-attack / killchain | low | "Word launched hidden PowerShell" is explained as Exploitation. Some would call the downloaded script Installation. | The order is the same either way (only one item between Delivery and C2), so the key is unambiguous. | open (accepted) |
| INTEL-A23 | intel-attack / Exhibit A | low | The title "Incident timeline (UTC), <date>" read like the date of the events, which happen days earlier. | "compiled <date>". | fixed |

## Consistency and realism fixes

- First audit run (before any change): intel-actor actors/motive, intel-attack tactic/technique/diamond and intel-feed types/sources solvers disagreed with the key because they returned meaningful ids (60/60 PBQs each). intel-feed `host` reported "option … appears in no exhibit" in 19 of 180 PBQs (INTEL-A17).
- Now: 0 findings over 100 seeds × 3 levels for all three templates.
- Realism changes found during review: clock times inside activity text (INTEL-A11), the encryption wording (INTEL-A8), and the actor name missing from the exhibits (INTEL-A7).

## Solver changes

- **intel-attack**: a keyword catalog of its own maps each behaviour's wording to a technique id. The tactic comes from the vetted ATT&CK table, with "scheduled task … relaunch … at logon" read as Persistence. The solver then finds the choice with `choiceByLabel(tacticName(...))`. Technique options are found by the text prefix `"<id> "`. Kill Chain order uses wording cues mapped to `KILL_CHAIN` names. Diamond rows go through a label-pattern table to `DIAMOND` vertex names and `choiceByLabel`. IOC actionability intersects the feed with local sightings and applies the confidence rule and the day limit read from the prompt. The priority key is the option whose text is the line marked "(still in progress)". Unreadable wording is reported as a problem.
- **intel-actor**: summaries are classified by a cue table tried in order (bespoke tooling, then disciplinary meeting, then unchanged public PoC, then defacement or slogan, then payment demand or mule accounts), giving actor type and motive labels for `choiceByLabel`. Insider indicators are Exhibit B rows with no approval. Capability uses the typical-capability ranking. The hunt key is the option that is not a response, not reliance on alerts and not a vague possibility. The detect key is the option with the highest Pyramid-of-Pain level read from its wording.
- **intel-feed**: block/host/pyramid/TLP were already text-based. Intel types are read from audience and content (indicators and rules mean tactical, a campaign means operational, trends or an assessment for leaders mean strategic). Source types are read from who can obtain the product (members-only, paid, your own, public or posted on a website). Both use `choiceByLabel`.

## Content review

| Item | Where used | Confidence | Check against | Action |
|---|---|---|---|---|
| T1595 Active Scanning (Reconnaissance) | intel-attack | certain | MITRE ATT&CK | kept |
| T1566.001 Phishing: Spearphishing Attachment (Initial Access) | intel-attack | certain | MITRE ATT&CK | kept; behaviour reworded to delivery |
| T1059.001 Command and Scripting Interpreter: PowerShell (Execution) | intel-attack | certain | MITRE ATT&CK | kept |
| T1053.005 Scheduled Task/Job: Scheduled Task (Execution, Persistence, Privilege Escalation) | intel-attack | certain | MITRE ATT&CK | kept; explanation names all three |
| T1003.001 OS Credential Dumping: LSASS Memory (Credential Access) | intel-attack | certain | MITRE ATT&CK | kept |
| T1021.001 Remote Services: Remote Desktop Protocol (Lateral Movement) | intel-attack | certain | MITRE ATT&CK | kept |
| T1071.001 Application Layer Protocol: Web Protocols (Command and Control) | intel-attack | certain | MITRE ATT&CK | kept |
| T1567 Exfiltration Over Web Service (Exfiltration) | intel-attack | certain | MITRE ATT&CK | kept (parent technique; T1567.002 to cloud storage would be more specific but is not in the table) |
| T1486 Data Encrypted for Impact (Impact) | intel-attack | certain | MITRE ATT&CK | kept; wording now says "encrypted" |
| Distractor techniques T1566.002, T1190, T1543.003, T1547.001, T1136, T1027, T1110.001, T1110.003, T1021.002, T1041 (names as in constants/attack.ts) | intel-attack | likely | MITRE ATT&CK | kept |
| TA0005 "Stealth", TA0112 "Defense Impairment", T1685.005 "Disable or Modify Tools: Clear Windows Event Logs", T1070.001 revoked (ATT&CK v20 claims in constants/attack.ts) | intel-attack | unsure | MITRE ATT&CK release notes v18–v20 | neutralized: not asked or offered (INTEL-A5) |
| Event 1102 = Security audit log cleared | intel-attack Exhibit A | certain | Microsoft docs | kept (context only) |
| Cyber Kill Chain phases and order | intel-attack | certain | Lockheed Martin Cyber Kill Chain | kept |
| Macro/PowerShell step = Exploitation | intel-attack | likely | Lockheed Martin paper | kept; order unaffected (INTEL-A22) |
| Diamond Model vertices: Adversary, Capability, Infrastructure, Victim | intel-attack | certain | Caltagirone, Pendergast, Betz (2013) | kept |
| Pyramid of Pain order: hash, IP, domain, network/host artifacts, tools, TTPs | intel-feed, intel-actor | certain | David Bianco, "The Pyramid of Pain" | kept |
| TLP 2.0 audiences (RED, AMBER+STRICT, AMBER, GREEN, CLEAR) | intel-feed | likely | FIRST TLP 2.0 standard | kept; TLP 2.0 named in prompt |
| Strategic / operational / tactical intelligence | intel-feed | likely (definitions vary between models) | vendor and government intel-type models; not in CS0-003 objectives | operational row reworded (INTEL-A18) |
| Source types: open source covers government bulletins and CERT advisories; closed source covers paid feeds, ISACs and internal | intel-feed | certain | CS0-003 objectives 1.4 | kept |
| Actor types: APT, hacktivists, organized crime, nation-state, script kiddie, insider (intentional/unintentional), supply chain | intel-actor | certain | CS0-003 objectives 1.4 | "Unskilled attacker" renamed to "Script kiddie" |
| Typical capability ranking | intel-actor | likely | CompTIA study material | kept, softened (INTEL-A15) |
| Insider-risk indicators (out-of-role access, collection before departure, disabling DLP, personal webmail, USB) | intel-actor | certain | CERT insider threat guidance | kept |
| Proxy log line `… client=<host> CONNECT <dest>:443 status=200` and DNS line `… dns01 query <name> A from client=<host>` | intel-feed Exhibit B | likely (generic, not a specific product's format) | proxy and DNS server docs | kept as generic "Web proxy" / "Proxy and DNS servers" |

## Wording, absolute statements and terminology

- "Unskilled attacker" was replaced by "Script kiddie" (CS0-003 term) in choices, reason and takeaway.
- intel-actor capability: "Typically: script kiddie < hacktivist < organized crime < nation-state", with a note that capable hacktivist groups exist.
- intel-attack: removed the "Older material … ATT&CK v20 splits …" sentence and the T1070.001/T1685.005 explanation, since neither step is asked any more.
- intel-attack: the scheduled-task explanation no longer implies that Persistence is the technique's only tactic.
- Remaining absolutes, checked and kept: "Never block indicators tagged as shared infrastructure" is a quoted policy line in Exhibit C, not a general claim. "Actions on objectives always come last" is a hint about Kill Chain order and true by definition.

## Added tasks

None. Each template already covers its natural PBQ types: match IOCs, order on Kill Chain or Pyramid, classify, choose the first containment.

## To verify

1. ATT&CK tactic TA0005: current name ("Defense Evasion" vs "Stealth").
2. ATT&CK tactic TA0112: does it exist, and is it named "Defense Impairment"?
3. ATT&CK technique T1685.005: does it exist, with the name "Disable or Modify Tools: Clear Windows Event Logs"?
4. ATT&CK technique T1070.001 (Indicator Removal: Clear Windows Event Logs): revoked or still current?
5. Names and tactics of the distractor techniques in constants/attack.ts (T1027, T1110.001, T1110.003, T1136, T1543.003, T1547.001, T1021.002, T1041, T1190, T1566.002) against the current ATT&CK Enterprise matrix.
6. TLP 2.0 wording for RED ("individual recipients only, no further disclosure") and AMBER ("organization and its clients, need-to-know") against first.org/tlp.

## Proposed shared changes

- `shared/pbq/constants/attack.ts` and `docs/pbq-content-review.md`: the coordinator handles the v20 items in To verify. intel-attack no longer depends on TA0005, TA0112, T1685.005 or T1070.001.
- `shared/pbq/concepts.ts`, card `threat-actors`: replace "Unskilled attackers run public tools …" with "Script kiddies run public tools …" to match CS0-003 1.4 and the template.
- `shared/pbq/concepts.ts`, card `intel-types`: add "(models differ: some call TTP descriptions tactical; here operational = a specific campaign, tactical = indicators and signatures)".
- `shared/pbq/audit/consistency.ts` `giveawayOptionProblems`: it checks only value-like options (IPs, hosts, users, domains). Activity-text options that match no exhibit line (INTEL-A10) passed it. Proposal: for multi/single tasks whose other options are exhibit row texts, also flag an option text that occurs in no exhibit line.

## Version bumps

- intel-attack: 4 → 5
- intel-actor: 3 → 4
- intel-feed: 4 → 5

## Objective coverage notes

Exercised: 1.4 Threat actors (nation-state, organized crime, hacktivist, script kiddie, insider threat); 1.4 TTP; 1.4 Confidence levels (timeliness, relevancy, accuracy through feed confidence, age and shared-infrastructure policy); 1.4 Collection methods and sources (open source incl. government bulletins/CERT, closed source: paid feeds, ISACs, internal); 1.4 Threat intelligence sharing (TLP); 1.4 Threat hunting (IoC collection/analysis/application, hypothesis); 3.1 Cyber kill chains, Diamond Model of Intrusion Analysis, MITRE ATT&CK; 1.2 Beaconing (as context); 2.3/3.2 IoC handling and prioritization.

Gaps that would suit a PBQ: APT and supply-chain actors (no incident summary for either); unintentional insider; 1.4 Focus areas (configurations/misconfigurations, isolated networks, business-critical assets); active defense and honeypots (a honeypot-hit triage task fits naturally); 3.1 OSSTMM and OWASP Testing Guide (not covered by any intel template); deep/dark web and social media sources (could be rows in the source-classification task).
