# PBQ audit: firewall topic

Templates: `fw-egress` (shared/pbq/templates/firewall/egress.ts), `fw-rules` (ruleFix.ts), `fw-segment` (segmentDesign.ts).

Checks run:
- `scripts/pbq-audit.ts --seeds 100`: 0 findings.
- `PBQ_SEEDS=150` template tests: all pass.
- `pbq-review.ts` summaries over 50 seeds × 3 levels, plus full PBQs for every variant (`outage`, `overpermissive`, `place-web`, `place-app`, `place-db` and the egress violation mixes).

All verdicts in these templates come from the first-match simulator in `shared/pbq/engines/firewall.ts` (`firstMatch` / `allowed` / `applyEdit` / `meetsAll`). The solvers run the same simulator on the rule table as rendered.

## Ambiguity findings

| ID | Template / task | Severity | Finding | Fix | Status |
|---|---|---|---|---|---|
| FW-A1 | fw-egress / spam | medium | Two distractor workstations (`ws[4]`, `ws[5]`) only appeared in Exhibit B if random web noise happened to pick them. When they did not appear, they could be ruled out without analysis (audit: 70 PBQs over 60 seeds). | The first two noise sessions always come from those two web-only workstations. | fixed |
| FW-A2 | fw-egress / benign | medium | The prompt asked "Which flagged items are permitted?", but one distractor was a service the policy permits that never appears in Exhibit B. Under the prompt as written, that distractor is a defensible correct answer. | The prompt now states the deciding rule: "Which both appear in Exhibit B and are permitted by Exhibit C?". The explanation says so too. | fixed |
| FW-A3 | fw-egress / violations reason | low | "Workstations should never send mail, SMB, IRC or DNS directly" was too absolute. | Changed to "Here workstations have no approved reason to …". | fixed |
| FW-A4 | fw-egress / culprit | low | The session log's `rule` column names rule 40 on every violating line, so the task is a lookup rather than a first-match walk. | Kept: rule ids are realistic in session logs, and the `fix` task still needs simulation. | open |
| FW-A5 | fw-rules / contain | medium | The ticket said "isolate it completely", but the key (a top-of-table `DENY host → ANY`) only blocks connections the host starts. In the `overpermissive` variant, rule 15 still lets the internet RDP into the host, and same-subnet peers never cross the firewall. The key was only correct under an unstated assumption. | The ticket and prompt now say "block every connection it starts" and point to the containment MUST lines. The reason adds that same-subnet traffic needs host-level isolation (EDR network containment). | fixed |
| FW-A6 | fw-rules / culprit | low | The explanations for the rule-70 distractor (overpermissive) and the rule-60 distractor (outage) were incomplete. They named only one mismatched field ("port" or "source zone"). | Both explanations now state what rule 70 and rule 60 actually match. | fixed |
| FW-A7 | fw-rules / reach | low | The hotspot key has the same shape in every seed: every node except SQL. This happens because rule 70 allows staff to ANY on 443 and rule 60 blocks the DB zone. Each PBQ is still correct, but candidates who repeat the task can learn the shape. | Kept: changing the port gives an empty key in the outage variant. The node set could be varied later. | open |
| FW-A8 | fw-segment / place | medium | The database prompt ("a new database server") echoed the zone label "Database tier", which gave the answer away. There were only two roles (web, db). | The DB prompt is now "a new SQL Server instance, queried only by the application servers". New `place-app` role: "an internal API server, called only by the public web servers", decided from Exhibit B (DMZ → App tier TCP 8443). Every distractor explanation cites Exhibit B. | fixed |
| FW-A9 | fw-segment / benign | medium | Same problem as FW-A2: an approved zone pair that never appears in Exhibit C was a defensible "approved" answer. | The prompt states the rule: "Which both appear in Exhibit C and are approved by Exhibit B?". | fixed |
| FW-A10 | fw-segment / wording | low | "Servers never belong on the user LAN", "must never be reachable" and "never passes the perimeter firewall" were absolute. The purpose text was lower-cased to "(snmp monitoring)". | Softened ("Production servers do not belong …", "does not pass through"). The purpose is now quoted as written. | fixed |
| FW-A11 | fw-segment / place (db distractor) | low | Found during review: the first rewrite said nothing else may reach the DB tier, which contradicts Exhibit B (Management reaches DB on 22/3389). | Now reads "accepts only the app tier on TCP 1433 and admin access from Management". | fixed |

There are no high findings. I rechecked every task that the simulator decides (culprit, fix, flows, contain, match, reach, violations) by hand on full PBQs for both fw-rules variants. In each, exactly one fix or contain option satisfies every MUST line, and every distractor fails a named line.

## Consistency and realism fixes

**First audit run (60 seeds):**
- `fw-egress`: 70 × "option … appears in no exhibit" (spam).
- `fw-rules`: 180 × solver disagrees on `match`.
- `fw-segment`: 180 × solver disagrees on `place`, and 180 × on `flows`.

**After the fixes:** 0 findings at 60 and at 100 seeds. The fixes were FW-A1 (distractor hosts always visible) and the solver conversions below.

There were no realism findings. Manual realism checks:
- fw-rules ephemeral source ports are 40000–59999.
- fw-egress backup sizes are 4–9 GB.
- Level-3 offsets are rendered with explicit suffixes such as `+01:00`.

## Solver changes

- **fw-egress**: already text-only; no change needed. It parses the Exhibit A rows with `parseRuleRow`, turns the Exhibit C policy rows into ALLOW rules, reads the Exhibit B sessions, and re-simulates every option:
  - violations: the session is not allowed by the policy.
  - culprit: the first rule that allows each violating session, matched to the "Rule N" text.
  - fix: `parseEdit` then `applyEdit`; representative policy flows must stay allowed and violating sessions must be blocked.
  - spam: port-25 sources other than the relay named in the policy.
  - benign: the source has a /32 policy row and only policy-allowed sessions in Exhibit B.
- **fw-rules**:
  - `match` used to return `r-${rule.id}`. It now maps the simulated first-match rule through `optionByText(task, "Rule N")`, and reports a problem if no choice reads that way.
  - culprit, fix, contain, flows and reach were already text-based. They take the flow from the prompt into `firstMatch`, run `parseEdit` → `applyEdit` → `meetsAll` against the MUST lines parsed from Exhibit B, and pass each hotspot node's `sub` address to `firstMatch`.
- **fw-segment**:
  - `place` used to return `z-dmz` / `z-db`. It now reads the zone from Exhibit B:
    - a public-facing server goes in the zone the internet may reach;
    - an API called by the web servers goes in the zone the DMZ (the internet-facing zone) may call;
    - a SQL instance goes in the zone the app tier reaches on 1433.

    The zone name is found with `optionByText`.
  - `flows` used to return `f-allow` / `f-deny`. It now checks the zone pair and service against Exhibit B, then uses `choiceByLabel('Allow' / 'Deny')`.
  - violations, admin, eastwest and benign were already text-based.

## Content review

| Item | Where used | Confidence | Check against | Action |
|---|---|---|---|---|
| First-match, top-down rule evaluation; implicit deny after the last rule | fw-rules, fw-egress | certain (as the convention for ACL-style firewalls; some products differ) | Vendor docs (e.g. Cisco ACL, pfSense, iptables) | Exhibit titles state the convention explicitly |
| TCP 25 SMTP, UDP 53 DNS, TCP 445 SMB, TCP 6667 IRC, UDP 123 NTP | fw-egress | certain | IANA service registry | none |
| TCP 1433 MS SQL, TCP 3389 RDP, TCP 22 SSH, UDP 161 SNMP, TCP 8443 alt-HTTPS (app API) | fw-rules, fw-segment | certain (8443 is a convention, not an assignment) | IANA service registry | none |
| Forcing DNS through internal resolvers, for logging and sinkholing and against tunnelling | fw-egress / dns | certain | CompTIA objectives 1.2/1.3; common guidance | none |
| Workstation SMTP to the internet as a spam-bot indicator | fw-egress / spam | likely | Common practice (port 25 egress blocking) | The prompt already says "most likely" |
| Micro-segmentation, host rules or a private VLAN for east-west traffic inside one zone | fw-segment / eastwest | certain | CompTIA 1.1 network segmentation, zero trust | none |
| Jump host in a management zone, with MFA, as the admin path | fw-segment / admin | certain | CompTIA 1.1 (PAM, MFA) | none |
| DMZ for internet-facing services; DB tier reachable only from the app tier | fw-segment / place | certain (design principle) | Three-tier architecture references | none |
| A firewall only filters traffic that crosses it (same-subnet traffic bypasses it) | fw-rules / contain, fw-segment / eastwest | certain | Networking fundamentals | Added to the contain reason |
| Session-log and syslog line formats (`fw-edge ALLOW TCP a:p -> b:p`) | fw-rules Exhibit C, fw-egress Exhibit B | likely (generic, not a named product) | n/a: labelled "Firewall syslog" / "Firewall session log", no vendor named | Kept generic |

## Wording, absolute statements and terminology

- **fw-egress**: "should never send" → "have no approved reason to send". The benign prompt now states its deciding rule.
- **fw-rules**: "isolate it completely" → "block every connection it starts". The contain reason notes that the firewall does not see same-subnet traffic and points to EDR network containment. The culprit distractor explanations now name what each rule actually matches.
- **fw-segment**: "never belong", "must never" and "never passes" are softened. The benign prompt states its rule, and the purpose text keeps its original casing.

## Added tasks

None.

**Fix or complete a firewall rule row.** The `fix` tasks in fw-rules and fw-egress already ask the candidate to choose a corrected rule row, and the simulator decides them. The options are:
- change a row (`Change rule 15 to ALLOW <vendor> → <jump> port 3389 TCP`);
- insert a row;
- delete a row;
- move a row.

The task belongs in **fw-rules**: the `overpermissive` variant's rule 15 is the natural "fix this row" case, and fw-rules has the MUST lines that decide each field.

A field-by-field version (separate Action / Source / Destination / Port dropdowns) needs its own choice list for each dropdown row. `rowsTask` and `PublicTask` share one choice list across all rows. That version is listed under Proposed shared changes instead of being forced into one mixed list.

## To verify

- That the CS0-003 exam treats "first match wins + implicit deny" as the default model for firewall PBQs (check CompTIA sample PBQs).
- That 8443 as the app-tier API port is acceptable: it is a convention, so confirm nothing in the objectives expects a different port.

## Proposed shared changes

1. **Per-row choices for dropdown tasks** (`shared/pbq/types.ts`, `shared/pbq/templates/helpers.ts`, the renderer, `solverView.ts`, `validate.ts`, and the `solverView` unmapping):
   - Add an optional `choices?: Option[]` on each `Row`. The task-level `options` would hold the union of all rows' choices.
   - A "complete the rule row" task could then offer each field separately: Action {ALLOW, DENY}, Source {host, subnet, ANY}, Destination {…}, Port {…}.
   - With this change, fw-rules would gain a `row` task for rule 15 (overpermissive) or rule 25 (outage). Each field would be solved with `meetsAll`.
2. **Giveaway check for value-prefixed options** (`shared/pbq/audit/consistency.ts`, `giveawayOptionProblems`):
   - Today it only checks options whose whole text is a value.
   - Use the same `text.trim().startsWith(f.value)` rule as `evidenceSupportProblems`, so that options such as `WS-HR-120 (10.1.2.3)` are checked too.
   - This gap is how the mal-ransom source giveaway escaped the audit (see docs/audit/malware.md).

## Version bumps

- fw-egress: 3 → 4
- fw-rules: 2 → 3
- fw-segment: 3 → 4 (new `place-app` variant)

## Objective coverage notes

Exercised:
- **1.1 Network architecture:** network segmentation (fw-segment; fw-rules reach and contain), zero-trust style micro-segmentation (eastwest), and MFA/PAM through the jump host (admin).
- **1.2 Network-related indicators:**
  - unexpected outbound communication and activity on unexpected ports (fw-egress);
  - scans/sweeps (fw-rules scanner noise);
  - beaconing (fw-rules C2 ticket).
- **1.3 Log analysis:** firewall logs.
- **3.2 Containment:** isolation and scope (fw-rules contain).
- **2.5 / 4.1:** not exercised.

Gaps that would suit a PBQ:
- **Compensating controls (2.5):** a firewall or ACL rule as a compensating control for a host that cannot be patched.
- **SASE / SDN (1.1).**
- **Irregular peer-to-peer communication and rogue devices (1.2),** read from a flow table.
- **SSL inspection trade-offs (1.1).**
- **Field-by-field rule-row completion,** which needs Proposed shared change 1.
