# PBQ audit: Vulnerability topic (vuln-triage, vuln-cvss, vuln-cred)

Reliability and exam-fidelity audit of `shared/pbq/templates/vuln/`. Nothing here has been checked against official
sources (no browsing); confidence ratings are the reviewer's own.

## Ambiguity findings

| ID | Template / task | Severity | Finding | Fix | Status |
|---|---|---|---|---|---|
| VULN-A1 | vuln-triage / first, rank | high | The key depended on an unstated policy. VM-3 ranks exposure ahead of known exploitation, so an internet-facing, unexploited, low-score finding outranks an internal finding exploited in the wild. Many practitioners (and CISA KEV guidance) would rank the exploited one first. | Both prompts now state the policy in full: false positives excluded; exploited and internet-facing first; then exposure, exploitation, criticality, CVSS. The rule itself is proposed for review below. | fixed (wording); rule open |
| VULN-A2 | vuln-triage / exhibit A, fp | medium | A local kernel privilege escalation was listed as a "Remote check" in an "unauthenticated scan". A network scan cannot see a local kernel flaw, which contradicts what vuln-cred teaches. | The kernel finding is detected by "Agent check". Exhibit A is titled "Scanner findings (network scan, plus endpoint agents where installed)". The fp explanation names the detection method. | fixed |
| VULN-A3 | vuln-triage / plan, interim | medium | The choices "Patch now", "until the patch" and "until it is patched" were applied to configuration findings (SMB signing not required, weak TLS, default credentials), which have no patch. | Choices are now "Remediate now (patch or fix the configuration)" and "Compensating control until it can be fixed"; interim says "until the fix is applied". | fixed |
| VULN-A4 | vuln-triage / exhibits | low | Finding titles named products that contradicted the host role (VPN appliance file read on an internal wiki, DNS DoS on a mail relay, help-desk XSS on a payment API). | Generic titles: "Unauthenticated arbitrary file read", "Remote denial of service in network service", "Stored cross-site scripting in web application". | fixed |
| VULN-A5 | vuln-triage / walkthrough, explanations | low | "F-02 is F-02: …" and "critical criticality". | "Top priority: …"; "asset criticality Critical". | fixed |
| VULN-A6 | vuln-cred / exhibit A | high (factual) | Postfix's default SMTP banner carries no version, so a banner check could not flag "Postfix outdated". Ubuntu's PHP X-Powered-By header probably carries the package revision, which contradicts "the banner did not change". | Replaced with `Server: nginx/1.18.0 (Ubuntu)` (nginx-core) and `220 ESMTP Exim 4.95 Ubuntu` (exim4-daemon-light). | fixed |
| VULN-A7 | vuln-cred / whymiss | medium | The distractor explanation said "Exhibit A shows SSH and mail findings too", which was not always true. | Built from the non-web findings actually in Exhibit A. | fixed |
| VULN-A8 | vuln-cred / exhibit B | low | Kernel package versions such as `5.15.0-91.5` → `5.15.0-91.6` simplify how Ubuntu ships kernel fixes (a new ABI number per fix, upload numbers in the 100s). | Kept: the comparison rule ("last number, numerically") stays the same. | open |
| VULN-A9 | vuln-cvss / metrics, local | medium | The AV:L sentence "The attacker needs a local session on the host" read as contradicting PR:N ("No account is needed") in the same advisory. The local prompt ("already have a session") is narrower than AV:L, which also covers user-assisted local execution. | The AV:L sentence is now "The flaw can only be reached locally on the host, not over the network." The prompt asks which finding "needs local access to the host, rather than network, adjacent or physical access". | fixed |
| VULN-A10 | vuln-cvss / scope | low | "It also raises the score" was absolute. | "It usually raises the score as well." | fixed |
| VULN-A11 | vuln-cvss / context | low | The context "uses two scanners that format vectors differently" appeared at L1/L2, where only one format is shown. | That context is used only at L3. | fixed |
| VULN-A12 | vuln-cvss / group | low | "Temporal" is the CVSS v3.1 name; v4.0 calls the group "Threat". The prompt did not name the version. | The prompt says "CVSS v3.1 metric group". | fixed |
| VULN-A13 | vuln-cvss / metrics | low | AV:A wording "same network segment" covers the usual case. The spec's adjacent also includes logically adjacent networks (same VLAN, Bluetooth, local IP subnet). | Kept; see To verify. | open |

## Consistency and realism fixes

First audit run (20 seeds): the vuln-cvss `metrics` and `bands` solvers and the vuln-triage `interim` and `plan` solvers disagreed with the key on every PBQ, because they returned meaningful ids (`m-low`, `b-high`, `ia-compensate`, `cl-fp`). No consistency or realism findings.
After the fixes, `npx tsx scripts/pbq-audit.ts --template vuln-cred,vuln-cvss,vuln-triage --seeds 100 --no-write` reports 0 findings with both the original and the stricter checker from `claude/kind-franklin-xc09kf`. Realism changes from review: VULN-A2, VULN-A4 and VULN-A6.

## Solver changes

- **vuln-cvss**:
  - metrics: maps each advisory line through the template's SAY table to a metric value, then `choiceByLabel(valueText)`.
  - remote / local / scope: parse each finding's vector.
  - bands: `choiceByLabel(severity(base))`.
  - group: `optionByText('Temporal')`.
  - The solver also recomputes every Base score from its vector and reports mismatches.
- **vuln-triage**:
  - first / rank: parses A/B/C and applies `priorityScore` (VM-1..VM-5).
  - cvss: matches the computed score text.
  - interim: every option's wording is read with `classifyInterim`, and `interimVerdict` (VM-6..VM-8) picks the one action.
  - plan: `optionByText` with the template's `PLAN` wording, decided by false positive (Exhibit C) or freeze (Exhibit B).
- **vuln-cred**: already text-only (joins Exhibit A findings to Exhibit B packages through the finding→package table and compares revisions numerically). Not changed.

## Content review

| Item | Where used | Confidence | Check against | Action |
|---|---|---|---|---|
| CVSS v3.1 base formula, weights and Roundup | engines/cvss.ts (shared), all vuln templates | certain (spec test vectors pass) | FIRST CVSS v3.1 spec | keep |
| Qualitative bands None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0 | vuln-cvss bands | certain | FIRST CVSS v3.1 spec section 5 | keep |
| Metric names/values (AV N/A/L/P, AC L/H, PR N/L/H, UI N/R, S U/C, C/I/A H/L/N) | vuln-cvss metrics | certain | FIRST CVSS v3.1 spec | keep |
| Advisory sentences per metric (e.g. AC:H "race condition the attacker does not control", S:C "affect the host it runs on") | vuln-cvss | likely (paraphrases of the spec's definitions) | FIRST CVSS v3.1 spec section 2 | AV:L reworded (VULN-A9) |
| Temporal group = Exploit Code Maturity, Remediation Level, Report Confidence; Environmental = requirements + modified base | vuln-cvss group | certain (v3.1) | FIRST CVSS v3.1 spec | prompt names v3.1 |
| KINDS vectors (e.g. weak TLS AV:N/AC:H/…/C:L = 3.7, SMB signing 4.8, kernel LPE 7.8) | vuln-triage | likely (typical, not tied to real CVEs) | NVD examples | keep; generic titles |
| Debian/Ubuntu backporting: upstream version in banner unchanged, fix in package revision | vuln-cred, vuln-triage | certain (concept) | Ubuntu security docs | keep |
| Banners: `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0`, `Server: Apache/2.4.52 (Ubuntu)`, `Server: nginx/1.18.0 (Ubuntu)` | vuln-cred | likely (Ubuntu 22.04 defaults; the real SSH banner also carries the .N suffix) | Ubuntu 22.04 packages | keep; SSH suffix to verify |
| `220 ESMTP Exim 4.95 Ubuntu` (real banners also carry the hostname and date) | vuln-cred | likely | Exim docs | keep (simplified); to verify |
| Package names/base versions (openssh-server 1:8.9p1-3ubuntu0, apache2 2.4.52-1ubuntu4, libssl3 3.0.2-0ubuntu1, nginx-core 1.18.0-6ubuntu14, exim4-daemon-light 4.95-4ubuntu2, sudo 1.9.9-1ubuntu2, policykit-1 0.105-33, libc6 2.35-0ubuntu3, vim 2:8.2.3995-1ubuntu2) | vuln-cred | likely (jammy) | Ubuntu package archive | keep; to verify |
| Removed: Postfix banner as a versioned banner; PHP X-Powered-By | vuln-cred | – | – | removed (VULN-A6) |
| Credentialed vs non-credentialed; agent-based scanning for roaming laptops; scan-account hygiene | vuln-cred | certain | CompTIA objectives 2.1 | keep |
| Remediation inhibitors list (change freeze, business process interruption, degraded functionality, legacy/proprietary systems, MOUs/SLAs) | vuln-triage interim reason | likely (CS0-002 wording; CS0-003 2.5 lists maintenance windows, exceptions) | CompTIA objectives 2.5 | keep; to verify |
| Nessus / OpenVAS vector formats (with and without the `CVSS:3.1/` prefix) | vuln-triage L3 | likely | tool docs | keep; labelled "-style" at L1/L2 |

## Wording, absolute statements and terminology

- vuln-cvss: "It also raises the score" → "usually"; AV:L sentence and local prompt reworded; "CVSS v3.1 metric group".
- vuln-triage: "Patch now" / "until it is patched" → "Remediate now (patch or fix the configuration)" / "until the fix is applied"; "critical criticality" → "asset criticality Critical"; the first-task reason now says "Under the stated policy".
- vuln-cred: the m-web explanation now cites the exhibit.
- CompTIA terms kept: true/false positive, credentialed vs non-credentialed, agent vs agentless, compensating control.

## Added tasks

None. vuln-triage already has prioritize-from-scan-output, false-positive selection and a remediate/compensate/suppress table; vuln-cvss and vuln-cred cover CVSS interpretation and validation.

## To verify

1. CVSS v3.1 AV:A definition: does "same network segment" fairly paraphrase "bound to the network stack but limited at the protocol level to a logically adjacent topology"?
2. Ubuntu 22.04 default banners: `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.N`, `nginx/1.18.0 (Ubuntu)`, and Exim's `220 <host> ESMTP Exim 4.95 Ubuntu <date>`.
3. Ubuntu 22.04 package base versions listed in the content table.
4. Whether Ubuntu's php8.1 X-Powered-By header includes the Debian revision. If it does not, PHP could come back as a banner finding.
5. Whether the CS0-003 objectives' "inhibitors to remediation" list matches the interim reason's list (it may be CS0-002 wording).
6. Policy question (VULN-A1): should known exploitation (KEV) on an internal asset outrank an unexploited internet-facing one?

## Proposed shared changes

- `shared/pbq/rules/vuln.ts` VM-3 / `priorityScore`: consider ranking "exploited in the wild" ahead of exposure for internal assets (`kev*1e8 + exploited*1e6 + EXPO*1e4 + …`), in line with CISA BOD 22-01 / KEV practice. The current order is defensible only because the templates now state it in the prompt. Changing it would change vuln-triage keys, so bump vuln-triage (and web-remed, which also uses `priorityScore`).
- `shared/pbq/concepts.ts` `credentialed-scan`: fine as is. `risk-prioritization`: add "Follow the organization's documented priority policy", to match the stated-policy prompts.
- `shared/pbq/rules/vuln.ts` INTERIM_WORDING: none needed. "Restrict network access to … until the fix is applied" still matches `compensate`.

## Version bumps

| Template | Old | New |
|---|---|---|
| vuln-triage | 2 | 3 |
| vuln-cvss | 3 | 4 |
| vuln-cred | 3 | 4 |

## Objective coverage notes

Exercised:
- 2.1 Credentialed vs non-credentialed; agent vs agentless; internal vs external.
- 2.2 Vulnerability scanners (Nessus, OpenVAS output).
- 2.3 CVSS interpretation (attack vectors, complexity, privileges, user interaction, scope, impact); validation of true/false positives; context awareness (internal/external/isolated); exploitability/weaponization; asset value.
- 2.5 Compensating control, exceptions, risk acceptance, maintenance windows, prioritization.

Gaps that would suit a PBQ:
- 2.3 "True/false negatives" (a finding the network scan missed that the credentialed scan shows is a false negative of the first scan; vuln-cred could name it).
- 2.3 "Zero-day" (no patch, no signature: only compensating controls).
- 2.5 Control types (preventative/detective/corrective/compensating) as a match task.
- 2.5 Risk responses (accept/transfer/avoid/mitigate) as a match task.
- 2.1 Special considerations for scanning OT/ICS (scheduling, performance, sensitivity).
