# PBQ audit: answer-key ambiguity

Reliability and exam-fidelity audit, December 2026. Scope: all 30 existing templates plus the new `vuln-controls`.
Nothing here was checked against official sources (no browsing); factual items that need checking are on the "to
verify" lists (docs/pbq-content-review.md and docs/audit/*.md).

## Method

1. **Adversarial review (B1).** For every template, `scripts/pbq-review.ts` listed every distinct prompt, option,
   key and explanation over 50 seeds × 3 levels (wording with names and numbers masked so variants collapse), and at
   least one full PBQ per level and structural variant was read. Each option was judged as a skeptical expert would:
   is a wrong option defensible, does the key rest on an unstated assumption, does the exhibit contain the evidence
   the explanation claims, does wording give the answer away. Per-topic findings with the fix for each are in
   [docs/audit/](audit/) (siem, recon, windows, vuln, intel, ir, firewall, malware, phishing, webapp).
2. **Independent solvers on a redacted view (B2).** Solvers now receive only the exhibit text and the public task
   text, with every option and row id replaced by an opaque id (`shared/pbq/solverView.ts`). 23 of 30 solvers had
   been reading answers through meaningful ids (`act-isolate`, `c-tp`, `n-key`) and were rewritten to read option
   wording, using rule-table wording classifiers (`classifyAction`, `classifyInterim`) whose agreement with the
   generator is tested.
3. **Automated checks (B3-B5)** in `shared/pbq/audit/`, run by the runtime guard and the tests alike: cross-exhibit
   consistency, evidence support, giveaway distractors (values or row texts that appear in no exhibit), answers named
   in exhibit titles, time order and data realism. Results: [consistency](pbq-audit-consistency.md),
   [realism](pbq-audit-realism.md), [mutation](pbq-audit-mutation.md).

## Findings by severity

Severity: **high** = key wrong, another option equally defensible, or a factual error; **medium** = key relies on an
unstated assumption, giveaway, or misleading/inconsistent wording or evidence; **low** = style, realism, minor wording.

| Severity | Found | Fixed | Open |
|---|---|---|---|
| High (template content) | 12 | 12 | 0 |
| High (engine / checks) | 3 | 3 | 0 |
| Medium | 74 | 74 | 0 |
| Low | 77 | 55 | 22 (accepted, listed below) |

### High: template content (all fixed)

| Id | Template / task | Finding |
|---|---|---|
| INTEL-A1 | intel-actor / motive | Asked about the script-kiddie summary, the key was "Financial gain" although the summary shows no motive. |
| INTEL-A2 | intel-attack / technique | "Clerk opened a macro-enabled attachment" keyed T1566.001 while T1204.002 (User Execution: Malicious File), also offered, fits "opened" as well. |
| INTEL-A3 | intel-attack / technique | "Word launched PowerShell that downloaded a script" keyed T1059.001 while T1105 (Ingress Tool Transfer), also offered, fits "downloaded". |
| INTEL-A5 | intel-attack / tactic, technique | Keys for log clearing depended on unconfirmed ATT&CK v20 names (TA0005 "Stealth", TA0112, T1685.005) that conflict with CS0-003 material. Neutralized: no task asks it; constants show TA0005 as Defense Evasion. |
| PHISH-A1 | phish-url / malicious, technique, mismatch | `make(k)` was called twice per link and the punycode case drew a new random suffix each call, so the exhibit and the explanations named different `xn--` domains (found by the new consistency check). |
| PHISH-A2 | phish-headers / order | "Reset passwords and revoke sessions" and "block the domain and purge the message" both read as containment with no stated rule deciding the order. The prompt now states IR-3, IR-1 and IR-6. |
| PHISH-A3 | phish-attach / macro analysis | "AutoOpen" was given for `.xlsm`; AutoOpen is a Word macro name (Excel uses Workbook_Open / Auto_Open). |
| VULN-A1 | vuln-triage / first, rank | The ranking depended on an unstated policy (exposure before exploitation at different exposures). The policy is now stated in both prompts. |
| VULN-A6 | vuln-cred / Exhibit A | A Postfix banner carries no version, so a banner check could not report "Postfix outdated"; the PHP banner contradicted "the banner did not change". Replaced. |
| WEB-A1 | web-remed / first | Findings could tie on CVSS, and the top finding could be the vendor module that cannot be changed: two defensible answers. |
| WEB-A2 | web-remed / owasp | Clickjacking maps to A04 Insecure Design by CWE but A05 Security Misconfiguration covers missing headers: both defensible. The item is no longer asked. |
| WIN-A1 | win-ps / exec | "Which event shows the malicious code first executing": the macro runs inside WINWORD.EXE, so "Word opened the .docm" was defensible. |

### High: engine, solver and check defects (all fixed)

| Id | Where | Finding |
|---|---|---|
| ENG-1 | `guard.ts` | The runtime guard checked solver agreement only for the first *n* tasks a template built, but `pickTasks` shows a seeded sample from the whole list, so some shown tasks were never solver-checked at runtime. The guard now checks every built task (tested). |
| ENG-2 | all solvers | Solvers could read keys, explanations, evidence refs and meaningful option ids; 23 relied on option ids. Fixed by the redacted view (above). |
| ENG-3 | `concepts.ts` | The vuln-false-positive card said a compensating configuration makes a finding a false positive (it does not: the flaw is real but mitigated). |

### Medium (all fixed; examples)

- Evidence refs that omitted the line tying the answer to the evidence (inventory or "Nmap scan report" lines for
  hostname answers): siem-beacon, siem-dns, recon-nmap, mal-ransom.
- Distractor values that appear in no exhibit, so they could be eliminated without analysis: siem-auth, siem-dns,
  recon-surface, win-ps, win-service, intel-feed, intel-actor, fw-egress, malware-sandbox, phish-headers, phish-url,
  web-attacks, web-idor.
- Answers named in exhibit titles: mal-ransom ("audit for WS-…"), mal-static (sample name), ir-cloud ("Audit log for
  <user>"), recon-scan (capture title); web-idor's lookup exhibit named the attacker's IP.
- Walkthroughs and hints that mentioned decoys absent at that level (phish-headers scanner IP).
- Unstated deciding rules in ordering and benign-activity tasks (ir-p0, ir-cloud, fw-egress, fw-segment, mal-ransom,
  intel-attack IOC policy) now stated in the prompt.
- fw-rules containment: the ticket said "isolate completely" while the key only blocks connections the host starts.
- fw-rules: a traffic-log verdict contradicting the rule table was not flagged (found by mutation testing); the solver
  now checks every log line against the first-match simulator.
- Concept cards: SQL injection card said a 500 means "blocked or failed" (it shows the input reached the query);
  over-absolute statements softened across ten cards.

Full lists with fixes: `docs/audit/<topic>.md`, section "Ambiguity findings".

### Low, left open (accepted)

| Id | Template / task | Why it stays |
|---|---|---|
| FW-A4 | fw-egress / culprit | The session log's rule column names the rule, so the task is a lookup; kept as a log-reading item. |
| FW-A7 | fw-rules / reach | The hotspot key has the same shape every seed (every node except SQL); each PBQ is correct. |
| INTEL-A15 | intel-actor / capability | Hacktivists between script kiddies and organized crime is the usual teaching; some groups are capable. |
| INTEL-A16 | intel-actor / actors | BEC keyed organized crime; "mule accounts abroad" supports it and no other choice fits. |
| INTEL-A22 | intel-attack / killchain | Hidden PowerShell explained as Exploitation; some would say Installation. |
| IR-A8 | ir-p0 / custody | A one-off hash mismatch could be argued to be a clerical error. |
| IR-A9 | ir-p0 / volatility | No exhibit line answers the ordering (knowledge item). |
| IR-A10 | ir-metrics | Measures time to contain; CS0-003 names mean time to detect, respond and remediate. |
| IR-A11 | ir-cloud / control | Number matching would also help but is not offered; FIDO2 is the single best answer. |
| PHISH-O1 | phish-attach / malicious | `.pdf.exe` and `.iso` are answerable from the name; inherent to the technique. |
| PHISH-O2 | phish-headers / Exhibit A | Authentication-Results mixes two vendors' comment styles (labelled generic). |
| RECON-A10 | recon-nmap / insecure | Telnet and SNMP on the printer appear every time. |
| RECON-A12 | recon-scan / reached | The capture necessarily shows the accepted host and port. |
| SIEM-A13 | siem-beacon / benign | The CDN is documented but not periodic; the prompt asks for periodic flows. |
| VULN-A8 | vuln-cred / Exhibit B | Kernel package versions are simplified. |
| VULN-A13 | vuln-cvss / metrics | AV:A wording covers the usual case only. |
| WEB-O1 | web-remed / falsepos | WAF-blocked SQLi called a false positive: the scanner evidence does not support it, but the flaw is untested. |
| WEB-O2 | web-attacks / xss | The prompt asserts the reflection the log cannot show. |
| WEB-O3 | web-idor / benign | An absent decoy is answered by searching the log. |
| WIN-A17 | win-ps / persist | The demand-start 7045 service is not offered as persistence; key still unique. |
| WIN-A18 | win-proc / parents | taskhostw.exe parent simplified to svchost.exe (still right). |
| VC-1 | vuln-controls (new) | Control classifications follow the rule table CT-1..3; CompTIA material may classify some differently (on the to-verify list). |

## Two plausible answers: decided by stated rules

L2 and L3 require tasks with a deliberately plausible distractor. Each such task now names the rule that decides it,
in the prompt or the rule table it cites: IR-1..IR-8 (containment, ordering, volatility, custody), VM-1..VM-8
(priority, interim actions), CT-1..CT-3 and RR-1..RR-2 (control classification, risk responses; new), the first-match
firewall simulator, and stated policies in the exhibits (feed age/confidence, egress allow list, approved baselines).

## Mutation-test investigation (B2)

Overall catch rate and per-kind rates are in [pbq-audit-mutation.md](pbq-audit-mutation.md). Corrupted keys are
caught 100% (tested per template), and every firewall log verdict that contradicts the rule table is caught
(tested). The misses were reviewed by kind:

- **ip / name** (lowest rates): most misses rename an IP or host on one of several lines that carry the same fact, or
  on a noise line, or add a brand-new value that no option offers (for example one extra failed logon from a new
  address). No answer changes, so nothing should fail. Misses on a key value were not found once the evidence-support
  and giveaway checks ran.
- **status**: flips on noise lines (a crawler, a login redirect) or on requests whose classification does not depend
  on the status (the XSS reflection is stated in the prompt). A 403 with a page-sized body is plausible (WAF block
  pages), so the realism check does not flag it.
- **rule**: flipping a shadowed rule row (never the first match for any flow) changes nothing.
- **timestamp**: hour shifts on unordered tables where no task depends on time.
- **line**: the replaced line's fact is repeated on another cited line.

One real gap was found and fixed this way (fw-rules log verdicts). The test floor (60% of evidence mutations) sits
just under the measured rate so regressions show up.

<!-- audit:auto:start -->
### Automated checks (regenerated)

Generated by `npm run audit:pbq` over 31 templates × 3 levels × 50 seeds (4650 PBQs). Solver findings mean the independent solver, reading only the rendered text with opaque option ids, did not derive exactly the stored key (or found more than one defensible answer); validation findings are schema and quality rules.

No findings.
<!-- audit:auto:end -->
