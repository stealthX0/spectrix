# PBQ audit: phishing (phish-headers, phish-attach, phish-url)

Scope: `shared/pbq/templates/phishing/` (headerScope.ts, attachments.ts, urls.ts). Checks run: `npx tsx scripts/pbq-audit.ts --template phish-attach,phish-headers,phish-url --seeds 100 --no-write` gives 0 findings, using the stricter checker from `claude/kind-franklin-xc09kf` (the checker also tests options that start with a value). `PBQ_SEEDS=150` template tests pass. phish-headers is mixable: a run of every valid chain that contains it (20 seeds × 3 levels) shows no problems from its segment.

## Ambiguity findings

| ID | Template / task | Severity | Finding | Fix | Status |
|---|---|---|---|---|---|
| PHISH-A1 | phish-url / malicious, technique, mismatch | high | `build()` called `make(k)` twice per link (`href: make(k).href, reg: make(k).reg`). The punycode case draws a random suffix on each call, so the exhibit showed one `xn--` host and the explanations named another. | Call `make()` once per link and spread the result. `regOf()` reads the domain from the built links. | fixed |
| PHISH-A2 | phish-headers / order | high | "Reset passwords and revoke sessions" and "Block the domain and purge the message" can both be read as containment, and no stated rule decided their order. | The prompt now states the deciding rules (IR-3, IR-1, IR-6). The reset step is worded as removing the attacker's access (eradication; NIST SP 800-61r2 3.3.4 lists "disabling breached user accounts" under eradication). Each step's explanation gives the dependency: blocking first makes the list of submitters final. The reason admits that in practice the two steps often run minutes apart. | fixed |
| PHISH-A3 | phish-attach / malicious (macro analysis) | high | Factual error: the analysis said "AutoOpen" for `.xlsm` files. AutoOpen is a Word macro name; Excel uses Workbook_Open or Auto_Open. | `.xlsm` now shows Workbook_Open and `.docm` shows AutoOpen. | fixed |
| PHISH-A4 | phish-headers / origin | medium | The gateway scanner IP was offered as a distractor and named in walkthrough step 3, but at levels with no scanned recipient that IP is in no exhibit, so it could be eliminated without analysis. | Replaced it with a fourth Received hop: the sender's submission server, which has a public IP and is recorded only by the attacker's relay. Walkthrough step 3 mentions the scanner only when a scanner row exists. | fixed |
| PHISH-A5 | phish-headers / origin | medium | "Most trustworthy" depended on an unstated rule, and Exhibit A held only three IPs. | The prompt states the rule ("Received lines written by servers outside your organization can be forged"). The new hop adds a plausible public-IP distractor that the stated rule settles. | fixed |
| PHISH-A6 | phish-headers / dmarc | medium | The exhibit showed `dkim=pass header.d=…` with no DKIM-Signature header, so the evidence contradicted itself. | In the unaligned variant the exhibit adds a `DKIM-Signature: … d=<relay domain>` line. The solver flags any dkim=pass that has no matching signature. | fixed |
| PHISH-A7 | phish-headers / clicked, reset (mixed chains) | medium | Mixed PBQs keep only the exhibits that the shown tasks reference. These tasks referenced only C, so recipients who appear only in the trace (B) became options found in no exhibit. | exhibitRefs changed to `['B', 'C']`. | fixed |
| PHISH-A8 | phish-url / registered | medium | Distractor `ext[2]` appeared in no exhibit, and the TLD-only distractor was trivially wrong. | Distractors are now the registered domain of another link in Exhibit A, and the full host name (host vs registered domain is a real distinction). | fixed |
| PHISH-A9 | phish-url / mismatch | medium | Giveaway: only one display text was a URL, so "find the text that is a URL" answered the task without any comparison. | The plain company link now shows its own (matching) URL as display text and is always an option, so each URL in the text has to be compared with its target. | fixed |
| PHISH-A10 | phish-attach / malicious | medium | The encrypted ZIP cannot be proven malicious, because its content is unseen. | The prompt now asks "Which attachments should be treated as malicious?" | fixed |
| PHISH-A11 | phish-attach / technique reason | medium | Outdated claim: "disk images drop the internet mark". Microsoft patched Mark-of-the-Web propagation into ISO contents in Nov 2022. | Now reads "disk images were used to keep the Mark-of-the-Web off the files inside (unpatched Windows)". | fixed |
| PHISH-A12 | phish-url / L3 defanging | medium | Defanging the subdomain link put `[.]` on the evidence line, so the key domain was "not on the evidence line". This is a checker false positive (see Proposed shared changes). | The subdomain link, which a task asks about, is never defanged. Alternate rows are defanged as before. | fixed (workaround) |
| PHISH-A13 | phish-url / benign | low | Filler options named vendor links absent from Exhibit A (weak distractors). | Filled first with other look-alike links that are in Exhibit A, worded "Link to <host>". Redirects are excluded because their host is the approved partner. Absent vendor links are used only as a last resort. | fixed |
| PHISH-A14 | phish-attach / benign | low | Filler options named files absent from Exhibit A. | The filler now uses malicious messages a gateway rule would flag the same way (encrypted, macro, HTML, executable, disk image), then plain files. Every option is in Exhibit A. | fixed |
| PHISH-A15 | phish-attach / inspect | low | Evidence pointed at an arbitrary row (B:3). | Evidence now points at the HTML rows, or at the e-ticket exception row when there is no HTML file. | fixed |
| PHISH-A16 | phish-attach / explanations | low | Tool output was lower-cased ("pe executable (mz header)", "vba"). | Explanations keep the tool's capitalization. | fixed |
| PHISH-A17 | phish-attach / control | low | Absolute claim: "Attackers send from their own domains, which pass SPF." | Now reads "These senders use their own domains, which can publish SPF records and pass." | fixed |
| PHISH-O1 | phish-attach / malicious | low | `.pdf.exe` and `.iso` are always malicious, so the file name alone answers those items. This is inherent to the techniques (the double extension is the indicator); exceptions cover only macro, archive and HTML types. | none | open (accepted) |
| PHISH-O2 | phish-headers / Exhibit A | low | The Authentication-Results format mixes Microsoft 365 wording (`spf=pass (sender IP is …)`) with Gmail-style `dmarc=fail (p=quarantine)`. | Listed under To verify. | open |

## Consistency and realism fixes

- phish-headers: the origin distractor IP was in no exhibit, and the walkthrough named the scanner IP when it was absent (PHISH-A4). A dkim=pass appeared without a DKIM-Signature (PHISH-A6). Clicked and reset options were in no exhibit in mixed chains (PHISH-A7). Evidence line numbers are now computed (`mxLine`, `arLine`), not hard-coded.
- phish-url: explanations quoted `xn--` domains that were not in the exhibit (PHISH-A1). The registered-task option was in no exhibit (PHISH-A8). At L3 the key of `registered` and `benign` was "not on any evidence line" because of defanging (PHISH-A12). The sso option text was reworded to "Sign-in link to sso.<domain>", so the value no longer starts the option text.
- phish-attach: solver only (technique).

## Solver changes

- phish-headers: origin is the first Received line written by a server in the domain of the Authentication-Results host, whose source address is not private. dmarc is read from the parsed Authentication-Results: both checks passed but are unaligned, or SPF failed with no DKIM; the option is matched by text and the domain named in the option must match. classify maps each recipient to a label (Not delivered / Submitted credentials / Clicked, no credentials / Delivered, no click) from trace and proxy rows, then uses `choiceByLabel`. order reads each step with `classifyAction` (rules/ir.ts) and orders with `lifecycleOrder`, putting evidence first when a step purges.
- phish-attach: technique is read from the analysis text (MZ header, base64 decode, "password:", ISO with shortcut, unsigned VBA) and mapped to the technique label with `choiceByLabel`. The knowledge tasks pick the option text that states the principle; there are no ids.
- phish-url: the registered domain is the last two labels of the host, or of the `url=` target, after un-defanging. Technique comes from the URL's shape: `url=` is a redirect, `xn--` is punycode, `s.<host>/<code>` is a shortener, a company domain as a left label is a subdomain trick, `<brand>-` is combosquatting, anything else is a typo. The label is then mapped with `choiceByLabel`. benign looks up the host named in the option and checks the allow list.

## Content review

| Item | Where used | Confidence | Check against | Action |
|---|---|---|---|---|
| Received headers are prepended, newest first; the first hop your own MX recorded is the trustworthy origin | phish-headers origin | certain | RFC 5321 §4.4, RFC 5322 | kept |
| Received line syntax `from X (Y [ip]) by Z with ESMTPS id …; date` | phish-headers A | likely | RFC 5321 §4.4 | kept |
| ESMTPSA for authenticated submission | phish-headers A | likely | RFC 3848 | kept |
| DMARC passes when SPF or DKIM passes with an identifier aligned (relaxed: same organizational domain) with header From | phish-headers dmarc, solver | certain | RFC 7489 §3.1, §4.2 | kept |
| Authentication-Results field format (`spf=… smtp.mailfrom=…; dkim=… header.d=…; dmarc=… header.from=…`) | phish-headers A | likely | RFC 8601; Microsoft 365 and Gmail header samples | to verify the comment wording |
| DKIM-Signature tags v, a, c, d, s, h, bh, b | phish-headers A | certain | RFC 6376 §3.5 | added |
| p=quarantine published but delivered (phased enforcement) | phish-headers B title | likely | RFC 7489 (pct, local policy) | kept, explained in the exhibit title |
| Link scanners prefetch URLs (false clicks) | phish-headers clicked | certain | vendor docs (Safe Links, URL Defense) | kept |
| POST to the form means credentials submitted | phish-headers reset | likely (inference) | n/a | kept |
| Disabling breached accounts is eradication | phish-headers order | likely | NIST SP 800-61r2 §3.3.4 | stated in the explanations |
| Double extension, HTML smuggling, encrypted archive, ISO with LNK, macro documents | phish-attach | certain | MITRE ATT&CK T1566.001, T1027.006 (HTML Smuggling), T1553.005 (MOTW bypass) | kept; no ATT&CK ids are shown |
| ISO contents and Mark-of-the-Web | phish-attach reason | likely | Microsoft Nov 2022 update (CVE-2022-41091) | reworded |
| Word AutoOpen; Excel Workbook_Open / Auto_Open | phish-attach B | likely | Microsoft VBA docs | fixed |
| PE files begin with MZ | phish-attach B | certain | Microsoft PE format | kept |
| Punycode `xn--` prefix | phish-url | certain | RFC 3492, RFC 5890 | kept; suffixes are illustrative, not real encodings |
| Registered domain = last two labels | phish-url, solver | likely (simplification) | Public Suffix List | true for the reserved suffixes used; to verify wording |
| Defanging hxxps / [.] | phish-url | certain | common practice | kept |

## Wording, absolute statements and terminology

- Order prompt: states IR-3, IR-1 and IR-6. Hint "Lessons learned always come last" changed to "Which step makes the list of affected accounts final?"
- Origin prompt: states the forgery rule.
- "Which attachments are malicious?" changed to "should be treated as malicious".
- MOTW claim softened (PHISH-A11). SPF claim softened (PHISH-A17).
- Walkthrough wording no longer names CDN or tracker links when they are absent.
- Explanations no longer lower-case tool output, and technique labels keep "URL".

## Added tasks

None (each template already has a classify or match task, a false-positive triage task and, in phish-headers, an IR ordering task).

## To verify

1. Authentication-Results comment wording: Microsoft 365 writes `spf=pass (sender IP is x.x.x.x)`; check whether `dmarc=fail (p=quarantine)` matches any real MTA, or use `action=quarantine` (Microsoft) or `(p=QUARANTINE sp=… dis=…)` (Google).
2. NIST SP 800-61r2 §3.3.4: eradication includes "disabling breached user accounts" (used to order the password reset after containment).
3. MOTW: confirm the Nov 2022 Windows update stopped ISO/IMG contents from losing Mark-of-the-Web.
4. Excel macro auto-run names: Workbook_Open (ThisWorkbook) and Auto_Open.
5. RFC 7489 relaxed alignment uses the organizational domain (the Public Suffix List). The templates approximate it with the last two labels, which is correct for `.example`, `.test`, `.invalid` and `example.com`.

## Proposed shared changes

1. `shared/pbq/audit/consistency.ts` `evidenceSupportProblems`: normalize defanged text in the evidence the same way `visibleCorpus` does (`.replace(/\[\.\]/g, '.').replace(/\bhxxp/g, 'http')` on `evText`). Today a defanged evidence line fails the check even though it carries the key. phish-url works around this (PHISH-A12).
2. `shared/pbq/rules/ir.ts`: `classifyAction` maps "Reset passwords…" to `remove-persist`, whose IR_ACTIONS text is "Remove the persistence mechanism and the dropped files". Proposal: add an action `reset-creds` ({ text: 'Reset passwords and revoke sessions for affected accounts', phase: 'eradicate' }) with pattern `/^(reset passwords|revoke all sessions)/i`, so the table names credential resets explicitly. Document in docs/pbq-rules.md that resetting credentials stolen through a contained source counts as eradication (NIST 800-61r2 §3.3.4). Note: today `/^(disable \S+ and block|revoke all sessions)/` maps "revoke all sessions" to the containment action `disable-account`; decide one phase for it.
3. `shared/pbq/concepts.ts` `received-chain`: "The first external hop that your own servers recorded" is right. Suggest adding "lines below it were written by servers you do not control and can be forged".

## Version bumps

- phish-headers: 5 → 6
- phish-attach: 4 → 5
- phish-url: 4 → 5

## Objective coverage notes

- 1.3 Email analysis: Header, Impersonation, DKIM, DMARC, SPF, Embedded links (phish-headers, phish-url). File analysis (phish-attach, sandbox output).
- 1.2 Other: Social engineering attacks, Obfuscated links (phish-url: punycode, redirects, shorteners).
- 2.3 Validation: True/false positives (scanner prefetches, approved exceptions, look-alike rule hits).
- 3.2 / IR lifecycle: containment, eradication and post-incident ordering (phish-headers order).
- Gaps that would suit a PBQ: impersonation via display name or Reply-To mismatch (Reply-To is shown but no task asks about it); a WHOIS or domain-age lookup for a look-alike domain (1.3 DNS/IP reputation); hash lookup of an attachment in a VirusTotal-style table (1.3 File analysis: Hashing).
