# PBQ audit: webapp (web-attacks, web-idor, web-remed)

Scope: `shared/pbq/templates/webapp/` (accessLog.ts, idor.ts, remediation.ts). Checks run: `npx tsx scripts/pbq-audit.ts --template web-attacks,web-idor,web-remed --seeds 100 --no-write` gives 0 findings, using the stricter checker from `claude/kind-franklin-xc09kf`. `PBQ_SEEDS=150` template tests pass. None of these templates is mixable.

## Ambiguity findings

| ID | Template / task | Severity | Finding | Fix | Status |
|---|---|---|---|---|---|
| WEB-A1 | web-remed / first | high | "Which finding should be fixed first?" had two problems. Real findings can tie on CVSS (IDOR and CSRF are both 6.5), so two options were equally defensible. The top-scoring finding could also be the vendor-module finding that cannot be changed until next quarter. | The prompt now states the scope: the developers can change everything except /vendor-module, and every finding is on the same internet-facing app, so VM-5 decides. The vendor finding is always offered as a VM-6 distractor. Real findings that tie with the key are left out of the options. Explanations cite VM-1, VM-5 and VM-6. | fixed |
| WEB-A2 | web-remed / owasp | high | Clickjacking: OWASP 2021 maps CWE-1021 to A04 Insecure Design, but A05 Security Misconfiguration explicitly covers missing security headers, so both categories are defensible. | The clickjacking finding is never asked. | fixed |
| WEB-A3 | web-remed / owasp | medium | Missing cookie flags vs Cryptographic Failures: a missing Secure flag means cleartext transmission (CWE-319 sits in A02), so that distractor is arguable. | Cryptographic Failures is not offered when the cookie finding is asked. | fixed |
| WEB-A4 | web-remed / interim | medium | "WAF virtual patch" was the key for every vendor finding, but a WAF cannot enforce object ownership (IDOR) or add anti-CSRF tokens. | For IDOR and CSRF the key is "Disable the <path> feature until the vendor fix ships; track it" (VM-6 names disabling the feature). The others keep the WAF virtual patch. The prompt now says the module cannot be patched until next quarter. | fixed |
| WEB-A5 | web-idor / client | medium | Giveaway: Exhibit B said invoice N "belongs to the account that signed in from <attacker IP>", the only client IP besides the monitor. | Exhibit B is now "API notes and account lookup" with two account rows (the attacker and another customer who is in the log), in seeded order. | fixed |
| WEB-A6 | web-idor / client | medium | Distractor IPs (users[1] or users[2]) sometimes appeared in no exhibit. | Noise always includes both other customers, and options come only from clients present in the log. | fixed |
| WEB-A7 | web-idor / benign | medium | Absent-decoy options used addresses that appear in no exhibit (e.g. "198.51.100.222 requesting /api/invoices?page=1, 2, 3"). | Absent decoys are offered under the address of a customer who is in the log, so the traffic itself has to be checked. | fixed |
| WEB-A8 | web-attacks / sources | medium | The distractor users[1] sometimes appeared in no exhibit. | The first noise lines come from each customer, and options are only sources that are in the log. | fixed |
| WEB-A9 | web-remed / variants | low | The variants list omitted `vendor-frame`. | Added. | fixed |
| WEB-A10 | web-remed / fixes, falsepos | low | Explanations lower-cased fix names ("anti-csrf", "csp") and quoted a truncated evidence fragment ("…: is returned unencoded in the page"). | Fix names keep their case and gain a one-line why per fix. The falsepos explanation quotes the full evidence. | fixed |
| WEB-A11 | web-attacks / fix, trav | low | Absolute wording: "can never change the SQL structure", "attackers can bypass with encoding", "Never judge success by status code alone". | Now "cannot change", "can often bypass with encoding or other keywords", "Do not judge…". | fixed |
| WEB-A12 | web-remed / falsepos | low | The fp-waf explanation implied there was no vulnerability, when the evidence only shows that the scanner proved nothing. | Now reads "the response is the WAF block page, not a database error, so the scanner’s evidence shows no injection". | fixed |
| WEB-O1 | web-remed / falsepos | low | "False positive" for the WAF-blocked SQLi: the flaw behind the WAF is untested. The key holds only in the sense that the scanner's evidence does not support the finding. | Wording scoped to the evidence (WEB-A12). | open (accepted) |
| WEB-O2 | web-attacks / xss | low | The prompt asserts that the payload was reflected, which the log cannot show (200 with a normal size). The fact is given in the prompt. | none | open (accepted) |
| WEB-O3 | web-idor / benign | low | An absent-decoy option is answered by "no such traffic in Exhibit A", which is a search rather than judgment. | Kept as one option at most; every option address is now in the log. | open |

## Consistency and realism fixes

- web-attacks: an option IP was in no exhibit (WEB-A8).
- web-idor: client option IPs and benign option addresses were in no exhibit (WEB-A6, WEB-A7). The count task evidence now includes the client's own-invoice line and its account row in Exhibit B.
- web-remed: no audit findings. The solver was converted.

## Solver changes

- web-attacks: parses the combined log and decodes paths. classify maps the payload syntax (script/onerror, `../`, UNION / `' OR '1'='1` / trailing quote) to a label via `choiceByLabel`. The knowledge tasks (fix, xss) match the option that states the root-cause fix. sqli, trav and sources were already text-based.
- web-idor: finds the enumerating client from distinct `/api/invoices/<n>` IDs. The invoices that client owns are read from its account-lookup row in Exhibit B. count is the client's 200s for invoices it does not own. flaw, fix and detect match option text.
- web-remed: false positives are read from the evidence (encoded output, WAF block page, frame header on a JSON endpoint). fixes maps each finding title through a remediation table to the fix label (`choiceByLabel`). interim reads each option with `classifyInterim` (rules/vuln.ts) and applies `interimVerdict`. first takes the highest CVSS among options that are real and outside the vendor path (read from Exhibit B) and reports a problem on a tie. owasp maps the title to its OWASP 2021 category through a table.

## Content review

| Item | Where used | Confidence | Check against | Action |
|---|---|---|---|---|
| Apache/nginx combined log format (`ip - - [dd/Mon/yyyy:hh:mm:ss +zzzz] "GET path HTTP/1.1" status size "referer" "ua"`) | web-attacks, web-idor | certain | Apache mod_log_config, nginx log_format combined | kept |
| sqlmap user agent `sqlmap/1.7.2` | web-attacks | likely | sqlmap docs (default UA is `sqlmap/<ver> (https://sqlmap.org)`) | to verify; the exact default UA string is longer |
| Status vs size reasoning (WAF 403 block page, 500 on quote, large 200 = UNION data) | web-attacks | certain (as scenario logic) | n/a | kept |
| Parameterized queries fix SQLi; output encoding fixes XSS; CSP, WAF and length limits are compensating | web-attacks, web-remed | certain | OWASP Cheat Sheets (SQLi Prevention, XSS Prevention) | kept |
| IDOR = missing object-level authorization; fix = server-side ownership check | web-idor | certain | OWASP API1:2023 BOLA, OWASP Top 10 A01 | kept |
| OWASP Top 10 2021: XSS under A03 Injection; IDOR, CSRF (CWE-352) and path traversal (CWE-22) under A01; SSRF under A10; missing cookie flags (CWE-614/1004) under A05 | web-remed owasp | likely | OWASP Top 10 2021 category CWE lists | to verify CWE-352, CWE-22, CWE-614 and CWE-1004 placement |
| Clickjacking CWE-1021 under A04 Insecure Design | web-remed (no longer asked) | likely | OWASP Top 10 2021 A04 list | neutralized (WEB-A2) |
| CVSS scores 9.8 / 6.1 / 6.5 / 6.5 / 4.3 / 8.6 / 7.5 / 4.3 | web-remed A | likely (typical, no vectors shown) | FIRST CVSS v3.1 calculator | kept; the exhibit shows no vectors, so no claim is checkable |
| Anti-CSRF tokens and SameSite cookies; Secure and HttpOnly flags; frame-ancestors or X-Frame-Options; outbound allow-list for SSRF; canonicalize paths for traversal | web-remed fixes | certain | OWASP Cheat Sheets | kept |
| JSON-only endpoint without X-Frame-Options is not clickjackable | web-remed fp-frame | likely | OWASP Clickjacking Defense Cheat Sheet | kept |
| A WAF cannot enforce object ownership or CSRF tokens | web-remed interim | likely | general practice | stated in an explanation |
| VM-1, VM-5, VM-6, VM-7, VM-8 | web-remed | n/a (project rule table) | docs/pbq-rules.md | cited |

## Wording, absolute statements and terminology

- WEB-A11 softenings. The interim prompt states that the vendor fix arrives next quarter. The first prompt states its deciding facts (scope, same exposure).
- The detect explanation in web-idor no longer says "dozens of distinct IDs" (runs are 6-12): it now reads "a fast run of distinct IDs from one session".
- The web-idor walkthrough no longer names decoy types that are absent.
- "Compensating control" is used consistently for WAF rules, CSP and disabling the feature.

## Added tasks

None. web-remed already has "choose the fix from a table" and "prioritize from scan output"; web-attacks has "classify log lines"; web-idor has a terminal count.

## To verify

1. OWASP Top 10 2021 CWE mappings: CWE-352 (CSRF) and CWE-22 (path traversal) in A01; CWE-614 and CWE-1004 (cookie flags) in A05; CWE-1021 in A04.
2. sqlmap's default User-Agent string (the exhibit shows `sqlmap/1.7.2`; the real default may include ` (https://sqlmap.org)`). Consider showing the full form.
3. Typical CVSS v3.1 base scores used for each finding class (no vectors are shown, so this is realism only).

## Proposed shared changes

1. `shared/pbq/rules/vuln.ts` `INTERIM_WORDING`: the compensate pattern already accepts `^disable the`. Suggest documenting in docs/pbq-rules.md (VM-6) that a WAF virtual patch is not a valid compensating control for authorization flaws (IDOR, CSRF), where disabling the feature is.
2. `shared/pbq/concepts.ts` `compensating-control`: suggest adding "a WAF cannot enforce authorization, so for access-control flaws restrict or disable the feature".
3. `shared/pbq/concepts.ts` `web-remediation`: no change needed. It matches the fix table.

## Version bumps

- web-attacks: 3 → 4
- web-idor: 2 → 3
- web-remed: 3 → 4

## Objective coverage notes

- 2.4 Recommend controls: Cross-site scripting (reflected), Injection flaws, Directory traversal, Broken access control, Cross-site request forgery, Server-side request forgery, Security misconfiguration, Insecure design (web-remed, web-attacks).
- 2.5 Compensating control, Exceptions (silent acceptance as a distractor), Secure coding best practices: output encoding, parameterized queries, session management (cookie flags).
- 2.3 Validation: True/false positives (scanner findings, apostrophe search, approved scanner); prioritization by CVSS.
- 1.2 Application-related: Application logs, Anomalous activity (IDOR enumeration).
- Gaps that would suit a PBQ: Persistent (stored) XSS evidence; LFI/RFI in an access log (2.4); a broken authentication or credential-stuffing pattern against /login (2.4 Identification and authentication failures); an OWASP ZAP or Burp-style finding with request and response evidence to read.
