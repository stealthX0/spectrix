# Review: Phishing investigation dashboard (`/phishing`)

This is an independent review of the phishing investigation feature at commit `432178e`. It covers the UI in `src/pages/phishing/*`, the engine in `shared/phishing/*`, the endpoints in `worker/api/phishing/*` with their shared Worker libraries, the IPQS relay, and the tests. I checked every claim against the code and by running it. I did not change any source code. Throwaway scripts lived in `/tmp/rev/`, outside the repository. No real API keys, live malicious URLs or real providers were used: provider answers were mocked with `mockFetch` / `jsonRes` / `ctxFor`, and every domain is a `.example` name or a documentation IP. Date: 2026-11-26.

## 1. Summary

The engineering is careful:

- The parser stays fast on hostile input.
- The SSRF guard rejects every encoding trick I tried.
- Message-derived text reaches the page only as React text.
- Failed and skipped lookups show up as visible steps.
- The IPQS relay compares its secret in constant time.
- Exports are defanged.
- Typecheck and all 1,603 tests pass.

The weak part is the **verdict**. It is 100% right on its own corpus, but on new samples it is wrong in both directions, and the dashboard presents that verdict with more certainty than the evidence supports.

Top 5 issues:

1. **An attachment marked `Content-Disposition: inline` is never analysed (High, F-01).** It is also left out of coverage and out of the attachment count. An inline `update.exe` comes out as **Likely legitimate, risk 0, confidence 98% (high), coverage 100%**. The sender chooses the disposition.
2. **A brand mention plus a host-level Pulsedive rating gives "Malicious" (High, F-02).** The rule `impersonation_with_bad_destination` accepts a *related* (host-level) threat-intel rating together with a *medium* impersonation finding. Example: a partner e-mail that mentions "Microsoft 365", where Pulsedive rates the sender's own domain high, is **Malicious, risk 85**. The same mail without the rating is Likely legitimate or Suspicious.
3. **Common techniques are cleared with high confidence (High, F-03).** I wrote 15 attack samples: 7 came out *Likely legitimate* (confidence 85–98) and 6 *Inconclusive*. The cleared ones: callback / TOAD scams, thread hijack with a OneDrive link, HTML smuggling, an SVG with a script, a `.ics` invite with a link, an ISO attachment and the inline exe. Mixed-script display names and two-mailbox `From` headers also get through (F-07, F-08).
4. **One investigation uses up shared quotas that every user depends on (Medium, F-04).**
   - The link stage alone uses **all 4 VirusTotal requests of the minute** for the whole deployment, which starves the same investigation's own attachment hash lookups.
   - It makes **21 KV writes**, so the free 1,000 a day lasts about 47 investigations.
   - One client can spend the global IPQS daily budget (35) in 35 requests.
5. **The data flows do not match the docs, and the wording overclaims (Medium, F-06 and F-10).**
   - "Open in graph" copies the **subject, attachment file names and full URLs with their tokens** into the graph store (IndexedDB when saving is on). The code comment and the button tooltip say no message text is copied.
   - Every *Likely legitimate* result still shows a "Threat Type" (23 of 23 corpus samples).
   - Confidence of 98% "high" is shown on cleared phishing.
   - The "not a guarantee" disclaimer is the least legible text on the page (contrast 3.3:1 at 11 px).

**Would I ship it as is? No.** F-01 and F-02 are each about a one-line rule change with a regression test, and F-10 is mostly wording. Fix those before analysts rely on the green and red banners. F-03 needs new rules (section 4), and some of them are cheap: TOAD, SVG/HTML script, `.ics` links.

## 2. Scope and method

### Baseline

| Step | Result |
| --- | --- |
| `npm ci` | needed first: `node_modules` was missing (`tsx: not found`) |
| `npm run typecheck` | **pass** (browser and Worker tsconfigs) |
| `npm test` | **pass: 1,603 tests, 338 suites, 0 failures**, about 16 s |
| `npm run calibrate:phishing` | 81/81 agreement, 0 bad samples cleared |
| `npm audit --omit=dev` | 0 vulnerabilities |
| `npm audit` (all) | 1 moderate (esbuild ≤0.24.2 via vite 5, dev server only) |

### What I ran (all in `/tmp/rev/`, deleted with the container)

- `adv.mts`: 23 author-written adversarial samples (15 false-negative and 8 false-positive scenarios). They run through the real `parseSubmission` → `computeVerdict`, with `SENDER_DONE` / `LINKS_DONE` standing in for completed, clean lookups.
- `fp2.mts`: the false-positive cases again, with findings built by the production mapper `signalFinding()` (`shared/phishing/urlTriage.ts:453`), so exactness and reliability match what the Worker emits.
- `hdr.mts`: header forgery: duplicate Authentication-Results, a receiver that adds no AR, forged internal-M365 markers, a two-mailbox `From`, `FROM :` spelling, RFC 2047 and Cyrillic display names.
- `sens.mts`: calibration sensitivity: all numeric `POINTS` scaled ×0.8–1.2, thresholds moved ±2, and a "drop the strongest finding" mutation.
- `kv.test.ts` (`node:test` with `mockFetch` / `ctxFor` and a counting KV): KV writes and budgets used by `/api/phishing/urls`, and IPQS budget drain through `/api/phishing/sender`.
- `exp.mts`: Markdown, ticket and JSON export with hostile subject and display names, plus `defangText` on IDN, full-width and ideographic dots, ZWSP and IPv6.
- `graph.mts`: what `handoffInvestigation` puts in the graph.
- `dos.mts` and `nest.mts`: parser timing on hostile shapes (deep nesting, 5,000 parts, 100 KB folded header, pathological link, e-mail and domain text, QP and base64 bombs).
- `ip.ts`: `classifyIP` / `parseIP` and WHATWG URL canonicalisation for SSRF edge cases.
- `tt.mts`: the dashboard's `threatType` logic over the corpus.
- `dig.mts`: brute-forcing the calibration-record indicator digest.
- A temporary tsconfig that typechecks `tests/phishing-*.test.ts`. I created it in the repo, ran it, and removed it straight away.
- WCAG contrast ratios for the dashboard colours, computed from the CSS tokens in `src/index.css`.

### What I could not test

- **Real providers** (VirusTotal, Pulsedive, IPQS and others) and how often real hosts get a Pulsedive "high" rating. F-02's real-world frequency is therefore *Likely*. The rule behaviour itself is *Verified*.
- **The public phishing / ham corpus** from the calibration doc. It is third-party data and is not in the repository. I could not re-measure the earlier "197 of 300 phishing cleared" result, so section 4 reasons about what the code changes closed.
- **The app in a browser.** The API needs `SESSION_SECRET` and a running Worker. Layout, print and keyboard findings come from code traces and CSS, not screenshots.
- **The Workers runtime itself:** CPU-time accounting, the behaviour of a request that is cut short, and KV eventual consistency.
- **Exchange Online's real header stripping.** The internal-M365 analysis relies on Microsoft's documented behaviour.

## 3. Findings

### High

**F-01: An attachment marked `Content-Disposition: inline` is never analysed, never counted and never shown as a gap.** Status: Verified.

**Location:**
- `shared/phishing/mime.ts:197`: `inline: p.disposition === 'inline' || …`, for any content type.
- `shared/phishing/attachments.ts:393-394`: the part gets `not_applicable`, "Embedded image or signature part; not analysed as an attachment".
- `shared/phishing/verdict.ts:166`: coverage only looks at `!inline` attachments.
- `src/pages/phishing/InvestigationDashboard.tsx:254`: the "Attachments" count leaves inline parts out.

**What is wrong:** the sender controls the disposition. An executable, HTML page or archive sent as `inline` skips static analysis and hash reputation, does not count toward coverage, and is not shown in the attachment count. Outlook still lists non-image inline parts as attachments.

**Evidence (`adv.mts`, FN15):** `multipart/mixed` with `update.exe` (`MZ` header) and `Content-Disposition: inline`, body "Install the attached security update.":

```
got=likely_legitimate risk=0 conf=98/high cov=1  atts=update.exe(inline)  findings: none
```

**Impact:** a reliable bypass. The most dangerous file in the message produces the greenest possible result.

**Fix:** treat a part as inline only when it is an image (`image/*`, checked against the content-sniffed type) **and** it is referenced by a `cid:` in the HTML body. Analyse everything else as an attachment. Never let an inline image reduce coverage, but count it as `content_image_only_body` context. Add a test where an inline `.exe`, `.html`, `.zip` and `.svg` are each analysed and counted.

**Effort:** S.

---

**F-02: `impersonation_with_bad_destination` turns a brand mention plus a host-level Pulsedive rating into Malicious.** Status: Verified (rule behaviour). Likely (real-world frequency).

**Location:**
- `shared/phishing/verdict.ts:285`: `strongDestination` accepts `exactness === 'related'` and includes `url_threat_intel_rating` and `url_dns_blocked`.
- `verdict.ts:289`: any medium impersonation finding is enough.
- `shared/phishing/urlTriage.ts:424`: `pd-risk` is always `related` with medium reliability, because Pulsedive rates the URL *or its host*.

**Evidence (`fp2.mts`, findings built by `signalFinding`):**

| Sample | Without the rating | With Pulsedive "high" (related) |
| --- | --- | --- |
| Partner mail "Your Microsoft 365 licence renewal" from `partner-cloud.example`. The real content rules emit `content_brand_impersonation` (medium). Rating on the **sender's own domain link** | Likely legitimate | **Malicious 85**, `impersonation_with_bad_destination` |
| Reseller webinar, display name "Microsoft Teams Webinars", tracking link on an ESP host | Suspicious 36 | **Malicious 85** |

The Pulsedive finding counts for only 6.7 points, but the rule overrides the score. Every message has at least one such link, because the parse stage always adds the sender domain as a link (`docs/phishing-investigation.md` "Sender domain as a link").

**Impact:** a false "Malicious Email Detected" banner. The recommended actions then tell the analyst to block the sender, purge the message from every mailbox and reset passwords. Pulsedive host ratings on shared ESP, CDN and tracking domains are common.

**Fix:**
- Require `exactness === 'exact'` in `strongDestination`, or a `related` finding with high reliability (`url_host_listed` from URLhaus online).
- Take `url_threat_intel_rating` out of `CONFIRMING` altogether. It can never be exact (see F-12).
- Require the impersonation finding to be **high**, or the flagged link to be the call to action or a form.
- Never let the synthetic `sender` link satisfy the destination half.
- Add the two rows above as corpus samples with `expect: ['suspicious', 'likely_legitimate']`.

**Effort:** S.

---

**F-03: Common phishing techniques are cleared as "Likely legitimate" with high confidence.** Status: Verified (author-written samples; see section 4 for the full table).

**Location:** content rules `shared/phishing/content.ts`, static analysis `shared/phishing/attachments.ts:281-300` (HTML only checks for password fields or external forms), link handling `urlTriage.ts`, and the verdict's clearing rule `verdict.ts:314`.

**Evidence (`adv.mts`):**

| Sample | Verdict | Confidence | Coverage |
| --- | --- | --- | --- |
| FN01 Callback / TOAD: "Norton renewed $499.99, call +1 (808) 555-0142", Gmail sender, no link | Likely legitimate, risk 0 | 98 high | 100% |
| FN02 The same from a random domain with a "Geek Squad" display name | Likely legitimate, risk 0 | 98 high | 100% |
| FN09 Reply from a compromised partner ("RE: Q3 invoice…") with a OneDrive download link | Likely legitimate, risk 3 | 95 high | 100% |
| FN10 HTML attachment that builds and downloads a file with `atob` + `Blob` + `a.download` (HTML smuggling) | Likely legitimate, risk 13 | 85 high | 100% |
| FN11 SVG attachment with `<script>window.location=…</script>` | Likely legitimate, risk 9 | 89 high | 100% |
| FN12 `.ics` attachment whose DESCRIPTION holds a sign-in link | Likely legitimate, risk 0 | 98 high | 100% |
| FN14 `Shipping_Docs.iso` | Likely legitimate, risk 9 | 89 high | 100% |
| FN15 inline `update.exe` (F-01) | Likely legitimate, risk 0 | 98 high | 100% |

**Impact:** these are the techniques a Microsoft 365 analyst sees most often in user reports. In all of them the green banner and "98% (high)" are wrong. The in-sample result (81/81) hides this.

**Fix:** see section 4 and plan items 3–6. In the meantime, stop showing high confidence for Likely legitimate when the message has an attachment of a dangerous type, a phone number with payment or renewal wording, or a link to a file-sharing host (F-10).

**Effort:** M overall. The TOAD, SVG/HTML-script and `.ics` rules are S each.

### Medium

**F-04: One investigation uses up shared provider and KV budgets, and one client can drain IPQS for everyone.** Status: Verified.

**Location:**
- `worker/_lib/ratelimit.ts:170-221`: global budgets, one KV `put` per window per provider.
- `worker/api/phishing/urls.ts:112-127`.
- `src/pages/phishing/hooks.ts:137-151` (`MAX_FULL_LOOKUPS = 4`).
- `worker/middleware.ts:67-69`: the per-client limiter is per isolate.

**Evidence (`kv.test.ts`, counting KV, every provider mocked):**

```
KV puts for the 4 link requests: 21   keys: openphish:day safebrowsing:day virustotal:min virustotal:day urlscan:min urlscan:day
VirusTotal per-minute budget used by one investigation: 4 of 4
IPQS refused after 35 calls from ONE client: "Daily request budget reached (35/day)"
```

**Impact:**
- **VirusTotal.** During that minute, every other user's VirusTotal URL, IP and file lookups are skipped, and so are this investigation's own attachment hash lookups, which run in parallel. A skipped VirusTotal hash check is visible, but it lowers coverage and can force Inconclusive.
- **KV writes.** About 47 investigations a day use up the free 1,000 KV writes. After that the counters fall back to per-isolate memory, the budgets stop being shared, and the real upstream quotas can be exceeded. That risks throttled or suspended keys. The docs say "about one write per provider call, well inside the free 1,000 writes a day for normal use".
- **IPQS.** `/api/phishing/sender` costs 2 units, and the per-client limit is 120 units a minute per isolate. One session can therefore exhaust the global IPQS budget in well under a minute. Everyone then falls back to UserCheck for the rest of the UTC day.

**Fix:**
- Give each budget a per-client share: key the daily counter by `cf-connecting-ip` as well as globally, for example at most 10 IPQS calls per client per day.
- Reserve VirusTotal capacity for attachments: one VirusTotal slot per minute held for `/api/file/hash`, or have the link stage skip VirusTotal when an attachment lookup is pending.
- Batch the per-minute and daily counters into one KV key per provider to halve the writes.
- Correct the doc's write estimate.

**Effort:** M.

---

**F-05: The Markdown export carries raw HTML and Markdown links from the subject, display name and check text.** Status: Verified.

**Location:** `shared/phishing/report.ts:337` (`mdCell` escapes only `|` and whitespace), used for the Subject, From, check label, result and detail cells (`report.ts:350,383`).

**Evidence (`exp.mts`):** subject `<img src=x onerror=alert(1)> [Reset now](javascript:alert(document.domain))`, display name `IT <b>Desk</b>`:

```
| Subject | <img src=x onerror=alert(1)> [Reset now](javascript:alert(document[.]domain)) gnp[.]exe =HYPERLINK("hxxp:/…
From display: "IT <b>Desk</b>"
```

`defangText` only breaks dots, so a `javascript:` link without a dot passes unchanged. `mdText` (used outside tables) does escape `[]<>`. Ticket text and JSON are inert. Bidi overrides are stripped correctly (no U+202E survived).

**Impact:** the Markdown file is meant to be pasted into tickets, wikis and chat. A renderer that allows inline HTML or `javascript:` links (some internal wikis, older ServiceNow / Confluence Markdown plugins, desktop editors) would render attacker HTML or a clickable link.

**Fix:** have `mdCell` apply the same escaping as `mdText` (`\ ` `` ` `` `* _ { } [ ] < > # !`) as well as `|`, or wrap message-derived values in inline code. Add a test feeding `<img onerror>`, `[x](javascript:…)` and `![](//…)` through every field.

**Effort:** S.

---

**F-06: "Open in graph" copies the subject, attachment file names and full tokenised URLs, which the docs and the UI say it does not.** Status: Verified.

**Location:**
- `shared/graph/normalize/phishing.ts:43-44`: subject as the entity label and `attrs.subject`.
- `phishing.ts:67`: full URLs.
- `phishing.ts:69`: `attrs.name` = attachment file name.
- `src/pages/phishing/InvestigationDashboard.tsx:159`: investigation title = subject.
- The file header comment (`phishing.ts:1`: "never body text, links or header values").
- The tooltip at `InvestigationDashboard.tsx:482`: "Message text is not copied".

**Evidence (`graph.mts`):**

```
title: Anna - your confidential salary review and termination notice
message attrs {"subject":"Anna - your confidential salary review and termination notice", ...}
url     "https://hr-portal.example/review?user=anna.k%40corp.example&otp=839201"
hash    attrs {"name":"Anna Kowalski - salary review 2027 CONFIDENTIAL.pdf"}
```

**Impact:**
- With graph saving on, the IndexedDB store keeps subjects, recipients' addresses inside URLs and one-time tokens.
- The graph's JSON export keeps indicators *live* (by design).
- `docs/phishing-investigation.md` §2 says the subject and file names are never stored.

**Fix:**
- Keep the subject only in memory, or store `messageDigest` plus a 40-character truncation that the analyst can opt into.
- Strip query strings and fragments from URL entities, or drop parameters that look like tokens, e-mail addresses or OTPs.
- Store file names only as their extension plus a hash.
- Correct the comment, the tooltip and §2.
- Extend `tests/phishing-hardening.test.ts` to assert that the hand-off holds no subject, query string or file name.

**Effort:** S–M.

---

**F-07: A `From` header with two mailboxes shows the first one as the sender, with no finding.** Status: Verified.

**Location:** `shared/phishing/forensics.ts` address parsing (`addresses.from[0]` is used everywhere). Identity analysis in `parse.ts:158-165`. `InvestigationDashboard.tsx:245`.

**Evidence (`hdr.mts`, H5):** `From: "PayPal" <service@paypal.com>,\n\t<attacker@evil.example>` with DMARC pass for `evil.example`:

```
from=PayPal<service@paypal.com> | <attacker@evil.example>   verdict=inconclusive risk=22
findings=auth_conflict(medium) spf_domain_mismatch(low) content_credential_request(low)
```

The dashboard's "From" shows `service@paypal.com`. No `multiple_from_headers` is raised. The brand check passes because paypal.com owns "PayPal".

H6 is a variant: a second header spelled `FROM : …`. It is silently dropped, and the result is Likely legitimate.

**Impact:** a known display trick (several mail clients show only the first mailbox) is shown to the analyst as the sender.

**Fix:**
- Raise `multiple_from_headers` (or a new `from_multiple_mailboxes`) whenever `From` holds more than one mailbox, or a header name matches `/^from\s*$/i` more than once.
- Use the DMARC `header.from` domain as the sender identity when it differs from `from[0]`.

**Effort:** S.

---

**F-08: Mixed-script brand names in the display name are not detected.** Status: Verified.

**Location:** the display-name brand check in `shared/phishing/brand.ts` / `sender.ts` (`analyzeIdentity`).

**Evidence (H8):** `From: "Міcrosoft Support" <alerts@evil.example>` (Cyrillic `М` and `і`), authenticated for evil.example, body "verify your password": **Likely legitimate, risk 8**. The ASCII "PayPal Security" (encoded as RFC 2047) is caught (`display_name_brand_spoof`).

**Impact:** a classic evasion of display-name rules. The calibration doc already lists "styled" maths letters as a known gap. Cyrillic and Greek mixing is handled for body text (`content_text_obfuscation`) but not for the display name.

**Fix:** fold confusables (Unicode TR39 skeleton: Cyrillic, Greek and Mathematical Alphanumeric to Latin) before brand matching. Raise `display_name_brand_spoof` at high severity when folding was needed to match.

**Effort:** S.

---

**F-09: Passing authentication suppresses risk signals, which breaks invariant 3.** Status: Verified (code trace).

**Location:**
- `shared/phishing/sender.ts:138`: the browser sends `authenticated: true` when From is authenticated.
- `sender.ts:307-309`: `sender_address_fraud_score` is demoted to `info` ("not counted").
- `verdict.ts` `SENDER_CORROBORATION`: a fraud score of medium or more is one of the BEC high-risk corroborators.
- `sender.ts:258`: misspelt-domain hints are dropped as well.

**What is wrong:** `docs/phishing-calibration.md` and the task invariant say "passing authentication never lowers risk". Here, an authenticated sender loses up to 6 points and can lose the `bec_pattern` high-risk flag. Compromised partner accounts are exactly the case where authentication passes and IPQS sees recent abuse.

**Impact:** fewer high-risk BEC calls for account-takeover mail.

**Fix:** keep the finding at its severity when the address is authenticated, and add "authenticated, so the mailbox is real and possibly compromised" to its detail. If the false-positive concern was automated mailboxes, keep the `automated` exception only. Add a property test: flipping the auth result to pass never lowers risk and never removes a finding's severity.

**Effort:** S.

---

**F-10: The dashboard wording overclaims.** Status: Verified.

**Location:** `InvestigationDashboard.tsx:36-79` (titles and colours), `:276-281` (threat type), `:419-424` (confidence and coverage), `:491` (disclaimer), and `verdict.ts:457-459` (confidence formula for Likely legitimate).

**Evidence:**

1. **Threat Type on clean mail.** `threatType` picks the highest-scoring *active* dimension even when every score is 0 (`tt.mts`): *likely_legitimate → "Sender Spoofing" 16, "Social Engineering" 6, "Suspicious Infrastructure" 1*. So 23 of 23 clean corpus samples show a threat type.
2. **"Confidence 98% (high)" on Likely legitimate** (`35 + 15 × margin + 40 × coverage + 8`). FN01 (TOAD), FN12 and FN15 all show 98% high. Confidence is driven mainly by coverage, which counts checks, not which threat types the rules can see.
3. **"Coverage 100%" while an attachment was never inspected** (F-01). The tooltip says "Share of the planned checks that returned an answer".
4. **"Malicious Email Detected" in red, against "Likely Legitimate Email" in green with a check glyph.** The engine says "not a safety guarantee", but that caveat appears only in the 11 px footer (`text-faint`, **3.45:1** on `bg` and **3.26:1** on the panel, below WCAG AA 4.5:1). Green and a check mark read as "safe", which goes against invariant 4.
5. **The high-risk Suspicious headline** ("handle it as a likely attack") sits on the same yellow as ordinary Suspicious. That part is fine.

**Impact:** analysts anchor on the banner, the colour and "98%". Combined with F-03, the UI confidently clears phishing.

**Fix:**
- Show "Threat type" only for Suspicious and Malicious, and only when the top dimension scores above 0. Otherwise show "None identified".
- Rename the Likely legitimate title to "No threat indicators found". Use a neutral or teal tone and an info glyph instead of the check mark.
- Move the caveat into the banner subtitle in `text-muted` (5.9:1).
- Cap Likely legitimate confidence at "medium" when the message has an attachment, a file-sharing link, a phone number or a reply thread.
- Show coverage per area ("Attachments: 0 of 1 inspected").

**Effort:** S.

---

**F-11: Print / "Save as PDF" prints only the active tab, plus the tab bar.** Status: Verified (code trace). Not rendered.

**Location:** `InvestigationDashboard.tsx:405-466` renders only `activeTab`. `src/styles/phishing.css:104-110` hides `.ph-tablist`, but the dashboard's tab bar does not use that class (`:387`). `ExportBar.tsx:67` calls `window.print()`.

**Impact:** a PDF made from the Overview tab has no findings, checks or indicators. The analyst believes they attached the evidence. `ReportView` (used by the history panel) already renders the whole report.

**Fix:** have "Print / save as PDF" render `ReportView` in a print-only container (`hidden print:block`) and hide the interactive dashboard in print.

**Effort:** S.

### Low

**F-12: `independent_confirmation` can come from a domain-level DNS block plus one urlscan verdict.** Status: Verified.

**Location:** `verdict.ts:269,288`. `urlTriage.ts:427` maps `cfdns-blocked` to `exact`, although Cloudflare's security resolver blocks **domains**.

**Evidence (`fp2.mts`):**
- `url_dns_blocked` + `url_scan_malicious` (high) on the same URL gives **Malicious 85**.
- DNS block + VirusTotal medium gives Suspicious 75 (high-risk).
- Pulsedive + DNS block gives Suspicious 32. Pulsedive cannot take part here because it is always `related`, so the concern that Pulsedive plus DNS alone gives Malicious does not hold in production.

**Impact:** a compromised legitimate domain (a blocked domain with a scanned URL on it) is called Malicious from two sources that both see the domain, not the URL. This is less severe than F-02, because both sources are about the destination.

**Fix:** map `cfdns-blocked` to `related` (it is about the host). Require one of the two sources to be an exact-URL listing or a VirusTotal result of high or more.

**Effort:** S.

---

**F-13: Authentication evidence can be forged in non-Microsoft receive paths.** Status: Verified (engine). Low real-world exposure for Microsoft 365 tenants.

**Location:**
- `shared/phishing/auth.ts:103`: the first AR without an authserv-id is trusted as `receiver_reported` when the receiver is known.
- `forensics.ts:75`: condition 2 of internal-M365 detection reads the **HELO name** (`hostOf(h.from)`), which the sender controls.

**Evidence (`hdr.mts`):**
- H2: the receiver `mail.corp.example` adds no AR, and an attacker-supplied `Authentication-Results: spf=pass dkim=pass dmarc=pass header.from=bank.example` is reported as a **receiver-reported DMARC pass**, with 3 "mitigating" lines.
- H4: `Received: from AM0PR01MB1234.eurprd01.prod.outlook.com (203.0.113.9) by …prod.outlook.com` plus `X-MS-Exchange-Organization-AuthAs: Internal` and no AR is classified as internal M365, so SPF, DKIM and DMARC become "not applicable".

Exchange Online strips `X-MS-Exchange-Organization-*` and adds AR to inbound mail, so in a pure M365 tenant only edited headers reach this path. The duplicate-AR case at Gmail (H1) is handled correctly: the forged lower header is ignored.

**Fix:** trust an AR without an authserv-id only when the receiver is Microsoft (whose ARs have none). In internal detection, check the bracketed address or rDNS, not the HELO name, and require `X-MS-Exchange-Organization-AuthSource` to name an Exchange server.

**Effort:** S.

---

**F-14: The Case ID repeats every 10 seconds and is in no export.** Status: Verified.

**Location:** `InvestigationDashboard.tsx:256`: `PHI-<yymmdd>-<last 4 digits of epoch ms>`.

**Evidence:** `PHI-261126-1234` for 09:00:01.234, 09:00:11.234 and 09:00:21.234. `grep` finds `caseId` nowhere else: it is not in the report, ticket text, history entry or graph.

**Impact:** an analyst who puts the Case ID in a ticket cannot find the matching history entry or export, and two cases can share one ID.

**Fix:** use the history `runId` (`ResultsShell.tsx:252`) or `crypto.randomUUID()` slice as the Case ID, and add it to `Report` (`report.caseId`) and to every renderer.

**Effort:** S.

---

**F-15: The tab bar is not accessible, although an accessible `TabList` exists unused.** Status: Verified (code trace).

**Location:** `InvestigationDashboard.tsx:387-400`: `role="tab"` buttons with no `id`, `aria-controls` or roving `tabIndex`, no arrow, Home or End keys, and no `role="tabpanel"` on the content. `src/pages/phishing/Tabs.tsx` implements all of that and is imported nowhere.

**Impact:** screen-reader users hear tabs with no panel, and keyboard users tab through 7 stops. The count chip's `aria-label` replaces nothing (it sits inside the button text).

**Fix:** use `TabList` / `TabPanel` from `Tabs.tsx`. That also gives the `ph-tablist` class that the print CSS hides.

**Effort:** S.

---

**F-16: In development, StrictMode shows an aborted request as a link-stage error and sends every stage twice.** Status: Likely (code trace; development builds only).

**Location:** `src/pages/phishing/hooks.ts:126-131,152,158`. `call()` checks `abort.current?.signal.aborted`, the **current** controller, not the one its own request used. After StrictMode's mount → cleanup → mount, the first run's request rejects with `AbortError` while `abort.current` already points at the second run, so `setError("signal is aborted without reason")` sticks after the second run succeeds. `src/main.tsx:10` wraps the app in `StrictMode`.

**Impact:** a misleading red alert on the Links tab in development. In development, each analysis sends the sender, link and attachment requests twice, and the Worker spends provider budget on both (F-04).

**Fix:** capture `const ac = abort.current` in `run()`, pass `ac.signal` to `call`, and test `ac.signal.aborted`. Ignore `AbortError` by name.

**Effort:** S.

---

**F-17: `openInGraph` has no error handling.** Status: Likely.

**Location:** `InvestigationDashboard.tsx:225-238`. If `handoffInvestigation` (`mergeDelta` or `applyAttribution` on unusual data) throws, the promise rejects unhandled and the button stays "Opening…" forever. `saveInvestigation` itself catches errors.

**Fix:** wrap the call in `try/finally`, set `graphState.error`, and add a test with a throwing normalizer.

**Effort:** S.

---

**F-18: The calibration labels' "one-way hash" can be reversed, and labels are saved regardless of the history opt-in.** Status: Verified.

**Location:** `shared/phishing/calibrationRecord.ts:58-67` (unkeyed 64-bit FNV/Murmur mix) and `src/lib/phishingLabels.ts:112-116` (written to `localStorage` on every click, independent of `HISTORY_ENABLED`).

**Evidence (`dig.mts`):** the digest of `203.0.113.77` was recovered by brute force over a /16 in **78 ms**, even with full record construction per candidate. The whole IPv4 space and common domains or addresses are a dictionary attack away.

**Impact:** a labelled set shared for calibration reveals the IPs and domains it was meant to hide. Labels persist on shared machines even when the analyst left history off.

**Fix:** use HMAC-SHA-256 with a per-browser random key (stored with the labels and never exported), or drop indicator values entirely: the replay does not need them. Show "labels are stored on this device" next to the buttons, and follow the history toggle.

**Effort:** S.

### Info

- **The SSRF guard is solid** (`ip.ts` and `safeFetch.ts`). Decimal, octal, hex and short IPv4 forms are canonicalised by `new URL` and rejected. So are IPv4-mapped, IPv4-compatible, NAT64 (`64:ff9b::/96` and `64:ff9b:1::/48`), 6to4, Teredo, ULA, link-local, CGNAT, benchmarking, `0.0.0.0` and `::`. Userinfo is refused, every redirect hop is re-validated, ports are allow-listed, and `.internal`, `.local` and similar suffixes are blocked. DNS rebinding remains a documented residual risk. Passive mode (the default) never requests the link: VirusTotal and Pulsedive are GET look-ups, and urlscan is search only.
- **The parser holds up against hostile input.** Every shape took under 230 ms, including 2,000-deep multipart, 5,000 parts, a 100 KB folded header, 1.9 M chars of `a.`, `<a href="` and `http://`, a QP soft-break bomb and 2 MB of base64 junk. Nesting deeper than 6 and more than 120 parts are reported as critical gaps, as documented.
- **`mergeStage`'s hard-coded `maxDeep: 2`** (`hooks.ts:78`) only matters as "not 0" in `buildUrlChecks` (`urlTriage.ts:595`). It is harmless, but it reads like a cap, and the real cap is 4 (`DEEP_HARD_CAP`).
- **Dead code in the dashboard:** the imports `Badge`, `Copyable` and `verdictTone`, the helpers `CRow` and `fmtTime`, and the props `pipeline` and `input` (passed in, never used). The pipeline strip described in the docs is computed (`ResultsShell.tsx:248`) and never rendered. `OverviewTab.tsx` and `VerdictCard.tsx` are used only by tests. `Tabs.tsx` is unused.
- **The `x-forwarded-for` and `"unknown"` client-id fallbacks** (`middleware.ts:67`) only apply off Cloudflare, which always sets `cf-connecting-ip`. Off Cloudflare, XFF is spoofable and all clients without a header share one bucket.
- **Header differences between `public/_headers` and the Worker:** `Referrer-Policy` is `strict-origin-when-cross-origin` against `no-referrer`, and `Cross-Origin-Resource-Policy` is `same-origin` against `same-site`. This is harmless, but worth aligning. The CSP is strict (no `unsafe-inline` script).
- **The relay** (`relay/ipqs-vercel/api/ipqs.js`) compares the secret in constant time, takes the address in a POST body, sets `no-store`, and scrubs the key from `message` only. Scrub every string field to be safe.
- **Exports carry header and body excerpts** in finding evidence: up to 1,319 characters in one corpus report (S27, including `From: "Brendan Whitworth" <…>` and `Reply-To`). The docs mention "short evidence excerpts", but §2 says the display name never leaves. Clarify that it does, in exports.

## 4. Detection gaps

Every row was run through `parseSubmission` → `computeVerdict` with all lookups completed and clean. That is realistic for fresh infrastructure and trusted hosts. All samples are author-written, so they share the corpus's main weakness.

| # | Technique | Current behaviour | Suggested rule |
| --- | --- | --- | --- |
| FN01/02 | Callback / TOAD: renewal or charge plus a phone number, no link | **Likely legitimate, 0** (98% high) | `content_callback_lure` (medium, 12): phone number (E.164 or NANP) within 200 chars of renewal, charge, refund, cancel or subscription words. High when the sender is freemail or the display name is a brand. Add it to `lure_wording` |
| FN03 | BEC from a compromised authenticated partner, no link ("urgent wire, in a meeting, keep between us") | Inconclusive, 23 | Treat `secrecy_or_no_calls` + `payment_demand` + urgency as `content_bec_request` **medium** even when authenticated. Raise to Suspicious when a first-time sender or a new payee is mentioned |
| FN04 | SharePoint personal-site link "sign in to view" from a compromised partner | Inconclusive, 17 | `url_file_share_lure`: link to `*-my.sharepoint.com/:x:/g/personal`, `onedrive.live.com`, `1drv.ms`, Dropbox, Box, Notion, Google Drive or Forms, combined with credential or document-share wording. Medium (8–12) |
| FN05 | Google Forms credential harvest ("mailbox full, validate") | Inconclusive, 27 | The same: `docs.google.com/forms` with credential wording should be Suspicious |
| FN06 | QR code in an inline image with "re-register MFA" | Inconclusive, 25 | Decode QR codes in inline and attached images in the browser (`BarcodeDetector`, with a jsQR fallback) and feed the URL to the link stage. Until then, raise `content_qr_lure` to medium when combined with MFA or sign-in wording and an image-only body |
| FN07 | Encrypted ZIP with "password: 7781" in the body | Inconclusive, 15 (`attachment_password_protected` did not fire on a minimal local header) | Read the encryption flag from the local header as well as the central directory. `attachment_password_in_body` (high): an encrypted archive plus `password\s*[:=]` in the text |
| FN08 | Open redirect on google.com to an evil host | Suspicious, 41 (OK) | Unwrap `google.com/url?q=`, `bing.com/ck`, `t.co` and similar as wrappers, so the final host is triaged and looked up |
| FN09 | Thread hijack: "RE:" plus a quoted thread and a OneDrive download link | **Likely legitimate, 3** | `content_forwarded_thread` gets more points when the reply adds a link or attachment that is absent from the quoted text. Combine it with `url_file_share_lure` |
| FN10 | HTML smuggling (`atob` + `Blob` + `download`) | **Likely legitimate, 13** | `attachment_html_script_active` (high, 22): `<script>` with `atob`, `Blob`, `createObjectURL`, `.download`, `location=`, `eval` or `unescape`, or `data:` payloads over 1 KB |
| FN11 | SVG with `<script>` / `location` | **Likely legitimate, 9** | The same rule for SVG, plus `<foreignObject>` with a form |
| FN12 | `.ics` with a sign-in URL in DESCRIPTION | **Likely legitimate, 0** | Extract URLs from `text/calendar` parts and attachments into the link stage, and score `attachment_dangerous_type` low for `.ics` with links |
| FN14 | ISO / IMG container | **Likely legitimate, 9** | Raise `iso`, `img`, `vhd(x)` and `one` to high when there is no business context, and look inside ISO 9660 for `.lnk`, `.exe` and `.js` |
| FN15 | Executable sent as `Content-Disposition: inline` | **Likely legitimate, 0** | F-01 |
| H5 | `From` with two mailboxes | Inconclusive, the first mailbox shown as the sender | F-07 |
| H8 | Cyrillic or mixed-script brand in the display name | **Likely legitimate, 8** | F-08 |
| FP | Brand mention plus a host-level Pulsedive rating | **Malicious 85** (false positive) | F-02 |
| FP | Security-awareness newsletter quoting a sextortion text | Likely legitimate (OK: `content_extortion` needs 2 evidence lines) | — |
| FP | SafeLinks- or Proofpoint-wrapped legitimate links, a Mailchimp newsletter, an internal "password expires" notice | Likely legitimate (OK) | — |
| FN13 | German credential phish, no translator | Inconclusive (OK: unread wording is a critical gap) | — |

**The earlier offline gap (197 of 300 public phishing samples cleared).** Since that measurement:

- **Closed:** unread non-English wording is now a critical gap, and messages are translated when a key is set (124 cleared without translation, per the doc).
- **Still open:**
  - Random or malformed sender addresses.
  - Brand-name spam scams with random sender domains.
  - Mathematical "styled" letters (and, as F-08 shows, Cyrillic in display names).
  - Every technique in the table above.

I could not re-run the public set (section 2).

## 5. Calibration and bias

- **In-sample robustness is good.** Scaling every numeric `POINTS` value by ×0.9 or ×1.1 keeps 81/81. At ×0.8 or ×1.2 one sample flips (S08 or I12). Moving `suspiciousRisk`, `legitimateRisk` or `saturation` by ±2 flips at most I12 (risk 26). No change clears a bad sample. Five samples sit within 3 points of a threshold (S05 31, S08 31, I10 15, I11 25, I12 26).
- **Out-of-sample, it is a different story.** On 23 new samples, 13 of 15 attack samples were missed (7 cleared) and 3 of 8 benign samples were called Malicious. The corpus agrees with itself because the rules were written for it. Treat the 100% as a regression test, not as accuracy.
- **Removing the single strongest finding** clears M01 and M22. Compromised-account phishing is detected *only* through threat-intel listings, so a fresh URL is a false negative by construction.
- **Anchoring bias in the labels.** `AnalystLabel` sits under the verdict banner, the gauge and the reasoning, and it says "differs from the engine, which helps calibration most" after a click. Labels collected this way lean toward the engine. Offer a "label before you look" mode that collapses the verdict until a label is chosen, and record in the calibration record whether the verdict was visible.

## 6. Docs mismatches and test gaps

### Docs mismatches

| Doc claim | Reality |
| --- | --- |
| §2: subject, file names and display name are "never stored" | The history (`localStorage`) stores the report with the subject. Exports include the subject, the display name (in `From` and in evidence) and attachment file names (in gap texts). The graph hand-off stores the subject, file names and full URLs (F-06) |
| §1 "at most 4 full lookups" against §7 "Full URL lookups per request: 3 hard cap"; `costFor` comment "up to 3" | `DEEP_HARD_CAP = 4` (`urlTriage.ts:25`). The page asks for 1 per request, up to 4 requests |
| "Sender domain as a link" → "Active check … requests the domain from Cloudflare's network" | Passive by default: the link is fetched only with "Visit the links" ticked. `UrlTab.tsx:20` also always says "**This is an active check** … the destination is requested", even in passive mode |
| §4b: six tabs (Overview, Email Headers, Sender Intelligence, URL Analysis, Attachment Analysis, Evidence) and an Overview "pipeline strip" | Seven tabs (Overview, Sender Analysis, Link Analysis, Attachments, Domain & IP Intelligence, Content Analysis, Evidence). The pipeline is computed but never rendered |
| §6 KV: "about one write per provider call, well inside the free 1,000 writes a day for normal use" | 21 writes for one link stage alone (F-04) |
| §8 "Messages in other scripts are marked not analysed" | Out of date since translation: they are translated when Azure or the browser can, and otherwise marked as a critical gap |
| `phishing-calibration.md`: "S02 sits exactly on 28" | S02 is at 37 now. I12 (26) is still marginal |
| `normalize/phishing.ts:1` "never … links or header values"; tooltip "Message text is not copied" | The subject (a header value) and the links are copied |
| Invariant "passing authentication never lowers risk" | The IPQS fraud score is not counted when the sender is authenticated (F-09) |
| UI "Likely Legitimate Email" with a green check | `VERDICT_TEXT` says "This is not a safety guarantee". The dashboard shows that only in the 11 px low-contrast footer (F-10) |

### Test gaps

- **Tests are not typechecked.** Both tsconfigs exclude `tests/`. With a temporary config, 3 errors appear:
  - `phishing-dashboard.test.ts:29` passes a `timeline` prop that `DashboardProps` no longer has.
  - `phishing-ipqs.test.ts:420` reads `authenticated` from a union without narrowing.
  - `phishing-sender-link.test.ts:106` has a possibly-undefined access.
  
  Add a `tsconfig.tests.json` to `npm run typecheck`.
- **`phishing-step7.test.ts` renders `OverviewTab` / `VerdictCard`**, which production never mounts. Those assertions test dead code. The real `InvestigationDashboard` has one test file.
- **No test for:**
  - inline-disposition attachments (F-01);
  - Markdown escaping in table cells (F-05);
  - the graph hand-off holding no subject, query string or file name (F-06);
  - a multi-mailbox `From` (F-07);
  - a confusable display name (F-08);
  - "auth pass never lowers any finding" (F-09);
  - the Threat Type on clean mail (F-10);
  - print output (F-11);
  - `openInGraph` failure (F-17);
  - hook abort and StrictMode behaviour (F-16).
- **`tests/phishing-verdict-properties.test.ts` mutates only corpus samples.** Add generated mutations: insert an inline `.exe`, add a phone number, or wrap the From brand in Cyrillic. Assert "never Likely legitimate".
- **No out-of-sample guard.** Add the adversarial table from section 4 as a separate `tests/phishing-adversarial.test.ts`, with `todo` entries for the gaps not yet fixed, so progress is visible.

## 7. What is done well (keep it)

- **The verdict is an auditable pure function.** It reports contributions, groups, multipliers, gaps and confidence notes. Grouping (`groupOf`) and the noisy-OR combination really stop padding from lowering risk.
- **Failure is never hidden.** Failed, skipped and unconfigured lookups become check rows and gaps. A truncated or over-nested message can never be cleared. Unread languages are a critical gap.
- **Defensive parsing.** Linear scanners, hard limits, and nesting and part caps reported as critical gaps. The hostile shapes I tried all stayed under 230 ms.
- **SSRF and passive-by-default.** Links are not visited unless the analyst opts in. Every hop is re-validated, and IP canonicalisation is thorough.
- **Text-only rendering.** No `dangerouslySetInnerHTML` in the phishing UI. Every `href` is built from fixed paths with `encodeURIComponent` or comes from provider permalinks.
- **Exports** come from one defanged report object. Bidi controls are stripped, and stored reports are re-validated field by field (`parseStoredReport`).
- **Privacy defaults:** history and graph saving are off by default, the VirusTotal upload is per-investigation opt-in, and calibration records drop text and labels.
- **Relay and secrets:** constant-time secret compare, POST body, `no-store`, the key scrubbed from messages, and no secrets in logs.
- **Calibration tooling** (`calibrate:phishing`, the label replay and the sensitivity table) is the right foundation. It needs real samples.

## 8. Experience improvements (ranked by impact against effort)

| # | Improvement | Impact | Effort |
| --- | --- | --- | --- |
| 1 | **Ticket-ready summary with response actions for M365.** One "Copy for ServiceNow" block: verdict, top 3 reasons, IOCs, and the next steps. The steps name a **Defender Advanced Hunting KQL** query for who else received it (`EmailEvents \| where SenderFromAddress == "…" or NetworkMessageId == "…"` and `EmailUrlInfo \| where Url has "…"`), a **Threat Explorer → Soft delete** purge, a Tenant Allow/Block List entry for sender, URL and hash, and Entra steps (`Revoke-MgUserSignInSession`, check inbox rules) when credentials were entered | High | S (text templates over existing `Report` fields) |
| 2 | **Progressive results.** Show the parse findings (auth, identity, wording, static attachment checks) at once with a "provisional" badge, and fill in lookups as they land. Today the analyst stares at a spinner for up to ~3–4 minutes when VirusTotal scans run. The engine already supports `provisional` | High | M |
| 3 | **"What would change this verdict"**, from contributions and gaps. For example: "Malicious if the link is listed by GSB, URLhaus or OpenPhish", "Likely legitimate needs: the attachment hash lookup to complete", "This rule decided it: `impersonation_with_bad_destination` (Pulsedive host rating). Override?" | High | S–M (`verdict.contributions`, `gaps` and `rule` are already there) |
| 4 | **IOC export formats:** CSV (with formula-injection guards: prefix `'` on `= + - @`), a Defender TABL import file, STIX 2.1 bundle, and plain hash, URL and domain lists | Medium–High | S |
| 5 | **Fix the presentation (F-10):** neutral "No threat indicators found", no threat type on clean mail, per-area coverage, and the caveat in the banner | High | S |
| 6 | **Label before looking** (section 5) and a one-click "wrong verdict" with a reason picker feeding the calibration set | Medium | S |
| 7 | **Cross-investigation indicators.** When history is on, highlight "seen in 3 earlier investigations" for a domain, IP or hash, using the defanged history only | Medium | S–M |
| 8 | **Accessible tabs** (`Tabs.tsx`), visible focus on tab buttons, `aria-live` for stage completion, and a mobile summary that also shows Domain and Attachments (today the `lg:hidden` card shows Case, From, IP, Links and Time only) | Medium | S |
| 9 | **Print the full report** (`ReportView`) instead of the active tab (F-11) | Medium | S |
| 10 | **Paste-from-Outlook help:** detect a pasted message with no `Received` or `Authentication-Results` headers and show how to copy the full headers from Outlook (File → Properties) or from the Defender message trace | Medium | S |

## 9. Prioritised plan (for an implementation agent)

Each task is self-contained. Run `npm run typecheck` and `npm test` after each one.

1. **Analyse inline non-image parts (F-01).**
   - Files: `shared/phishing/mime.ts:197`, `shared/phishing/attachments.ts:393`, `src/pages/phishing/InvestigationDashboard.tsx:254`.
   - Change: `inline` only for sniffed `image/*` referenced by `cid:`.
   - Test: `tests/phishing-step4.test.ts`. Inline `.exe`, `.html`, `.zip` and `.svg` each get static analysis, count in coverage, and never give Likely legitimate.
2. **Tighten `impersonation_with_bad_destination` (F-02) and DNS exactness (F-12).**
   - Files: `shared/phishing/verdict.ts:269,285`, `shared/phishing/urlTriage.ts:424,427`.
   - Changes:
     - `strongDestination` requires exact, or related with high reliability.
     - Take `url_threat_intel_rating` out of `CONFIRMING`.
     - Exclude the `sender` link.
     - Map `cfdns-blocked` to `related`.
   - Test: add the two F-02 rows and the F-12 row to `tests/fixtures/phishing-corpus.ts` (expect not Malicious), and re-run `npm run calibrate:phishing`.
3. **TOAD / callback rule (F-03).**
   - Files: `shared/phishing/content.ts`, `shared/phishing/verdictRules.ts` (POINTS, `lure_wording`), `shared/phishing/findingCatalogue.ts`, docs catalogue (`npx tsx scripts/phishing-docs.ts`).
   - Test: FN01 and FN02 give Suspicious in `tests/phishing-step5.test.ts`, and a genuine "call us on …" signature stays Likely legitimate.
4. **HTML / SVG active-script rule (F-03).**
   - File: `shared/phishing/attachments.ts` (the `htmlLike` block).
   - Test: FN10 and FN11 give `attachment_html_script_active` and Suspicious. A plain HTML receipt stays clean.
5. **`.ics` and calendar URL extraction (F-03).**
   - Files: `shared/phishing/mime.ts` / `links.ts` (extract URLs from `text/calendar`).
   - Test: FN12 gives the link in `r.links` and the verdict is not Likely legitimate.
6. **File-share host lure and thread-hijack weighting (F-03).**
   - Files: `shared/phishing/urlTriage.ts` (a new `url_file_share_lure`), `content.ts` (`content_forwarded_thread`).
   - Test: FN04, FN05 and FN09 give Suspicious. A SharePoint link from an internal sender with no credential wording stays Likely legitimate.
7. **Multi-mailbox `From` and confusable display names (F-07, F-08).**
   - Files: `shared/phishing/forensics.ts` (from parsing), `shared/phishing/brand.ts` (skeleton fold).
   - Test: in `tests/phishing-step1.test.ts`, H5 and H6 give `multiple_from_headers`, and H8 gives `display_name_brand_spoof` (high).
8. **Authentication never suppresses a finding (F-09).**
   - File: `shared/phishing/sender.ts:307-309`.
   - Test: in `tests/phishing-verdict-properties.test.ts`, for each sample, setting `authenticated: true` on IPQS requests never lowers risk or any finding's severity.
9. **Presentation (F-10).**
   - Files: `src/pages/phishing/InvestigationDashboard.tsx` (titles, colours, `threatType`, caveat placement), `shared/phishing/verdict.ts` (confidence cap).
   - Test: in `tests/phishing-dashboard.test.ts`, Likely legitimate HTML contains no "Threat Type: <x>" other than "None identified", no green check glyph, and the caveat sits in the banner.
10. **Markdown escaping (F-05).**
    - File: `shared/phishing/report.ts:337`.
    - Test: in `tests/phishing-step7.test.ts`, `<img onerror>`, `[x](javascript:…)` and `![](…)` in the subject, display name and check detail never appear unescaped in `renderMarkdown`.
11. **Graph hand-off minimisation (F-06).**
    - Files: `shared/graph/normalize/phishing.ts`, `src/pages/phishing/InvestigationDashboard.tsx:159,482`, `docs/phishing-investigation.md` §2.
    - Test: in `tests/graph-handoff.test.ts`, the investigation JSON has no subject text, no `?` in URL entity values and no file name.
12. **Per-client budget shares and a VirusTotal reservation (F-04).**
    - Files: `worker/_lib/ratelimit.ts` (`takeProviderBudget(env, provider, now, cost, clientId?)`), `worker/api/email/ipqs.ts`, `worker/api/url/lookup.ts`, `worker/api/file/hash.ts`.
    - Test: in `tests/phishing-ipqs.test.ts` with a counting KV, one client is refused after its share while a second client still succeeds. Correct the KV estimate in the docs.
13. **Hook abort fix (F-16) and `openInGraph` error handling (F-17).**
    - Files: `src/pages/phishing/hooks.ts`, `InvestigationDashboard.tsx:225`.
    - Tests: `tests/phishing-dashboard.test.ts` covers a throwing hand-off. A unit test of `call()` with a stale controller sets no error.
14. **Case ID (F-14), accessible tabs (F-15) and full-report print (F-11).**
    - Files: `InvestigationDashboard.tsx`, `ResultsShell.tsx`, `shared/phishing/report.ts` (`caseId`), `src/pages/phishing/Tabs.tsx`, `src/styles/phishing.css`.
    - Tests: the Case ID is in `renderTicketText`, the dashboard HTML has `role="tabpanel"` with `aria-labelledby`, and print renders `ReportView`.
15. **Calibration label privacy (F-18).**
    - Files: `shared/phishing/calibrationRecord.ts`, `src/lib/phishingLabels.ts`.
    - Test: digests differ between two browsers' keys, and no label is written while saving is off.
16. **Typecheck the tests and add the adversarial suite.**
    - Files: `tsconfig.tests.json`, `package.json` (`typecheck`), `tests/phishing-dashboard.test.ts:29` (drop `timeline`), and a new `tests/phishing-adversarial.test.ts` with the section 4 table (`todo` for open gaps).
17. **Docs pass.**
    - File: `docs/phishing-investigation.md`.
    - Fix the tab list, the pipeline strip, the hard cap, the active/passive wording for the sender link and in `UrlTab.tsx:20`, §2 storage, the KV estimate, §8 languages, and the S02 margin in `phishing-calibration.md`.
    - Test: the existing docs test (`tests/phishing-docs*.test.ts`) still passes.

## 10. Resolution

Addressed on 2026-11-26, following the plan in section 9. `npm run typecheck` (now including the tests) and `npm test` pass: 1,682 tests, 0 failures, 4 `todo`. `npm run calibrate:phishing`: 85/85, no bad sample cleared.

| Finding | Status | What changed |
| --- | --- | --- |
| F-01 inline attachments | Fixed | `mime.ts`: a part is inline only when its bytes are a raster image and the HTML references it by `cid:`. Everything else (exe, HTML, ZIP, SVG) is analysed, hashed, counted and in coverage. Tests in `phishing-step4.test.ts` |
| F-02 brand mention + host rating = Malicious | Fixed | `verdict.ts`: the destination half needs an exact source (or related with high reliability), never the sender-domain link; Pulsedive is out of `CONFIRMING`; a medium impersonation pairs only with a flagged call-to-action or form link. Corpus samples `M03b`, `L24`, `L25` (Malicious before, Suspicious now) |
| F-03 common techniques cleared | Partly fixed | New rules: `content_callback_lure` (TOAD), `attachment_html_script_active` (HTML smuggling, SVG script), `.ics` links into the link stage plus `attachment_calendar_links`, `url_file_share_lure`, thread-hijack weighting of `content_forwarded_thread`. FN01, 02, 04, 05, 09, 10, 11 are Suspicious; FN12 and FN15 are no longer cleared. Still open, as `todo` in `tests/phishing-adversarial.test.ts`: FN03, FN06, FN07, FN14 |
| F-04 shared budgets | Fixed | `ratelimit.ts`: per-client daily share (IPQS 10 per client, `IPQS_CLIENT_DAILY`), one VirusTotal request a minute held for attachment hash lookups (`priority`), per-minute and daily counters in one KV value. Link stage ≈13 KV writes instead of 21; docs corrected |
| F-05 Markdown injection | Fixed | `report.ts`: `mdCell` escapes like `mdText` (now also `( ) ! \| ~`); code spans use `mdCode`. Test in `phishing-step7.test.ts` |
| F-06 graph hand-off copies text | Fixed | `normalize/phishing.ts`: no subject (digest, labelled with the date), URLs without query, fragment or address segments, attachments as extension + size. Tooltip, header comment and docs §2 corrected. Test in `graph-handoff.test.ts` |
| F-07 two-mailbox From | Fixed | `forensics.ts`: `multiple_from_headers` for several mailboxes or a second `FROM :` line; the DMARC `header.from` mailbox becomes the sender identity |
| F-08 confusable display names | Fixed | `foldConfusables` (NFKC + Cyrillic/Greek capitals and small letters) before brand matching; a match that needed folding is high |
| F-09 auth lowers risk | Fixed | `sender.ts`: the fraud score keeps its severity when authenticated ("mailbox is real and may be compromised"); the typo hint is judged by edit distance, not authentication. Property test over the corpus |
| F-10 overclaiming wording | Fixed | "No threat indicators found" in teal with an info mark; threat type only for Suspicious / Malicious with a scoring area; caveat in the banner in `text-muted`; confidence capped at medium for attachments, file-sharing links, phone numbers and reply threads; coverage per area |
| F-11 print | Fixed | Print renders `ReportView` (whole report); the interactive dashboard is hidden in print |
| F-12 DNS block exactness | Fixed | `cfdns-blocked` → `related`; sample `S29`. The DNS + engine high-risk pattern still works with the related DNS block |
| F-13 forged auth in non-Microsoft paths | Not changed | Low exposure for Microsoft 365 tenants (section 3); left for a follow-up |
| F-14 Case ID | Fixed | Case ID = history entry id (`PHI-…`), in `Report.caseId` and every renderer |
| F-15 tabs | Fixed | The dashboard uses `TabList` / `TabPanel` (arrow keys, roving tab stop, `tabpanel` with `aria-labelledby`, count read as text) |
| F-16 StrictMode abort | Fixed | `callUrlStage` checks the signal of its own run and ignores `AbortError` |
| F-17 openInGraph errors | Fixed | `runOpenInGraph` catches a throwing hand-off or save, shows the error and frees the button |
| F-18 label privacy | Fixed | Indicator values become per-record tokens (`t1`, `t2`), not a reversible hash; labels follow the saving switch and say they are stored on this device |
| Info: relay scrub | Fixed | Every string field of the IPQS answer is scrubbed of the key |
| Info: dead code | Partly fixed | Unused imports and helpers removed from the dashboard; `OverviewTab`, `VerdictCard` and the unused `pipeline` / `input` props remain |
| Test gaps | Fixed | `tsconfig.tests.json` in `npm run typecheck` (fixed the errors it found); `tests/phishing-adversarial.test.ts` with the section 4 table and generated mutations of clean samples |
| Docs mismatches | Fixed | Tabs, pipeline strip, hard cap (4), passive sender link and `UrlTab` wording, §2 storage table, KV estimate, §8 languages, S02 margin |

Not done from section 8 (experience improvements): items 1–4, 6, 7 and 10. Item 8 is done in part (accessible tabs, Domain and Attachments in the mobile summary).
