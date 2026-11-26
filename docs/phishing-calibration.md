# Calibrating the phishing verdict

The verdict engine's numbers (dimension weights, points per finding, thresholds) are **initial design values**. They give sensible answers on the 28 synthetic scenarios in `tests/fixtures/phishing-corpus.ts`, but those scenarios were written by the same people who chose the numbers, so agreement proves consistency, not accuracy. Real accuracy needs real mail. This guide is how to get there.

## What to tune, and where

| Want to change | Edit | Effect |
|---|---|---|
| How much one kind of evidence is worth | `POINTS` in `shared/phishing/verdictRules.ts` | Moves the risk score and the "strong single indicator" and "meaningful" tests |
| How alike findings combine | `groupOf`, `GROUP_REST_FACTOR`, `GROUP_CAP` | Stops one fact being counted several times |
| How much context matters | `EXACTNESS_FACTOR`, `RELIABILITY_FACTOR`, `TRUST_FACTOR`, `SHARED_INFRA_FACTOR`, `freshnessFactor` | Scales every finding |
| Where Suspicious / Likely legitimate begin | `THRESHOLDS` | Moves the grey zone only: rules still decide Malicious |
| Which evidence is conclusive | the rules in `computeVerdict` (`verdict.ts`) | Changes when an email is called Malicious |

Prefer changing `POINTS` or a multiplier over adding special cases. Keep these invariants (tests enforce them): passing authentication never lowers risk; an authentication failure alone or a bad IP alone is never Malicious; findings about the same fact are counted once; a failed or missing check never counts as clean; a message that was padded or truncated is never cleared.

## Collecting samples

1. Use messages from your own mailbox or ticket queue that an analyst has already judged (include plenty of legitimate mail: password resets, newsletters, invoices, calendar and shipping notices, internal mail).
2. **Anonymise** before they go into the repository: replace people, internal hostnames and your own domains with `*.example` names and documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`); change recipient addresses; remove tokens and tracking IDs from URLs; keep the structure, the authentication results, the display-name and wording patterns and the link shapes. Never commit a real credential, a live malicious URL you have not defanged, or customer data.
3. Run the message through the page and record which lookups answered what.

## Adding a sample

Add an entry to `CORPUS` in `tests/fixtures/phishing-corpus.ts`:

```ts
{
  id: 'S10-short-name',
  description: 'what it is, in one line',
  expect: ['suspicious'],          // every verdict an analyst would accept
  input: { headers: mail({ from: 'x@y.example', fromName: '...', spf: 'fail', dkim: 'none', dmarc: 'fail' }), body: '...' },
  findings: [lookup('url_threat_intel_rating', 'high', 'url', { source: 'Pulsedive', indicator: { type: 'url', value: 'https://...' } })],
  checks: [...SENDER_DONE, ...LINKS_DONE],
}
```

`mail()` builds realistic headers; `lookup()` builds the finding a stage would have produced; `SENDER_DONE`, `LINKS_DONE` and `ATTACHMENT_DONE` mark the lookups that completed. Leave a check out, or use `bad(...)`, to model a lookup that failed.

## Running the report

```
npm run calibrate:phishing
```

It prints, per sample, what the analyst expects and what the engine decided, with risk, confidence and coverage; the agreement count; a confusion matrix; and how the agreement changes when each threshold is nudged. Read it for three things:

1. **Bad mail cleared as likely legitimate must be 0.** This is the mistake that matters most, and the script exits non-zero if it happens.
2. **Malicious samples not called Malicious** should be 0 for samples with direct evidence. If the evidence was only wording or heuristics, Suspicious is the right call.
3. **Flat sensitivity rows are good.** If agreement stays the same across a wide range of a threshold the choice is not fragile; a sharp drop beside the current value means that threshold is carrying too much and some points need adjusting instead.

Also look at the **confidence** column: samples with failed or missing checks should have visibly lower confidence than fully covered ones.

## A reasonable process

1. Gather 50 to 100 real, judged messages (at least a third legitimate), anonymise them and add them.
2. Run the report. For every disagreement decide who is right; if the analyst label is, change `POINTS` or a multiplier, not the sample.
3. Re-run the whole corpus after each change: an improvement in one place often moves another.
4. When the corpus is stable, hold some samples back and check them without tuning: that is your estimate of real accuracy.
5. Repeat when providers, wording rules or finding ids change. `npm test` fails if a finding id has no scoring rule or description.

## Trying numbers without editing the tables

`computeVerdict` accepts `tuning: { thresholds, points }` for experiments:

```ts
computeVerdict({ parse, findings, checks, tuning: { thresholds: { suspiciousRisk: 35 }, points: { reply_to_mismatch: 14 } } });
```

## 12 Nov 2026: combined risk and label-based confidence

- **Risk** is now a weighted "noisy OR" of the area scores (`combineFloor` 0.5, `combineScale` 1) instead of half the strongest area plus half the weighted average. The old average let a clean area dilute the others: adding one harmless link to a BEC sample lowered its risk from 45 to 42. The new scale runs higher, so `suspiciousRisk` moved 25 → 28 and `legitimateRisk` 12 → 15 (the only values that kept all 80 samples agreeing with no bad mail cleared). `nonMaliciousCap` 84 and `maliciousFloor` 85 keep the number consistent with the label.
- **Grouping**: the payment findings (`bec_payment_reply_redirect`, `content_payment_demand`, `content_payment_redirection`, `content_payroll_diversion`, `content_gift_card_request`) form one `payment_request` group, and `content_multiple_lure_signals` joined `lure_wording`, so one request for money is not counted three times.
- **Confidence** for Suspicious: `30 + 30 x margin + 15 x agreeing areas/3 + 10 x source quality + 15 x coverage` (margin = distance past the Suspicious line by risk or by the strongest single signal); Likely legitimate: `35 + 15 x margin + 40 x coverage (+8 when authentication supports it)`; Inconclusive: `20 + 35 x coverage`, capped below High. Conflicts −15, missing important checks −10, lookups still running −10.
- `tests/phishing-verdict-properties.test.ts` checks the properties on every corpus sample: no padding, adding a finding never lowers risk, risk consistent with the label, confidence ordered by strength.
- Margins are thin: `I12` sits at 26, two below the Suspicious line. (`S02` sat exactly on 28 then; it is at 37 since later rules.) Real labelled samples are needed before trusting the exact thresholds.

## 12 Nov 2026 (batch 2): high-risk Suspicious, content weight, rule reliability

- **High-risk Suspicious** (`Verdict.highRisk`), Sahil's decision: a corroborated BEC stays Suspicious, never Malicious. `bec_pattern` = `bec_payment_reply_redirect` plus one of `sender_address_fraud_score` (medium, i.e. 90+), `sender_address_recent_abuse`, `sender_domain_new` (medium/high, under 30 days), `sender_domain_lookalike`, `sender_domain_homograph`, `sender_domain_lookalikes_claimed_org`. `convergent_evidence` = three or more areas scoring at least `convergentAreaScore` 50 with risk at least `convergentRisk` 70. Either raises risk to at least `highRiskFloor` 75 (still capped at 84), adds 5 confidence, rewrites the headline and actions, and exports as `SUSPICIOUS (HIGH RISK)`.
- **Content weight** 0.10 → 0.15.
- **Reliability per content rule**: deterministic, specific matches (`content_text_obfuscation`, `content_payment_demand`, `content_payment_redirection`, `content_gift_card_request`, `content_payroll_diversion`, `content_extortion` at medium or above, and `bec_payment_reply_redirect`) are `high`; other specific rules `medium`; generic lure wording `low`.
- Thresholds unchanged (the sweep still selects suspiciousRisk 28, legitimateRisk 15); 80/80 agreement, no bad mail cleared. Only S28 (the real BEC with lookups) is high risk in the corpus.

## 12 Nov 2026: analyst labels and an offline sanity run on public mail

**Analyst labels.** The dashboard's "Your verdict" row saves a calibration record per investigation (`shared/phishing/calibrationRecord.ts`). `npm run calibrate:labels -- spectrix-labelled-set-YYYY-MM-DD.json` replays the records (no lookups are repeated) and prints agreement, a confusion matrix, bad mail cleared and threshold sensitivity. Replay reproduces the original label, risk and high-risk flag for every corpus sample (`tests/phishing-calibration-record.test.ts`). This is the intended route to real calibration data.

**Offline sanity run** (not committed; data is third-party). 300 recent phishing samples from the public `rf-peixoto/phishing_pot` repository and 400 genuine SpamAssassin `easy_ham` / `hard_ham` messages, with every lookup treated as completed and clean, so only the message's own evidence counts. This deliberately understates detection (in real use link, domain and IP lookups add evidence) and SpamAssassin mail is from 2002.

| | Likely legitimate | Inconclusive | Suspicious |
|---|---|---|---|
| Phishing, before fixes | 197 | 36 | 67 |
| Phishing, after fixes | 197 | 41 | 62 |
| Genuine, before fixes | 277 | 80 | 43 |
| Genuine, after fixes | 344 | 34 | 22 |

Fixed (false alarms on genuine mail):
- **Mailing lists**: Reply-To set to the list is no longer a Reply-To redirect when the message has `List-Id` and the Reply-To is the list address it was sent to (To / Cc / List-Post). A List-Id header alone does not hide a redirect to the recipient.
- **Brand mismatch flood**: a newsletter that mentions a brand had every ordinary link flagged "not a <brand> domain", each counted separately (one sample reached risk 84). Low-severity brand mismatches (ordinary links, not calls to action, forms or look-alikes) now form one group (`brand_mismatch_weak`). Five phishing samples that relied on that flood moved from Suspicious to Inconclusive; none was newly cleared.

Not fixed, for discussion (why most phishing came out Likely legitimate offline):
- Wording rules are English-only; many samples are Portuguese, German, French or Dutch.
- Spam-style scams (fake insurance, warranty, casino, weight-loss offers) under brand names in the display name with a random sender domain carry no rule; the brand list is small.
- Random or malformed sender addresses (`no-reply@cismhkommfulsq`, `5SDYMUIF@ECF0HIAM89VDME760W64LTS2W1N…`, a domain with an emoji or no TLD) are not scored.
- Mathematical-alphanumeric "styled" letters (e.g. a bold "Lidl" in the sender domain) are not treated as obfuscation (only Cyrillic / Greek mixing is).

## 12 Nov 2026: any-language wording (translation)

_Since 18 Nov 2026 Azure Translator translates instead of Workers AI (see `docs/phishing-investigation.md`); the notes below describe the setup at the time._

- Language is detected locally (`shared/phishing/language.ts`, franc-min plus a common-English-word check so short English notes are not mistaken for Portuguese). Non-English subject and body are machine-translated by Cloudflare Workers AI (`@cf/meta/m2m100-1.2b`) (no cap of the tool's own; Cloudflare's free daily allowance is the limit, then Chrome / Edge translate on the device) before the wording rules run; obfuscation checks use the original text.
- **Unread wording is now a critical gap**: a message whose language could not be read or translated is never Likely legitimate (it was a non-critical gap before, and Latin-script foreign languages were silently read with the English rules).
- Offline run without translation (the sandbox cannot call Workers AI): 87 of the 300 phishing samples are detected as French, Dutch, German, Portuguese or other; phishing cleared as Likely legitimate 197 → 124 (they become Inconclusive), genuine mail 344 → 342 Likely legitimate. With translation in production these messages are read by the rules; their effect has not been measured here.

## 26 Nov 2026: review fixes (docs/reviews/phishing-dashboard-review.md)

- **`impersonation_with_bad_destination` tightened (F-02).** The destination half must be about the exact link (or related with high reliability), never the sender-domain link; a Pulsedive rating (URL *or* host) no longer counts at all, and a medium impersonation (a brand mention) pairs only with a flagged call-to-action or form link. `cfdns-blocked` is mapped as `related` because the resolver blocks domains (F-12). `M03` now uses an exact urlscan.io verdict; the Pulsedive version is `M03b` (Suspicious), and `M15` accepts Suspicious. New samples `L24`, `L25` (brand mention plus a host rating: Malicious 85 before, Suspicious now) and `S29` (DNS block plus one scan).
- **New rules (F-03):** `content_callback_lure` (high 18 / medium 12 / low 3, in `lure_wording`), `attachment_html_script_active` (22), `attachment_calendar_links` (medium 14), `url_file_share_lure` (12), and `content_forwarded_thread` medium (10) when the reply adds a link the quoted thread did not have. Attachments marked `inline` are analysed unless they are a raster image referenced by `cid:` (F-01).
- **Authentication never demotes a finding (F-09):** the IPQS fraud score keeps its severity for an authenticated sender, and the "did you mean" hint is judged by edit distance, not by authentication. A property test checks this on every corpus sample.
- **Confidence (F-10):** a Likely legitimate result is capped at medium when the message has an attachment, a file-sharing link, a phone number or a reply thread.
- `npm run calibrate:phishing`: 85/85, no bad sample cleared. `tests/phishing-adversarial.test.ts` holds the review's out-of-sample table; four open gaps are `todo`.

## 26 Nov 2026: rendered pages and attachment content in the verdict

- **`url_rendered_conclusive`** (45, new): a conclusive combination on a page the remote browser rendered (every independent signal of a hard-coded technique, re-validated with `validCombination`) is its own finding, and the verdict rule `rendered_page_conclusive` makes the message Malicious, as URL Intelligence and the URL Sandbox already do. Before, it was folded into `url_rendered_page_signal` at medium reliability and counted less than an ordinary password form (24 vs 28 points): Suspicious at risk 50.
- **High-risk Suspicious `rendered_credential_lure`:** a rendered credential or code form (high or above) plus a lure: `content_credential_request`, `link_text_mismatch`, an impersonation finding (medium or above), or another phishing trait (medium or above) on the same rendered page. A credential form alone stays plain Suspicious: a link to a real sign-in page also shows one.
- **Coverage:** an attachment whose content analysis did not run, failed or timed out (`attach.N.content` skipped or failed) is a critical gap, so the message cannot be Likely legitimate. A worker that could not load is that gap only, never the medium "possible evasion" finding.
- Unchanged: `attachment_content_traits` high alone is Suspicious, medium alone Inconclusive; `url_rendered_page_signal` high alone is Suspicious, medium alone Inconclusive. `tests/phishing-render-content-scoring.test.ts` holds these scenarios.
- **Credential-harvesting page added to the conclusive tier** (`credential-harvest`, docs/url-sandbox.md): A a brand on a domain it does not operate or a look-alike host, B a password or one-time-code field, C a harvesting trait on that form (unknown collector site, raw IP, plain HTTP, script action, look-alike destination) or a domain under 30 days old. Through `url_rendered_conclusive` and `rendered_page_conclusive` such a page now makes the message Malicious; the weaker pairs (the message asks to sign in plus any password page, or a brand page without a harvesting trait) stay `rendered_credential_lure` (Suspicious, high risk). Corpus still 85/85.
