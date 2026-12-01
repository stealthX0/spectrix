# Spectrix: SOC & M365 Detection Expansion Plan

Nov 27, 2026 · @Sahil Raheja

## Implementation progress (read this first)

This file is the plan plus a running record of what has been built. **Each session:** update the status table and the
code map in the same commit as the work, and add review findings under "Review log". The plan sections further down are
the original design; where the code differs, the code map below is authoritative.

| Phase | Workstream | Status | Notes |
| --- | --- | --- | --- |
| 1 | W5 AiTM and targeted-link rules | Done, reviewed 29 Nov 2026 | Lives in `shared/aitmUrl.ts`, not `shared/url.ts` (import cycle with `shared/oauthMs.ts`) |
| 1 | W7 Microsoft header decoder | Done, reviewed 29 Nov 2026 | "Microsoft fields" tab on the Email page (`/email?tab=m365`); `/m365` page not built yet |
| 1 | W6 Threat-feed hub + ThreatFox in lookups | Done, reviewed 29 Nov 2026 | Phishing.Database removed (29 Nov 2026): do not re-add it. No `/api/intel/feeds` or `/api/m365/endpoints` routes: the Microsoft 365 ranges are a `context` feed inside the lookups |
| 1 | W4 QR-code decoding (quishing) | Done, reviewed 29 Nov 2026 | Browser smoke test: `npm run test:qr-browser` (inline cid image, PNG attachment, PDF page 2, production CSP) |
| 2 | W2 Unified Audit Log analyzer | Not started | |
| 2 | W8 Disk-image, shortcut and installer parsing | Not started | |
| 2 | W9 YARA in the browser | Not started | |
| 3 | W10 GreyNoise | Not started | |
| 3 | W11 Look-alike domains | Not started | |
| 3 | W12 Infostealer check | Not started | |
| 4 | W13 Decoder toolbox | Not started | |
| 4 | W14 IOC extractor and exports | Not started | |
| 4 | W15 KQL library and M365 playbooks | Not started | |

### Phase 1 code map

| Workstream | Where the code is | Tests |
| --- | --- | --- |
| W5 URL rules | `shared/aitmUrl.ts`: `aitmUrlSignals(p, { fragmentEmail })`, `victimEmailPlace`, `fragmentCarriesEmail`, `TRUSTED_ABUSED` (curated LOTS-style list, no bundled `lots.json`). `ParsedUrl.fragment` in `shared/url.ts` (never in `url` / `lookupUrl`). Called from `worker/api/url/lookup.ts` and `shared/phishing/urlTriage.ts` (`triageLinks`). | `tests/aitm.test.ts`, `tests/phase1-review.test.ts` |
| W5 fragment flag in phishing | `ExtractedLink.fragmentEmail` (`shared/phishing/links.ts`), `LinkInput.fragmentEmail` + `validateUrlRequest` (`shared/phishing/urlTriage.ts`), payload in `src/pages/phishing/hooks.ts` (`useLinkStage`), offline pass in `shared/phishing/parse.ts`. Only a boolean crosses to the Worker, never the address. | `tests/phase1-review.test.ts` |
| W5 page rules | `shared/pageRules/aitm.ts`: `aitmGate`, `aitmProxy`, `aitmCredentialPost` (credential group); registered in `PAGE_RULES` / `TECHNIQUES` in `shared/pageAnalysis.ts`. | `tests/aitm.test.ts`, `tests/phase1-review.test.ts` |
| W5 findings | `url_victim_email` in `shared/phishing/findingCatalogue.ts` and `shared/phishing/verdictRules.ts`; signal mapping in `mapSignal` (`shared/phishing/urlTriage.ts`). | `tests/aitm.test.ts` |
| W7 decoder | `shared/m365/headerCodes.ts`: `decodeMicrosoftHeaders`, `DecodedField.untrusted`, tables `SFV`, `CAT`, `IPV`, `SFTY`, `COMPAUTH_RESULT`, `DMARC_ACTION`, `ARC_CV`, `EXCHANGE`. UI: `MicrosoftFields` in `src/pages/EmailPage.tsx`. | `tests/m365-header-codes.test.ts`, `tests/phase1-review.test.ts` |
| W6 feed hub | `worker/_lib/feeds/index.ts`: `FEEDS` (feodo with `FEODO_MAX_AGE_DAYS`, spamhausdrop v4 + v6, torexit, m365endpoints; kind `domain` is supported but no domain list is configured), `parseFeodo(text, now)`, `prepareM365ClientId`, `FEED_FORMAT`, `parts`, `feedsToCheck`, `feedLoadCost`, `feedDisabled`, `loadFeed` (memo, Cache API slot, failure back-off, previous-slot fallback), `matchFeed`, `checkFeeds`, `feedSignals`. `peekCached` in `worker/_lib/cache.ts`. Budgets in `PROVIDER_BUDGETS` (`worker/_lib/ratelimit.ts`); env vars in `worker/_lib/env.ts`, `.dev.vars.example`, `wrangler.toml`. | `tests/feeds.test.ts`, `tests/phase1-review.test.ts`, fixture `tests/fixtures/feeds.ts` |
| Subrequest allowance | `worker/_lib/subrequests.ts` (`SubrequestBudget`, `budgetFor`, `SOURCE_COST`, `HOP_COST`), priority funding in `gather()` and `beforeHop` in `worker/api/url/lookup.ts`, `traceUrl` options in `worker/_lib/trace.ts`, `resolveMemo` in `worker/_lib/doh.ts`, hand-off in `worker/api/phishing/urls.ts`; env `SUBREQUEST_LIMIT`, `TRACE_MAX_HOPS`. | `tests/subrequest-budget.test.ts` |
| W6 in lookups | `gather()` in `worker/api/url/lookup.ts` (host + resolved addresses); `worker/api/ip/lookup.ts` (flags, `feeds` field); IP page "Threat feeds" card in `src/pages/IpPage.tsx`. | `tests/feeds.test.ts`, `tests/urllookup.test.ts`, `tests/api.test.ts` |
| ThreatFox in lookups | `threatfoxIocs`, `threatfoxHash`, `threatfoxSummary`, `THREATFOX_CONFIRMED` (75), `THREATFOX_MAX_AGE_DAYS` (180) in `worker/_lib/intel/threatfox.ts`; used in `worker/api/url/lookup.ts`, `worker/api/ip/lookup.ts`, `worker/api/file/hash.ts`; budget key `threatfoxlookup` (separate from the graph's `threatfox`). | `tests/feeds.test.ts`, `tests/phase1-review.test.ts` |
| W4 browser test | `scripts/qr-browser-smoke.ts` (`npm run test:qr-browser`): builds the QR codes, a 2-page PDF and an .eml offline, then runs `parseEmailFile` + `qrFromFiles` in Chromium on the Vite dev server with the `public/_headers` CSP. Not in `npm test`. | itself |
| W4 decoding | `src/lib/qr.ts`: `zxingReader` (configured once), `qrFromFiles`, `qrFromImages`, `qrFromPdf`, `withTimeout`, `QR_LIMITS` (zxing-wasm, jsQR fallback, pdf.js 6). CSP `'wasm-unsafe-eval'` in `public/_headers`. | `tests/qr.test.ts` (real zxing decode), `tests/phase1-review.test.ts` |
| W4 findings | `shared/phishing/qr.ts`: `qrUrlOf`, `qrLinks`, `qrFindings` (`qr_decoded_url`, `qr_url_malicious`, `qr_with_lure`, `qr_decoded_text`), `qrCheck` (check row `urls.qr`). | `tests/qr.test.ts` |
| W4 wiring | `src/pages/phishing/qrStage.ts` (`useQrStage`), `src/pages/phishing/ResultsShell.tsx`, `src/pages/phishing/hooks.ts` (QR links first, source `qr`), inline images in `src/lib/emailFile.ts` (`inlineImages`), File page panel `src/pages/file/QrPanel.tsx`. | `tests/qr.test.ts` |

### Review log

**29 Nov 2026, Phase 1 review.** Typecheck and the full suite passed before and after. Issues found and fixed:

| # | Area | Issue | Fix |
| --- | --- | --- | --- |
| 1 | W5 / phishing | Every phishing link, and every QR link, is passed on as its lookup URL, which drops the `#fragment`, so the headline AiTM rule (victim address in the fragment) could never fire in a phishing investigation. | Link extraction and QR decoding set a `fragmentEmail` flag (never the address); it travels in the link-stage request and `aitmUrlSignals(p, { fragmentEmail })` raises the medium signal. |
| 2 | W5 page rules | `aitmCredentialPost` fired (high) on any non-Microsoft site whose password field is named `passwd` and posts to itself. | Needs `flowToken` / `canary`, or both `loginfmt` and `passwd`. |
| 3 | W5 page rules | `aitmGate` counted the generic names `displayName` and `lightbox` as Microsoft kit names, so any Turnstile-protected sign-up form with a `displayName` field read as a Microsoft clone. | Generic names are left out of the AiTM rules' kit evidence. |
| 4 | W5 page rules | `aitmProxy` flagged legitimate Azure AD B2C / Entra External ID sign-ins (`*.b2clogin.com`, `*.ciamlogin.com`, B2C custom domains with a `p=B2C_1_…` user flow), which answer `/{tenant}.onmicrosoft.com/oauth2/...` paths by design. | Those hosts count as Microsoft-run for these rules, and B2C user-flow requests are skipped. |
| 5 | W6 feeds | A failed refresh was retried by every lookup, so an outage drew a download (and a feed-host request) per lookup until the daily budget was gone, after which new isolates had no copy for the rest of the day. | Two-minute failure back-off per isolate; a new isolate falls back to the previous slot's shared Cache API copy (stale); cache entries live two intervals. |
| 6 | W6 feeds | Daily budgets equalled the number of refresh slots (Feodo 48 at 30 minutes), leaving no headroom for a second isolate or for workers.dev, where the Cache API does not share entries. | Feodo and Tor exits 96; Spamhaus kept at its hourly courtesy rate. |
| 7 | W6 feeds | A list longer than `MAX_ITEMS` was cut silently, which misses entries without saying so. | It is an error (visible failed step), like an oversized download. |
| 8 | ThreatFox | Any IOC at 75%+ confidence confirmed a URL as Malicious, however old: dropped and re-registered C2 domains and reassigned IPs became confirmed-malicious. | Confirmation also needs activity within 180 days (`THREATFOX_MAX_AGE_DAYS`); older listings are a high finding that says why, and lead no flag list on the IP page. |
| 9 | ThreatFox | A clean ThreatFox answer counted as an authoritative check of the exact URL, raising "no detections" to high confidence, although ThreatFox only knows malware hosts. | Counted as a check, no longer as authoritative. |
| 10 | W7 decoder | Every copy of `X-Forefront-Antispam-Report` / `Authentication-Results` was shown as your tenant's verdict, including `-Untrusted` copies from other tenants and lower copies a sender can plant (for example a forged `SFV:NSPM`). | `DecodedField.untrusted` marks them; the Email page shows an "untrusted" note. |
| 11 | W4 QR | The phishing report waits for QR decoding before investigating links, and nothing bounded it: a PDF or image that never finished decoding left the report spinning forever. | `withTimeout`: 15 s per image, 30 s per PDF (worker destroyed on time-out); each becomes an error line. |
| 12 | W4 QR | PDFs after the fourth were dropped without a word. | Reported in the check row ("N more PDF(s) not scanned"). |

Checked and left as is: Microsoft header code tables match Microsoft's documentation; CSP change is limited to `'wasm-unsafe-eval'`; pdf.js 6 has no eval path (its `isEvalSupported` option no longer exists); ThreatFox IP searches are filtered to the exact address; feed hosts are fixed and nothing a user submits is sent to them or cached.

**29 Nov 2026, second pass (deeper).** Typecheck and the full suite pass after these fixes:

| # | Area | Issue | Fix |
| --- | --- | --- | --- |
| 13 | W6 feeds | Parsing and indexing a Phishing.Database-sized list (about 350,000 domains) takes roughly 0.5 s of CPU (measured locally). The deployment targets the Workers Free plan (about 10 ms of CPU per request), so the request that refreshes the list, or the first lookup of a new isolate, would likely be killed, failing the analyst's whole lookup rather than one step. | First made opt-in; then **removed** at the owner's request (29 Nov 2026): no `phishdb` feed, budget, env var or finding mapping remains. The opt-in mechanism (`FEEDS_ENABLED`) went with it. |
| 14 | W5 | An OAuth implicit/hybrid redirect link (`#id_token=<JWT>` or `#access_token=<JWT>`) read as "victim address in the fragment", because the JWT carries the user's `upn` / `email`. | JWT-shaped values of those two parameters are left out of the check. Any other value is still scanned, so naming a parameter `id_token` does not dodge the rule. |
| 15 | W4 | `prepareZXingModule` got a new `locateFile` function on every call. zxing-wasm compares overrides shallowly, so the WebAssembly module was re-instantiated for every image and PDF page. | The reader is configured once per page load (`zxingReader` in `src/lib/qr.ts`). |
| 16 | W4 | `ResultsShell` (`files = []`) and `useQrStage` (`inlineImages = []`) used inline array defaults. Any caller that left those props out would get a new array every render, restarting QR decoding (and the attachment stage) in a loop. Latent: the Phishing page passes both. | Stable module-level empty arrays. |
| 17 | W4 | While QR codes were being decoded, the progress list said the links were "being checked". | The Links row says it is waiting for QR decoding. |
| 18 | W6 | On the URL lookup's second pass (the final URL after redirects), feeds switched off for the deployment showed as a second set of skipped steps. | They are filtered like the "No … configured" skips. |
| 19 | W6 UI | The IP page listed a feed checked against a stale copy under "Not checked". | Shown separately as "Checked against an older copy". |

**29 Nov 2026, live checks.** The owner allowed the four feed hosts (`feodotracker.abuse.ch`, `www.spamhaus.org`, `check.torproject.org`, `endpoints.office.com`) in the cloud environment, and the lists were downloaded and run through the parsers.

| Feed | Live result (29 Nov 2026) | Parser | Action |
| --- | --- | --- | --- |
| Feodo `ipblocklist.json` | 1.7 KB, 5 entries. Fields `ip_address`, `port`, `status`, `last_online` (`YYYY-MM-DD`), `malware`. 4 marked offline, 1 online; all last active February or March 2026, on AWS, DigitalOcean and Sakura cloud addresses. | Format matched | **Fixed (20):** each entry was confirmation, so a reassigned cloud address read as Malicious (confirmed). Now only C2s online within `FEODO_MAX_AGE_DAYS` (30) count, and an empty list is a valid answer (`allowEmpty`). With today's list Feodo matches nothing. |
| Spamhaus DROP `drop_v4.json` | 105 KB, NDJSON, 1,727 ranges plus a metadata line (`records: 1727`) | 1,727 parsed, exact | none |
| Spamhaus DROP `drop_v6.json` | 6 KB, same format, 90 ranges | 90 parsed | **Added (21):** fetched with v4 as one refresh and one budget unit; if either half fails, the refresh fails (no silent half list). |
| Tor bulk exit list | 18 KB, 1,261 lines of bare IPs | 1,261 parsed | none |
| Microsoft 365 endpoints | 27 KB, 62 rows, 93 unique ranges (59 IPv6); `/version` answers `latest: 2026103000` | 93 parsed | none |

All lists are far under their `maxBytes`. **W4 in a browser:** `npm run test:qr-browser` passes. It decodes the inline `cid:` image, the PNG attachment and a vector QR code on page 2 of a PDF, all with zxing (WebAssembly) under the production CSP. A first run failed only because the test's own SVG was clipped (no `viewBox`); the decoder was right to reject it. The dev server's `@react-refresh` inline-script CSP message is dev-only and ignored; any other violation fails the test.

**29 Nov 2026, subrequest budget and the Microsoft 365 client ID.** Cloudflare's documentation, read with the owner's permission:
- **Workers limits page:** 50 subrequests per invocation on Free and 10,000 on Paid. Every followed redirect counts. Cache API `match` / `put` / `delete` "shares the same quota as subrequests".
- **KV limits page:** 1,000 KV operations per invocation, on both plans. It does not say KV counts toward the 50, but the Workers page's general definition of a subrequest mentions KV, so this is not fully settled.

Measured worst cases come from `tests/subrequest-budget.test.ts`: all keys set, every provider answering, the RATE_LIMIT KV binding present, and a link redirecting through 8 domains. Each total is fetches plus followed redirects plus Cache API calls; KV is shown separately.

| `/api/phishing/urls`, one call | Before | After | KV (own limit) |
| --- | --- | --- | --- |
| Passive, cold | 28 | 28 | 18 |
| Passive, warm | 15 | 15 | 10 |
| Active ("Visit the links"), cold | **64** | **44** | 22 |
| Active, warm | **53** | **42** | 19 |
| Passive, 4 lookups (API max), warm | over 50 | 43 (3 lookups; the 4th waits for the next call) | 28 |

The IP lookup peaks at 23 (cold), so it needs no allowance.

| # | Area | Issue | Fix |
| --- | --- | --- | --- |
| 22 | URL lookup | An active lookup needed 53 to 64 subrequests, over the Free plan's 50 (about 51 before Phase 1, plus up to 6 from Phase 1). The 8-hop redirect trace costs 3 per hop (2 DNS checks + the request), and the final destination gets a second full set of sources. Past the limit, the final destination's checks failed. | `worker/_lib/subrequests.ts`: a per-invocation allowance (`SUBREQUEST_LIMIT`, default 50, minus a margin of 3). Core sources (URLhaus, Safe Browsing, VirusTotal, ThreatFox, DNS) and the feeds are funded first; urlscan, Pulsedive, RDAP and Tranco only from what is left, otherwise a visible skipped step. The trace follows at most `TRACE_MAX_HOPS` (default 5) redirects, and only while the final destination's core checks stay affordable. DNS answers are shared between the trace and the DNS source (`resolveMemo`). The lookup reports `subrequests: { used, limit }`. `/api/phishing/urls` hands each lookup what is left through an internal header that can only lower the allowance, and leaves later lookups for the page's next call. |
| 23 | Feeds | Every deployment without `M365_CLIENT_REQUEST_ID` sent the same hard-coded GUID to Microsoft's endpoint web service, which asks each client for its own. | `prepareM365ClientId`: a GUID generated once per deployment and kept in RATE_LIMIT KV (key `m365:client-request-id`); `M365_CLIENT_REQUEST_ID` still overrides it; without KV, a random GUID per isolate. The shared constant is gone. |

Also noted: the Free plan allows 1,000 KV writes a day, and an active investigation writes 9 to 13 (quota budgets). About 80 to 100 active investigations a day use the allowance up; the budgets then count per isolate (existing fallback, `worker/_lib/ratelimit.ts`).

**29 Nov 2026, third pass (all Phase 1 code, including the subrequest allowance).** Typecheck, `npm test` (1951) and `npm run test:qr-browser` pass after these fixes:

| # | Area | Issue | Fix |
| --- | --- | --- | --- |
| 24 | ThreatFox / attachments | The hash route asked ThreatFox (spending quota), but the phishing attachment stage listed only VirusTotal, MalwareBazaar, CIRCL and Hybrid Analysis, so a ThreatFox payload match on an attachment produced no finding and no check row. | `convertFileReputation` (`shared/phishing/attachments.ts`): ThreatFox at 75%+ confidence gives `attachment_hash_malicious` (critical, like a MalwareBazaar listing); below that, `attachment_hash_suspicious`. Every attachment gets an `attach.<n>.hash.threatfox` check row. The File page shows ThreatFox flags in red. |
| 25 | Feeds / M365 ID | `feedLoadCost` called `url()` to count a feed's URLs. For the Microsoft 365 list that picked a random per-isolate GUID first, so the deployment's stored KV ID was never read or written once a URL lookup on a raw-IP link had priced the feeds. | `FeedDef.parts` (Spamhaus 2) is used for accounting; `url()` is called only to download, after `prepare()`. |
| 26 | Feeds | Shared copies in the Cache API live for up to two refresh intervals and had no format version. After this deploy an isolate could be served the old unfiltered Feodo list (stale C2s as confirmation) or the IPv4-only Spamhaus list for up to an hour. | Cache keys carry `FEED_FORMAT` (now 2); bump it whenever what a download yields changes. |
| 27 | Subrequests | A feed in its failure back-off makes no request, but was still priced at a full download, pushing urlscan, Pulsedive, RDAP or Tranco out during a feed outage. | `feedLoadCost` is 0 during the back-off. |
| 28 | W4 QR | The decode step after rendering a PDF page was outside the PDF's time limit. | Bounded like the rest of the page. |

Checked and left as is: the internal allowance header can only lower the allowance, and `callInternal` builds fresh headers, so a client cannot pass its own; every `/api/phishing/urls` call makes at least one lookup, so the page's one-link-per-request loop cannot stall; the DNS reuse cannot weaken the private-address check (the same answer the trace would fetch, and the fetch itself resolves again); `resolveMemo` drops failed answers so they can be retried.

### Open items for the next session

- QR text with a `URLTO:` or `MEBKM:URL:` prefix is shown as text, not followed; consider unwrapping those formats.
- The `ms-lookalike-login-host` rule treats `office` as a Microsoft token, so a sign-in host such as `login.office-depot.example` would be flagged; widen the test corpus before tightening.
- **QR images in the browser:** `createImageBitmap` decodes an image at full size before it is scaled down, so a small file that expands to a huge picture (a decompression bomb in a phishing attachment) could stall or crash the analyst's tab. Chrome usually refuses oversized images, but consider reading PNG / GIF / JPEG header dimensions first and refusing anything over about 40 megapixels.
- **Microsoft 365 client ID:** two isolates that start at the same moment can each write a GUID to KV; the last write wins, and each keeps its own until it restarts. Harmless (Microsoft only sees two clients for a while), but noted.
- Run `scripts/phishing-calibration.ts` over the corpus after any weight change (plan, "Calibration").

## Summary

Spectrix already does deep, evidence-first phishing, URL and file triage; the biggest gains for an M365 SOC come from adding Microsoft-specific log and message tooling, five free threat feeds, and a few new file and lure detectors. The plan below is 13 workstreams in 4 phases, each reusing the existing `track()` / `skipped()` / `takeProviderBudget()` / `route()` patterns, with no paid services.

| Phase | Weeks (estimate) | Workstreams | Gate before the next phase |
| --- | --- | --- | --- |
| 1. Quick wins | 1 to 4 | AiTM link rules (W5), Microsoft header decoder (W7), threat-feed hub (W6), QR-code decoding (W4) | Phishing corpus keeps its verdicts; every feed shows as a visible step |
| 2. Audit logs and files | 5 to 10 | Audit log analyzer (W2), disk-image, shortcut and installer parsing (W8), YARA in the browser (W9) | Planted findings found, clean rows quiet; genuine mail stays Likely legitimate |
| 3. Infrastructure intel | 11 to 13 | GreyNoise (W10), look-alike domains (W11), infostealer check (W12) | No new false positives on the phishing corpus |
| 4. Analyst utilities | 14 to 17 | Decoder toolbox (W13), IOC exports (W14), KQL library and playbooks (W15) | Defender indicator CSV imports cleanly |

Headline changes:

1. **M365 analyst workbench** (new `/m365` page): Unified Audit Log parser for inbox-rule and forwarding abuse, KQL query library, and a Message Trace / Microsoft header decoder (SCL, BCL, SFV, CAT, CompAuth, ARC).
2. **More free intelligence**: ThreatFox, Feodo Tracker, PhishTank/OpenPhish-style feeds, Spamhaus DROP, GreyNoise Community, CIRCL passive SSL, crt.sh-based look-alike discovery, Tor exit list, ~~Phishing.Database~~ (removed), Disposable-email lists.
3. **New detections**: QR-code decoding in images and PDFs (quishing), LNK/ISO/IMG/VHD/OneNote/MSI/CHM container analysis, YARA rules in the browser, AiTM (adversary-in-the-middle) proxy fingerprints, device-code and ConsentFix lures in email bodies, typosquat generation for the org's own domains.
4. **SOC utilities**: CyberChef-style decoder, JWT/SAML token inspector, Safe Links / Proofpoint / Mimecast URL unwrapper, timestamp converter, IOC extractor with STIX 2.1 and Defender custom-indicator CSV export.

Everything stays account-less, stores no email bodies or file bytes, and shows every unconfigured or failed source as a visible step.

## Current-state review

The codebase (about 56,000 lines of TypeScript, 120 test files) is strong on email, URL and document analysis but has no tooling for Microsoft 365 logs, identity or tenant configuration, and its threat-intel coverage is concentrated in a few keyed sources.

### What exists today

| Area | Implementation | Sources |
| --- | --- | --- |
| Phishing investigation | `shared/phishing/*` (6,800 lines): trusted-boundary header forensics, M365 SCL/BCL/CAT/CIP parsing, Safe Links and Proofpoint unwrapping, BEC and wording rules, five-outcome verdict | IPQS, UserCheck, OpenPhish, URL and file lookups, Azure Translator |
| URL intelligence | `worker/api/url/lookup.ts`, `shared/url.ts`, redirect trace, Microsoft OAuth URL parsing (`shared/oauthMs.ts`) | URLhaus, Google Safe Browsing, VirusTotal, Pulsedive, urlscan.io, Cloudflare Security DNS, RDAP |
| URL sandbox | Browserless capture and live view, `shared/pageRules/*`: credential forms, kits, favicons, exfiltration, crypto drainers | Browserless (3 keys) |
| File analysis | In-browser: hashes, magic bytes, PE, ZIP, OOXML, OLE/VBA, PDF, RTF, HTML smuggling; 23 content rules | VirusTotal, MalwareBazaar, CIRCL hashlookup, Hybrid Analysis |
| IP / DNS / domain | Geo, ASN, VPN/Tor flags, exposure, CT logs, RDAP, SPF/DKIM/DMARC/MTA-STS grading, HTTP Observatory | ipapi.is, RIPEstat, Shodan InternetDB, AbuseIPDB, ctlogs.dev, crt.sh, DoH |
| Investigation graph | `shared/graph/*`, one-hop pivots, IndexedDB store, JSON/CSV/Markdown export | ThreatFox, URLhaus, OTX, urlscan, VirusTotal relations, RIPEstat |
| Utilities | IP converter, range to CIDR, defang/refang | none |

### Strengths to keep

- **Evidence discipline**: rules decide and scores guide; failed sources lower confidence instead of counting as clean.
- **Quota system**: `takeProviderBudget` with per-minute, daily and per-client shares, KV-backed.
- **Privacy model**: no caching of lookups, no stored bodies, SSRF guard in `safeFetch`, redacted logs.
- **Pure shared layer**: analyzers in `shared/` are testable without network, and run in both browser and Worker.

### Gaps that limit detection

1. **No M365 log or tenant tooling.** Analysts can paste a message header, but not Entra sign-in logs, Unified Audit Log records, inbox rules, OAuth consent grants or Defender alerts, which is where account compromise (AiTM, token theft, BEC persistence) actually shows.
2. **QR codes are detected only by wording.** `content.ts` flags "scan this code", but never decodes the image, so the QR destination is never checked. Quishing in PDFs and images passes untested.
3. **Container and shortcut formats are thin.** LNK files get a strings pass and OneNote embedded files are pulled out, but ISO/IMG/VHD disk images, MSI, CHM and SVG-with-script are not parsed, and LNK target, arguments and machine ID are not decoded structurally.
4. **No signature engine.** There is no YARA (or similar) layer, so community rules cannot be reused.
5. **Threat feeds are narrow.** ThreatFox is used only in graph pivots, not in the URL, IP or hash lookups. Feodo Tracker (botnet C2), Spamhaus DROP, Tor exit lists, GreyNoise and PhishTank are absent.
6. **No look-alike monitoring.** Typosquat checks only compare against a brand list; there is no permutation generation for the analyst's own domains.
7. **Utilities are minimal.** No decoder, token inspector, timestamp or IOC-extraction tools, and no export in formats Defender or a SIEM ingests (STIX 2.1, Defender indicator CSV, KQL).
8. **Playbooks are generic.** The 8 playbooks do not cover M365 incidents such as compromised account, malicious inbox rule, illicit consent grant or AiTM session theft.

## Proposed improvements

Thirteen workstreams in four phases that match the roadmap at the end; Phase 1 closes the gaps attackers use most against Microsoft 365 mail today (AiTM links, quishing, known-bad infrastructure). W1, W3 and W16 were dropped because Spectrix will not connect to the tenant directly, so the IDs skip those numbers.

### Phase 1: Quick wins (weeks 1 to 4)

Small, high-yield changes to the existing URL, email and phishing pipeline. Gate: the phishing corpus keeps its verdicts and every feed shows as a visible step.

| ID | Improvement | What it detects or enables | Where | Effort |
| --- | --- | --- | --- | --- |
| W5 | AiTM and targeted-link URL rules | Victim email encoded in URL fragment or query, Turnstile-gated Microsoft clones, Tycoon/EvilProxy path traits, lookalike `login.` hosts | `shared/url.ts`, `shared/pageRules/aitm.ts` | S |
| W7 | Microsoft header decoder | Plain-English table for every `X-Forefront-Antispam-Report`, `X-Microsoft-Antispam`, `Authentication-Results` CompAuth, ARC and `X-MS-Exchange-*` field | `shared/m365/headerCodes.ts`, Email page tab | S |
| W6 | Threat-feed hub | ThreatFox, Feodo Tracker, Spamhaus DROP, Tor exits, ~~Phishing.Database~~ (removed), LOTS, M365 endpoint list, checked in every lookup | `worker/_lib/feeds/*` | M |
| W4 | QR-code decoding (quishing) | QR codes in inline images, image attachments and PDF pages, decoded and sent through the URL pipeline | `src/lib/qr.ts`, phishing and file pages | M |

### Phase 2: Audit logs and files (weeks 5 to 10)

New `/m365` page for exported audit logs, and deeper file analysis. Gate: planted findings are found, clean rows stay quiet, and genuine mail stays Likely legitimate.

| ID | Improvement | What it detects or enables | Where | Effort |
| --- | --- | --- | --- | --- |
| W2 | Unified Audit Log analyzer | Malicious inbox rules, external forwarding, mailbox permission grants, OAuth consent, mass download, `MailItemsAccessed` spikes, from an exported audit log | `shared/m365/audit.ts`, `/m365` page | L |
| W8 | Disk-image, shortcut and installer parsing | ISO 9660/UDF, VHD/VHDX, IMG; structured LNK (target, args, machine ID); MSI and CHM strings; SVG with script | `shared/fileContent/extract/{iso,lnk,msi,svg}.ts` | M |
| W9 | YARA in the browser | Community rules (YARA Forge core pack, curated) run on file bytes locally; hash lookups in YARAify | `src/lib/yara/*`, Web Worker | M |

### Phase 3: Infrastructure intel (weeks 11 to 13)

More context on IPs, domains and identities. Gate: no new false positives on the phishing corpus.

| ID | Improvement | What it detects or enables | Where | Effort |
| --- | --- | --- | --- | --- |
| W10 | GreyNoise and IP context | Separates mass scanners and benign crawlers from targeted infrastructure, reducing false positives on IPs from headers and alerts | `worker/api/ip/lookup.ts` | S |
| W11 | Look-alike domain watch | Generates typosquat, homoglyph, TLD-swap and bit-flip permutations of the org's domains; resolves via DoH and checks CT logs for new certificates | `shared/permutations.ts`, `worker/api/domain/lookalikes.ts` | M |
| W12 | Infostealer exposure check | Whether a user or the org domain appears in infostealer logs (opt-in, address leaves the app) | `worker/api/identity/stealer.ts` | S |

### Phase 4: Analyst utilities (weeks 14 to 17)

Tools analysts use on every case, and output Defender and Sentinel can ingest. Gate: a Defender indicator CSV export imports cleanly.

| ID | Improvement | What it detects or enables | Where | Effort |
| --- | --- | --- | --- | --- |
| W13 | SOC decoder toolbox | Base64/hex/URL/HTML-entity/ROT/XOR/gzip chains, PowerShell `-EncodedCommand`, JWT and SAML inspector, timestamp converter (Unix, FILETIME, Excel) | `shared/decode/*`, Utilities page | M |
| W14 | IOC extractor and exports | Pulls IPs, domains, URLs, hashes, emails from any text; exports STIX 2.1, Defender custom-indicator CSV, KQL hunting query, Sentinel watchlist CSV | `shared/ioc/*`, Utilities and every report | M |
| W15 | KQL hunting library and M365 playbooks | 30+ tested Defender XDR / Sentinel queries keyed to findings; playbooks for compromised account, inbox rule, consent grant, AiTM, quishing | `src/data/kql.json`, `src/data/playbooks.json` | S |

Effort: S under 3 days, M 1 to 2 weeks, L 2 to 4 weeks, for one developer.

### Why these first

- **AiTM and token theft** are now the main route to M365 account takeover; W5 catches the AiTM link and page before the click; W2 finds the inbox rules attackers add after it.
- **Quishing** bypasses link scanners, including Safe Links, because the URL lives in pixels. W4 gives the URL pipeline something to check.
- **Free feeds** (W6) raise coverage without new keys: most need no account at all, and ThreatFox reuses the existing abuse.ch key.

## Free tool and feed integrations

All ten remote sources and five browser libraries are free; seven sources need no key, GreyNoise's key is optional, and ThreatFox and YARAify reuse the existing `ABUSECH_AUTH_KEY`. Rows marked "re-check" could not be fetched from this session and are written from prior knowledge, so confirm terms before building them.

### Remote APIs and feeds (Worker side)

| Integration | Workstream | Auth | Endpoint | Limits and terms | Budget key | Status |
| --- | --- | --- | --- | --- | --- | --- |
| [ThreatFox](https://threatfox.abuse.ch/api/) | W6 | Existing abuse.ch Auth-Key | `POST https://threatfox-api.abuse.ch/api/v1/` with `search_ioc` / `search_hash` | Fair use; IOCs expire after 6 months; commercial users may need the paid tier | `threatfox` (exists, 500/day) | Verified |
| [Microsoft 365 IP and URL web service](https://learn.microsoft.com/en-us/microsoft-365/enterprise/microsoft-365-ip-web-service) | W6 | None; `ClientRequestId` GUID per deployment | `https://endpoints.office.com/endpoints/Worldwide?ClientRequestId=<GUID>` and `/version/Worldwide` | 429 when polled too often; check `/version` at most hourly | `m365endpoints` (24/day) | Verified |
| ~~[Phishing.Database](https://github.com/Phishing-Database/Phishing.Database)~~ | W6 | None | `https://phish.co.za/latest/phishing-domains-ACTIVE.txt`, `-links-ACTIVE.txt`, `-IPs-ACTIVE.txt` | MIT; volunteer-run, so treat as one weak source | `phishdb` (48/day downloads) | Verified Removed 29 Nov 2026 at the owner's request. |
| Feodo Tracker | W6 | None | `https://feodotracker.abuse.ch/downloads/ipblocklist.json` | abuse.ch fair use | `feodo` (48/day) | Re-check |
| Spamhaus DROP | W6 | None | `https://www.spamhaus.org/drop/drop_v4.json`, `drop_v6.json` | Free for non-commercial and small-scale use; fetch at most hourly | `spamhausdrop` (24/day) | Re-check |
| Tor bulk exit list | W6 | None | `https://check.torproject.org/torbulkexitlist` | Public; refresh every 30 minutes | `torexit` (48/day) | Re-check |
| LOTS project (Living off Trusted Sites) | W5, W6 | None | Site data from the project's GitHub repository | Public data; bundled at build time, not fetched at runtime | none (static) | Re-check |
| GreyNoise Community API | W10 | Free community key (optional) | `GET https://api.greynoise.io/v3/community/{ip}` | Small daily allowance for free users | `greynoise` (50/day, `GREYNOISE_DAILY`) | Re-check |
| YARAify | W9 | Existing abuse.ch Auth-Key | `POST https://yaraify-api.abuse.ch/api/v1/` with `lookup_hash` | abuse.ch fair use; hash lookups only, never file upload | `yaraify` (300/day) | Re-check |
| Hudson Rock Cavalier free OSINT API | W12 | None | `search-by-email` and `search-by-domain` OSINT endpoints | Free tier; the address leaves the app, so opt-in per lookup | `hudsonrock` (50/day, `clientDaily` 10) | Re-check |

PhishTank is left out: it has accepted no new API registrations for several years. Have I Been Pwned breach search by email is paid, so it is also out.

### Browser libraries (client side, lazy-loaded)

| Library | Workstream | Licence | Version checked | Use |
| --- | --- | --- | --- | --- |
| `zxing-wasm` | W4 | MIT | 3.1.8 (Nov 2026) | Primary QR and barcode decoder; handles rotated, inverted and low-contrast codes |
| `jsqr` | W4 | Apache-2.0 | 1.4.0 | Pure-JS fallback when WebAssembly is blocked |
| `pdfjs-dist` | W4 | Apache-2.0 | 6.5.438 (Nov 2026) | Renders PDF pages to a canvas so QR codes drawn in PDFs can be decoded |
| `libyara-wasm` | W9 | ISC | 1.2.1 (last published Sep 2022) | YARA engine in a Web Worker. Stale: pin it, wrap it behind an interface, and plan a self-built `yara-x` WASM fallback |
| [YARA Forge](https://github.com/YARAHQ/yara-forge) core pack | W9 | GPL-3.0 tool; each rule keeps its own licence | Weekly releases | Curated rule set, filtered at build time to rules that compile in the WASM engine |

### Not adopted, and why

- **Microsoft Graph or any live tenant connection**: out of scope. Spectrix works only on pasted headers, uploaded files and exported logs, never on a connection into the tenant.
- **VirusTotal Intelligence, Recorded Future, Hybrid Analysis Falcon**: paid.
- **Cloud sandboxes taking file uploads (ANY.RUN, Joe Sandbox free tiers)**: their free tiers publish samples, which leaks internal documents. Spectrix keeps hash-only lookups by default.

## Target architecture

The architecture keeps its current shape: one Cloudflare Worker for every third-party call, and pure `shared/` modules for every rule. Exported audit logs and files are parsed in the browser, so tenant data and file bytes never reach the server, and nothing connects to the tenant.

The two new centres of the design are the `/m365` and utilities pages in the browser, and the feed hub in the Worker. (The original document embedded an architecture diagram here; it is not reproduced in this file.)

### Module layout (new and changed)

```text
shared/
  m365/            audit.ts  headerCodes.ts                             (pure analyzers, W2 W7)
  decode/          recipes.ts  jwt.ts  saml.ts  time.ts                 (W13)
  ioc/             extract.ts  export.ts                                (W14: STIX, Defender CSV, KQL)
  permutations.ts                                                       (W11)
  url.ts           + aitmUrlSignals                                     (W5)
  pageRules/aitm.ts                                                     (W5, rendered pages)
  fileContent/extract/  iso.ts  lnk.ts  msi.ts  svg.ts                  (W8)
  graph/normalize/ feeds.ts  audit.ts                                   (graph pivots)
worker/
  _lib/feeds/      index.ts  (FeedDef registry, loadFeed, matchFeed)    (W6)
  _lib/ratelimit.ts  + budgets: feodo, spamhausdrop, torexit, m365endpoints, greynoise, yaraify, hudsonrock
  api/intel/feeds.ts  api/domain/lookalikes.ts  api/identity/stealer.ts  api/m365/endpoints.ts
src/
  pages/M365Page.tsx  pages/m365/{Audit,HeaderCodes,Kql}.tsx
  lib/qr.ts  lib/yara/{engine,yaraWorker}.ts
  data/kql.json  data/lots.json  data/playbooks.json (+5)
public/yara/core.yar   (built by scripts/yara-rules.ts)
```

### Design rules carried over

- **One verdict engine.** New signals use the existing `UrlSignal` and phishing finding types, so feeds, QR results and AiTM rules flow into `assessUrl` and `shared/phishing/verdict.ts` without a second scoring path.
- **Source weight decides power.** Each feed is `confirmed`, `strong` or `weak`; only `confirmed` sources can make something Malicious alone, matching the README's rule that only external evidence decides.
- **Every source is a step.** Feeds, GreyNoise and YARAify go through `track()` and `skipped()`, so a dead feed is visible, never a clean result.
- **One limiter.** All new providers draw from `PROVIDER_BUDGETS`; the File page pacer is not copied.
- **Nothing stored.** Audit log exports are read with `File.text()` in the browser and discarded; only aggregate findings can be exported.

## Implementation details

Each workstream below names its files, the existing helpers it reuses, and starter code written against the current APIs (`track`, `skipped`, `takeProviderBudget`, `route`, `cached`, `UrlSignal`, `ProviderStatus`). The code is a starting point written against helpers checked in the repository (`cidrContains`, `isMicrosoftHost`, `threatfoxIocs`, `cached`); it has not been compiled, and each piece still needs its tests (next section).

### Phase 1: Quick wins (weeks 1 to 4)

W6, W7, W4 and W5 extend the existing URL, email and phishing pipeline; nothing here adds a new page.

#### W6 Threat-feed hub

Generalise `worker/_lib/openphish.ts` into one module that downloads, indexes and refreshes any public list. Feeds are public data, so `cached()` is allowed here; nothing an analyst submits is ever cached.

```typescript
// worker/_lib/feeds/index.ts
import { cached } from '../cache';
import { USER_AGENT } from '../safeFetch';
import { takeProviderBudget } from '../ratelimit';
import type { Env } from '../env';
import { cidrContains } from '../../../shared/ip';

export type FeedKind = 'ip' | 'cidr' | 'domain' | 'url';
export interface FeedDef {
  id: string;            // also the PROVIDER_BUDGETS key
  label: string;         // shown as a provider step
  url: string;           // fixed host, never user input
  kind: FeedKind;
  freshMs: number;
  maxBytes: number;
  parse(text: string): string[];
  /** Contribution to verdicts: 'confirmed' only for curated, low-false-positive lists. */
  weight: 'confirmed' | 'strong' | 'weak';
}

const lines = (t: string) => t.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#') && !l.startsWith(';'));

export const FEEDS: FeedDef[] = [
  { id: 'feodo', label: 'Feodo Tracker (botnet C2)', url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.json', kind: 'ip', freshMs: 30 * 60_000, maxBytes: 2_000_000, weight: 'confirmed',
    parse: (t) => (JSON.parse(t) as { ip_address?: string }[]).map((r) => r.ip_address ?? '').filter(Boolean) },
  { id: 'spamhausdrop', label: 'Spamhaus DROP', url: 'https://www.spamhaus.org/drop/drop_v4.json', kind: 'cidr', freshMs: 60 * 60_000, maxBytes: 1_000_000, weight: 'strong',
    parse: (t) => lines(t).map((l) => { try { return (JSON.parse(l) as { cidr?: string }).cidr ?? ''; } catch { return ''; } }).filter(Boolean) },
  { id: 'torexit', label: 'Tor exit nodes', url: 'https://check.torproject.org/torbulkexitlist', kind: 'ip', freshMs: 30 * 60_000, maxBytes: 500_000, weight: 'weak', parse: lines },
  // Phishing.Database was in the original plan and has been removed from the tool.
  // { id: 'phishdb', label: 'Phishing.Database (active domains)', url: 'https://phish.co.za/latest/phishing-domains-ACTIVE.txt', kind: 'domain', freshMs: 60 * 60_000, maxBytes: 8_000_000, weight: 'weak', parse: lines },
];

export interface FeedIndex { id: string; fetchedAt: number; size: number; items: string[]; stale: boolean }
const memo = new Map<string, FeedIndex>();

export async function loadFeed(env: Env, ctx: { waitUntil(p: Promise<unknown>): void }, def: FeedDef, now: number): Promise<FeedIndex> {
  const prev = memo.get(def.id);
  if (prev && now - prev.fetchedAt < def.freshMs) return prev;
  const budget = await takeProviderBudget(env, def.id, now);
  if (!budget.ok) {
    if (prev) return { ...prev, stale: true };
    throw new Error(budget.why ?? 'Feed budget spent');
  }
  const { value } = await cached(ctx, `feed:${def.id}:${Math.floor(now / def.freshMs)}`, async () => {
    const res = await fetch(def.url, { headers: { 'user-agent': USER_AGENT }, signal: AbortSignal.timeout(10_000) });
    if (!res.ok) throw new Error(`${def.label} returned HTTP ${res.status}`);
    const text = (await res.text()).slice(0, def.maxBytes);
    return { value: def.parse(text).slice(0, 500_000), ttl: Math.floor(def.freshMs / 1000) };
  });
  const idx: FeedIndex = { id: def.id, fetchedAt: now, size: value.length, items: value, stale: false };
  memo.set(def.id, idx);
  return idx;
}

export function matchFeed(def: FeedDef, idx: FeedIndex, q: { ip?: string; domain?: string; url?: string }): boolean {
  if (def.kind === 'ip' && q.ip) return idx.items.includes(q.ip);
  if (def.kind === 'cidr' && q.ip) return idx.items.some((c) => cidrContains(c, q.ip!) === true);
  if (def.kind === 'domain' && q.domain) return idx.items.includes(q.domain.toLowerCase());
  if (def.kind === 'url' && q.url) return idx.items.includes(q.url);
  return false;
}
```

For production, replace `items.includes` with a `Set` (and a sorted prefix table for CIDRs) built once per refresh. Every lookup then calls the hub through `track()`, so an unreachable or over-budget feed is a visible failed step:

```typescript
// inside gather() in worker/api/url/lookup.ts and the IP lookup
for (const def of FEEDS) {
  await track(providers, def.label, async () => {
    const idx = await loadFeed(env, ctx, def, now);
    if (matchFeed(def, idx, { ip, domain: p.registrableDomain ?? undefined, url: p.lookupUrl })) {
      signals.push(sig(def.id, `feed-${def.id}`, def.weight === 'confirmed' ? 'critical' : def.weight === 'strong' ? 'high' : 'medium',
        `Listed by ${def.label}`, idx.stale ? 'Matched a cached copy older than the refresh interval.' : undefined,
        { confirmed: def.weight === 'confirmed' }));
    }
  });
}
```

New budget entries in `PROVIDER_BUDGETS` (`worker/_lib/ratelimit.ts`), no new limiter:

```typescript
feodo: { daily: 48 }, spamhausdrop: { daily: 24 }, torexit: { daily: 48 },
m365endpoints: { daily: 24 }, greynoise: { daily: 50 }, yaraify: { daily: 300 },
hudsonrock: { daily: 50, clientDaily: 10 },
```

**ThreatFox in every lookup.** `worker/_lib/intel/threatfox.ts` already exists for graph pivots. Call it from the URL, IP and hash routes too, behind `skipped(providers, 'ThreatFox', 'No abuse.ch Auth-Key configured')` when the key is missing. A ThreatFox IOC with `confidence_level >= 75` counts as a confirmed source in `assessUrl`.

#### W7 Microsoft header decoder

A pure lookup table plus a decoder; `shared/phishing/forensics.ts` already parses the raw values, so this module only explains them.

```typescript
// shared/m365/headerCodes.ts (pure)
export const SFV: Record<string, string> = {
  NSPM: 'Not spam', SPM: 'Spam (filtering verdict)', SKS: 'Marked spam before filtering (mail flow rule)',
  SKA: 'Skipped filtering: sender on an allow list', SKB: 'Marked spam: sender on a block list', SKN: 'Skipped: marked non-spam by a mail flow rule',
  SKI: 'Skipped: intra-organisation mail', SKQ: 'Released from quarantine', BLK: 'Blocked sender list of the recipient',
};
export const CAT: Record<string, string> = {
  PHSH: 'Phishing', HPHSH: 'High-confidence phishing', SPOOF: 'Spoofing', BULK: 'Bulk', SPM: 'Spam', HSPM: 'High-confidence spam',
  MALW: 'Malware', DIMP: 'Domain impersonation', UIMP: 'User impersonation', GIMP: 'Mailbox-intelligence impersonation',
  AMP: 'Anti-malware', SAP: 'Safe Attachments', OSPM: 'Outbound spam', FTBP: 'Common-attachment filter', INTOS: 'Intra-org phishing',
};
export function sclMeaning(scl: number): string {
  if (scl === -1) return 'Skipped filtering (trusted or internal)';
  if (scl <= 1) return 'Not spam';
  if (scl <= 6) return 'Spam: delivered to Junk';
  return 'High-confidence spam';
}
export function bclMeaning(bcl: number): string {
  return bcl === 0 ? 'Not bulk' : bcl <= 3 ? 'Bulk sender with few complaints' : bcl <= 7 ? 'Mixed complaints' : 'Many complaints';
}
/** CompAuth reason codes from Authentication-Results. */
export function compAuthReason(code: string): string {
  if (code === '000') return 'Explicit authentication failure: DMARC reject or quarantine';
  if (code === '001') return 'Implicit authentication failure: no SPF/DKIM/DMARC alignment';
  if (code === '002') return 'Organisation policy forbids this sender/domain pair';
  if (code.startsWith('1')) return 'Passed: explicit or implicit authentication';
  if (code.startsWith('2')) return 'Soft pass';
  if (code.startsWith('3')) return 'Not checked';
  if (code.startsWith('4')) return 'Bypassed by policy';
  if (code.startsWith('9')) return 'Bypassed: allow list';
  return 'Unknown reason code';
}
export interface DecodedField { header: string; key: string; value: string; meaning: string; risk: 'none' | 'low' | 'medium' | 'high' }
```

The Email page gains a "Microsoft fields" tab rendering `DecodedField[]`, and the phishing report links each M365 finding to its decoded row.

#### W4 QR-code decoding (quishing)

Decode in the browser only (images never leave the device), then feed each decoded URL into the existing link pipeline with a new `LinkSource` value `'qr'` in `shared/phishing/links.ts`. A QR URL counts as a link the user is told to visit, so it goes through OpenPhish, the URL lookup and, when active scanning is ticked, the sandbox.

```typescript
// src/lib/qr.ts (browser; lazy-loaded so the WASM only downloads when an image is present)
export interface QrHit { text: string; source: string; page?: number }
const MAX_IMAGES = 12, MAX_PDF_PAGES = 5, MAX_PIXELS = 4_000_000;

async function decode(data: ImageData): Promise<string[]> {
  try {
    const { readBarcodes } = await import('zxing-wasm/reader');
    const r = await readBarcodes(data, { formats: ['QRCode', 'MicroQRCode', 'Aztec', 'DataMatrix'], tryHarder: true, tryInvert: true, maxNumberOfSymbols: 4 });
    return r.filter((x) => x.isValid).map((x) => x.text.slice(0, 4096));
  } catch {
    const jsQR = (await import('jsqr')).default; // fallback when WebAssembly is blocked
    const r = jsQR(data.data, data.width, data.height, { inversionAttempts: 'attemptBoth' });
    return r ? [r.data.slice(0, 4096)] : [];
  }
}

async function toImageData(blob: Blob): Promise<ImageData | null> {
  const bmp = await createImageBitmap(blob).catch(() => null);
  if (!bmp) return null;
  const scale = Math.min(1, Math.sqrt(MAX_PIXELS / (bmp.width * bmp.height)));
  const c = new OffscreenCanvas(Math.round(bmp.width * scale), Math.round(bmp.height * scale));
  const g = c.getContext('2d')!; g.drawImage(bmp, 0, 0, c.width, c.height);
  return g.getImageData(0, 0, c.width, c.height);
}

export async function qrFromImages(images: { name: string; blob: Blob }[]): Promise<QrHit[]> {
  const out: QrHit[] = [];
  for (const img of images.slice(0, MAX_IMAGES)) {
    const d = await toImageData(img.blob);
    if (d) for (const text of await decode(d)) out.push({ text, source: img.name });
  }
  return out;
}

export async function qrFromPdf(bytes: Uint8Array, name: string): Promise<QrHit[]> {
  const pdfjs = await import('pdfjs-dist');
  const doc = await pdfjs.getDocument({ data: bytes, isEvalSupported: false, disableFontFace: true }).promise;
  const out: QrHit[] = [];
  for (let p = 1; p <= Math.min(doc.numPages, MAX_PDF_PAGES); p++) {
    const page = await doc.getPage(p);
    const vp = page.getViewport({ scale: 2 });
    const c = new OffscreenCanvas(vp.width, vp.height);
    await page.render({ canvas: c as unknown as HTMLCanvasElement, viewport: vp }).promise;
    const d = c.getContext('2d')!.getImageData(0, 0, c.width, c.height);
    for (const text of await decode(d)) out.push({ text, source: name, page: p });
  }
  return out;
}
```

Hooks: `src/lib/emailFile.ts` passes inline `image/*` parts and image attachments to `qrFromImages`; the attachment panel passes PDFs to `qrFromPdf`; the File page offers both. New findings in `shared/phishing/findingCatalogue.ts`: `qr_decoded_url` (info, lists the URL), `qr_url_malicious` (inherits the URL verdict) and `qr_with_lure` (medium: decoded QR plus the existing `content_qr_lure` wording). A QR code whose text is not a URL is shown, never followed. Bundle the `pdfjs-dist` worker and the zxing WASM file with the app, so the CSP stays `self` and no CDN is added.

#### W5 AiTM and targeted-link URL rules

Add to `analyzeUrlHeuristics` in `shared/url.ts` (pure). These catch Tycoon 2FA, EvilProxy and similar kits even before the page renders.

```typescript
const EMAIL_RE = /[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,24}/i;
function decodedEmailIn(s: string): string | null {
  if (EMAIL_RE.test(s)) return s.match(EMAIL_RE)![0];
  for (const token of s.split(/[#?&=/]/).filter((t) => t.length >= 16 && t.length <= 400)) {
    try {
      const b = atob(token.replace(/-/g, '+').replace(/_/g, '/'));
      const m = b.match(EMAIL_RE);
      if (m) return m[0];
    } catch { /* not base64 */ }
  }
  return null;
}

export function aitmUrlSignals(p: ParsedUrl): UrlSignal[] {
  const out: UrlSignal[] = [];
  const tail = `${p.url.search}${p.url.hash}`;
  const email = decodedEmailIn(decodeURIComponent(tail.slice(0, 2048)));
  if (email) out.push(sig('victim-email-in-url', 'medium', 'The link carries a recipient email address',
    'Phishing kits pre-fill the victim address (often base64 in the # fragment) so the fake sign-in page shows it. Legitimate mail rarely does this.'));
  if (/^(login|signin|account|secure|auth)[.-]/i.test(p.host) && /(microsoft|office|outlook|m365|o365|sharepoint|onedrive)/i.test(p.host) && !isMicrosoftHost(p.host))
    out.push(sig('ms-lookalike-login-host', 'high', 'Sign-in style host name using Microsoft words, not run by Microsoft'));
  return out;
}
```

(`p.url` stands for the parsed `URL` object; use whatever field `ParsedUrl` exposes for it.) For rendered pages, add `shared/pageRules/aitm.ts`: a Cloudflare Turnstile or hCaptcha gate followed by a page carrying Microsoft kit names (`MS_KIT_NAMES`) on a non-Microsoft host, a page that proxies `login.microsoftonline.com` responses (Microsoft CDN assets plus a `/common/oauth2` path on the visited host), and WebSocket or `fetch` posts of `loginfmt`/`passwd` to the page's own host. Use the existing `pageConclusive` gate so only page evidence, not a guess, raises the verdict.

LOTS data (W6, bundled) marks links on trusted platforms that attackers abuse (SharePoint, Dropbox, Canva, Notion, Google Sites), so the report says "hosted on a trusted platform: judge the content, not the domain" instead of discounting the link.

### Phase 2: Audit logs and files (weeks 5 to 10)

W2 brings the new `/m365` page; W8 and W9 deepen the in-browser file analysis.

#### W2 Unified Audit Log analyzer

Input: a Purview audit export CSV that the analyst downloads and drops in (the `AuditData` column holds JSON). Same pure-module pattern.

```typescript
// shared/m365/audit.ts (pure)
export interface AuditRecord { time: string; user: string; op: string; ip?: string; params: Record<string, string>; workload?: string; objectId?: string }
export interface AuditFinding { id: string; severity: 'low' | 'medium' | 'high' | 'critical'; user: string; title: string; detail: string; mitre: string }

const HIDE_FOLDERS = /^(rss( feeds|-abonnements)?|conversation history|archive|deleted items|junk e-?mail|notes)$/i;
const FINANCE = /\b(invoice|payment|wire|bank|remit|ach|swift|payroll|w-?2|urgent|ceo|cfo)\b/i;

export function parseAuditRow(row: Record<string, string>): AuditRecord | null {
  let data: Record<string, unknown> = {};
  try { data = JSON.parse(row.AuditData ?? '{}'); } catch { return null; }
  const params: Record<string, string> = {};
  for (const p of (data.Parameters as { Name?: string; Value?: string }[] | undefined) ?? []) if (p.Name) params[p.Name] = String(p.Value ?? '').slice(0, 2000);
  return { time: String(data.CreationTime ?? row.CreationDate ?? ''), user: String(data.UserId ?? row.UserIds ?? '').toLowerCase(),
    op: String(data.Operation ?? row.Operations ?? ''), ip: (data.ClientIP as string) ?? (data.ClientIPAddress as string), params,
    workload: data.Workload as string, objectId: data.ObjectId as string };
}

export function analyzeAudit(rows: AuditRecord[], orgDomains: string[]): AuditFinding[] {
  const out: AuditFinding[] = [];
  const external = (addr: string) => { const d = addr.split('@')[1]?.toLowerCase().replace(/^smtp:/, ''); return !!d && !orgDomains.includes(d); };
  for (const r of rows) {
    if (/^(New|Set)-InboxRule$|^UpdateInboxRules$/.test(r.op)) {
      const p = r.params;
      const del = p.DeleteMessage === 'True' || p.SoftDeleteMessage === 'True';
      const hide = HIDE_FOLDERS.test(p.MoveToFolder ?? '');
      const fwd = [p.ForwardTo, p.RedirectTo, p.ForwardAsAttachmentTo].filter(Boolean).join(';');
      const keywords = [p.SubjectContainsWords, p.BodyContainsWords, p.SubjectOrBodyContainsWords].filter(Boolean).join(' ');
      if (fwd && fwd.split(/[;,]/).some(external)) out.push({ id: 'rule-external-forward', severity: 'critical', user: r.user, mitre: 'T1114.003', title: 'Inbox rule forwards mail outside the organisation', detail: `Rule "${p.Name ?? '?'}" to ${fwd}` });
      if ((del || hide) && (FINANCE.test(keywords) || !keywords)) out.push({ id: 'rule-hide', severity: FINANCE.test(keywords) ? 'critical' : 'high', user: r.user, mitre: 'T1564.008', title: 'Inbox rule hides or deletes mail', detail: `Rule "${p.Name ?? '?'}" ${del ? 'deletes' : `moves to ${p.MoveToFolder}`}${keywords ? ` messages matching "${keywords.slice(0, 120)}"` : ' every message'}` });
      if (p.Name && /^[.,;'\s]{1,3}$/.test(p.Name)) out.push({ id: 'rule-blank-name', severity: 'high', user: r.user, mitre: 'T1564.008', title: 'Inbox rule with a blank or punctuation-only name', detail: 'A common attacker habit to avoid notice.' });
    }
    if (r.op === 'Set-Mailbox' && r.params.ForwardingSmtpAddress && external(r.params.ForwardingSmtpAddress)) out.push({ id: 'mailbox-forward', severity: 'critical', user: r.user, mitre: 'T1114.003', title: 'Mailbox-level forwarding to an external address', detail: r.params.ForwardingSmtpAddress });
    if (r.op === 'Add-MailboxPermission' && /FullAccess/i.test(r.params.AccessRights ?? '')) out.push({ id: 'mailbox-fullaccess', severity: 'high', user: r.user, mitre: 'T1098.002', title: 'Full access granted on a mailbox', detail: `${r.params.User ?? '?'} on ${r.params.Identity ?? '?'}` });
    if (/^Consent to application\.?$/.test(r.op) || /^Add delegated permission grant\.?$/.test(r.op)) out.push({ id: 'oauth-consent', severity: 'medium', user: r.user, mitre: 'T1528', title: 'OAuth consent granted', detail: `Object ${r.objectId ?? '?'}: check the app's scopes and publisher in Entra.` });
    if (/^Add service principal credentials\.?$/.test(r.op)) out.push({ id: 'sp-credentials', severity: 'high', user: r.user, mitre: 'T1098.001', title: 'Credentials added to a service principal', detail: r.objectId ?? '' });
  }
  return out;
}
```

Volume rules (`MailItemsAccessed` or `FileDownloaded` more than 3 standard deviations above the user's own hourly baseline) run in the same module over grouped counts.

#### W8 Disk images, shortcuts, installers and SVG

New extractors in `shared/fileContent/extract/`, registered in `analyze.ts` the same way as `misc.ts`, each bounded by `limits.ts`:

- **`lnk.ts`**: parse the Shell Link header (magic `4C 00 00 00`, CLSID `00021401-…`), `LinkFlags`, then `StringData` (name, relative path, working dir, arguments, icon location) and the `TrackerDataBlock` machine ID. Facts: `lnk-args-lolbin` when the target is `cmd.exe`, `powershell.exe`, `mshta.exe`, `rundll32.exe`, `wscript.exe` or `conhost.exe` with arguments; `lnk-padded-args` when arguments exceed 260 characters or start with whitespace padding; `lnk-icon-mismatch` when the icon points at a document icon but the target is an interpreter.
- **`iso.ts`**: ISO 9660 primary volume descriptor at sector 16 (`CD001`), walk the root directory records (cap 500 entries, depth 4), and hand each file to the existing extractors. Facts: `image-contains-executable`, `image-contains-lnk`, `image-hidden-files`. VHD/VHDX: detect footer `conectix` / header `vhdxfile`, report as a mount-to-run container even if the inner NTFS is not parsed.
- **`msi.ts`**: MSI is a CFB file (reuse `cfb.ts`); list stream names and pull strings from the `CustomAction` table; flag script custom actions (type 5, 6, 37, 38) and embedded binaries.
- **`svg.ts`**: SVG is XML; flag `<script>`, `onload=`, `<foreignObject>` with forms, `javascript:` hrefs, and `atob`/`eval` in inline script. SVG attachments with script are a current quishing and HTML-smuggling carrier.
- **CHM**: detect `ITSF` magic and flag as compiled HTML help with script capability; content extraction is a later step.

New rules in `rules.ts`: `lnk-lolbin` (high), `image-container-exec` (high), `msi-script-action` (medium), `svg-script` (high, conclusive when combined with a credential form).

#### W9 YARA in the browser

```typescript
// src/lib/yara/engine.ts: the only file that touches the WASM package, so it can be swapped
export interface YaraMatch { rule: string; namespace: string; tags: string[]; meta: Record<string, string> }
export interface YaraEngine { scan(bytes: Uint8Array): Promise<YaraMatch[]> }

export async function loadEngine(rulesUrl = '/yara/core.yar'): Promise<YaraEngine> {
  const worker = new Worker(new URL('./yaraWorker.ts', import.meta.url), { type: 'module' });
  const rules = await (await fetch(rulesUrl)).text(); // same-origin static asset built from YARA Forge
  worker.postMessage({ kind: 'compile', rules });
  return {
    scan: (bytes) => new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('YARA scan timed out')), 20_000);
      worker.onmessage = (e) => { clearTimeout(t); resolve(e.data.matches as YaraMatch[]); };
      worker.postMessage({ kind: 'scan', bytes }, [bytes.buffer.slice(0)]);
    }),
  };
}
```

`scripts/yara-rules.ts` downloads the latest YARA Forge core release at build time, keeps rules that compile in the WASM engine and score at least 60, and writes `public/yara/core.yar` with a manifest (rule count, release tag, licence per rule). Matches become facts in the content analysis with the rule name and its `description` meta; they raise risk but never make a file Malicious on their own. YARAify hash lookups join `/api/file/hash` as a fifth source through `track()`.

### Phase 3: Infrastructure intel (weeks 11 to 13)

W10, W11 and W12 add context on IPs, domains and identities through new Worker providers and routes.

#### W10 GreyNoise in the IP lookup

Add to the `Promise.all` in `worker/api/ip/lookup.ts`:

```typescript
const greynoise = !env.GREYNOISE_API_KEY && env.GREYNOISE_KEYLESS !== 'true'
  ? skipped(providers, 'GreyNoise (scanner noise)', 'No GreyNoise key configured')
  : await (async () => {
      const b = await takeProviderBudget(env, 'greynoise', Date.now(), 1, { clientId: budgetClientOf(ctx.request) });
      if (!b.ok) return skipped(providers, 'GreyNoise (scanner noise)', b.why ?? 'Budget spent');
      return track(providers, 'GreyNoise (scanner noise)', () => getJson<{ noise?: boolean; riot?: boolean; classification?: string; name?: string; last_seen?: string }>(
        `https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`, env.GREYNOISE_API_KEY ? { key: env.GREYNOISE_API_KEY } : {}));
    })();
```

A 404 from GreyNoise means "not observed" and is a valid answer, handled like Shodan InternetDB's 404. `riot: true` (known benign service) adds an info signal that lowers false positives on sender and alert IPs; `classification: 'malicious'` adds a high signal.

#### W11 Look-alike domain watch

```typescript
// shared/permutations.ts (pure)
const HOMO: Record<string, string[]> = { o: ['0'], l: ['1', 'i'], i: ['1', 'l'], m: ['rn'], w: ['vv'], e: ['3'], a: ['4'], s: ['5'], g: ['9', 'q'] };
const TLDS = ['com', 'net', 'org', 'co', 'io', 'info', 'online', 'site', 'xyz', 'top', 'app', 'support', 'cloud'];
const KEYS = 'qwertyuiop asdfghjkl zxcvbnm';

export function permutations(domain: string, limit = 400): { name: string; kind: string }[] {
  const [label, ...rest] = domain.toLowerCase().split('.');
  const tld = rest.join('.');
  const out = new Map<string, string>();
  const add = (l: string, kind: string, t = tld) => { if (l && l !== label && /^[a-z0-9-]{1,63}$/.test(l)) out.set(`${l}.${t}`, kind); };
  for (let i = 0; i < label.length; i++) {
    add(label.slice(0, i) + label.slice(i + 1), 'omission');
    add(label.slice(0, i) + label[i] + label.slice(i), 'repetition');
    if (i < label.length - 1) add(label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2), 'transposition');
    for (const h of HOMO[label[i]] ?? []) add(label.slice(0, i) + h + label.slice(i + 1), 'homoglyph');
    const row = KEYS.split(' ').find((r) => r.includes(label[i]));
    if (row) { const k = row.indexOf(label[i]); for (const n of [row[k - 1], row[k + 1]]) if (n) add(label.slice(0, i) + n + label.slice(i + 1), 'keyboard'); }
    for (let bit = 0; bit < 8; bit++) { const c = String.fromCharCode(label.charCodeAt(i) ^ (1 << bit)); if (/[a-z0-9]/.test(c)) add(label.slice(0, i) + c + label.slice(i + 1), 'bitflip'); }
  }
  for (let i = 1; i < label.length; i++) add(`${label.slice(0, i)}-${label.slice(i)}`, 'hyphenation');
  for (const w of ['login', 'secure', 'account', 'support', 'mail', 'sso', 'portal', 'hr', 'payroll']) { add(`${label}-${w}`, 'addition'); add(`${w}-${label}`, 'addition'); }
  for (const t of TLDS) if (t !== tld) out.set(`${label}.${t}`, 'tld-swap');
  return [...out].slice(0, limit).map(([name, kind]) => ({ name, kind }));
}
```

`POST /api/domain/lookalikes` (structure copied from `url/lookup.ts`, cost weight 6) takes one domain, generates candidates, resolves A and MX through the existing `dohQuery` in batches of 20 (cap 200 resolutions per call), and for each registered candidate adds RDAP age and CT-log certificates (reusing the SSL route's provider). Results: registered, has MX (can send mail), certificate in the last 30 days, parked. The page exports the live ones as a Defender indicator CSV (W14).

#### W12 Infostealer exposure (opt-in)

`POST /api/identity/stealer` with `{ email }` or `{ domain }`, copied from `worker/api/email/ipqs.ts` (which already sends an address to a third party behind consent). It requires `consent=1`, draws `hudsonrock` with a client share, and returns only counts and dates (number of infected machines, last compromise date, whether corporate credentials were seen), never credentials. The UI states the address leaves the app before the request.

### Phase 4: Analyst utilities (weeks 14 to 17)

W13, W14 and W15 are mostly pure `shared/` code and static data, so they can start in parallel with Phase 3.

#### W13 SOC decoder toolbox

`shared/decode/` holds pure, bounded transforms composed as a recipe (`[{ op: 'base64' }, { op: 'gunzip' }, { op: 'utf16le' }]`), with a `magic()` helper that tries likely chains and stops at printable output. Built-ins: base64/base64url, hex, URL, HTML entities, quoted-printable, ROT-n, single-byte XOR brute force (scored by printable ratio), gzip/deflate (reuse `shared/fileContent/inflate.ts`), UTF-16LE, PowerShell `-EncodedCommand`, and char-code arrays (`String.fromCharCode(…)`).

```typescript
// shared/decode/jwt.ts (pure; never verifies or sends the token anywhere)
export interface JwtView { header: Record<string, unknown>; payload: Record<string, unknown>; notes: string[] }
export function inspectJwt(token: string, nowSec: number): JwtView | null {
  const parts = token.trim().split('.');
  if (parts.length < 2 || token.length > 16_384) return null;
  const dec = (s: string) => JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))));
  let header: Record<string, unknown>, payload: Record<string, unknown>;
  try { header = dec(parts[0]); payload = dec(parts[1]); } catch { return null; }
  const notes: string[] = [];
  if (header.alg === 'none') notes.push('alg is "none": unsigned token');
  if (typeof payload.exp === 'number' && payload.exp < nowSec) notes.push('Expired');
  if (typeof payload.tid === 'string') notes.push(`Entra tenant ${payload.tid}`);
  if (typeof payload.appid === 'string' || typeof payload.azp === 'string') notes.push(`Client app ${payload.appid ?? payload.azp}`);
  if (typeof payload.scp === 'string') notes.push(`Delegated scopes: ${payload.scp}`);
  if (Array.isArray(payload.amr)) notes.push(`Auth methods: ${(payload.amr as string[]).join(', ')}${(payload.amr as string[]).includes('mfa') ? '' : ' (no MFA claim)'}`);
  return { header, payload, notes };
}
```

The Utilities page warns that a live token is a credential: decoding happens locally and nothing is sent. Also add a SAML response inspector (base64 then XML: issuer, NameID, audience, conditions, signature presence) and a timestamp converter (Unix seconds/ms, Windows FILETIME, Excel serial, ISO 8601, with UTC and local).

#### W14 IOC extractor and exports

`shared/ioc/extract.ts` finds IPv4/IPv6 (via `normalizeIP`), domains (validated with the existing domain parser and a public-suffix check), URLs, emails, MD5/SHA-1/SHA-256 and CVE ids from any text, refanging `hxxp`, `[.]` and `(dot)` first, and dropping Microsoft 365 endpoint domains and IPs (W6 list) unless the analyst keeps them. `shared/ioc/export.ts` writes:

```typescript
// Microsoft Defender custom indicators: CSV import format
const TYPE = { sha1: 'FileSha1', sha256: 'FileSha256', md5: 'FileMd5', ip: 'IpAddress', domain: 'DomainName', url: 'Url' } as const;
export function defenderCsv(iocs: { type: keyof typeof TYPE; value: string }[], o: { action: 'Audit' | 'Warn' | 'Block'; title: string; expires: string }): string {
  const head = 'IndicatorType,IndicatorValue,ExpirationTime,Action,Severity,Title,Description,RecommendedActions,RbacGroups,Category,MitreTechniques,GenerateAlert';
  const q = (s: string) => `"${s.replace(/"/g, '""')}"`;
  return [head, ...iocs.map((i) => [TYPE[i.type], q(i.value), o.expires, o.action, 'Medium', q(o.title), q('Exported from Spectrix'), '', '', '', '', 'TRUE'].join(','))].join('\r\n');
}

// KQL hunt across Defender XDR tables for every indicator
export function huntKql(iocs: { type: string; value: string }[], days = 30): string {
  const list = (t: string) => iocs.filter((i) => i.type === t).map((i) => `"${i.value.replace(/"/g, '')}"`).join(', ');
  const parts: string[] = [];
  if (list('domain') || list('url')) parts.push(`let urls = dynamic([${[list('domain'), list('url')].filter(Boolean).join(', ')}]);\nunion EmailUrlInfo, UrlClickEvents, DeviceNetworkEvents\n| where Timestamp > ago(${days}d)\n| where Url has_any (urls) or UrlDomain has_any (urls) or RemoteUrl has_any (urls)`);
  if (list('ip')) parts.push(`let ips = dynamic([${list('ip')}]);\nunion DeviceNetworkEvents, IdentityLogonEvents, AADSignInEventsBeta\n| where Timestamp > ago(${days}d)\n| where RemoteIP in (ips) or IPAddress in (ips)`);
  if (list('sha256')) parts.push(`let hashes = dynamic([${list('sha256')}]);\nunion EmailAttachmentInfo, DeviceFileEvents, DeviceProcessEvents\n| where Timestamp > ago(${days}d)\n| where SHA256 in (hashes)`);
  return parts.join('\n\n');
}
```

Also STIX 2.1 bundles (`indicator` objects with patterns such as `[domain-name:value = 'x']`, plus a `report` object linking them) and a Sentinel watchlist CSV. Every report (URL, IP, phishing, file, graph) gets an "Export indicators" menu that calls these, defanged by default except in the Defender and STIX formats, which need live values.

#### W15 KQL library and M365 playbooks

`src/data/kql.json`: `{ id, title, tables, mitre, finding_ids, query }`, so a finding like `rule-external-forward` shows its hunting query inline. Starter set: inbox rules created after a risky sign-in, `UrlClickEvents` for a malicious URL across the tenant, `EmailEvents` for the same sender or subject, OAuth consents in the last 7 days, device-code sign-ins, sign-ins from Tor or DROP ranges, mailbox forwarding changes, `MailItemsAccessed` volume per user. Five new playbooks in `playbooks.json`: compromised account, malicious inbox rule, illicit consent grant, AiTM session theft (revoke sessions, reset, check rules and MFA methods), and quishing campaign. Each step links to the Spectrix tool and the KQL entry it uses.

### Wiring (all phases)

- **Routes** (`worker/routes.ts`): `/api/intel/feeds`, `/api/domain/lookalikes`, `/api/identity/stealer`, `/api/m365/endpoints` (serves the cached Microsoft endpoint list). Cost weights in `costFor()`: 2, 6, 2, 1.
- **Env** (`worker/_lib/env.ts`, `.dev.vars.example`, `wrangler.toml` comments, README): `GREYNOISE_API_KEY`, `M365_CLIENT_REQUEST_ID` (a GUID per deployment), `<PROVIDER>_DAILY` overrides. No secret is ever echoed.
- **Pages**: new `/m365` page with tabs Audit log, Header codes, KQL; Utilities gains Decode, Token, Time, IOC extractor tabs; File page gains QR and YARA panels; Domain page gains Look-alikes.
- **Investigation graph**: new normalizers in `shared/graph/normalize/` for feed hits and audit findings, so a forwarding address or audit-log IP can be pivoted on like any other entity.

## Testing and acceptance criteria

Every workstream ships with `node:test` suites in `tests/` using small inline fixtures, and is done only when `npm run typecheck` passes and `npm test` has no failures, as `CLAUDE.md` requires.

### Test plan per layer

| Layer | How it is tested | Example test file |
| --- | --- | --- |
| Pure analyzers (`shared/m365/*`, `shared/decode/*`, `shared/ioc/*`, `shared/permutations.ts`) | Inline fixtures, fixed `now`, property tests for bounds (huge input, malformed JSON, Unicode) | `tests/m365-audit.test.ts`, `tests/decode.test.ts` |
| Worker routes and feeds | `mockFetch`, `jsonRes`, `ctxFor` from `tests/helpers.ts`; one test each for success, provider 429, missing key (`skipped` step visible), budget spent, malformed upstream | `tests/feeds.test.ts`, `tests/lookalikes.test.ts`, `tests/greynoise.test.ts` |
| Budgets | Assert each new provider draws `takeProviderBudget` before its fetch and that a refused budget makes no request | `tests/feeds.test.ts` |
| File extractors | Hand-built minimal LNK, ISO, MSI and SVG byte arrays in `tests/contentFixtures.ts` | `tests/fileContent-containers.test.ts` |
| Browser libraries (QR, YARA) | Unit-test the wrappers with injected decoders; one Playwright smoke test rendering a QR PNG and a PDF page | `tests/qr.test.ts` |
| Verdict effects | Extend the phishing corpus (`tests/fixtures/phishing-corpus.ts`) with quishing, AiTM-link and SVG cases; genuine-mail cases must stay Likely legitimate | `tests/phishing-corpus.test.ts` |
| Privacy | Assert no route returns or logs an API key, no lookup result goes through `cached()`, and exports contain no email body | `tests/no-cache.test.ts`, `tests/hardening.test.ts` |

### Acceptance criteria

- [ ] W2: flags external forwarding, a delete rule with finance keywords and a punctuation-named rule; an internal forwarding rule raises nothing.
- [ ] W4: decodes the QR code in a PNG attachment, an inline CID image and page 2 of a PDF; the decoded URL appears in the Links tab with source "QR code" and goes through the URL lookup.
- [ ] W5: a URL with a base64 victim address in the fragment gets the medium signal; Microsoft's own `login.microsoftonline.com` links with `login_hint` do not.
- [ ] W6: each feed failure, stale copy or spent budget shows as a provider step; a Feodo-listed IP is Malicious; a Tor exit alone is only a medium signal.
- [ ] W7: every SFV, CAT, SCL, BCL and CompAuth code in the Microsoft documentation renders with a meaning; unknown codes show "unknown", not blank.
- [ ] W8: a LNK running `powershell.exe -w hidden` and an ISO containing a LNK each raise a high finding.
- [ ] W9: the EICAR rule matches the EICAR string; a scan of a 30 MB file finishes or times out within 20 seconds without freezing the page.
- [ ] W11: for `contoso.com`, the generator returns `c0ntoso.com`, `contoso-login.com` and `contoso.co`, and never more than the cap.
- [ ] W13 and W14: decoding a PowerShell `-EncodedCommand` sample returns its script; a Defender CSV export imports in the Defender portal without errors (manual check once).
- [ ] Bundle size: the main chunk grows by under 20 KB; QR, PDF and YARA code loads only on the pages that use it.

### Calibration

New signals that touch verdicts (W4, W5, W6, W8) go through `scripts/phishing-calibration.ts` before release, and their weights in `shared/phishing/verdictRules.ts` start conservative: confirmed feeds can decide a verdict, weak feeds and heuristics only add risk.

## Roadmap, risks and open questions

Phase 1 ships the four cheapest, highest-yield changes in about 4 weeks; audit-log and file detection follow, then infrastructure intel and utilities. Durations are estimates for one developer, from the effort column above.

Each phase ends on its gate: `npm run typecheck` and `npm test` pass, the phishing corpus keeps its expected verdicts, and every new source shows as a step when it fails or is unconfigured. Phases 3 and 4 can run in parallel with a second developer.

### Risks

| Risk | Effect | Mitigation |
| --- | --- | --- |
| Free feed terms change or a host disappears (Spamhaus limits commercial use) | Lost coverage, or a terms breach | Each feed is one `FeedDef` that can be switched off by env var; the README states each feed's terms; a failing feed shows as a failed step |
| False positives from weak feeds (Tor) | Analysts lose trust in verdicts | Weight `weak` feeds as risk only, never confirmation; calibrate before release |
| Audit log exports hold personal data | Privacy and GDPR exposure | Parse in the browser only; nothing is uploaded; IP enrichment sends only the IP; export files never stored |
| `libyara-wasm` is unmaintained since 2022 | Build breaks or a parser bug | Wrap behind `YaraEngine`; scan in a Web Worker with a timeout; keep a `yara-x` WASM build as the fallback plan |
| Large PDFs or images freeze the page during QR decoding | Bad analyst experience | Caps on pages and pixels, decoding off the main thread where possible, and an abort button |
| KV free-tier writes (1,000 a day) spent by new budgets | Budgets fall back to per-isolate counting | Feed budgets are daily-only (one write per download); downloads are cached for 30 to 60 minutes |

### Open questions

- Is the deployment used commercially? That decides whether Spamhaus DROP and the abuse.ch free tiers are within their terms.
- Should the `/m365` page know the tenant's own domains (for the external-forwarding and look-alike rules) through a build-time var, or ask each session?
- Is Microsoft Sentinel in use alongside Defender XDR? It changes table names in the KQL library (`SigninLogs` versus `AADSignInEventsBeta`).
