# Phishing Investigation

`/phishing` answers one question about a suspicious email: **is it a phishing attempt, malicious, suspicious or likely legitimate, and what evidence supports that?** It investigates the message as a whole (who really sent it, whether it authenticates, where its links lead, what is attached and what it asks the reader to do) instead of only checking whether a domain or IP is on a blacklist. An email can come from a genuine Gmail or Microsoft 365 server and still be phishing; a suspicious-looking IP does not prove a particular message is malicious.

The result is **decision support for an analyst**. "Likely legitimate" is never "safe", and the numeric weights are initial values that have not been validated against labelled mail (see [calibration](phishing-calibration.md)).

## 1. How an investigation runs

The page runs small stages and merges what each returns. Every stage returns the same two things: **findings** (one observation with its severity, source, how exact it is and how far it can be trusted) and **check rows** (one visible status line per lookup, so a failed or skipped check never looks clean). The verdict engine is a pure function over those.

| Stage | Endpoint | Outbound requests | Rate-limit cost | What it does |
|---|---|---|---|---|
| Parse | `POST /api/phishing/parse` | none | 2 | Header forensics (trusted receiver boundary, labelled SPF/DKIM/DMARC), MIME body, links with gateway unwrapping, attachment hashes and static analysis, local link screening, sender identity (brand / look-alike), wording analysis |
| Sender | `POST /api/phishing/sender` | one lookup per call | 2 | IP intelligence, domain registration, mail-security DNS, independent SPF re-check, sender address reputation (IPQualityScore first, UserCheck fallback). Reuses `/api/ip/lookup`, `/api/domain/whois`, `/api/email/auth` |
| Attachments | `POST /api/phishing/attachments`, `POST /api/file/translate` | one hash per call; one translation per non-English file | 2 | Hash reputation through `/api/file/hash`. Every attachment the browser holds (a loaded email file's, a dropped file, or one embedded in a pasted raw message) is also opened in the browser by the File page's content analysis (`shared/fileContent`, in a Web Worker): text, macros, scripts, links and embedded files. Non-English prose is machine-translated first (the extracted text only, through Azure Translator, browser translator as fallback). `shared/phishing/attachmentContent.ts` turns each report into at most two findings (`attachment_content_traits`, `attachment_lure_wording`) and visible check rows |
| Links | `POST /api/phishing/urls` | OpenPhish feed + full lookups: at most 4 per request (`DEEP_HARD_CAP`); the page asks for one per request, up to 4 per analysis | 8 | Ranks the message's links and the top 20 URLs found inside attachments (it starts once the attachments' content was read), checks all against the OpenPhish feed, runs the existing URL intelligence on the top few: the top attachment URL, the sender domain and the top body link first, then the next-ranked. Passive unless the analyst ticked "Visit the links (active scan)" |
| Rendered pages | `POST /api/url/sandbox/capture` | one Browserless browser per page, at most 4 per message, 2 at a time | 5 each | Opt-in: only when "Visit the links (active scan)" is ticked (otherwise each chosen page is a skipped check row and no browser starts). After the link stage: the top attachment URL, the sender domain (`abcd@xyz.com` → `https://xyz.com/`) and the top body link are rendered by a remote browser, which the Worker closes as soon as the page data is back. Only the page analysis is used (`url_rendered_credential_form`, `url_rendered_page_signal`). A page is rendered only after its URL lookup finished and was in scope; a link that looks made for one recipient (a SharePoint share link, a token) is rendered too, without Outlook's `xsdata`/`sdata` recipient-data parameters, and its check notes that the sender may see the visit; and a refused, skipped or failed render is a visible check row (`shared/phishing/renderedPage.ts`, `src/pages/phishing/renderStage.ts`) |
| Verdict | none (in the browser, `shared/phishing/verdict.ts`) | none | | Rules, scoring, coverage, confidence |

Why small stages: a Worker has a limited number of outbound requests per invocation (50 on the free plan), and one URL lookup alone fans out to many providers. Each stage endpoint is its own invocation with its own allowance, and the page runs a few in parallel. If you are on the free plan keep `maxDeep` at 1 (the page already requests one full URL lookup per call).

`worker/_lib/internal.ts` lets a stage call Spectrix's own lookups in-process: their validation, SSRF guard and shared provider budgets still apply, only the per-client rate limiter is skipped (the calling endpoint is limited once at its own cost).

## 2. What leaves the app, and to whom

| Data | Sent to | When |
|---|---|---|
| Pasted headers, body, subject, attachment bytes | **nobody**: they are parsed in memory by the Worker and never stored, logged or forwarded (except the translation row below) | always |
| Subject and the body text the wording rules read (up to 20,000 characters), sender-written text only | **Azure Translator** (Microsoft, free F0 tier; Microsoft states that text sent to its text translation API is not stored and not used for training), for machine translation into English | only when the wording is not English and `AZURE_TRANSLATOR_KEY` is set. The language is detected locally first (franc-min). No daily cap of the tool's own: Azure's free 2,000,000 characters a month is the limit (once spent Azure refuses and never bills; whenever Azure cannot translate, Chrome / Edge can translate on the device instead). `AZURETRANSLATOR_DAILY` adds an optional daily character cap. Set `AZURE_TRANSLATOR_ENDPOINT` to a geography endpoint (`api-eur` / `api-nam` / `api-apc`) to keep processing in one area. Each call logs `[translate] azure <lang>->en ok|failed pieces= chars= ms=` (timing only, never the text or key). `TRANSLATE_CONTENT=false` switches it off; without the key nothing is sent |
| Public sender IPs | the IP intelligence providers (ipapi.is, RIPE, Shodan InternetDB, AbuseIPDB, VirusTotal, Pulsedive, as configured) | when the sender stage runs. Private and reserved addresses are never sent |
| Sender and related domains | RDAP / WHOIS, DNS-over-HTTPS resolvers | when the sender stage runs. Consumer mailboxes and large mail platforms are skipped |
| Sender e-mail address | IPQualityScore Email Validation, falling back to UserCheck.com | IPQS is always tried first (the address is sent to IPQS, which also probes the address's mail server): recent abuse, mailbox existence, disposable, risky TLD, typo domain (IPQS's fraud score is not used: it rates would-be shoppers, not senders of mail, and flagged genuine senders); breach exposure is shown but never scored. UserCheck is used **only** when IPQS cannot answer: its daily cap (`IPQS_DAILY`, default 35) is spent, it returns an error or quota/limit error, or `IPQS_API_KEY` is not set. The reason for a fallback is always written to the Worker log (`[ipqs-fallback] <reason>`, so the deployment owner can see why the primary check is not answering: daily cap spent, key rejected, relay down; the address itself is never logged) and shown on the dashboard, unless `IPQS_FALLBACK_DETAILS` is `false`. Results are not cached. |
| Link URLs | the URL intelligence providers (VirusTotal, URLhaus, Google Safe Browsing, Pulsedive, urlscan.io), DNS resolvers and RDAP. **The link destination itself (Cloudflare fetches it, headers only, with SSRF protection) only when "Visit the links (active scan)" is ticked** for that investigation | automatically after Analyse (the top links get a full lookup). Passive by default: without the tick the links are never opened, so the sender cannot see that a recipient-specific link was opened and one-time links are not used up; redirects and final destinations are then not checked, and the report says so |
| Text extracted from an attachment, only when it is not English (up to 20,000 characters, never the file) | **Azure Translator**, as for the body; the browser's translator when Azure cannot | automatically after Analyse, for each attachment the browser holds |
| Up to 4 page URLs (top attachment link, sender domain, Reply-To / contact-address domain at another organisation, top body link) | **Browserless.io**: its remote browser loads the page; the Worker closes it as soon as the page is read | only when "Visit the links (active scan)" is ticked for that investigation, after the link stage; links that look made for one recipient are included (Outlook's `xsdata`/`sdata` recipient-data parameters are left out of the URL the browser loads) |
| File hashes | the hash intelligence providers (VirusTotal, MalwareBazaar, CIRCL, Hybrid Analysis, as configured) | automatically after Analyse. A file attached in the form, or extracted from a loaded email file, is analysed in the browser and only its hash is sent. A hash cannot be turned back into the file |
| File contents | **VirusTotal only, and only when "Upload the files to VirusTotal (full scan)" is ticked** for that investigation | after the hash lookups. Uploaded files are shared with VirusTotal's security partners and can be downloaded by its subscribers. **Policy: never upload internal or confidential documents.** Without the tick nothing is uploaded and the scan is listed as a skipped step |

A test (`tests/phishing-hardening.test.ts`) fails if the message text, subject, display name or a file name ever appears in an outbound request, if a private IP is sent anywhere, or if an API key appears in a response.

**What is kept on this device, and what goes into exports.** None of this leaves the browser unless the analyst exports or shares it.

| Where | What it holds | When |
|---|---|---|
| History (`localStorage`, `spectrix.phishing.history.v1`) | The report object of the last 20 investigations. It includes the **subject**, the **From header with its display name**, attachment **file names** (in gap texts and indicators) and short evidence excerpts from headers and wording (up to a few hundred characters each), all defanged. Never the body, the full headers or file bytes | only while saving is switched on (off by default) |
| Analyst labels (`localStorage`, `spectrix.phishing.labels.v1`) | Finding ids, severities, check statuses and a few structural facts. Indicator values are replaced by tokens numbered within the record (`t1`, `t2`), so nothing about them survives, not even a hash | only while saving is switched on |
| Graph ("Open in graph", IndexedDB when graph saving is on) | Indicators only, minimised: the message is a digest labelled with its date (never the subject), links keep scheme, host and path (no query string, fragment or path segment holding an address), attachments keep their hash, extension and size (never the file name). The lookups' own results, as on the Investigate page | when the analyst opens it |
| Exports (ticket text, Markdown, JSON, print) | The report object above, including the subject, the display name and file names. Every indicator is defanged and every message-derived value is escaped in Markdown | when the analyst exports |

## 3. Trust model

Evidence carries a trust label and the verdict engine discounts it accordingly.

* **receiver-reported**: written by the receiving mail system (still "as supplied": pasted headers can be edited).
* **unverified**: typed in by the analyst, or a header that cannot be tied to the receiving server.
* **verified by Spectrix**: reproduced by Spectrix (a DNS lookup, an independent SPF evaluation, a provider answer).
* **derived**: computed from other evidence (a mismatch between two headers).

Forged `Received` headers below the point where the receiving organisation accepted the message are only ever treated as claims. The IP that connected to the receiving server is the sending infrastructure; a manually supplied IP is a clue that is compared with the headers, never authority. Spectrix cannot re-verify DKIM signatures or reproduce the receiver's SPF check from pasted headers; it re-runs the SPF policy against current DNS as independent evidence and flags any disagreement.

**Internal Microsoft 365 messages.** A message sent by a signed-in user inside the same Microsoft 365 organisation never crosses the internet, so its headers carry no SPF / DKIM / DMARC results and no internet connecting IP. Spectrix treats a message as internal only when all three hold: `X-MS-Exchange-Organization-AuthAs: Internal` (Exchange Online strips these headers from internet mail and marks it Anonymous), every `Received` hop is from and by a Microsoft 365 server (`*.prod.outlook.com`), and there is no `Authentication-Results` / `Received-SPF` header (added to all inbound internet mail). SPF, DKIM, DMARC and the SPF re-check are then shown as *not applicable* (not gaps, so confidence is not lowered), finding `internal_m365_message` explains why, and the sending device's public IP from `x-ms-exchange-organization-originalclientipaddress` is investigated with role `sender_client` (Tor / VPN / abuse / location count; the mail-server checks such as missing reverse DNS or a residential name do not, because a colleague's laptop is not a mail server). The main risk with internal mail is a compromised account, which passes every authentication check.

## 4. The verdict

See the "How the verdict is decided" section of the README for the principles and `shared/phishing/verdict.ts` for the code. In short: **rules decide, the score guides**; an exact confirmed-malicious URL or file is Malicious whatever else is missing; authentication failure alone or a bad IP alone is never more than Suspicious; passing authentication never lowers risk; failed or missing checks lower confidence and can force Inconclusive; findings about the same fact are counted once.

## 4b. Report, history and the dashboard

The result page is a dashboard: a verdict banner (with the "decision support, not a guarantee" caveat in it), an investigation summary with the **Case ID**, Key Findings, and seven tabs: Overview (risk gauge, classification, confidence, threat type, coverage per area, risk by area, reasoning), Sender Analysis, Link Analysis, Attachments, Domain & IP Intelligence, Content Analysis and Evidence (all findings with filters and every check with its status). The tabs are WAI-ARIA tabs (arrow keys, Home, End).

* **Wording.** A clean result reads "No threat indicators found", in a neutral colour with an info mark, never a green check. A threat type is named only for Suspicious and Malicious. Confidence for a clean result is capped at medium when the message has an attachment, a file-sharing link, a phone number or a reply thread, where some techniques leave no trace the rules can see. Coverage is shown per area ("Attachments: 0 of 1 inspected"), so a high overall figure cannot hide an uninspected file.
* **Case ID.** The id of the investigation's history entry (`PHI-…`). It is in every export, so a ticket, an export and the history entry can be matched.
* **Print / save as PDF** prints the whole report (every finding, check and indicator), not the tab that happens to be open.

* **Export.** `shared/phishing/report.ts` builds one plain object (`schemaVersion: 1`) from the verdict, findings and checks, and renders it as ticket text, Markdown or JSON (or print / save as PDF). Every URL, domain, IP and address in a report is defanged. A report never contains the pasted body, the headers or attachment content, only summary fields and the short evidence excerpts attached to findings, and it states that the weights are uncalibrated.
* **History.** The last 20 investigations are kept in this browser's `localStorage` (`spectrix.phishing.history.v1`), as the report object only: the pasted input is never stored. It is off until switched on in the History panel, can be cleared there, and nothing is synced anywhere.
* **Two opt-ins, both off for every new analysis.** The sender address check, the link investigation, the attachment content analysis and hash lookups all run automatically after Analyse, and the report is shown only once every one of them has finished. Visiting the links (active scan: Cloudflare follows them and Browserless renders up to 3 pages) and uploading files to VirusTotal happen only when the analyst ticks the matching box on the form. History is off by default (it is not encrypted, and a web page cannot tell whether a computer is shared) and stores the report only.

## 5. Finding catalogue

Every finding a stage can emit and how the engine scores it. Base points are before the multipliers (exactness, reliability, trust, freshness, shared-infrastructure context). **Counted once with** names the group inside which overlapping findings are combined (strongest in full, the rest at 25%, capped at 150%). This section is generated by `npx tsx scripts/phishing-docs.ts`; a test fails when it is out of date.

<!-- finding-catalogue:start -->

#### Attachments

| Finding id | Base points | Counted once with | Meaning |
|---|---|---|---|
| `attachment_hash_malicious` | critical 45, high 30 | attachment | The exact file hash is confirmed as malware (MalwareBazaar, many VirusTotal engines, or a sandbox verdict). |
| `attachment_hash_suspicious` | 12 | attachment | A few security engines or a sandbox flag the exact file hash. |
| `attachment_hash_known_good` | 0 | attachment | The hash matches a known legitimate file (CIRCL / NSRL). Supporting evidence only. |
| `attachment_hash_unknown` | 0 | attachment | No provider has seen the hash. Unknown is not the same as safe. |
| `attachment_dangerous_type` | high 18, medium 8 | attachment | An executable, script, disk image, archive, web page or macro-enabled document attachment. |
| `attachment_double_extension` | 25 | attachment | A document extension followed by an executable one, or a name disguised with spaces or right-to-left characters. |
| `attachment_type_mismatch` | high 22, medium 12 | attachment | The real file type (from its content) differs from its extension or declared type. |
| `attachment_macro_present` | high 20, medium 12 | attachment | An Office file contains a VBA macro project, or one that runs automatically on open. |
| `attachment_html_credential_form` | 28 | attachment | An HTML/SVG attachment contains a password field or a form posting to an external site. |
| `attachment_html_script_active` | 22 | attachment | An HTML/SVG attachment runs script that decodes data, builds or downloads a file, or redirects the browser (HTML smuggling). |
| `attachment_pdf_active_content` | 10 | attachment | A PDF contains JavaScript, launch actions or embedded files. |
| `attachment_calendar_links` | medium 14, low 0 | attachment | A calendar invite (.ics) carries links. Medium when its text uses account or payment wording next to a link that is not an online-meeting service. |
| `attachment_archive_dangerous_content` | 22 | attachment | An archive contains an executable, script or other dangerous file. |
| `attachment_password_protected` | 10 | attachment | The archive or document is encrypted, so its content could not be inspected. |
| `attachment_embedded_urls` | 0 | attachment | URLs found inside the file (information; fed to the link stage). |
| `attachment_high_entropy` | 2 | attachment | The content looks packed or encrypted (supporting signal only). |
| `attachment_not_inspected` | 0 | attachment | The file could not be analysed (too large, unreadable or unsupported): a coverage gap. |
| `attachment_content_traits` | high 18, medium 10, low 3 | attachment | Opened in the browser, the attachment's content (text, macros, scripts, links, embedded files) shows suspicious traits, or the analysis stalled or crashed (possible evasion). One finding per file, at its worst severity. |
| `attachment_lure_wording` | medium 8, low 3 | attachment | The text inside the attachment uses phishing lure wording (urgency, account, payment or sharing language), read after machine translation when it is not English. |

#### URLs and destinations

| Finding id | Base points | Counted once with | Meaning |
|---|---|---|---|
| `url_listed_phishing` | 45 | url reputation | The exact URL is listed as phishing by a trusted source (OpenPhish feed or Google Safe Browsing). |
| `url_listed_malware` | 45 | url reputation | The exact URL is listed as distributing malware (URLhaus or Google Safe Browsing). |
| `url_engine_detections` | critical 40, high 25, medium 12, low 5 | url reputation | Security engines at VirusTotal flag the URL as malicious. |
| `url_engine_suspicious` | 5 | url reputation | A few engines at VirusTotal consider the URL suspicious. |
| `url_scan_malicious` | 20 | url reputation | A urlscan.io scan of the URL was judged malicious. |
| `url_host_scan_malicious` | 8 | url reputation | urlscan.io judged other pages on the same host malicious. |
| `url_threat_intel_rating` | high 14, medium 8, low 3 | url reputation | Pulsedive rates the URL or its host as risky. |
| `url_dns_blocked` | 15 | url reputation | A security DNS resolver blocks the domain. |
| `url_host_listed` | 10 | url reputation | The host (not the exact URL) is listed by a threat feed. |
| `url_blocklisted_host` | 10 | url reputation | The host appears on a blocklist. |
| `url_brand_mismatch` | 14 | brand mismatch weak | The link goes to a domain that is not the brand the message claims to be from. |
| `url_lookalike_domain` | high 18, medium 14, low 6 | link impersonation | The link domain imitates a well-known brand (typo, digit swap, brand in the name). |
| `url_homograph_domain` | 20 | link impersonation | The link domain uses look-alike letters from another alphabet. |
| `url_deceptive_userinfo` | 15 | link impersonation | The URL puts a trusted name before an @ so the real host is hidden ("https://paypal.com@evil.example"). |
| `url_userinfo` | 4 | url hygiene | The URL contains credentials before the host. |
| `url_ip_host` | 6 | url hygiene | The link points at a raw IP address instead of a domain name. |
| `url_obfuscated_ip` | 12 | url hygiene | The IP in the link is written in decimal, octal or hex to hide it. |
| `url_redirect_to_ip` | 10 | url hygiene | The link redirects to a raw IP address. |
| `url_redirect_cross_domain` | 2 | url hygiene | The link redirects to a different registrable domain. |
| `url_redirect_chain` | 2 | url hygiene | The link goes through several redirects. |
| `url_open_redirect_param` | 3 | url hygiene | The URL carries a redirect parameter that could be abused to send you elsewhere. |
| `url_obfuscation_pattern` | 2 | url hygiene | Encoded or unusual characters in the URL path or query. |
| `url_credential_wording` | 5 | url hygiene | The URL is full of account / sign-in / verify words. |
| `url_login_without_tls` | 5 | url hygiene | A sign-in style page served without HTTPS. |
| `url_double_extension` | 15 | url hygiene | The URL names a file with a document extension followed by an executable one. |
| `url_risky_file_type` | 12 | url hygiene | The URL points straight at an executable, script or archive download. |
| `url_download_on_open` | 10 | url hygiene | Opening the URL triggers a file download. |
| `url_shortener` | 3 | url hygiene | A link-shortening service hides the real destination. |
| `url_victim_email` | medium 8, low 3 | url hygiene | The link carries the recipient's e-mail address (in the # fragment, or base64-encoded in the query), as targeted and adversary-in-the-middle kits do to pre-fill a fake sign-in. |
| `url_rendered_conclusive` | 45 | rendered page | A remote browser rendered the page and every independent signal of a conclusive technique (device-code phishing, or a credential-harvesting page: a brand on a domain it does not operate, a password or code field and a harvesting trait) matched on it: Malicious from page evidence alone, as in URL Intelligence. |
| `url_rendered_credential_form` | critical 35, high 28, medium 14, low 4 | rendered page | With "Visit the links" ticked, a remote browser rendered the page (at most 4 per message: the top attachment link, the sender domain, a Reply-To or contact-address domain at another organisation and the top body link) and found a form that collects passwords or codes. |
| `url_rendered_page_signal` | critical 30, high 18, medium 8, low 3 | rendered page | A remote browser rendered the page and found other phishing traits (phishing-kit code, OAuth or device-code tricks, forced downloads, cloaking). |
| `url_file_share_lure` | 12 | url hygiene | A link to a file-sharing or form host (personal SharePoint/OneDrive, Dropbox, Box, Google Drive or Forms, Notion…) in a message with sign-in or document-share wording, or added by a reply to a quoted thread. |
| `url_unusual_tld` | 3 | url hygiene | The link uses a top-level domain heavily associated with abuse. |
| `url_domain_young` | high 10, medium 7, low 3 | url hygiene | The link domain was registered very recently. |
| `url_domain_established` | 0 | url hygiene | Context only: the link domain is in the Tranco top 100,000, at least a year old, and no source flags it. |
| `url_domain_dead` | medium 8, low 3 | url hygiene | A domain the message points to (a link, the sender or a Reply-To address) does not resolve: a suspicious trait. |
| `link_text_mismatch` | 14 | link impersonation | The visible link text shows one site but the link goes to another. |
| `dangerous_link_scheme` | 8 | none | A link uses a javascript: or data: scheme. |

#### Authentication and headers

| Finding id | Base points | Counted once with | Meaning |
|---|---|---|---|
| `qr_decoded_url` | 0 | none | A QR code in an image or PDF of the message was decoded on this device; its link was checked like the others (information). |
| `qr_url_malicious` | 0 | none | The link hidden in a QR code was judged malicious or suspicious by its lookup (scores nothing itself: the link's own findings do). |
| `qr_decoded_text` | 0 | none | A QR code holds text that is not a web link; shown for review, never followed (information). |
| `qr_with_lure` | medium 10 | none | The message tells the reader to scan a QR code, and a decoded code really carries a link (quishing). |
| `notification_platform_impersonation` | high 24, medium 10 | link impersonation | Dressed as a signing / sharing platform notification (DocuSign, RSign, SharePoint ...) but sent from another mailbox, with the main button going elsewhere (high) or no link to the platform at all (medium). |
| `auth_all_failed` | 22 | auth failure | SPF, DKIM and DMARC all failed: nothing ties the message to the From domain. |
| `spf_fail` | 6 | auth failure | The receiving server reports an SPF failure. |
| `spf_softfail` | 2 | auth failure | The receiving server reports an SPF soft failure. |
| `spf_none` | 0 | none | No SPF verdict for the sending IP. |
| `dkim_fail` | 4 | auth failure | No DKIM signature verified. |
| `dmarc_fail` | 8 | auth failure | DMARC failed: SPF or DKIM did not align with the From domain. |
| `dmarc_none` | 2 | none | The From domain has no enforceable DMARC result. |
| `dmarc_policy_not_applied` | 8 | auth failure | DMARC failed against a domain that requests quarantine or reject, yet the message was delivered. |
| `spf_independent_fail` | medium 6, low 2 | auth failure | Spectrix re-ran SPF against current DNS and the sending IP is not authorised. |
| `spf_independent_disagrees` | medium 6, low 2 | auth failure | Spectrix's SPF re-check disagrees with the result in the headers. |
| `spf_independent_pass` | 0 | none | Spectrix re-ran SPF and the sending IP is authorised by the envelope domain. Supporting evidence only. |
| `auth_conflict` | 6 | none | The authentication evidence contradicts itself (headers altered, or receiver policy differs). |
| `arc_chain_failed` | 6 | auth failure | The ARC chain was reported as failed after forwarding. |
| `auth_failed_before_relay` | high 18, medium 8 | auth failure | DMARC failed where the message entered and only passed after it was relayed (laundered through a shared mail platform). |
| `multiple_from_headers` | 20 | none | The message has more than one From header, a known spoofing trick. |
| `self_addressed_unauthenticated` | high 18, medium 10 | auth failure | The From address is also the recipient and nothing authenticates it for the From domain (the victim's own address forged, typical of extortion scams). |
| `own_domain_unauthenticated` | high 16, medium 10 | auth failure | The sender uses the recipient's own domain (a different mailbox) and nothing authenticates it for that domain (a forged colleague or internal system). |
| `receiver_verdict_spoof` | medium 12, low 4 | auth failure | Microsoft 365 judged the sender spoofed (compauth=fail or a spoof / impersonation category). |
| `receiver_verdict_phish` | 20 | receiver verdict | Microsoft 365 classified the message as phishing or malware. |
| `receiver_verdict_spam` | medium 8, low 4 | receiver verdict | Microsoft 365 classified the message as spam or delivered it to Junk (supporting evidence only). |
| `from_missing` | 3 | none | No usable From address. |
| `reply_to_mismatch` | medium 10, low 3 | none | Replies are routed to a different organisation (or a free mailbox) than the sender. |
| `return_path_mismatch` | low 2, info 0 | none | The Return-Path domain differs from the From domain (normal for mailing services). |
| `dkim_domain_mismatch` | 3 | auth failure | No DKIM signature belongs to the From domain. |
| `dkim_not_covering_from` | 3 | none | A DKIM signature does not cover the From header. |
| `dkim_weak_algorithm` | 0 | none | A DKIM signature uses SHA-1. |
| `spf_domain_mismatch` | 2 | auth failure | SPF passed for a different domain than the From domain. |
| `message_id_domain_mismatch` | 0 | none | The Message-ID was generated by a different domain (information). |
| `auth_results_unverified` | 2 | none | Authentication-Results could not be tied to the receiving server. |
| `auth_results_extra_headers` | 0 | none | Older Authentication-Results headers were ignored. |
| `auth_missing` | 0 | none | No authentication results in the supplied headers. |
| `internal_m365_message` | 0 | none | Sent by a signed-in user inside the same Microsoft 365 organisation; SPF / DKIM / DMARC do not apply (information). |
| `headers_unparsable` | 0 | none | No valid header lines were found. |
| `supplied_sender_mismatch` | 8 | none | The sender address the analyst entered differs from the headers. |
| `supplied_ip_not_in_headers` | 0 | none | The sender IP the analyst entered is not in the headers. |
| `date_header_skewed` | 2 | none | The Date header differs from the first Received time by more than a day. |
| `received_timestamps_inconsistent` | 3 | none | Received timestamps go backwards. |
| `untrusted_received_hops` | 0 | none | Received headers precede the trusted boundary and could be forged (information). |
| `x_originating_ip_present` | 0 | none | An X-Originating-IP header is present (unverified clue). |
| `bec_payment_reply_redirect` | 20 | payment request | Asks for payment while Reply-To routes answers to a different organisation (invoice fraud / BEC pattern). |

#### Sender identity and infrastructure

| Finding id | Base points | Counted once with | Meaning |
|---|---|---|---|
| `sender_header_differs` | 2 | none | The Sender header names a different domain than From. |
| `sender_domain_lookalikes_claimed_org` | 25 | sender impersonation | The sender domain imitates the organisation the message claims to be from. |
| `sender_domain_homograph` | 25 | sender impersonation | The sender domain uses look-alike letters from another alphabet. |
| `sender_domain_lookalike` | 18 | sender impersonation | The sender domain imitates a well-known brand. |
| `sender_domain_brand_misuse` | 15 | sender impersonation | A brand name is embedded in a domain that does not belong to it. |
| `sender_domain_differs_from_claimed_org` | 12 | sender impersonation | The sender is not at the organisation the message claims to be from. |
| `sender_domain_credential_words` | 6 | sender impersonation | The sender domain is packed with account / security words. |
| `sender_domain_risky_tld` | 3 | none | The sender domain uses a top-level domain heavily associated with abuse. |
| `display_name_brand_spoof` | high 18, medium 12 | sender impersonation | The display name uses a brand the sending domain does not own. |
| `sender_address_names_other_org` | high 22, medium 12 | sender impersonation | The address before the @ carries another organisation's name (repeated, echoed in the subject, or the recipient's own organisation) at an unrelated domain. |
| `display_name_embeds_address` | 10 | none | The display name shows a different address or domain than the real sender. |
| `display_name_address_mismatch` | medium 8, low 3 | sender impersonation | The display name is a person's name that does not appear in the mailbox name ("Sean Rice" <michelanna435@gmail.com>). |
| `role_impersonation_freemail` | 14 | none | An executive or internal-team title in the display name, sent from a consumer mailbox. |
| `sender_domain_new` | high 12, medium 8, low 3 | domain registration | The sender domain was registered very recently. |
| `sender_domain_unregistered` | medium 8, low 3 | domain registration | No registration record for the sender domain. |
| `sender_domain_expired` | 3 | domain registration | The sender domain registration has expired. |
| `sender_domain_unprotected` | 3 | none | The sender domain publishes neither SPF nor DMARC. |
| `sender_domain_spoofable` | 2 | none | The sender domain does not enforce DMARC. |
| `sender_domain_no_mail_setup` | 3 | none | The sender domain has no mail servers and no SPF record. |
| `sender_ip_abuse_reports` | high 12, medium 6 | ip reputation | The sending IP has abuse reports (AbuseIPDB). |
| `sender_ip_vt_detections` | high 12, medium 6, low 2 | ip reputation | Security engines at VirusTotal flag the sending IP. |
| `sender_ip_pulsedive` | high 10, medium 5, low 2 | ip reputation | Pulsedive rates the sending IP as risky. |
| `sender_ip_known_abuser` | 5 | ip reputation | The sending network is flagged for abuse. |
| `sender_ip_tor` | 8 | ip reputation | The sending IP is a Tor exit node. |
| `sender_ip_anonymizer` | 3 | ip reputation | The sending IP belongs to a VPN or proxy. |
| `sender_ip_compromised` | 12 | ip reputation | Shodan tags the sending IP as compromised or malware-related. |
| `sender_ip_no_ptr` | 2 | none | The sending IP has no reverse DNS. |
| `sender_ip_residential_ptr` | 3 | none | The sending IP looks like a dynamic or residential address. |
| `sender_infra_shared_provider` | 0 | none | The message was sent through large shared mail infrastructure (information; discounts IP-reputation findings). |
| `sender_address_spam_domain` | 8 | address reputation | The sender address domain is associated with spam or abuse (UserCheck). |
| `sender_address_disposable` | 3 | address reputation | The sender uses a disposable address. |
| `sender_address_no_mx` | 3 | address reputation | The sender address domain has no mail servers, so it cannot receive replies. |
| `sender_address_misspelt_domain` | medium 6, info 0 | address reputation | The sender address domain looks like a misspelling of a well-known domain. |
| `sender_address_free_subdomain` | 2 | address reputation | The sender address is on a free or dynamic-DNS subdomain. |
| `sender_address_recent_abuse` | 8 | address reputation | IPQualityScore saw verified abuse from the sender address in the past few days. |
| `sender_address_mailbox_missing` | 4 | address reputation | The sender mailbox does not exist according to its mail server (IPQualityScore). |
| `sender_address_risky_tld` | 2 | address reputation | The sender address uses a top-level domain often tied to abuse (IPQualityScore). |

#### Message wording

| Finding id | Base points | Counted once with | Meaning |
|---|---|---|---|
| `content_claims_recipient_org` | high 18, medium 10 | none | An external message presents the request as coming from the recipient's own organisation: an address at its domain shown as the sender (high), or the organisation as the sign-off (medium). |
| `content_urgency` | low 4, info 0 | lure wording | Urgent wording, strongest when it threatens consequences. |
| `content_credential_request` | 8 | lure wording | Asks to verify, reset or re-enter account credentials. |
| `content_financial_request` | 5 | lure wording | Asks about bank, card or payment details. |
| `content_gift_card_request` | 22 | payment request | Asks for gift cards or their codes. |
| `content_payment_redirection` | 24 | payment request | Says bank details have changed or asks for payment to a new account. |
| `content_payroll_diversion` | 22 | payment request | Asks to change payroll or direct-deposit details. |
| `content_bec_request` | medium 14, low 6 | none | A short, link-free request typical of business-email-compromise. |
| `content_extortion` | 22 | none | Threatens exposure unless a cryptocurrency payment is made. |
| `content_delivery_scam` | 4 | lure wording | A parcel-delivery problem notice. |
| `content_advance_fee` | 4 | lure wording | Prize, inheritance or windfall wording, or an unsolicited offer to invest in or buy your organisation. |
| `content_document_share_lure` | 4 | lure wording | A document, voicemail or fax "shared with you" lure. |
| `content_attachment_lure` | 4 | lure wording | Wording pushing you to open an attached invoice, receipt or voicemail. |
| `content_qr_lure` | medium 12, low 5 | lure wording | Tells you to scan a QR code. |
| `content_image_only_body` | 4 | none | The message is mostly images, which evade text and link checks. |
| `content_hidden_text` | 4 | none | A large amount of CSS-hidden text. |
| `content_text_obfuscation` | medium 10, low 3 | none | Look-alike letters or invisible characters inside words. |
| `content_brand_impersonation` | 10 | sender impersonation | The message speaks as a brand the sender does not own. |
| `content_multiple_lure_signals` | 14 | lure wording | Several different lure types appear together. |
| `content_payment_demand` | medium 10, low 4 | payment request | Instructs you to pay, strongest when it demands payment now by a named method ("pay via ACH today"). |
| `content_forwarded_thread` | medium 10, low 3 | none | Forwards a thread from an unrelated organisation with only a short note (a common way to fake prior approval). |
| `content_callback_lure` | high 18, medium 12, low 3 | lure wording | A charge, renewal or refund notice that asks you to phone a number (callback phishing / TOAD). High from a consumer mailbox or when it names a brand the sender does not own. |
| `content_language_not_analysed` | 0 | none | The wording is not in a language the rules can read (information; widens the evidence gap). |

<!-- finding-catalogue:end -->

## 6. Operating it

| Setting | Purpose |
|---|---|
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `PULSEDIVE_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `URLSCAN_API_KEY`, `HYBRID_ANALYSIS_API_KEY`, `ABUSECH_AUTH_KEY`, `IPAPI_IS_API_KEY`, `APILAYER_API_KEY` | Optional provider keys already used by the other tools (see the README). A missing key shows that provider as skipped, never clean |
| `USERCHECK_API_KEY`, `USERCHECK_DAILY` | UserCheck.com key: fallback for the sender address check when IPQS is unavailable; optional daily cap |
| `IPQS_RELAY_URL`, `IPQS_RELAY_SECRET` | Route IPQS lookups through the relay in `relay/ipqs-vercel` (deployed on Vercel), because IPQS rejects the key from Cloudflare Workers. The relay holds the IPQS key; the Worker sends only the address and the shared secret (32+ characters). Unset = call IPQS directly |
| `IPQS_FALLBACK_DETAILS` | `false` hides on the dashboard why an address check fell back from IPQS to UserCheck (shown by default; always logged) |
| `AZURE_TRANSLATOR_KEY` (secret), `AZURE_TRANSLATOR_REGION`, `AZURE_TRANSLATOR_ENDPOINT`, `AZURETRANSLATOR_DAILY` | Azure Translator, the server translator for non-English e-mails: key, resource region (required unless the resource is global), optional geography endpoint, and an optional daily character cap (none by default: the free F0 tier's 2,000,000 a month is the limit). Without the key it is shown as not configured and the browser's built-in translator is offered |
| `TRANSLATE_CONTENT` | `false` turns server translation (Azure Translator) off. Cloudflare Workers AI is not used for translation: its no-retention commitment could not be confirmed in Cloudflare's data processing addendum. Without any translation, non-English wording is reported as not analysed (never as clean) |
| `IPQS_API_KEY`, `IPQS_DAILY`, `IPQS_CLIENT_DAILY` | IPQualityScore key for the sender address check (primary provider); daily cap, default 35, after which UserCheck answers for the rest of the day; and one client's daily share of it (by `cf-connecting-ip`, default 10), so a single session cannot leave everyone on the fallback |
| `OPENPHISH_FEED_URL`, `OPENPHISH_DAILY` | Optional https-only override of the OpenPhish community feed, and its daily download budget (default 300) |
| `RATE_LIMIT` (KV) and `RATE_LIMIT_PER_MIN` | KV holds the provider quota budgets (IPQS, VirusTotal, AbuseIPDB, …) shared across isolates. A provider's per-minute and daily counters share one KV value, so each budgeted call costs one write, plus one for a per-client share (IPQS). In numbers: about 3 writes per full URL lookup (Safe Browsing, VirusTotal, urlscan), so about 13 for the link stage of one analysis (4 lookups plus an occasional OpenPhish feed download), 2 per IPQS check and 1 to 2 per attachment hash. The free 1,000 writes a day therefore cover roughly 50 to 60 complete investigations; past that the counters fall back to per-isolate memory, the budgets are no longer shared and real upstream quotas can be exceeded, so use the paid KV plan for heavier use. The per-client request limit (`RATE_LIMIT_PER_MIN`: 120 cost units a minute per client IP in wrangler.toml, 60 if unset) is per isolate on purpose |

* Provider budgets (VirusTotal per minute, AbuseIPDB per day, ...) are shared across all tools, so a busy investigation can pause a provider for other users; it is then reported as skipped. One of VirusTotal's 4 requests a minute is held for attachment hash lookups, so the link stage (which alone could use all four) cannot skip the same investigation's file checks.
* The OpenPhish feed is downloaded about every 30 minutes at most and reused; a failed refresh falls back to the previous copy and is marked stale. An empty or oversized feed is reported as a failure, not as "no listings".
* CPU time: an ordinary HTML email took about 4 ms to parse in a local measurement, and a hostile multi-megabyte message a few hundred milliseconds. Workers CPU accounting differs from a laptop, and the free plan's per-request CPU allowance is small, so use a paid plan if you expect to receive large or hostile input.

## 7. Hardening

| Limit | Value |
|---|---|
| Request body: parse / links / sender and attachments | 3 MB / 600 KB / 8 KB |
| Headers | 100 KB |
| Body | 2,000,000 characters (200,000 read for wording) |
| URLs entered by hand / attachments listed | 50 / 20 |
| Unique links analysed | 200 (more is reported as truncated and counts as an evidence gap) |
| MIME parts / nesting | 120 / 6 (beyond that is a critical evidence gap) |
| Full URL lookups per request | 4 hard cap (`DEEP_HARD_CAP`), the page asks for 1 per request and at most 4 per analysis |

* All HTML and text scanning is linear: tag, comment and block scanners remember where the next `>` or closing tag is and refuse tags longer than 2,000 characters. 2 MB of unclosed `<a href>` once took about a minute; it now takes under 0.2 s. Regression tests cover these shapes and run with a time budget.
* A message that is padded to hide a bad link among hundreds of harmless ones, or to push an attachment past the MIME limits, is reported as incompletely examined and can never be cleared.
* Message text is only ever rendered as text. Nothing is executed, fetched or interpreted from the message except the links the analyst chooses to investigate, which go through the shared SSRF guard (public addresses only, every redirect revalidated, size and time limits).
* The wording rules treat the message as untrusted data: fixed patterns, no model.

## 8. Known limits

* The wording rules read English. Other languages are machine-translated first (Azure Translator when configured, otherwise the browser's translator when it can); when neither can, the wording is reported as not analysed, which is a critical gap: fewer indicators there never means clean.
* Known detection gaps from the 26 Nov 2026 review that are still open (tracked as `todo` in `tests/phishing-adversarial.test.ts`): a link-free BEC request from a compromised but authenticated partner, QR codes in images, an encrypted archive with its password in the body, and ISO / IMG containers.
* QR codes inside images are not decoded; a message that is mostly images is flagged, and "scan the QR code" wording is detected.
* Attachments get hash reputation, static analysis and content analysis (reading their inside in the browser); nothing is executed or detonated, and an encrypted or unreadable file is reported as a coverage gap.
* DKIM signatures are not cryptographically verified and ARC chains are read, not validated.
* The SPF re-check evaluates `ip4`, `ip6`, `a`, `mx`, `include` and `redirect`; `exists`, `ptr` and macros are reported as unsupported.
* Weights and thresholds are uncalibrated design values. Collect real samples and follow [phishing-calibration.md](phishing-calibration.md) before trusting the score.

## 9. Tests

`npm test` runs every file in its own process (about 10 seconds). `npm run test:fast` runs them all in one process (about 5 seconds) for quick checks while working, but it can miss a file that fails while loading, so `npm test` is the one to trust before a push. The phishing suites are `tests/phishing-*.test.ts`: parsing and forensics (step1), sender intelligence (step2), URL intelligence (step3), attachments (step4), wording (step5), the verdict engine (step6), the calibration corpus, hardening and fuzzing, and this documentation. `npm run calibrate:phishing` prints the calibration report.

## Sender domain as a link

The parse stage adds the From domain (`xyz@abcd.com` gives `https://abcd.com/`, unless it is a mailbox provider or mail platform) to the message's links with source `sender`. From there it is treated exactly like a URL found in the body: it is ranked, checked against OpenPhish, gets the same full lookup against every provider, appears in the Links tab, and its findings feed the verdict like any other link finding.

- **Always first.** A `sender` link is ranked #1 and is always a full-lookup candidate, so it is the first of the (at most 4) full lookups per analysis, even when a body link scores higher.
- **Consumer mailbox providers and mail platforms are left out** (gmail.com, outlook.com, yahoo.com, google.com, microsoft.com, sendgrid.net ...: `isPlatformDomain` in `shared/phishing/domains.ts`). Their website belongs to the provider, not the sender, so a lookup or a rendered page says nothing about the message and only produces noise (Google's own sign-in page tripped generic page rules). No link is added, nothing is sent to URL intelligence or Browserless, and the Link extraction step says why. The same applies to Reply-To and contact-address domains.
- **Verified sender.** When the receiving server reports DMARC pass for the From domain with SPF or DKIM aligned (and no earlier hop failed), and that domain is a government domain (`.gov`, `.gov.br`, `.gob.mx`, `.gouv.fr`, `gc.ca`, `europa.eu` ...) or an established one, weak signals are not counted (`verifiedSender` in `shared/phishing/verdict.ts`). Weak means payment or deadline wording, tracking redirects, low or medium page traits, and routine header differences, never above medium. Established means Tranco top 100,000, at least a year old, and a clean lookup (`url_domain_established`). Any other medium or worse finding vetoes the rule: a detection, a young or non-resolving link domain, a look-alike, a Reply-To elsewhere, a money-change request, an attachment problem. A compromised genuine mailbox sending something harmful is still caught. Mailbox providers never qualify. The report says which signals were not counted, under mitigating evidence.
- **Tranco popularity.** Each full URL lookup asks Tranco for the registrable domain's rank in the top one million sites: info context, never risk.
- **Checks that cannot apply are not missing.** The SPF re-check for a consumer-mailbox envelope domain is "not applicable", so it does not lower coverage.
- **Hidden frames never count.** A hidden or zero-size frame on a rendered page (an hCaptcha / reCAPTCHA / Turnstile check, a consent tool, analytics, a payment or chat widget) is listed as information only: almost every live site has one.
- **App-store mentions are not a brand claim.** "Get it on Google Play", "App Store" and store links are removed before body mentions of a brand are counted, and a brand claimed only from body mentions is reported only against a call-to-action link, a form or a look-alike, never against every ordinary link.
- **A provider's own sign-in or mail page is not scored.** When a rendered page ends on an exact first-party host (`FIRST_PARTY_PAGES` in `shared/pageRules/core.ts`: accounts.google.com, login.microsoftonline.com, login.yahoo.com ...), its engineering traits (packed scripts, hidden frames, background downloads, cloaking, a script-driven password field) are kept as information only, with a note; what the page asks the visitor to approve (OAuth consent, device codes) still counts. Hosts that serve user content (sites.google.com, docs.google.com, forms.office.com, SharePoint) are never on that list, and conclusive combinations still count.
- **Not an IOC URL.** It is not listed under `indicators.urls` (it is already under `indicators.domains`), and it is not counted in the "Link extraction" total, which counts URLs found in the message.
- **No brand-mismatch finding for it.** Sender domain versus claimed brand is already covered by the sender identity analysis; the link-level look-alike, reputation and domain-age checks do apply.
- **Passive by default.** Like every URL check, the lookup asks the intelligence providers about the domain without opening it. Only when "Visit the links (active scan)" is ticked is the domain requested from Cloudflare's network (headers only), so the sender could in principle see it was probed.
- **Never half of a Malicious call.** Every message has this link, so a host-level rating on it can never complete the `impersonation_with_bad_destination` rule.
- **Reply-To and contact addresses at another organisation.** The domain of a Reply-To address, or of an e-mail address written in the body (bare or `mailto:`), that is not the From organisation, not a recipient's organisation and not a consumer mailbox provider is added the same way, with source `reply_to` or `mailto` (at most 2 per message, Reply-To first). It is ranked right after the sender domain, always gets a full lookup, and its page is rendered as the "Reply-To / contact domain" when "Visit the links" is ticked. Unlike the sender domain it can complete a Malicious rule: it is where the conversation is being sent.
- **A domain that does not resolve is suspicious.** `url_domain_dead` (NXDOMAIN, or no address record) is a medium finding for any looked-up domain: throwaway reply-to domains often have no website.
- **Verdict coverage.** Because it is a link, an unchecked sender domain counts as an unchecked link, which prevents a "likely legitimate" result until the link investigation has run.

