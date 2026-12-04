# Spectrix: network intelligence & cybersecurity toolkit

A free, account-less web app that merges several public data sources into readable reports for **IP**, **DNS**,
**domain**, **e-mail authentication** and **network diagnostics**, plus a curated **resource directory** of
452 OSINT tools and 8 investigation playbooks (converted from the original single-file SOC dashboard).

```
 Browser (React + TypeScript + Tailwind, static, code-split)
     │  HTTPS  /api/*
     ▼
 Cloudflare Worker (static assets + API)  ── middleware: CORS, rate limit (cost-weighted), security headers, error envelope
     │   worker/index.ts → routes.ts → worker/api/{ip,dns,domain,email,network,util}/*.ts   (each wrapped in route())
     │   worker/_lib: doh, safeFetch (SSRF guard), cache, ratelimit, spf
     ▼
 External providers: Cloudflare/Google DoH · ipapi.is (primary; ipwho.is / ipapi.co fallbacks) · RIPEstat · Shodan InternetDB ·
                     Pulsedive + AbuseIPDB (optional keys) · RDAP (rdap.org) · ctlogs.dev (Certificate Transparency, primary) with crt.sh as fallback
```

## Layout

| Path | Purpose |
|---|---|
| `src/` | React app: `pages/` (one per tool), `components/`, `lib/` (router, API client, search, storage), `data/` (generated JSON) |
| `worker/` | Worker API. `index.ts` is the entry, `routes.ts` the route table, `_lib/` shared infrastructure, `api/<module>/<endpoint>.ts` the routes |
| `shared/` | Pure TypeScript used by **both** sides: IP/CIDR math, domain parsing, SPF/DKIM/DMARC linting, header analysis, wire types |
| `scripts/extract-data.mjs` | One-off converter from the legacy dashboard HTML to `src/data/*.json` |
| `tests/` | `node:test` suites (run through `tsx`): shared libs, SSRF guard, every endpoint with mocked providers, middleware, search |

## Develop

```bash
npm install
npm run build          # type-check (app + worker) and build to dist/
npm run dev:api        # terminal 1: Worker + static files on :8788 (copy .dev.vars.example to .dev.vars)
npm run dev            # terminal 2: Vite on :5173, proxies /api to :8788
npm test
npm run test:qr-browser  # optional: QR decoding in Chromium (inline image, PNG, PDF page 2) under the production CSP
```

## Deploy (Cloudflare Workers)

```bash
npx wrangler login
npm run deploy                                       # typecheck + vite build + wrangler deploy
openssl rand -base64 48 | npx wrangler secret put SESSION_SECRET  # REQUIRED: signs the page tokens; without it every lookup is refused (503)
npx wrangler secret put IPAPI_IS_API_KEY             # optional: ipapi.is key (primary IP provider works without one; a key raises the quota)
npx wrangler secret put APILAYER_API_KEY             # optional: APILayer WHOIS, fallback for TLDs without RDAP (.de, .io)
npx wrangler secret put PULSEDIVE_API_KEY             # optional: Pulsedive, threat-intel risk rating, linked threats and feeds
npx wrangler secret put IPQS_API_KEY                  # IPQualityScore, sender address reputation (fraud score, recent abuse, mailbox exists); primary provider, 35 lookups/day by default (IPQS_DAILY)
# IPQS rejects its key from Cloudflare Workers: deploy relay/ipqs-vercel (see its README) and set IPQS_RELAY_URL + IPQS_RELAY_SECRET instead
npx wrangler secret put AZURE_TRANSLATOR_KEY          # optional: Azure Translator (free F0 tier), first choice for translating non-English e-mails; also set AZURE_TRANSLATOR_REGION (and optionally AZURE_TRANSLATOR_ENDPOINT) under [vars]
npx wrangler secret put USERCHECK_API_KEY             # UserCheck.com, fallback for the sender address check when IPQS is capped or errors (disposable, spam, MX, domain age)
npx wrangler secret put ABUSEIPDB_API_KEY            # optional: abuse confidence score
npx wrangler secret put CTLOGS_API_KEY               # optional: ctlogs.dev, primary Certificate Transparency source (free key: account.ctlogs.dev)
npx wrangler secret put VIRUSTOTAL_API_KEY           # optional: VirusTotal (free, ~4 req/min), multi-engine verdicts (IPs, URLs, file hashes and file upload scans)
npx wrangler secret put HYBRID_ANALYSIS_API_KEY      # optional: File Analysis, Hybrid Analysis sandbox verdict and file submission
npx wrangler secret put ABUSECH_AUTH_KEY             # optional: URLhaus (URL Intelligence) and MalwareBazaar (File Analysis), one free abuse.ch Auth-Key: auth.abuse.ch
npx wrangler secret put GOOGLE_SAFE_BROWSING_API_KEY # optional: URL Intelligence, Google Safe Browsing (free for non-commercial use)
npx wrangler secret put URLSCAN_API_KEY              # optional: URL Intelligence, urlscan.io (search works without a key at a lower rate limit)
npx wrangler secret put OTX_API_KEY                  # optional: Investigation Graph, OTX passive DNS and pulses (free account: otx.alienvault.com)
npx wrangler secret put BROWSERLESS_API_KEY          # optional: URL sandbox, Browserless.io (free plan): rendered capture + live view (docs/url-sandbox.md)
npx wrangler secret put BROWSERLESS_API_KEY_2        # optional: fallback Browserless key (another account), used when the main one is refused (429: units used up or busy)
npx wrangler secret put BROWSERLESS_API_KEY_3        # optional: second fallback Browserless key
```

Or use Workers Builds (dashboard → Workers & Pages → Create → Import a repository): build command `npm run build`,
deploy command `npx wrangler deploy`.
Static files in `dist/` are served by the Workers static-assets binding; the Worker only runs for `/api/*`.
Recommended hardening: run `npm run setup:kv` once (creates the `RATE_LIMIT` KV namespace and enables the binding in
`wrangler.toml`), redeploy, and add a Cloudflare WAF rate-limiting rule on `/api/*` for hard guarantees.
With KV, provider budgets (IPQS, VirusTotal, …) are shared across isolates; the per-client request limit always stays
per-isolate to save KV writes (free tier: 1,000/day). Without KV, all counters are per-isolate (best effort).
Lookup results are never cached on the server (responses are `no-store`); only the public OpenPhish feed download is kept in the edge cache, which stores entries on a custom domain only, not on `*.workers.dev`.

## API

All endpoints return `{ ok: true, data, meta }` or `{ ok: false, error: { code, message } }`.

Every endpoint except `/api/session` and `/api/health` needs a page token in the `x-spectrix-session` header. The app gets one from `POST /api/session` (answered only when the request's `Origin` is this site or in `ALLOWED_ORIGINS`), keeps it in memory and renews it before it expires (15 minutes by default, `SESSION_TTL_MIN`). A call without a valid, unexpired token gets `401 SESSION_REQUIRED`.

| Endpoint | Notes |
|---|---|
| `POST /api/ip/lookup` `{ q }` | geo + ASN + VPN/proxy/Tor/datacenter flags (ipapi.is primary; ipwho.is then ipapi.co only as fallbacks), announced prefix (RIPEstat), Shodan InternetDB exposure, PTR, Pulsedive and AbuseIPDB (if keyed). Omit `q` for the caller's IP. Private ranges never leave the server |
| `POST /api/dns/lookup` `{ name, type, resolver }` | `type` = ALL or a record type; an IP is converted to a PTR query |
| `POST /api/dns/propagation` `{ name, type }` | compares Cloudflare and Google |
| `POST /api/url/lookup` `{ q, active? }` | Malicious-URL analysis: URLhaus, Google Safe Browsing, VirusTotal, Pulsedive, urlscan.io, Cloudflare Security DNS, RDAP domain age and offline heuristics (homograph/IDN, brand impersonation, `@` tricks, obfuscated IPs, risky file types). Follows redirects and checks the final destination too (an active scan); `active: 0` makes it passive: the link is never requested and the trace is listed as skipped. Returns a verdict, findings with sources, and per-source evidence |
| `POST /api/url/sandbox/capture` `{ q, raw? }` | Optional (`BROWSERLESS_API_KEY`). Called automatically by URL Intelligence after a successful lookup. Validates the URL and its redirects, renders it in one Browserless browser, closes that browser right away (CDP `Browser.close`, a visible "Browser closed" step), extracts and analyses the page in memory; returns derived data, page findings, a checked screenshot and every step. `raw: '1'` also returns the raw HTML. Nothing stored. About 2 Browserless units. Cost 5 |
| `POST /api/url/sandbox/live` `{ q, raw? }` | URL Sandbox: one 2-minute Browserless session (about 4 units) in one mutation: the first-load analysis and the interactive Live URL from the same browser; returns the analysis, the Live URL, its expiry and a sealed handle. Cost 10 |
| `POST /api/url/sandbox/snapshot` `{ handle, analyse? }` / `POST /api/url/sandbox/end` `{ handle }` | Screenshot and current URL of the live browser (with `analyse: '1'`, also a re-analysis of the page as it is, on the same browser) / close it (CDP `Browser.close`) |
| `POST /api/domain/whois` `{ domain }` | RDAP (structured WHOIS successor) |
| `POST /api/domain/ssl` `{ domain, subdomains }` | Certificate Transparency history via ctlogs.dev (optional `CTLOGS_API_KEY`), falling back to crt.sh if ctlogs.dev errors, times out or is rate limited. The response says which one answered |
| `POST /api/domain/http` `{ target }` | **active**: redirect chain, security-header grade, cookies, HTTP→HTTPS check |
| `POST /api/email/auth` `{ domain, selectors }` | SPF (recursive lookup count), DKIM probe, DMARC (with parent fallback), MX, MTA-STS, grade |
| `POST /api/email/headers` | `{ "headers": "..." }`: hop trace, auth results, spoofing findings. Nothing stored |
| `POST /api/phishing/parse` | Phishing investigation, step 1: `{ headers, subject, body, sender, urls, attachments }` returns trusted-boundary header forensics, labelled SPF/DKIM/DMARC, MIME body, links (with Safe Links unwrapping), attachment hashes, indicators, local link screening, sender identity (brand / look-alike) analysis, wording analysis (urgency, credential and payment requests, payment redirection, gift cards, extortion, QR and delivery lures; English rules, quoted evidence, indicators not verdicts) and per-check status. No outbound requests, nothing stored |
| `POST /api/phishing/sender` | Phishing investigation, step 2: one sender lookup per call (`check`: `ip`, `domain`, `auth`, `spf`, `usercheck`). Reuses `/api/ip/lookup`, `/api/domain/whois`, `/api/email/auth`; `spf` re-runs the SPF policy against the connecting IP over DoH. Failed lookups return `status: failed`, never a clean result |
| `POST /api/email/usercheck` `{ email }` | Address and domain checks from UserCheck.com (disposable, spam, MX records, domain age, typo-squat suggestion). The address is sent to api.usercheck.com; needs `USERCHECK_API_KEY` |
| `POST /api/email/ipqs` `{ email }` | Mailbox reputation from IPQualityScore Email Validation (fraud score, recent abuse, mailbox exists, spam trap, breach exposure, domain age). The address is sent to ipqualityscore.com; needs `IPQS_API_KEY` |
| `POST /api/phishing/urls` | Phishing investigation, step 3: `{ links: [{ url, text?, sources?, count? }], context?, deep?, maxDeep?, active? }` de-duplicates and ranks the links, checks all of them against the OpenPhish feed and local heuristics (deceptive link text, look-alike domains, destination vs claimed brand), and runs a full `/api/url/lookup` on the top few only (`maxDeep`, default 2, hard cap 4; the sender domain, sent as a link with source `sender`, is always ranked first and looked up first; name more in `deep` for later batches). Returns ranked links, per-link lookup summaries (and the complete lookup of each as `lookupData`, which "Open in graph" turns into graph entities), findings and per-provider check status. Passive unless `active: true` (the analyst's per-investigation opt-in), which lets the full lookups request the links. Cost 8. The page requests one full lookup per call: each lookup makes many outbound requests, and the Workers Free plan allows 50 per invocation (fetches, followed redirects and Cache API calls), so each call shares one allowance (`SUBREQUEST_LIMIT`, default 50; `worker/_lib/subrequests.ts`): core reputation sources and the feeds are funded first, the redirect trace follows up to `TRACE_MAX_HOPS` (default 5) only while the final destination's core checks stay affordable, other sources that do not fit are visible skipped steps, and lookups that do not fit wait for the next call |
| `POST /api/phishing/parse` | Phishing investigation, step 1: `{ headers, subject, body, sender, urls, attachments }` returns trusted-boundary header forensics, labelled SPF/DKIM/DMARC, MIME body, links (with Safe Links unwrapping), attachment hashes, indicators and per-check status. No outbound requests, nothing stored |
| `POST /api/phishing/attachments` | Phishing investigation, step 4: `{ hash, hashType, filename?, index }` looks up ONE attachment hash through `/api/file/hash` (VirusTotal, MalwareBazaar, CIRCL, Hybrid Analysis) and returns `{ request, findings, checks, data }`. Only the hash is sent; provider failures are 200 with failed/skipped checks. Static analysis of embedded attachments runs in `/api/phishing/parse`. Cost 2 |
| `POST /api/network/latency` `{ target, samples }` | **active**: HTTP time-to-first-byte from the Cloudflare edge |
| `POST /api/network/subnet` `{ cidr, contains }` | IPv4/IPv6 subnet calculator |
| `POST /api/file/hash` `{ hash }` | File reputation by MD5/SHA-1/SHA-256 only (no file content): VirusTotal, MalwareBazaar, CIRCL hashlookup (keyless, known files), Hybrid Analysis (SHA-256) |
| `POST /api/file/upload?confirm=1&name=` | Raw file body (max 32 MB) forwarded to VirusTotal for scanning. Requires `confirm=1` (the File page sends it for every dropped file; the phishing page only when its upload box is ticked); nothing is stored. Returns an analysis id |
| `GET /api/file/analysis?id=` | Polls a VirusTotal scan started by the upload endpoint (the UI backs off to spare the shared 4/min quota) |
| `POST /api/file/hybrid/submit?name=` | Raw file body (max 32 MB) submitted to the Hybrid Analysis sandbox (Windows 10 64-bit); nothing is stored. Returns a job id |
| `GET /api/file/hybrid/report?id=` | State of a Hybrid Analysis sandbox run, and its verdict, threat score and family once finished |
| `POST /api/graph/pivot` `{ source, type, value }` | Investigation Graph: asks ONE external source about one entity and returns a graph delta (entities, connections with evidence) plus per-provider status. `source` = `threatfox` (IP, domain, URL, hash → malware family; needs `ABUSECH_AUTH_KEY`), `urlhaus` (hash → delivering URLs, domain/IP → listed URLs, URL → payload hashes; same key), `ripestat` (ASN → holder and announced prefixes; no key), `urlscan` (domain/IP → past resolutions and ASNs, search API only; needs `URLSCAN_API_KEY`), `otx` (domain/IP → passive DNS and pulses; needs `OTX_API_KEY`), `vt-resolutions` and `vt-files` (domain/IP → VirusTotal passive DNS, or files seen communicating with it; one relationship per call, needs `VIRUSTOTAL_API_KEY`, run by the UI only on a deep pivot; a 403 is reported as "not available on the public API"). A source without its key or out of budget is returned as skipped, never as an empty result. Cost 4 |
| `POST /api/util/ip-convert` `{ value }` · `POST /api/util/ip-range` `{ start, end }` | notation conversion · range → minimal CIDR set |

## CySA+ PBQ Lab

`/pbq` (Library → **CySA+ PBQ Lab**) generates performance-based practice questions in the browser from templates and a
seed: 10 topics (31 templates: three per topic, four for Vulnerability), three difficulty levels, Practice / Exam / Mock modes, Mixed chains that
tell one story across topics, a simulated terminal question type (a small grep/awk-style command subset over the
exhibits, also offered as a panel over every log and table exhibit at L2 and L3), a Practice-only quick reference, an analyst debrief with evidence highlighting, and local-only progress. No AI, no API, no network calls;
each topic's templates load as their own small chunk. Every PBQ shows at least three exhibits, one of them a reference
(register, inventory, runbook or exception list) that some tasks cannot be answered without; logs are exam-sized (about
20, 40 or 65 lines by level); and from L2 an alert can turn out to be approved activity, while at L3 a log source may
have a gap, so "cannot tell yet" can be the right call. Unofficial practice material, not affiliated with or endorsed by
CompTIA. See [docs/pbq-architecture.md](docs/pbq-architecture.md), [docs/pbq-rules.md](docs/pbq-rules.md),
[docs/pbq-maintenance.md](docs/pbq-maintenance.md) and [docs/pbq-samples/](docs/pbq-samples/README.md).

**Limits.** The lab is unofficial practice for performance-based style tasks only: it does not cover the Reporting and
Communication domain or multiple-choice recall, and its scores do not predict a real exam result. A second
review checked its technical facts against primary sources ([docs/pbq-sources.md](docs/pbq-sources.md)) and its UI in a
real browser ([docs/pbq-ui-verification.md](docs/pbq-ui-verification.md)); what it could not confirm is listed in
[docs/pbq-human-review-2.md](docs/pbq-human-review-2.md). The page's "How to use this lab" dialog states these limits
to users. Privacy is unchanged: nothing leaves the browser at runtime.

- `npm run test:pbq` runs the PBQ suites (`PBQ_SEEDS=50` for a quick run; default 300 seeds per template and level).
- `npm run audit:pbq` runs the reliability audit (independent solvers on a redacted view, cross-exhibit consistency,
  data realism) over every template and regenerates `docs/pbq-audit-*.md`; it fails on any finding.
- `npm run pbq:golden` regenerates golden snapshots after an intended change (bump the template version first).
- `npm run pbq:sample` writes one sample PBQ per topic, with key and walkthrough, to `docs/pbq-samples/`.
- `npm run pbq:difficulty` measures how easy the PBQs are: answers leaked between tasks, points earned by test-taking
  tricks without analysis, exhibits, correlation and reference-exhibit use ([difficulty review](docs/pbq-difficulty-review.md)).
- Audit reports: [ambiguity](docs/pbq-audit-ambiguity.md), [consistency](docs/pbq-audit-consistency.md),
  [realism](docs/pbq-audit-realism.md), [mutation](docs/pbq-audit-mutation.md),
  [objective coverage](docs/pbq-coverage-matrix.md), [difficulty](docs/pbq-difficulty-report.md),
  [content mix](docs/pbq-content-mix.md).

## Investigation Graph

The **Investigation Graph** page (`/investigate`) starts from one seed (IP, domain, URL, file hash, e-mail address, AS number, a picked file or pasted message headers) and grows a graph of the infrastructure around it, one hop at a time. The browser calls the existing endpoints in the table above (`/api/ip/lookup`, `/api/dns/lookup`, `/api/domain/whois`, `/api/domain/ssl`, `/api/url/lookup`, `/api/file/hash`, `/api/email/ipqs` with `/api/email/usercheck` as fallback, `/api/phishing/parse`) and turns each response into entities, connections and evidence with pure code in `shared/graph/`. One endpoint was added for it, `/api/graph/pivot`, which asks one threat-intelligence source per call (ThreatFox, URLhaus, RIPEstat, urlscan.io, OTX, and VirusTotal relationships on a deep pivot). A timeline of dated evidence filters the graph by period, and a finished phishing analysis can be opened as a graph (`/investigate/<id>`, saved in the browser only). Malware families are linked to the MITRE ATT&CK groups that use them, as an inference about the family and not about the sample, and an actor or campaign named by a single source stays a tag until a second source agrees. Details: `docs/investigation-graph.md`.

- **Quota:** every expand is an ordinary call to those endpoints, so it draws on the same rate limits and provider budgets. At most three calls run at once, a source expanded in the last 24 hours is not called again, and a `429` with a short `Retry-After` is retried once.
- **Active checks:** only the URL lookup contacts the target. It never runs without an explicit confirmation.
- **Nothing is hidden:** a source that fails, is not configured or is out of quota is listed as a failed or skipped step.
- **Saved on this device only:** with "Save investigations on this device" switched on (it is off by default: the store is not encrypted, and a web page cannot tell whether a computer is shared), each investigation is written to this browser's IndexedDB (`spectrix-graph`) after every lookup. Nothing is stored on the server, and saving, opening, exporting and importing make no API calls, so they cost no quota. The pasted message, raw headers and file contents are never stored.
- **Shared indicators:** an entity that another saved investigation also contains is marked in the graph, and the sidebar links to those investigations.
- **Export and import:** JSON (complete, live indicators, can be imported again), entities CSV, connections CSV and Markdown (all defanged), and a PNG of the graph as drawn. An imported JSON file is validated and stripped of unknown fields before it is shown or saved.

Details (what leaves the app, how sources are rated, limits): [`docs/investigation-graph.md`](docs/investigation-graph.md).

## File analysis

The **File Analysis** page inspects a file entirely in the browser (`shared/fileAnalysis.ts`): MD5/SHA-1/SHA-256, magic-byte type vs extension, double extensions and RTL-override names, entropy, PE headers/sections/imports, ZIP/Office macros, PDF auto-actions, RTF objects, script patterns and extracted strings. It also reads **inside** documents, archives and scripts (`shared/fileContent/`, in a Web Worker): Office macros (VBA source and auto-run entry points), remote templates, DDE fields (also when split across runs) and XLM macros, RTF objects, PDF links, scripts and launch actions (also inside compressed object streams), HTML/SVG credential forms and smuggling, nested archives and embedded files, then extracts every URL. The top links go through the existing passive URL lookup, up to three (never a recipient-specific link with a token or e-mail address in it) through the existing rendered-page capture, and hashes of embedded files through the hash lookup, all paced under the existing limits (see [docs/file-content-analysis.md](docs/file-content-analysis.md)). This is triage, not a verdict, and a file with no findings is not an all-clear. Once the report is shown, the file itself (up to 32 MB) is uploaded automatically, with no consent step, to VirusTotal and the Hybrid Analysis sandbox. When VirusTotal already has a file with the same hash, its existing result is used and the file is not uploaded or re-scanned. Both make uploaded files available to other researchers. MalwareBazaar gets only the hash.

## URL Intelligence: how results are decided

* **Only external evidence can make a URL "malicious".** A URLhaus listing, a Google Safe Browsing match, five or more VirusTotal engines, or two independent sources at "high" give a *malicious* verdict. Local heuristics (look-alike domains, brand names on foreign domains, deceptive `@`, raw/obfuscated IPs, executable downloads, young domains) can at most make a URL *suspicious*. The one exception is the rendered page's **conclusive tier** ([docs/url-sandbox.md](docs/url-sandbox.md)): a hard-coded list of two techniques, device-code phishing and a credential-harvesting page (a brand on a domain it does not operate, or a look-alike host, plus a password or code field, plus a harvesting trait such as a form posting to an unknown collector or a domain under 30 days old), is *malicious* only when every independent signal matched on the same page.
* **A clean result is "no detections", never "safe".** The report states how many sources actually checked the URL. VirusTotal's "never scanned", Pulsedive's "unknown" and urlscan's "no prior scans" are *not* counted as checks, because they say nothing about the URL. With no usable source the verdict is "not assessed".
* **Single detections are not verdicts.** One VirusTotal engine is a medium finding; a young domain alone is suspicious, not malicious. Shared hosting platforms (`pages.dev`, `github.io` ...) are never judged by their parent domain's age or reputation.
* **Cloudflare Security DNS** counts as a block only when the filtered resolver (1.1.1.2) answers `0.0.0.0` while the unfiltered one returns real addresses; if both are sinkholed it is ignored.
* **URL checks on this page are always active** (the phishing investigation is passive unless the analyst opts in for that investigation). Besides the intelligence sources, the link is requested from Cloudflare's network (headers only, up to 8 redirects, private addresses refused at every hop, response bodies never read) so the real destination can be checked with the same sources. A recipient-specific link may therefore show the sender that it was opened, and sites can cloak from scanners.
* **Privacy.** The full URL (minus `#fragment` and any username/password) is sent to the providers you enabled. Private/internal hosts and IPs are analysed locally and never leave the Worker. Do not submit links containing private tokens.
* Provider quota budgets (VirusTotal, Pulsedive, urlscan, Safe Browsing) are shared with the IP lookup; see the quota notes below.
* **Threat feeds** (`worker/_lib/feeds`). Every URL and IP lookup also checks free public lists, each shown as its own step (a list that is unreachable, over budget, switched off or only available as an old copy is a failed or skipped step, never a clean answer). Only a curated, low-false-positive list can make something malicious on its own:

  | Feed | Weight | What a listing does | Terms |
  | --- | --- | --- | --- |
  | Feodo Tracker (abuse.ch, botnet C2 IPs) | confirmed | Malicious (critical); only C2s online in the last 30 days count (older entries sit on reassigned cloud addresses) | abuse.ch fair use |
  | Spamhaus DROP, IPv4 and IPv6 (hijacked / criminal netblocks) | strong | High | free for non-commercial and small-scale use; at most one download an hour |
  | Tor exit list (torproject.org) | weak | Medium, never Malicious alone | public |
  | Microsoft 365 IP ranges (endpoints.office.com) | context | Information only ("relayed by Microsoft") | public; a per-deployment `ClientRequestId` is generated and kept in KV (`M365_CLIENT_REQUEST_ID` overrides it) |

  These are address lists: a URL on a domain is checked through the addresses the domain resolves to, and a listed address is reported one level weaker and never as confirmation (shared hosting). Lists are downloaded once per refresh interval (30 minutes to 6 hours), drawing on a small daily budget each, and shared across isolates through the Cache API: they are public data and carry nothing a user submitted. A failed refresh is retried after a two-minute back-off, not by every lookup, and a new isolate falls back to the previous interval's shared copy (shown as stale). Switch any off with `FEEDS_DISABLED="torexit,spamhausdrop"`. Check each list's terms before a commercial deployment.
* **ThreatFox** (abuse.ch, same `ABUSECH_AUTH_KEY` as URLhaus) is asked about the URL's host, the IP, and MD5 / SHA-256 file hashes. An IOC at 75% confidence or more, active within the last 180 days, counts as confirmation; a less certain or older one is a high finding (hosts change hands). ThreatFox only knows hosts, so a clean answer from it is not an authoritative all-clear for the exact URL. Lookups draw on `threatfoxlookup` (1,500 a day, 300 per client), separate from the graph pivots' ThreatFox budget.
* **AiTM link rules** (`shared/aitmUrl.ts`, local): the recipient's e-mail address carried in the link's `#fragment` (plain or base64) or base64-encoded in the query, and sign-in style host names built from Microsoft words on hosts Microsoft does not run. The fragment is read only by these local rules and is never sent anywhere. The rendered page adds three AiTM rules (Turnstile / hCaptcha gate in front of a Microsoft clone, Microsoft sign-in API paths answered by the phishing host, Microsoft sign-in fields posted to the clone's own host), see [docs/url-sandbox.md](docs/url-sandbox.md).
* **Sandbox (optional, `BROWSERLESS_API_KEY`).** After every successful URL lookup the page is rendered automatically in a short Browserless remote browser, which is closed as soon as the screenshot and the analysis are done; the capture is analysed with deterministic page rules (credential forms posting elsewhere, brand on a foreign host, look-alike hosts, obfuscated scripts, hidden frames, in-page redirects, triggered downloads, scam wording). The **URL Sandbox** tab opens a link in one 2-minute Browserless session with an interactive live view and the same analysis from that session (first load, and the page as you left it near the end). Page findings can make a URL suspicious, never malicious on their own, and a clean capture is not "safe" (sites cloak from headless and datacenter browsers). Setup, free-plan limits (2-minute sessions, 1,000 units a month), architecture, security and how to add a rule: [docs/url-sandbox.md](docs/url-sandbox.md).

## Phishing Investigation: how the verdict is decided

`/phishing` collects evidence in stages (headers and authentication, sender infrastructure, links, attachments, wording), then `shared/phishing/verdict.ts` turns the findings into one of five outcomes: **Malicious**, **Suspicious**, **Likely legitimate**, **Inconclusive** or **Analysis unavailable**. It is a pure function with a full audit trail ("How was this decided?" on the page).

* **Rules decide, the score guides.** An exact URL confirmed as phishing by a trusted source, a file hash confirmed as malware, two independent sources against the same URL, impersonation plus an externally flagged destination, or a linked page that a remote browser rendered and found to be a conclusive attack technique (every required signal of, for example, device-code phishing on the same page, as URL Intelligence judges it) is Malicious whatever else is missing. SPF / DKIM / DMARC failure alone, or a bad IP alone, is never more than Suspicious.
* **Coverage is separate from risk.** A lookup that failed, was skipped or never ran lowers confidence and can force Inconclusive; it is never counted as clean. Links that were not investigated, an unassessed attachment, an attachment whose content analysis could not run or finish, or missing headers each prevent a "likely legitimate" result.
* **Rendered pages and attachment content count.** What the remote browser found on the rendered pages (a credential form, phishing-kit code, OAuth or device-code tricks) and what the content analysis found inside each attachment (macros, scripts, links, embedded files, lure wording) are scored with the rest. A rendered page that asks for a password or code, together with a lure (the message asks the reader to sign in, disguises the link or impersonates someone, or the page imitates a brand), is Suspicious (high risk).
* **Risk combines the areas like independent evidence.** Each area (authentication, sender infrastructure, links, attachments, content) gets a 0-100 score; the risk is `100 x (1 - product of (1 - score/100)^e)`, where `e` grows with the area's weight. An area with nothing found counts as a factor of 1, so a harmless link or attachment can never lower the risk, and more evidence can only raise it. A message no rule calls Malicious stays at 84 or below; Malicious is at least 85.
* **High-risk Suspicious.** Without threat-intelligence confirmation an email is never Malicious, but two patterns are flagged as high risk (risk at least 75, label "SUSPICIOUS (HIGH RISK)", attack-handling actions): business email compromise (a payment request with replies routed to another organisation, plus a corroborating sender signal such as a fraud score of 90+, a domain under 30 days old or a look-alike domain) and strong evidence from three or more independent areas.
* **Confidence describes the label, not the number of checks.** It grows with the distance from the decision threshold, with independent areas agreeing and with good sources; coverage is shown separately. Inconclusive is never reported with high confidence.
* **Authentication passes never subtract risk.** They are shown as supporting evidence: an authenticated sender can still send phishing. Findings about shared mail infrastructure (Google, Microsoft, mailing services) are discounted.
* **Calibration.** The weights and thresholds in `shared/phishing/verdictRules.ts` are initial design values, not validated probabilities. `tests/phishing-step6.test.ts` holds a corpus of scenarios with the verdict an analyst would give: add real, sanitised samples there and adjust the rules until the corpus agrees. A test fails if a stage emits a finding id that has no scoring rule.

* **Any language.** The language of the subject and body is detected locally (franc-min). Non-English wording is machine-translated to English before the wording rules run by **Azure Translator** (free F0 tier, 2,000,000 characters a month; no daily cap of the tool's own, Azure's monthly allowance is the limit; `AZURETRANSLATOR_DAILY` adds an optional daily character cap; Microsoft does not store the text or train on it). When Azure cannot translate (not configured, allowance spent, an error), the browser's built-in translator in Chrome / Edge translates on the device instead. Cloudflare Workers AI is not used, because its no-retention commitment could not be confirmed in Cloudflare's data processing addendum. The subject and all the body text the wording rules read (up to 20,000 characters) are translated; the Content Analysis tab shows the language, which engine translated it and why Azure was not used when it was not. When nothing can translate, the wording is reported as not analysed, never as clean. Look-alike-letter and invisible-character checks always use the original text. `TRANSLATE_CONTENT=false` switches server translation off.
* **Your verdict (calibration).** Under Detailed Analysis the analyst can record their own call: Phishing / malicious, BEC / payment fraud, Legitimate or Unsure. It is kept only in this browser (`spectrix.phishing.labels.v1`, up to 1,000) and holds just finding ids, severities, check statuses and a few structural facts; indicators are reduced to a one-way digest, and no body, subject, address or URL is stored. "Download labelled set" exports them; `npm run calibrate:labels -- <file>` replays them through the current engine and reports agreement, bad mail cleared and threshold sensitivity.

Full documentation: [`docs/phishing-investigation.md`](docs/phishing-investigation.md) (architecture, what leaves the app, trust model, the finding catalogue, operations, hardening limits, known limits) and [`docs/phishing-calibration.md`](docs/phishing-calibration.md). `npm run calibrate:phishing` prints the calibration report.

### QR codes (quishing)

QR codes in image attachments, pictures embedded in the body and the first 5 pages of PDF attachments are decoded in the browser (`src/lib/qr.ts`: ZXing compiled to WebAssembly, jsQR as a pure-JavaScript fallback, pdf.js to render PDF pages). Images never leave the device. Each decoded http(s) link joins the link investigation with the source "QR code" (OpenPhish, the full URL lookup and, when "Visit the links" is ticked, the rendered page); text that is not a web link is shown, never followed. Findings: `qr_decoded_url` (information), `qr_url_malicious` (names a malicious lookup; scores nothing itself), `qr_with_lure` (medium: "scan this code" wording plus a code that really carries a link). The decoding is a visible check row, and every image that could not be read is listed. The File page offers the same decoding for one image or PDF. The decoder's WebAssembly is bundled with the app (no CDN) and needs `'wasm-unsafe-eval'` in `script-src`, which allows WebAssembly compilation only; without it the jsQR fallback still works.

## Phishing Investigation: report export and history

The investigation page presents one six-tab report (Overview, Email Headers, Sender Intelligence, URL Analysis, Attachment Analysis, Evidence). Any investigation can be exported as ticket text, Markdown or JSON, or printed / saved as a PDF; every URL, domain, IP and address in an export is defanged, and an export never contains the message body, the full headers or attachment content, only summary fields and the short evidence excerpts attached to findings. With "Save investigations on this device" switched on (it is off by default, because the history is not encrypted and a web page cannot tell whether a computer is shared), the last 20 investigations are kept in this browser's local storage (`spectrix.phishing.history.v1`). What is stored is only that exported report plus an id and a timestamp; the pasted headers, body and attachments are never stored, and nothing is sent anywhere. History can be viewed, copied, downloaded, deleted or cleared from the History panel, and switched off there.

## Security model

* **SSRF:** every outbound request to a user-supplied host goes through `worker/_lib/safeFetch.ts`: http/https only, ports 80/443/8080/8443,
  no credentials, all resolved addresses must be globally routable (RFC1918, loopback, link-local/cloud-metadata, CGNAT, multicast, reserved, IPv4-mapped IPv6 all blocked),
  redirects followed manually with each hop re-validated, size/time/redirect caps. Residual risk: DNS rebinding between check and connect; Workers cannot reach private networks, which bounds impact.
* **Passive vs active:** DNS, RDAP, CT, IP and e-mail lookups never contact the target. `/domain/http` and `/network/latency` do, and the UI says so.
* **Rate limiting:** cost-weighted per client (probes cost more). Without a KV binding it is per-isolate (best effort).
* **Provider quota budgets:** VirusTotal (4/min, 450/day), AbuseIPDB (900/day) and Pulsedive calls draw on a global budget, so a burst of
  lookups cannot exhaust a free-tier key; when a budget is spent that provider is skipped (shown as paused) and the lookup still works.
  Raise them for paid keys with `VIRUSTOTAL_RPM`, `VIRUSTOTAL_DAILY`, `ABUSEIPDB_DAILY`, `PULSEDIVE_RPM`, `PULSEDIVE_DAILY`, `APILAYER_DAILY`, `SAFEBROWSING_DAILY`, `URLSCAN_RPM`, `URLSCAN_DAILY` (plain vars in `wrangler.toml`).
  Threat-feed downloads have small daily budgets (`FEODO_DAILY` 48, `SPAMHAUSDROP_DAILY` 24, `TOREXIT_DAILY` 48, `PHISHDB_DAILY` 48, `M365ENDPOINTS_DAILY` 24); ThreatFox checks inside lookups use `THREATFOXLOOKUP_DAILY` (1,500) and `THREATFOXLOOKUP_CLIENT_DAILY` (300). 
  Graph pivots have their own: ThreatFox 500 pivots/day (`THREATFOX_DAILY`), OTX 1,000 requests/day at two per pivot (`OTX_DAILY`; OTX publishes no limit, so this is a courtesy cap), and urlscan shares the urlscan budget (20/min and 900/day, under a free key's 1,000 searches a day) with the URL lookup. A deep pivot's VirusTotal relationships (`vt-resolutions`, `vt-files`) first draw on their own budget of 100 a day (`VTPIVOT_DAILY`), then take one request each from the VirusTotal budget above, shared with the IP, URL and file lookups, so pivots alone cannot spend the lookups' VirusTotal quota (the worker enforces this; "deep only" is a browser choice). URLhaus and RIPEstat pivots have no budget. Each budgeted pivot costs one KV write per upstream request.
* **Request bodies** (`/api/email/headers`) are read through a bounded stream, so oversized or chunked uploads are rejected early with 413.
* **Indicators out of URLs:** every lookup endpoint takes its input (IP, domain, hostname, URL, e-mail address, hash, CIDR) in a JSON POST body (max 8 KB) and has no GET route; a query string on them is ignored. The indicator therefore never appears in a request URL, so it stays out of Worker logs and traces even if they are switched back on, and out of proxy logs. In the browser the lookup pages also keep the input out of the address bar, and a pasted `/ip?q=…` link or a page refresh opens an empty form instead of running the lookup again. Only `/api/file/analysis?id=` (an opaque scan id) and `/api/health` remain GET.
* **Page tokens:** a pasted API link or a bare script gets `401 SESSION_REQUIRED` instead of a lookup. Tokens are stateless (`expiry.nonce.HMAC-SHA256`, signed with the `SESSION_SECRET` Worker secret), so they cost no KV writes and any isolate can check them. This keeps out drive-by and casual scripted use; it is not authentication, since anyone who opens the site can get a token. For real access control put the site behind Cloudflare Access.
* **Privacy:** looked-up IPs, and your own IP when `q` is omitted, are sent to the IP data providers listed above; the e-mail header analyser sends nothing anywhere.
* **Secrets:** provider keys live only in Worker secrets; each key is sent only to its own provider. ipapi.is takes its key as a `key` query parameter, Pulsedive a `key` query parameter; request shapes follow the providers' public docs but have not been exercised live.
* **URL sandbox storage:** by default nothing from a sandbox capture or live session is stored anywhere: not on the server (no KV, cache or database) and not in the browser; results disappear on reload. Under "Capture storage" on the URL Intelligence and URL Sandbox pages, three switches, all off by default: **Save capture details on this device** keeps derived data only (findings with short evidence snippets, the favicon hash, form structure without values, contacted hosts, redirect chain, cookie names and flags) in this browser's IndexedDB (`spectrix-captures`, separate from saved investigations; at most 50); a **Save screenshot** button then stores that capture's screenshot (checked as PNG/JPEG/WebP, at most 20 kept; older ones are deleted, not just unlinked); **Also keep raw page HTML on this device** stores the page HTML gzip-compressed and capped, shown only as escaped text, never in an export, downloadable only as .txt. Page text, script source, header and cookie values, anything typed in the live view and Live URLs are never stored: addresses visited inside the live view are reduced to scheme, host and path (no query string or fragment, where a submitted form would put what was typed) before they are shown in the activity log or added to an investigation. Browser storage is not encrypted. Delete one capture or all of them in the same panel; switching a store off stops writing and offers to delete what it holds; clearing the site's data in the browser removes everything. "Open in investigation graph" follows the existing "Save investigations on this device" switch.
* **Privacy:** no accounts, no analytics. Playbook progress lives in `localStorage` only. The recent-lookups list on the home page (`tl-recent-v1`, last 12) is kept only when "Remember recent lookups on this device" is switched on; it is off by default, and switching it off clears the list.
* **Data processors:** every outside service that receives indicators, what it receives and how to turn it off is listed in [docs/data-processors.md](docs/data-processors.md), with a table for reviewing each provider's terms and data-protection agreement.

## Known limitations (by design of the platform)

* Workers cannot do ICMP ping, traceroute, raw TCP port scans or live TLS handshakes, so latency is HTTP TTFB and certificate data comes from Certificate Transparency logs, not the live server.
* DNS "propagation" compares two public anycast resolvers, not geographically distributed probes.
* DKIM selectors cannot be enumerated from DNS; common ones are probed and you can add your own.
* The URL sandbox's free Browserless plan allows 2-minute sessions and 1,000 units a month; the live view cannot enforce where the analyst navigates inside the remote browser (see docs/url-sandbox.md).
* Free upstream providers have quotas; lookup results are not cached (every lookup draws on the provider budgets) and provider failures are reported per source instead of hidden.

## Regenerating the resource data

```bash
node scripts/extract-data.mjs path/to/osint_soc_dashboard.html
```
