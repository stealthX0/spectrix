# URL sandbox (Browserless.io)

Spectrix renders links in a remote, isolated browser run by [Browserless.io](https://www.browserless.io) in two places.
The analyst's own browser and network never contact the site: they only receive a screenshot, derived data, and the
Browserless live-view stream.

* **URL Intelligence (automatic capture).** When a URL lookup succeeds, the page is rendered once in a short Browserless
  session, analysed, screenshotted, and the browser is closed right away (`/api/url/sandbox/capture`). No click, no live
  view; a one-line notice says the link is visited from a remote browser. It runs exactly once per lookup, is aborted
  when another lookup starts or the page is left, and never runs when the lookup failed or kept its target from
  external services. A skipped, busy or failed capture is a visible "Capture skipped/failed: reason" line under the
  lookup's own results, which are always shown on their own.
* **URL Sandbox (`/sandbox`, below URL Intelligence in the sidebar).** The analyst submits a URL; Spectrix starts ONE
  Browserless session of at most 2 minutes that analyses the first load and shows the interactive live view of that
  same browser, then re-analyses the page as the analyst left it shortly before the end (`/api/url/sandbox/live`). The
  warning and "never enter real credentials" notice are shown without a confirmation click.

## Setup

1. Create a Browserless account (the free plan works) and copy the API token from the dashboard.
2. Store it as a Worker secret, never anywhere else:

   ```bash
   npx wrangler secret put BROWSERLESS_API_KEY
   ```

   For local development put `BROWSERLESS_API_KEY=` in `.dev.vars` (see `.dev.vars.example`; `.dev.vars` is not committed).

   Optional fallback keys, each from a **separate** Browserless account, used in order when the key before is refused:

   ```bash
   npx wrangler secret put BROWSERLESS_API_KEY_2
   ```

   ```bash
   npx wrangler secret put BROWSERLESS_API_KEY_3
   ```

   A new browser starts on the first key that Browserless does not refuse with 429 (monthly units used up, or that
   account's browser slots in use) or 401/403 (key rejected). Those refusals happen before anything runs, so no unit is
   spent and the link is not visited; a timeout or any other failure is not retried on another key. Each refused key is
   a visible step ("Browserless key 1: refused…"), and "Sandbox busy" is shown only when every key refused. A browser
   belongs to the account that started it, so the live-view hand-over, snapshots and "End session" use that same key
   (the sealed handle records its slot number, never the key). A refused key is remembered for 24 hours (KV when
   `RATE_LIMIT` is bound, per-isolate memory otherwise): new browsers start on the next key without asking it, shown as
   a skipped step ("Browserless key 1: skipped, refused 3 h ago"). It is still asked, last, when every other key
   refuses, and forgotten as soon as it works. A 429 may only mean that account's slots were busy for a moment; the
   next account's units are then used for the day.
3. Optional `[vars]` in `wrangler.toml`:
   * `BROWSERLESS_REGION`: `sfo` (default), `lon` or `ams`. All three hosts are already allowed in the `frame-src` of
     `public/_headers`.
   * `BROWSERLESS_DAILY` (optional): a daily cap on estimated units. Unset by default: Browserless's own monthly allowance is the only limit.

Without the secret both pages still work: the automatic capture and the URL Sandbox show a visible "not configured"
step, and the link is never visited.

## Free-plan limits and how Spectrix handles them

Checked in the Browserless docs on 2026-11-22. The pricing page itself could not be fetched from the build environment,
so the plan's concurrency limit is **unverified** (the account dashboard shows it; reported as 2).

| Limit (docs) | What Spectrix does |
| --- | --- |
| Sessions last at most **2 minutes** (`baas/best-practices#session-duration-limits`) | URL Sandbox: the 2 minutes start when the browser is requested (the first-load analysis runs inside them). The live view counts down to the browser's end, warns 20 s before, takes the final screenshot and re-analysis about 16 s before (`LIVE_FINISH_EARLY_MS`, long enough for the snapshot's 5 s screenshot and 6 s extraction), then closes the browser. If the first load left less than 25 s (`LIVE_MIN_MS`) the browser is closed and only the analysis is shown. "Start a new session for this URL" is one click. Automatic capture: launched with a 60 s session timeout and closed as soon as its data is back. |
| **1,000 units a month**; 1 unit per started 30 s of browser time; Free plans refuse new requests once spent (`overview/unit-consumption`) | No daily unit cap of Spectrix's own: the monthly allowance is enforced by Browserless, which refuses new sessions once it is spent (shown as "Sandbox busy" or a failed step, never a clean result). Every call still goes through the provider budget `browserless: { unit: 'units' }` in `worker/_lib/ratelimit.ts`, so setting `BROWSERLESS_DAILY` adds a daily cap: each call then draws its worst-case estimate (`shared/sandbox.ts` `UNIT_COST`, see the unit table below), the pages show the units left today, and a spent budget is a visible skipped state. Without a cap, a busy day can use a large part of the month's 1,000 units. |
| **429** when the concurrency limit is reached (`browserql/writing-bql/error-handling`) **or** a Free plan's monthly units are used up (`llms.txt`: "A 429 from Browserless itself means the account is out of units or over its concurrency limit"; `overview/dashboard`: "Free plans have no overages, so requests are rejected once your units run out"). No status or body tells the two apart. Paid plans bill overage instead, and pause new sessions at an optional spend limit (`overview/unit-consumption`) | With fallback keys configured (`BROWSERLESS_API_KEY_2`, `_3`), the next key is tried and the refusal is a visible step. Otherwise, or once every key refused, shown as "Sandbox busy" (browser slots in use or monthly units used up). A 429 is refused before anything runs, so per the docs it costs no units; Spectrix's own budget has already drawn the estimate and is not refunded (the fixed-window counters cannot be decremented), so a 429 makes an optional `BROWSERLESS_DAILY` budget slightly conservative. |
| Per-client limits (Spectrix's own) | **Browsers:** at most 6 per 10 minutes per client, automatic captures and URL Sandbox sessions together (`clientAllowance`). Because the capture is now automatic, a seventh URL lookup within 10 minutes still shows its own verdict and findings, with "Capture skipped: Sandbox capture limit for this client reached (6 per 10 minutes); retry in N s" below; the same for a spent `BROWSERLESS_DAILY` budget ("Capture skipped: Daily units budget reached…", quota badge on the card) and for the per-client request limiter (the capture endpoint weighs 5, a lookup 3, out of 60 a minute). There is no per-client unit cap. **URL Sandbox:** one *running* live browser per client. The slot (KV when bound, per-isolate memory otherwise) is taken only after the URL is validated and pre-traced, given back if the budget refuses or the browser does not start or is closed, expires at that browser's deadline and is released at once by "End session" (`/end`; the sealed handle names the slot and the browser that holds it, so one client cannot release another's). While it is held, a new start returns `retryAfter`. Submitting a new URL first closes the running session, so its slot is free. |
| Live URL timeout does not keep the browser alive; `reconnect(timeout)` does, capped by the session deadline; on Free use `liveURL(timeout: 90000)` with `reconnect(timeout: 115000)` (`browserql/session-management/live-url`) | Exactly those values, capped to what remains of the 2 minutes. |
| `closeLiveURL` closes only the link; the browser is ended with CDP `Browser.close` over `browserWSEndpoint?token=` (`browserql/session-management/reconnect-to-browserless`). "Sessions that are not explicitly closed continue to occupy a concurrency slot until the timeout expires" (same page). The docs do **not** say a BrowserQL session without `reconnect` ends when its query returns. | **Automatic capture:** its mutation ends with `reconnect(timeout: 10000)` only to get the CDP endpoint; the Worker sends `Browser.close` as soon as the data is back (before the analysis) and reports a "Browser closed" step and `closed: true/false` (false when not acknowledged within 4 s or no endpoint came back: the browser then ends at that 10 s keep-alive, or the 60 s session timeout). A request that failed after the browser may have started is shown as "Browser closed: not confirmed". **URL Sandbox:** `/api/url/sandbox/end` sends `Browser.close` and reports `closed: true` only when acknowledged. It is called on "End session", at the countdown's end (after the final re-analysis), when a new URL is submitted, when the page is left (LiveView unmount) and with `fetch(…, { keepalive: true })` when the tab is closed; a session answer that arrives after a new URL was submitted or the page was left is closed at once and never shown. The Worker closes the browser itself on every path that does not hand it over (no usable Live URL, too little time left, any exception) and frees the slot. The browser is launched with the Free session length as its session timeout. |
| Proxies cost 2 to 6 units per MB | Not used. |
| Request logs are searchable for 8 hours on Free (`overview/request-logs`) | Stated in the URL Sandbox warning. How long Browserless retains its logs beyond that is not documented. |

### Units per action (`UNIT_COST`, 1 unit per started 30 s)

| Action | Browsers | Worst-case browser time | Units drawn |
| --- | --- | --- | --- |
| Automatic capture (every successful URL lookup) | 1, closed at once | goto 15 s + idle 4 s + extraction 8 s + screenshot 6 s, then `Browser.close` (at worst the 10 s keep-alive); 60 s session timeout | **2** |
| URL Sandbox session (first-load analysis + live view + final re-analysis) | 1 | the whole 2-minute Free session | **4** |
| Screenshot / final re-analysis in a running session | 0 (same browser, reconnect endpoint) | inside the session already paid for | 0 |

With the Free plan's 1,000 units a month that is up to about 500 automatic captures, or 250 sandbox sessions.

## Architecture

The Worker cannot run Puppeteer or Playwright, so it talks to Browserless with **BrowserQL over HTTPS** and, only to
close a browser, one outbound WebSocket for CDP `Browser.close`.

```
URL Intelligence (automatic, once per successful lookup)
analyst browser ──POST──▶ Worker /api/url/sandbox/capture {q} ──▶ validate URL (public host, every redirect hop), allowance, budget 2
                                                              ──▶ BrowserQL (1 new browser): goto, network idle, responses,
                                                                  evaluate(extract), screenshot, reconnect(10 s)
                                                              ──▶ CDP Browser.close on that browser  ("Browser closed" step)
                         ◀── derived capture + findings + checked screenshot + closed: true/false

URL Sandbox (one 2-minute session per submitted URL)
analyst browser ──POST──▶ /api/url/sandbox/live {q} ──▶ validate URL, live slot, allowance, pre-trace, budget 4
                                                    ──▶ BrowserQL (1 new browser, ONE mutation): goto, network idle, responses,
                                                        evaluate(extract), screenshot, liveURL(interactive, detached), reconnect
                         ◀── first-load analysis + Live URL + expiry + sealed handle
iframe (cross-origin, sandboxed) ◀═══ Browserless live viewer (HTTPS + WSS on the region host)
analyst browser ──POST──▶ /api/url/sandbox/snapshot {handle}             (screenshot + current URL, refreshed keep-alive)
analyst browser ──POST──▶ /api/url/sandbox/snapshot {handle, analyse: 1} (≈16 s before the end: responses + extract on the SAME browser)
analyst browser ──POST──▶ /api/url/sandbox/end {handle}                  (CDP Browser.close)
```

| File | Role |
| --- | --- |
| `worker/_lib/browserless.ts` | BrowserQL client, fallback keys (`runBqlNewBrowser`), error mapping (429 → busy, 401/403, 404, 408), token scrubbing, `Browser.close`, sealed handles |
| `worker/_lib/sandbox.ts` | URL validation and redirect pre-trace, per-client limits, page binding |
| `worker/_lib/pageExtract.ts` | The extraction script run inside the remote page |
| `worker/_lib/captureRun.ts` | The capture fields every mutation shares and the analysis of what they return (first load and re-analysis) |
| `worker/api/url/sandbox/*.ts` | `capture` (automatic), `live` (URL Sandbox session), `snapshot` (screenshot, final re-analysis), `end` (all POST, all behind the page token) |
| `shared/pageCapture.ts` | Capture model and the sanitiser that re-validates everything the page returned |
| `shared/pageAnalysis.ts` | Detection rules and the combined verdict |
| `shared/imageCheck.ts` | Screenshot check by magic bytes, size and dimensions |
| `shared/graph/normalize/capture.ts` | Capture → graph delta |
| `shared/captureRecord.ts`, `src/lib/captureStore.ts` | Derived-only record and the opt-in on-device store |
| `src/components/sandbox/*` | Shared by both pages: `CaptureView` (state line, verdict, results, graph hand-off, Markdown, save screenshot), `CaptureResults`, `CaptureSettings`, `LiveView`, `sandboxApi`, `captureTrigger` (once-per-lookup trigger) |
| `src/pages/url/AutoCapture.tsx`, `src/pages/SandboxPage.tsx` | URL Intelligence's automatic capture; the URL Sandbox page |

**Why BrowserQL for every data point.** One mutation does the whole capture in a single short session (one browser,
one unit or two): `goto` gives the status, `response(wait: false)` the documents and resources the browser loaded with
their headers, one `evaluate` returns the page structure as JSON (forms, scripts, frames, links, meta, favicon hash, DOM
hash, visible text), `screenshot` a JPEG. The REST APIs (`/content`, `/scrape`, `/screenshot`, `/function`) would each
start their own browser and bill their own session, and none of them can hand the browser over to a live view.

**One session for the URL Sandbox.** The `live` mutation is the capture fields followed by `liveURL` and `reconnect`, in
one BrowserQL call on one new browser: the link is visited once, the analysis and the live view show the same visit,
and no second browser is started for the analysis. The docs' live-url guide combines `goto`, `liveURL` and `reconnect`
in one mutation and returns the link immediately (`liveURL` does not block for the session); the screenshot and
evaluate pages show those steps after `goto`. No doc page shows all of them in one mutation, so that combination is
**unverified live** (each part was verified live separately). The Live URL is only returned once the analysis steps
are done, so the live view appears together with the first-load results (up to about 35 s after submitting).

**What "analysis" means while the analyst interacts.** Two states, each labelled with its time and page address
(scheme + host + path): **First load**, from the session's own mutation, shown at once, saved like an automatic
capture when storage is on; and **End of session**, a re-analysis of the page as it is when the final screenshot is
taken (or on "End session"), through the browser's reconnect endpoint (`snapshot` with `analyse: '1'`: responses +
extraction + screenshot, no navigation). That second result runs on a page the analyst may have typed into, so every
URL in it is reduced to scheme + host + path, evidence URLs lose their query, the visible text is dropped, it is never
stored and has no export actions. It shows findings for the page the analyst ended on, which may be another site than
the submitted URL. Whether a BrowserQL call on the reconnect endpoint runs reliably while the live viewer is connected
is **not documented** (the existing snapshot already did this and worked in manual tests); if it fails, the final
re-analysis is shown as a failed step and the browser is still closed. `response(wait: false)` returning the responses already
recorded is documented in prose ("records HTTP responses made by the browser") but its exact semantics are
**unverified**; when it returns nothing the contacted hosts come from the page's resource timing and the step is
marked failed.

**Stateless server.** The server stores nothing. The `reconnect` endpoints (which, with the token appended, control the
browser) go back to the analyst's page only inside an AES-GCM "handle" keyed from `SESSION_SECRET` and bound to the
page token's nonce: the page cannot read it, and another page (another analyst or tab) cannot use it. A page-token
renewal during a live session (only in the last minute of its hour) makes the handle unusable; the browser then ends
at its keep-alive timeout.

**Worker limits.** Each request is one BrowserQL call (at most 55 s of waiting, which is wall time, not CPU) plus a few
subrequests (DoH lookups and the redirect pre-trace, at most 8 hops). The CPU-heavy parts (DOM extraction) run in the
remote browser; the Worker parses at most 6 MB of JSON and runs the rules over capped data. On the Workers Free plan
(10 ms CPU per request) a very large page can still exceed the CPU limit; the request then fails visibly.

## Security

* **API key:** a Worker secret, sent only to the configured region host (in the query string, the only place BrowserQL
  accepts it). Endpoints returned by Browserless are used only when they are https/wss on that host. Every message
  that could carry a URL is scrubbed; responses never contain the key (tested). Worker logs and traces are off in
  `wrangler.toml`; if they are turned on, outbound subrequest URLs could include the token, so keep them off or add a
  log filter.
* **Live URLs** are bearer links with a viewer id, never the API token (docs). One is minted per request, it is never
  logged, stored, put in the address bar or exported, it expires within 90 s, and the browser it controls within 2
  minutes.
* **SSRF, what is enforced:** before Browserless is called, the URL must be http(s) on ports 80/443/8080/8443 without
  credentials, its host must resolve only to globally routable addresses (private, loopback, link-local, metadata,
  CGNAT and reserved ranges refused, including IPv4-mapped IPv6), and a server-side pre-trace follows up to 8 redirects
  re-checking every hop the same way. A chain that is still redirecting after 8 hops is refused (403
  `TARGET_NOT_ALLOWED`): its later hops were never checked and the remote browser would follow them. (The URL lookup's
  own trace keeps its old behaviour and just reports "Stopped after 8 redirects".) The pre-trace requests the link once
  from Cloudflare (headers only).
* **SSRF, what is not enforceable:** the remote browser resolves names itself, so DNS can change between the check and
  its visit (rebinding), and it follows JavaScript and meta-refresh redirects the pre-trace does not see. In the live
  view the analyst can click anything or type any address. All of this happens in Browserless's network, not in
  Spectrix's or the analyst's: the residual risk is to Browserless's environment, plus the analyst's own actions inside
  the session. Captured hosts that are private addresses are reported as a finding.
* **Isolation:** the iframe is cross-origin (a Browserless host), `sandbox="allow-same-origin allow-scripts"` as the
  Browserless embedding guide requires and nothing more (no top navigation, popups, forms, modals or downloads),
  `referrerpolicy="no-referrer"`, clipboard allowed only as the guide documents. `allow-same-origin` there means the
  viewer's own origin; it shares no cookies or storage with Spectrix. CSP `frame-src` lists only the three
  shared-fleet hosts; nothing else in the CSP changed. File uploads from the analyst's machine are switched off in the
  live view (`fileUpload: false`).
* **Hostile content:** the extraction script runs in the page under investigation, so its output is untrusted and
  re-validated field by field. Script sources are analysed in the Worker and dropped (only hashes, sizes and flags
  leave it). Nothing captured is rendered as HTML, executed, or fetched: no `innerHTML`, `srcdoc` or `eval` in the UI
  (tested), URLs and hosts are shown defanged and are never links, the favicon is never loaded in the analyst's browser
  (only its hash, computed in the remote browser), downloads are recorded by name, type and size only (never fetched, opened or hashed),
  screenshots are accepted only as PNG/JPEG/WebP whose magic bytes and dimensions check out and are shown via
  `<img src="data:…">`. Hashes computed in the page (DOM, favicon, scripts) can be forged by the page; treat them as
  pivots, not proof.
* **Extra requests from the remote browser:** the extraction script re-reads external scripts (at most 50) and the
  favicon with `fetch(…, { cache: 'force-cache' })`. Normally these are cache hits from the page load, but a URL that
  was not cached is requested again, from Browserless's network. Page-chosen URLs on an IP literal or a local name
  (`localhost`, `*.local`, `*.internal`, single-label names) are never fetched, and the favicon is fetched only when the
  page itself requested it (it appears in resource timing); otherwise only its URL is reported.
* **Countdowns:** the Worker sends every deadline also as milliseconds from the moment it answered (`expiresInMs`,
  `linkExpiresInMs`), and the app counts down from the moment the answer arrived on its own clock, so a wrong clock on
  the analyst's machine or the server cannot shift them. The browser start is taken just before the browser is
  requested (so the first-load analysis counts against the 2 minutes), and each deadline ends 2 s before Browserless's
  own limit, so the countdowns never run past the real end.
* **Live-session addresses:** the URL the live browser is on (snapshot) and every URL of the end-of-session
  re-analysis are reduced to scheme + host + path in the Worker, and again in the app, before they are shown, logged or
  added to investigation steps: after a GET form submit the query string holds what the analyst typed. The first-load
  capture's own final URL (the analyst's indicator) is kept as is in its data; the state line above each result shows
  it reduced.
* **Limits:** goto 15 s, network idle 4 s, extraction 8 s (6 s in the final re-analysis), screenshot 6 s (5 s); response 6 MB; 150 contacted hosts, 300
  requests, 20 forms, 50 scripts (768 KB of source in total), 30 frames, 20,000 characters of text. Whatever is cut is
  listed as "capture truncated", in the panel and as an info finding.
* **No LLM step.** All findings come from deterministic rules.

## Detection rules

`shared/pageAnalysis.ts`, each a small function `(ctx) => UrlSignal[]` registered in `PAGE_RULES`:

| Rule | Finds |
| --- | --- |
| `credential-forms` | Password, card or one-time-code forms posting to another site (high; low when the action host is a listed identity provider or payment processor, `FORM_PROVIDERS`), over HTTP, by script, to a raw IP; such fields outside any form |
| `brand` | A brand (the URL heuristics' brand table) named in the title or site name on a host the brand does not own: `sandbox-brand-<x>` (high) with a credential form, `sandbox-brand-title-<x>` (medium) without one |
| `lookalike` | The URL look-alike, homoglyph and abused-TLD checks run on the final host and every cross-site credential-form destination |
| `scripts` | Packed, `eval`/`new Function`-heavy, decoder-heavy or obfuscator-style JavaScript |
| `frames` | Hidden or zero-size frames: medium when they load another site, low when every foreign one is a listed analytics/ad host (`TRACKER_FRAMES`) |
| `redirects` | Meta refresh to another site; the browser ending on a domain the server redirects never reached |
| `downloads` | A download triggered by the visit; high for executables and scripts |
| `wording` | Tech-support scam patterns (two or more: high), account-threat and recovery-phrase lures |
| `network` | Over 50 third-party domains, private addresses contacted, clusters of abused TLDs |
| `limits` | Capture truncated |

**Verdict.** Page findings have the source `sandbox`, which `assessUrl` treats like the URL heuristics (`LOCAL_SOURCES`):
they can make a URL suspicious, never malicious without external evidence, and all local findings together add at most
60 points. Findings about the credential forms (`credential-forms`, the credential `brand-*`, look-alike form
destinations, the young-domain rule) share the group `sandbox-credential-form`: all are shown, but `assessUrl` counts
only the strongest of the group, so one form is not counted four times. `combinedAssessment` folds the capture into the
lookup's verdict (duplicates counted once) and adds one combined rule: a credential form (a password, card or
one-time-code field in the capture itself; never a title-only brand mention or a newsletter form) on a domain
registered days ago. The provider and tracker allow-lists only ever choose between adding a low or a higher finding;
they match the host reported by the browser, never page text, and nothing on the page removes a finding. No rule ever lowers a score: assurance text, security
badges and brand logos on the page are never credited (tested with a hostile fixture). The UI states that a clean
capture does not mean the site is safe, because sites can detect headless and datacenter browsers and cloak.

### Adding a rule

1. Write `function myRule(ctx: PageContext): UrlSignal[]` in `shared/pageAnalysis.ts`. Use `sig('my-id', severity,
   confidence, title, detail, evidence)`: ids become `sandbox-my-id`; keep evidence to short excerpts (`excerpt()`
   caps at 300 characters). Read only `ctx.capture` (already sanitised) and `ctx.scripts` (in memory); never fetch.
2. Never return a negative or "reassuring" result: rules only add findings.
3. Add it to `PAGE_RULES`.
4. Add tests to `tests/sandbox-analysis.test.ts` with a small inline capture: one that fires, one that must not.
5. If the rule needs a new field, add it to `shared/pageCapture.ts` (with a cap), the extraction script in
   `worker/_lib/pageExtract.ts`, and decide whether it may be stored (`shared/captureRecord.ts` is an allow-list).

## Graph

`shared/graph/normalize/capture.ts` (normaliser key `capture`, source `Sandbox capture`, medium reliability):

* `redirects_to` (observed): the main-frame chain the browser followed (from the requested URL, each hop's
  `Location`), and an in-page redirect to the final page. Other document responses are frames: they appear as
  `loads_from` hosts, never as redirects, and the page status, security headers and cookie flags come from the main
  document of the final URL.
* `loads_from` (observed): final URL → each contacted domain or IP (at most 150).
* `references` (observed, detail "page references it: …"): form actions (with what they ask for), frames, meta-refresh
  targets (at most 40). A reference is what the page names, not a request and never attribution.
* `has_hash` (observed): rendered DOM, favicon and up to 20 script SHA-256 hashes, as `hash` entities tagged
  `sandbox:page-dom`, `sandbox:favicon` or `sandbox:script`.
* The URL entity carries `captureId` when the capture was saved on the device. Live-session events become steps.

"Open in investigation graph" saves the investigation only when "Save investigations on this device" is on (the
existing setting); otherwise it opens in memory.

## Storage

Default: **nothing** from a capture or a live session is stored, on the server or in the browser. See the README's
privacy notes for the three switches (capture details, screenshot on click, raw HTML), what each stores, and how to
delete it.

## Verified and not verified

* **Verified live** (Browserless Free, through a local Worker, before the split into automatic capture and URL Sandbox):
  capture, live view, snapshot and end all worked. The
  `liveURL` arguments (`interactable`, `detached`, `resizable`, `showBrowserInterface`, `fileUpload`, `type`,
  `quality`) were accepted, the capture mutation (`waitForNetworkIdle(idleTime, timeout)`, `screenshot(type: jpeg …)`,
  `response(wait: false)`, `evaluate` with top-level `return`/`await`) ran, and in a real browser the iframe loaded
  under the CSP, the countdown and warning appeared and the session ended on its own. Whether `fileUpload: false`
  actually blocks uploads in the viewer is still a manual check.
* Verified against the docs (2026-11-22, re-checked for the split): `liveURL` returns its link without waiting for the
  session (live-url guide, which combines `goto`, `liveURL` and `reconnect` in one mutation); `detached: true` gives the
  viewer its own connection, not its own browser lifetime; Free sessions last at most 2 minutes, with
  `liveURL(timeout: 90000)` and `reconnect(timeout: 115000)` recommended; sessions not explicitly closed keep their slot
  until their timeout; `Browser.close` over `browserWSEndpoint` is the only documented way to end a browser (no BQL
  close mutation); 1 unit per started 30 s. Also earlier: BrowserQL endpoint and token parameter, `goto`/`html`/`evaluate`/
  `screenshot`/`response`/`waitForNetworkIdle`/`liveURL`/`reconnect` signatures, Live URL and reconnect timeouts,
  `Browser.close` for teardown, embedding attributes and `frame-src`, error statuses, unit pricing, Free session length.
* Tested with Browserless mocked: validation and SSRF gating, budget and per-client limits, unconfigured key, 429,
  timeouts, failed steps, keep-alive hand-off, handle binding, teardown on every failure path, every rule, graph
  deltas, storage switches and hostile fixtures.
* **Not verified live, or not documented:** the capture steps and `liveURL` + `reconnect` in one mutation (the URL
  Sandbox session); whether a BrowserQL session without `reconnect` ends when its query returns (not documented, which
  is why the automatic capture closes its browser explicitly); whether the `timeout` query parameter of `/chromium/bql`
  caps the whole session (documented only as "Override the system-level timeout for this request"); how the live viewer
  behaves when a BrowserQL reconnect call (snapshot, final re-analysis) runs while it is open; what `response(wait:
  false)` returns after the analyst navigated; `liveComplete` (not used: Spectrix relies on its own countdown); and
  Workers' outbound WebSocket upgrade to Browserless in production. Free concurrency is documented as 2.
