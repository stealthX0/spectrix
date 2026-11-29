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
| `shared/pageConclusive.ts`, `shared/conclusive.ts` | The conclusive tier: the evaluator (A to C signals per technique) and the hard-coded technique list with the validator `assessUrl` uses |
| `shared/imageCheck.ts` | Screenshot check by magic bytes, size and dimensions |
| `shared/graph/normalize/capture.ts` | Capture → graph delta |
| `shared/captureRecord.ts`, `src/lib/captureStore.ts` | Derived-only record and the opt-in on-device store |
| `src/components/sandbox/*` | Shared by both pages: `CaptureView` (state line, verdict, results, graph hand-off, Markdown, save screenshot), `CaptureResults`, `CaptureSettings`, `LiveView`, `sandboxApi`, `captureTrigger` (once-per-lookup trigger) |
| `src/pages/url/AutoCapture.tsx`, `src/pages/SandboxPage.tsx` | URL Intelligence's automatic capture; the URL Sandbox page |

**Why BrowserQL for every data point.** One mutation does the whole capture in a single short session (one browser,
one unit or two): `goto` gives the status, `response(wait: false)` the documents and resources the browser loaded with
their headers, one `evaluate` returns the page structure as JSON (forms, script sources for the Worker's analysis,
frames, links, meta, favicon hash, visible text, and the page-content block described under "What is extracted"),
`screenshot` a JPEG. The REST APIs (`/content`, `/scrape`, `/screenshot`, `/function`) would each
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
  re-validated field by field. Script sources are analysed in the Worker and dropped (only the findings and the derived
  identity indicators leave it: no script inventory, sizes or hashes). Nothing captured is rendered as HTML, executed, or fetched: no `innerHTML`, `srcdoc` or `eval` in the UI
  (tested), URLs and hosts are shown defanged and are never links, the favicon is never loaded in the analyst's browser
  (only its hash, computed in the remote browser), downloads are recorded by name, type and size only (never fetched, opened or hashed),
  screenshots are accepted only as PNG/JPEG/WebP whose magic bytes and dimensions check out and are shown via
  `<img src="data:…">`. The favicon hash is computed in the page and can be forged by it; treat it as a pivot, not
  proof.
* **Extra requests from the remote browser:** the extraction script re-reads external scripts (at most 50) and the
  favicon with `fetch(…, { cache: 'force-cache' })`. Normally these are cache hits from the page load, but a URL that
  was not cached is requested again, from Browserless's network. Page-chosen URLs on an IP literal or a local name
  (`localhost`, `*.local`, `*.internal`, single-label names) are never fetched, and the favicon is fetched only when the
  page itself requested it (it appears in resource timing); otherwise only its URL is reported. The page-content block
  (images, links, buttons) adds no request: image sources are read as text (file name and host) and never loaded.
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
  requests, 20 forms, 50 scripts (768 KB of source in total), 30 frames, 32,000 characters of text, 40 headings (200
  characters each), 150 links and buttons (160 characters of text each), 80 labels (120 each), 60 images (alt and title
  200 each, file name 120), 2,000 characters of noscript text, 40 quoted/code texts (300 characters each) and 60 code-shaped
  tokens from them, 20 sign-in kit names (only names from the known list),
  30 identity URLs and 10 client IDs derived from scripts. Whatever is cut is listed as "capture truncated", in the
  panel and as an info finding.

### What is extracted (page content)

Besides forms, frames and network data, the extraction returns what an analyst reads on the screenshot, from the
rendered DOM (never from pixels), all re-validated field by field in `sanitizeCapture`:

* visible text in reading order (`innerText`, 32,000 characters; raised from 20,000 because kit pages often put menus
  and cookie banners first and the device-code or copy-the-URL instructions last; about 32 KB of JSON and a linear scan
  per text rule, so the Worker cost stays small), headings, input placeholders and labels, `<label>` text, noscript text;
* links and buttons with their text and target: `href`, an `onclick` navigation (`location = …`, `location.replace(…)`,
  `window.open(…)`; the onclick text is read in the Worker for its target and dropped) or a `data-href`/`data-url` URL;
  `javascript:` targets become null;
* images: alt, title, file name and host (data: URIs are marked, never decoded) and rendered size, never fetched;
* text the page shows as code, preformatted output or a quotation (visible `pre`, `code`, `blockquote`, `q`, `kbd`,
  `samp`, `tt`; 40 × 300 characters) and the nine-character code-shaped tokens inside them (60). Used only to keep
  quoted examples out of the conclusive tier; dropped by the end-of-session reduction, never stored;
* Microsoft sign-in element ids and field names present in the DOM (`loginfmt`, `passwd`, `i0116`, `idSIButton9`,
  `flowToken`, `canary`, `hpgrequestid` …);
* derived in the Worker from script source, which is then dropped: Microsoft identity URLs (authorize, devicecode,
  device login), client IDs, clipboard writes (`navigator.clipboard.writeText`, `execCommand('copy')`), `window.open` or
  `location` navigations to identity endpoints, and kit names. Only these indicators leave the Worker;
* a behaviour block (`PageBehaviour`, re-validated by `behaviourOf`; its own `try`, at most 3,000 elements get a computed
  style): the number of fixed full-viewport overlays, up to five leaf elements whose own text is a bare URL and whether
  each sits in a floating box holding a form or frame (browser-in-the-browser address bars, 200 characters), whether
  the page is full screen, `history.length`, a document-level right-click block, which of six fixed challenge-widget
  selectors match (Turnstile, hCaptcha, reCAPTCHA; never a page-chosen string), the number of `blob:` / `data:`
  download links, the length of the HTML (not a hash), and three booleans about an e-mail address in the URL's fragment
  or query (plain or base64): present, pre-filled into an input, shown in the text. The address and field values are
  compared inside the page and never leave it. The end-of-session reduction drops the query and fragment from drawn
  address-bar text.

Field values, cookie values and storage are never read. The end-of-session re-analysis drops the text, headings,
labels, noscript text and link/button text after the rules ran (the page may echo what was typed).

### Hidden from the analyst

The rendered-page results no longer show the security-header grade, the rendered-DOM SHA-256 or the scripts table. None
of the three was used by a rule or the verdict, so they were removed from the extraction (no `outerHTML` hash is
computed any more), the model, the sanitiser, the saved record, the Markdown summary and the graph (no `page-dom` or
`script` hash entities). Records saved before the change lose those fields when read. Script analysis still runs: the
obfuscation finding names a script by its origin and features (`script from cdn.example: packer, eval×3`), never by
hash or size. Favicon SHA-256, cookie names, forms, redirect chain, contacted hosts, frames and downloads stay.

### Screenshot analysis: deterministic, no vision model

Phishing intent "as seen on the screenshot" is read from the rendered page's visible content (text, headings, labels,
placeholders, image alt/title/file names, button text and targets, element visibility), which is what the screenshot
shows, by deterministic rules. The analysed text is shown in an expandable "What the page says" block as escaped
plain text (first 6,000 characters), never as HTML and never linked.

No vision step was added. Azure OpenAI (the Azure route to a vision-capable model) has no free tier, and the free
Azure AI Vision tier (F0) gives captions, tags and OCR, which say nothing about intent that the DOM text does not
already give. A vision step would also send every screenshot of a page under investigation to a third party and need
another key and budget. If one is added later it must take only the already size-checked screenshot, treat its output
as untrusted data (schema-validated, never instructions, never able to lower a score, never rendered as HTML), go
through `takeProviderBudget` and `costFor`, and be described here, including what leaves Spectrix.

## Detection rules

**A clean capture does not mean the site is safe.** No findings, or "No known technique matched", only means these
rules saw nothing on the page the sandbox was shown; pages can detect automated and datacenter browsers and show them
something else.

`shared/pageAnalysis.ts`, each a small function `(ctx) => UrlSignal[]` registered in `PAGE_RULES`:

| Rule | Finds |
| --- | --- |
| `oauth-consent` | **OAuth consent phishing** (`sandbox-oauth-consent`, group `oauth-ms-phish`): an authorize / admin-consent URL anywhere on the page or its load (submitted URL, redirect hop, final page, link, button, form, script) for an app that is not a verified first-party Microsoft app, asking for high-risk delegated scopes (`Mail.*`, `Files.*.All`, `Sites.*.All`, `Contacts.Read`, `Calendars.ReadWrite`, `User.Read.All`, `Directory.*`, `full_access_as_user`, `EWS.AccessAsUser.All`, `.default`). Medium; high with three or more risky scopes, admin consent, two plus `offline_access` and an off-Microsoft redirect, a button on a page naming Adobe/DocuSign/SharePoint/OneDrive or a shared document, or "unverified" wording. A rendered Microsoft consent screen with mail/file permission wording: medium, high when unverified. `openid profile email User.Read` never fires |
| `device-code` | **Device code phishing** (`sandbox-device-code`, group `oauth-ms-phish`): a non-Microsoft page referring to `microsoft.com/devicelogin`, `aka.ms/devicelogin` or the device endpoints. High with a displayed code plus one of: copy button or clipboard write, countdown, script that opens the device-login tab, pretext ("enter this code to access the file", "join the meeting"); or two of those without a code. Medium with one, low with none; low on any other Microsoft-operated host (documentation pages show example codes) except tenant/user content hosts (SharePoint, OneDrive, Forms, Sway, Copilot Studio, Power Platform). Microsoft's own device-login page: `sandbox-device-code-entry`, info. Microsoft documents `user_code` only as "a short string"; the code pattern (8-10 upper-case letters and digits, next to "code" or mixed) is **unverified**. A full A-to-C combination (non-Microsoft host, real-format code, pretext or pressure next to it) additionally reaches the conclusive tier (below) |
| `oauth-redirect` | **OAuth redirection abuse** (`sandbox-oauth-redirect-abuse`, high, group `oauth-ms-phish`): the recorded chain starts on a Microsoft authorize endpoint and leaves Microsoft after an `error=` redirect or with anomalies (`prompt=none`, invalid scope, non-GUID client_id, odd `response_type`/`response_mode`, an e-mail or its base64 in `state`); or such an authorize URL with a non-Microsoft `redirect_uri` anywhere on the page |
| `consentfix` | **First-party app abuse, ConsentFix** (`sandbox-consentfix`, group `oauth-ms-phish`): a sign-in link for a verified first-party client (Azure CLI …) with a `localhost` redirect; high with "copy the entire URL / paste the link below / address bar" wording or an input for a URL, medium alone |
| `cophish` | **First-party app abuse, CoPhish** (`sandbox-cophish`, group `oauth-ms-phish`): a Copilot Studio / Power Platform agent page whose sign-in leads to a consent for a non-Microsoft app (medium) or that only shows a Login button (low). Never high: the page alone proves little |
| `aitm-gate` | **Challenge-gated Microsoft clone** (`sandbox-aitm-gate`, credential group): a Cloudflare Turnstile or hCaptcha widget (or its host) on a page with Microsoft sign-in field names or identity-CDN loads, off Microsoft. High with two kit names, or a kit name plus the CDN; medium otherwise |
| `aitm-proxy` | **Microsoft sign-in relayed (AiTM proxy)** (`sandbox-aitm-proxy`, credential group): the page's own non-Microsoft host answers Microsoft sign-in API paths (`/common/GetCredentialType`, `/{tenant}/oauth2/…/authorize`, `/common/login`, `/kmsi`…) and the page loads Microsoft sign-in assets or field names: high. The path alone is `sandbox-aitm-proxy-path`, medium |
| `aitm-cred-post` | **Microsoft fields posted to the clone** (`sandbox-aitm-cred-post`, credential group): a form with `loginfmt` / `passwd` (and `flowToken`, `canary` or a password) that posts to the page's own non-Microsoft host, or a script POST there on a Microsoft sign-in path: high |
| `ms-clone` | **Cloned Microsoft sign-in / AiTM** (`sandbox-ms-aitm-clone`, group `sandbox-credential-form`): Microsoft sign-in fingerprints (identity-CDN loads, `ESTSAUTH*` cookies, kit element/field names in the DOM or scripts) on a host Microsoft does not operate. High with two or more and a password or user field; medium with Microsoft wording and a field; low with wording only |
| `credential-forms` | Password, card or one-time-code forms posting to another site (high; low when the action host is a listed identity provider or payment processor, `FORM_PROVIDERS`), over HTTP, by script, to a raw IP; such fields outside any form |
| `brand` | A brand (the URL heuristics' brand table) named in the title, site name or first headings, or (with a credential form) in the lead text or a logo-sized image's alt/title/file name, on a host the brand does not own: `sandbox-brand-<x>` (high) with a credential form, `sandbox-brand-title-<x>` (medium) without one. "Sign in with / Continue with <brand>" wording and small button icons are not counted |
| `lookalike` | The URL look-alike, homoglyph and abused-TLD checks run on the final host and every cross-site credential-form destination |
| `scripts` | Packed, `eval`/`new Function`-heavy, decoder-heavy or obfuscator-style JavaScript |
| `frames` | Hidden or zero-size frames: medium when they load another site, low when every foreign one is a listed analytics/ad host (`TRACKER_FRAMES`) |
| `redirects` | Meta refresh to another site; the browser ending on a domain the server redirects never reached |
| `downloads` | A download triggered by the visit; high for executables and scripts |
| `wording` | Tech-support scam patterns (two or more: high), account-threat, restore-access, urgent-deadline and recovery-phrase lures |
| `lures` | Fake CAPTCHA / ClickFix (`sandbox-clickfix` high: two run steps such as Win+R, Ctrl+V, Enter, PowerShell with a clipboard write, CAPTCHA wording or a copy button; `sandbox-fake-captcha` high/medium; group `sandbox-paste-lure`), shared-document / e-signature lures (`doc-lure`, medium next to a credential form or an outbound sign-in button, else low), fake browser/font updates (`fake-update`, high with a download), prize/giveaway lures (`prize-lure`), QR-only pages (`qr-only`) |
| `network` | Over 50 third-party domains, private addresses contacted, clusters of abused TLDs |
| `limits` | Capture truncated |

**Detection expansion** (`shared/pageRules/`, one module per family; data lists in `shared/pageRules/catalogue/` as
TypeScript constants, so updating them is a normal commit). Facts several rules share (credential / card / recovery-word
fields, script API tags, exfiltration endpoints, wording hits in the page text or its English translation) come from `featuresOf(ctx)`
(`features.ts`), computed once per analysis. Script API tags (`scriptApis.ts`) record which risky browser APIs each
readable script uses (wallet connect / approvals / Permit2 / Seaport signatures, key listeners, field reads, beacons,
WebSockets, debugger traps, devtools detection, F12 and right-click blocking, automated-browser checks, IP lookups,
blob downloads, embedded executables and archives, full screen, keyboard lock, leave blocking, history flooding,
notification requests, miners), so a rule can ask whether two tags sit in the same script. Every rule only adds risk
and stays local evidence capped by `assessUrl`:

| Rule | Finds |
| --- | --- |
| `exfil` | `sandbox-exfil-endpoint`: Telegram Bot API, Discord / Slack webhooks, Google Apps Script web apps, form back-ends (Formspree, FormSubmit, Getform …) and request bins, in recorded requests (observed), form actions, links and script code (named). High for a chat bot or request bin next to a password, card or recovery-phrase field; medium for a chat bot the browser contacted, or a form back-end on such a field; low otherwise (a newsletter on Formspree, a bot tutorial). Bot tokens and webhook secrets are redacted in evidence (`redactExfil`) |
| `favicon` | `sandbox-favicon-<brand>` (high, credential group) when the favicon's SHA-256 is a brand's (`BRAND_FAVICONS`, generated by `npm run data:favicons`) or it is served from a brand's own servers, next to a credential or card form, on a host the brand does not operate; `sandbox-favicon-only-<brand>` (medium by hash, low by host) without one. S3, Google storage, Google's favicon service and other shared hosts never identify a brand (`GENERIC_BRAND_HOSTS`). The brand rule treats such a favicon like the brand in the title |
| `hotlink` | `sandbox-hotlink-<brand>` (medium): a credential page loads logo-sized images or scripts from a brand's identity CDN (`BRAND_ASSET_HOSTS`: paypalobjects.com, fbcdn.net, aadcdn.msftauth.net …). Never fonts, maps, reCAPTCHA or small button icons |
| `free-host` | `sandbox-free-host-login` (medium): a password, card or recovery-phrase form on a customer subdomain of a free hosting or developer platform (`FREE_HOSTS`: the subdomain platforms of `PLATFORM_SUFFIXES`, IPFS gateways, Azure static sites …) or on a path-tenant host (Google Sites, Google Forms, object storage). Never the platform's own host (wordpress.com, www.netlify.app) or a multi-tenant brand's own sign-in (Dropbox, Canva) |
| `open-redirect` | `sandbox-open-redirect` (medium): the submitted URL or a redirect hop is a known redirector (google.com/url, googleadservices, Bing `/ck/a`, LinkedIn, YouTube, l.facebook.com …) carrying a target URL, and the page ends on another site. Mail-security wrappers and t.co are not listed |
| `tds` | `sandbox-tds-chain`: four or more sites in the server redirect chain (medium from five, or three with a Keitaro-style `click.php` / `?sub_id=` path) |
| `kit-traces` | `sandbox-kit-traces`: a credential form posting to a PHP kit endpoint (`next.php`, `post.php` …, low) or a directory listing / kit archive / anti-bot file in the visible text (medium) |
| `wallet` | `sandbox-wallet-drainer`: wallet APIs in page code. Low alone (every dApp); medium with two of: approval / permit / signature request, a claim or airdrop lure, a drainer name in code, a crypto brand in the title or first headings on a host it does not operate; high with three |
| `seed` | `sandbox-seed-harvest` (high): three or more recovery-word fields (word 1 … word 24), a 12-field grid with recovery-phrase wording, or that wording next to a password field |
| `miner` | `sandbox-cryptominer` (medium): CoinHive / CryptoLoot / stratum / cryptonight code |
| `skimmer` | `sandbox-skimmer`: a card form and a script that reads card fields and sends data (beacon or WebSocket) in the same script, high when the script is third-party or an exfiltration endpoint was contacted |
| `keylogger` | `sandbox-keylogger` (medium): a credential page whose own (inline or same-site) script listens to keystrokes and beacons or streams them. Third-party session-replay scripts are left out |
| `webmail` | `sandbox-webmail-kit`: a Roundcube, Zimbra, OWA, cPanel, Citrix, GlobalProtect, Fortinet, SonicWall or generic webmail look **plus** one more fact (posts to another non-provider site, kit endpoint names, a free host, the e-mail pre-filled from the link, an exfiltration endpoint): medium, high with two. The look alone is never a finding (every organisation self-hosts one) |
| `anti-analysis` | `sandbox-anti-analysis`: debugger traps, devtools detection, F12 / view-source blocking, right-click blocking, automated-browser checks. Low; medium with three, or two on a credential or card page |
| `smuggling` | `sandbox-html-smuggling` (high): an embedded executable or archive (base64 `TVqQ…`, `UEsDB…`, `UmFyIRoH…`) assembled into a blob download |
| `scareware` | `sandbox-scareware-trap`: two or more of full screen, keyboard lock, leave blocking, history flooding (low; medium with three); any of them with tech-support scam wording is high. One alone is not reported (video players, editors) |
| `push` | `sandbox-push-lure` (medium): a notification-permission request with “click Allow to …” wording |
| `bitb` | `sandbox-bitb` (high): a drawn address bar with a real sign-in host (Google, Microsoft, Apple, Facebook, GitHub, Steam …) inside a floating window, on a host that is not that sign-in host |
| `gated` | `sandbox-gated`: only a challenge widget, an automated-browser check, an IP / location lookup, or a large page with almost no text. Low (a CDN challenge with a bot check is ordinary); medium with three traits or with an IP lookup. The results add a hint under the screenshot to open the live view |
| `prefilled` | `sandbox-prefilled-victim`: an e-mail address in the URL's fragment or query is pre-filled into an input or shown on the page; high next to a password field, else medium. The address is never stored |
| `fake-shop` | `sandbox-fake-shop`: 70–90 % discount wording with a card form, crypto-only payment or no contact / legal / returns links (low with one, medium with two) |
| `investment` | `sandbox-investment-scam`: guaranteed-returns wording; medium with a sign-up form, crypto payment or a wallet connection, else low |

**Non-English pages: machine translation.** The wording patterns (`shared/pageRules/catalogue/lexicon.ts`, the lure,
scam and ClickFix rules) are English. A page in another language goes through the same translation path as the phishing
and File pages before the rules run: `analyseCapture` (`worker/_lib/captureRun.ts`) calls `translatePage`
(`shared/pageTranslation.ts`), which uses `translateForAnalysis` with the Worker's `serverTranslators` (Azure
Translator, free F0 tier, `azuretranslator` budget; Microsoft does not store the text). Detection is local (franc), so an
English page costs nothing and makes no call. Only what the page shows is sent (title, visible text, labels,
placeholders, image alt text), never field names or values, scripts or cookies, and never the live-view re-analysis (its
text can echo what the analyst typed). The ordinary rules read the page's own text first and the English translation for
whatever it lacks; evidence read from the translation says "(machine-translated from German)". The conclusive tier
reads only the original text (its quoting checks need the page's own wording). The result carries `translation` (status,
language, engine, the English text) and the results page shows it under "What the page says"; it is not part of the saved
record. **Visible when it fails:** a `Page translation` step (skipped when no translator is configured or
`TRANSLATE_CONTENT=false`, failed when Azure refused or timed out) and an info note `sandbox-language-not-analysed`
saying the page's wording was not checked; a translated page gets an info note `sandbox-translated`. Tech-support scam
wording is read from the translation too.

**Technique names.** The "Attack technique detected" block also names exfiltration to a chat bot or webhook, wallet
drainers, recovery-phrase harvesting, skimmers, keystroke streaming, webmail / VPN kits, browser-in-the-browser, HTML
smuggling, scareware, push-notification abuse, cryptojacking, brand favicons and hot-linked assets on credential pages,
personalised links, open-redirect abuse, TDS chains, fake shops and investment scams. Some only from medium up
(`TECHNIQUES[].min`): a newsletter on Formspree or a real dApp's wallet APIs are context, not a technique.

**Benign corpus.** `tests/sandbox-benign-corpus.test.ts` runs the new rules over ten ordinary pages (a news article, a
Shopify store, a company's own Roundcube, a dApp, an NFT mint page, a security blog quoting lures, a Cloudflare
challenge, a Telegram bot tutorial, a Formspree newsletter, a page with right-click disabled) and fails if any of them
raises a finding above low or completes a conclusive combination.

**Verdict.** Page findings have the source `sandbox`, which `assessUrl` treats like the URL heuristics (`LOCAL_SOURCES`):
they can make a URL suspicious, never malicious without external evidence (the single exception is the conclusive tier
below), and all local findings together add at most 60 points. Findings about the credential forms (`credential-forms`, the credential `brand-*`, look-alike form
destinations, the young-domain rule, the cloned Microsoft sign-in) share the group `sandbox-credential-form`: all are
shown, but `assessUrl` counts only the strongest of the group, so one form is not counted four times. The new credential
findings (exfiltration next to a credential field, brand favicon or hot-linked assets, free-host login, skimmer,
keylogger, webmail kit, recovery-phrase harvest, browser-in-the-browser, a pre-filled personalised link next to a
password) join the same group, and `combinedFindings` counts them for the young-domain rule when they carry it. The Microsoft
OAuth-abuse findings (consent, device code, redirect abuse, ConsentFix, CoPhish) and the URL lookup's own OAuth
heuristics (`oauth-consent-url`, `oauth-redirect-abuse`, `oauth-localhost-first-party`, `oauth-device-login`, source
`heuristic`, from the submitted URL and the server-side redirect hops, so they work when the capture fails or is
skipped) share the group `oauth-ms-phish` and count once. These limits hold for every rule; the only exception is the
conclusive tier below, which is not a rule and not part of the ordinary score. A local finding marked `confirmed` is
ignored for the verdict (only an external, authoritative source can confirm a URL). `combinedAssessment` folds the capture into the
lookup's verdict (duplicates counted once) and adds one combined rule: a credential form (a password, card or
one-time-code field in the capture itself; never a title-only brand mention or a newsletter form) on a domain
registered days ago. The provider and tracker allow-lists only ever choose between adding a low or a higher finding;
they match the host reported by the browser, never page text, and nothing on the page removes a finding. The same
holds for the Microsoft allow-lists (identity hosts, Microsoft-operated domains, verified first-party client IDs,
Microsoft's own device-login page): they only pick the lower or the higher finding. No rule ever lowers a score: assurance text, security
badges and brand logos on the page are never credited (tested with a hostile fixture). The UI states that a clean
capture does not mean the site is safe, because sites can detect headless and datacenter browsers and cloak.

### Conclusive tier: the only exception to "page findings never make a URL malicious alone"

A tiny, hard-coded list of techniques (`CONCLUSIVE_TECHNIQUES` in `shared/conclusive.ts`) may make a URL **malicious from
page evidence alone**, and only when several independent signals line up on the same page. It is a separate, pure
function (`evaluateConclusive` / `conclusiveTechniques` in `shared/pageConclusive.ts`), not a `PAGE_RULES` entry and not
part of the score: `analyzePage` turns a complete combination into one finding, `sandbox-conclusive-<technique>`
(critical, group `oauth-ms-phish` for device code, `sandbox-credential-form` for credential harvesting and Telegram
exfiltration, none for the wallet drainer, carrying a
structured `combination`: the technique, every signal, the evidence per signal), and a partial one (two of the three
signals; for device code without a code only on a page that points to Microsoft's device login, for credential
harvesting only with the credential field B) into an info note
`sandbox-partial-<technique>` that names the missing signals. Ordinary rule output never carries a `combination`
(`analyzePage` strips it). `assessUrl` returns malicious from local evidence only through `isConclusiveSignal`, which
re-validates the combination: a listed technique, the matching finding id, source `sandbox`, every required signal
present, matched and with evidence (`conclusive` is recomputed, never trusted, so a saved or edited record cannot claim
it). The score is then at least 80 and the summary says the verdict comes from the rendered page, not from a threat
feed. Everything else stays capped at suspicious with at most 60 local points.

Adding a technique needs a code change in both files, an entry here and tests; there is no configuration switch.

**Qualifies: device-code lure.** All three must hold at the same time. An instruction to enter the code at
`microsoft.com/devicelogin` is **not** required (it was dropped on request); it is only used to decide whether a page
without a code gets the "missing B" note:

| Signal | What it is, and how it is scoped |
| --- | --- |
| A | The host the browser reports (`capture.finalHost`, from the WHATWG URL parser) is not a Microsoft identity host and not Microsoft-operated (`isMicrosoftHost`). Never page text. Look-alikes (`microsoft.com.evil.example`, Unicode look-alikes, which arrive as punycode) are non-Microsoft. Tenant-content hosts on Microsoft domains (SharePoint, OneDrive) are Microsoft-operated here, so the tier never fires there; the ordinary finding still does. Customer-content platforms excluded from `isMicrosoftHost` (azurewebsites.net …) count as non-Microsoft. |
| B | A device user code in the visible text: exactly nine characters `A-Z`/`0-9` with at least one letter and one digit, standing alone (not inside a URL, path, parameter or word). Not counted when the token appears in visible `pre`/`code`/`blockquote`/`q`/`kbd`/`samp`/`tt` text or inside quotation marks on its line. |
| C | At least one pretext or pressure signal next to the code: a visible copy control ("Copy", "Copy code", "Copy to clipboard"); a running timer (an `m:ss` clock with expiry/remaining wording; a static "expires in 15 minutes" does not count); a script that opens or navigates to the Microsoft sign-in page; or access-gating wording ("enter this code to view the document", "verify your identity to access", "to join the meeting … enter the code"), not quoted. A clipboard write in script alone does not count: documentation copy buttons use it too. |

**Proximity.** The extraction has no DOM containers, so "same container" is approximated by reading order: the text
parts of C must fall within 400 characters (`CONCLUSIVE_WINDOW`) of the same code in the visible text.
Words scattered through a long page never combine. The auto-open behaviour flag is page-wide (it is behaviour, not text).

**Known false-positive risk.** Because nothing ties the page to Microsoft's device login, any non-Microsoft page that
shows a nine-character letters-and-digits token next to a copy button, a running `m:ss` timer or access-gating wording
matches: a discount code ("SAVE25NOW" + "Copy code") or an order reference beside a sale countdown is called
malicious (checked). Requiring a device-login reference somewhere on the page would remove these.

**Code format: not specified by Microsoft.** Microsoft documents `user_code` only as "a short string shown to the
user". Every Microsoft example checked (the Entra device-code docs and a Microsoft Q&A sample response "XXXR9P379", the
MSAL / sample console output "enter the code XXXXXXXXX") is nine upper-case letters and digits, so the pattern is the
narrowest that fits those examples; requiring a letter and a digit keeps all-caps words out. A real code with only
letters or only digits is missed and gets the ordinary capped finding.

**False-positive safeguards.** On a Microsoft-operated host the tier can never match (Microsoft's own device-login
page keeps its info note; Microsoft Learn keeps its low finding). Documentation and tutorials show the CLI output in code
blocks (B excluded) and a static expiry (not a live timer); blog posts and training pages quote the lure in quotation
marks or blockquotes (B and C wording excluded). Assurance text, badges and logos are never credited and never lower
anything; quoted or code-formatted text only decides whether text may count toward this tier, never whether an ordinary
finding is shown. A page that stays below the tier (for example by putting its code in a `<code>` element) still gets
the ordinary, capped `sandbox-device-code` finding.

**Qualifies: credential-harvesting page** (`credential-harvest`). All three must hold on the same page. Built from the
ordinary findings of the same capture (`evaluateConclusive(ctx, ordinary)`), so it never sees anything they do not:

| Signal | What it is, and how it is scoped |
| --- | --- |
| A | The page presents itself as a brand on a domain that brand does not operate: the credential variant of the brand rule (`sandbox-brand-<x>`, high), which already excludes the brand's official domains and "Sign in with …" / "Continue with …" buttons. Or the browser-reported host is a look-alike: a homograph, a character swap (`squat-`), a brand name in the host or a brand on an odd TLD (`brand-`, `brand-tld-`, from the URL heuristics). |
| B | A password or one-time-code field (`hasPassword` / `hasOtp` from the sanitised form structure; values are never read). A card-only form is not B: payment pages are a different pattern, and without B no combination is reported at all. |
| C | The same credential form sends what is typed somewhere suspicious: another site that is not a known identity or payment provider (the high `sandbox-form-cross-site`), a raw IP address, plain HTTP, an explicit `javascript:`/`data:` action, or a look-alike destination host. Or the domain is under 30 days old: domain age comes from the URL lookup (RDAP `age-new` / `age-young`), so `combinedFindings` completes a partial combination that misses only C, and the completed one replaces the "not conclusive" note. |

**Not C, on purpose:** a password field outside any `<form>` (single-page apps submit by script), a form posting to
Microsoft, Okta, Google, Stripe or the other providers in `FORM_PROVIDERS` (single sign-on, hosted checkout), and a form
posting to its own host. **Never A:** the brand's own domain, a brand named only in body text without a credential
field, a federated sign-in button. **Known false-positive risk:** a reseller or partner portal that wears a brand's name
in its title, asks for a password and posts it to a different, unlisted host of its own (or sits on a domain registered
in the last 30 days) is called malicious. Adding that host to `FORM_PROVIDERS` removes it.

The phishing verdict uses the same combination for each page it renders (with that link's lookup, so a young domain
counts) as `url_rendered_conclusive`, and File Analysis counts a link whose rendered page is conclusive as a malicious link.

**Qualifies: credential exfiltration to a Telegram bot** (`telegram-exfil`). All three on the same page; without B
nothing is reported:

| Signal | What it is, and how it is scoped |
| --- | --- |
| A | A password, card or one-time-code field (sanitised form structure), or three or more recovery-word fields. |
| B | Page code, a form action, a link or a recorded request targets the Telegram Bot API **with a bot token**: `api.telegram.org/bot<id>:<token>/…`, or `api.telegram.org` and a token-shaped string (`\d{8,10}:[A-Za-z0-9_-]{35}`) in the same script (URL built by concatenation). The token is redacted to the bot id before it reaches any evidence. |
| C | The script that names the bot also reads a credential field (`querySelector('#pass').value` and the like), or the field cannot leave any other way: it is outside any `<form>`, the form action is a script, or the form posts straight to `api.telegram.org`. |

**Why it is conclusive.** A bot token in the browser lets anyone post as the bot; no legitimate site ships one next to a
credential field. **Not C:** a password form posting to its own site on a page whose unrelated script sends "new
visitor" notices to a bot (that stays partial, missing C). **Known false-positive risk:** a single-page app that
submits its sign-in by script and also embeds a Telegram bot token for a support widget is called malicious; such a
site leaks its bot token to every visitor, which is a finding in itself.

**Qualifies: crypto wallet drainer** (`wallet-drainer`). All four on the same page; reported as partial only when C or D
is present (a real dApp has A and B on its own domain):

| Signal | What it is, and how it is scoped |
| --- | --- |
| A | Page code requests an unlimited approval (`setApprovalForAll`, `approve(…, MaxUint256)`, `increaseAllowance`), a Permit2 (`0x000000000022D473…`, `PermitSingle` / `PermitBatch`) or a Seaport / typed-data signature (`eth_signTypedData*`, Seaport 1.5 / 1.6 addresses), or Solana `signAllTransactions`. |
| B | Page code asks to connect a wallet (`eth_requestAccounts`, WalletConnect, Web3Modal, `connectWallet`, Solana connect). |
| C | A claim, airdrop or wallet-validation lure in the page's own visible text, never its machine translation (the `claim` entry: "connect your wallet to claim", "eligible for the airdrop", "wallet validation" …), not inside quotation marks on its line and not part of visible `pre` / `code` / `blockquote` / `q` text (security blogs quote drainer lures that way). |
| D | A crypto brand (`CRYPTO_BRANDS`: MetaMask, Coinbase, Binance, OpenSea, Uniswap, PancakeSwap, Trust Wallet, Phantom, Ledger, Trezor, Blur, Magic Eden, Arbitrum, Optimism, WalletConnect, Kraken, Exodus) in the title, site name or first three headings, on a browser-reported host that brand does not operate. Body text ("view on OpenSea") never counts. |

**Why it is conclusive.** The brand on a foreign host plus a claim lure is what separates a drainer from the dApp it
copies; the approval request is what empties the wallet. **Known false-positive risk:** an unofficial front end or
aggregator that names a protocol in its title, asks for approvals and runs a genuine airdrop claim is called malicious.
"Free mint" wording is deliberately not part of C (ordinary NFT launches use it).

**Does not qualify: ConsentFix.** Its tightest page-only combination (a verified first-party client, a localhost
`redirect_uri`, "copy the address-bar URL and paste it" and a paste target on a non-Microsoft host) is also exactly what
legitimate Azure CLI / VS Code sign-in docs and localhost OAuth tutorials show, and the copy-the-URL wording has no
access-gating pretext to separate a lure from a how-to. It stays capped. **Also capped:** consent phishing, redirect
abuse, the cloned Microsoft sign-in / AiTM (unless it also meets the credential-harvesting combination), CoPhish and general
phishing wording.

**Where it shows.** The technique block ("Conclusive: Device code phishing" with A to C and their evidence, or "Not
conclusive … (missing B)"), the verdict card (both pages), the Markdown summary ("Verdict from page evidence"), the saved
capture (the finding keeps its `combination`, evidence capped at 300 characters per signal, re-validated on read) and
the investigation graph (a "Conclusive page evidence" step with the signals, and the tag
`sandbox:conclusive-device-code` on the URL). The end-of-session re-analysis strips queries from its evidence too.

**Presentation.** Above the findings, "Attack technique detected" lists each named technique (`techniqueOf` in
`shared/pageAnalysis.ts`) with its severity, one line and its evidence (scopes, client_id and its known name, redirect
host, matched wording, kit fingerprints), defanged plain text; otherwise "No known technique matched", which is not an
all-clear. It is part of `CaptureResults`, so URL Intelligence, the Sandbox first load and the end-of-session
re-analysis (which runs the same rules on the final page state) show the same block.

**Verified first-party client IDs** (`FIRST_PARTY_CLIENTS` in `shared/oauthMs.ts`), each checked against Microsoft's
own published source: Azure CLI `04b07795-8ddb-461a-bbee-02f9e1bf7b46` (azure-cli `auth/constants.py`), Azure
PowerShell `1950a258-227b-4e31-a9cf-717495945fc2` (azure-powershell `Accounts/Authentication/Constants.cs`), Visual
Studio Code `aebc6443-996d-45c2-90f0-388ff96faa56` (vscode `extensions/microsoft-authentication`). Microsoft Office,
Teams, Microsoft Authentication Broker and Outlook Mobile are **left out**: no Microsoft source naming their IDs could
be found when this was written (Microsoft's "verify first-party apps" page no longer lists them, and its Storm-2372
post names the Authentication Broker without its ID). An unlisted first-party app is treated as "not a known Microsoft
app", which can only raise a finding.

### Adding a rule

1. Write `function myRule(ctx: PageContext): UrlSignal[]` in `shared/pageAnalysis.ts` or in the family module under
   `shared/pageRules/` it belongs to (lists go in `shared/pageRules/catalogue/`). Read shared facts from
   `featuresOf(ctx)` instead of re-scanning scripts or text. Use `sig('my-id', severity,
   confidence, title, detail, evidence)`: ids become `sandbox-my-id`; keep evidence to short excerpts (`excerpt()`
   caps at 300 characters). Read only `ctx.capture` (already sanitised) and `ctx.scripts` (sources, in memory); never
   fetch. `visibleCorpus(ctx)` gives everything the page shows as text.
2. Never return a negative or "reassuring" result: rules only add findings.
3. Add it to `PAGE_RULES`.
4. Add tests (`tests/sandbox-analysis.test.ts` or the `tests/sandbox-rules-*.test.ts` file of its family, fixtures
   `pageCapture` / `pageForm` / `pageCtx` in `tests/fixtures/sandbox.ts`) with a small inline capture: one that fires,
   one that must not. Add an ordinary page that resembles the attack to `tests/sandbox-benign-corpus.test.ts`.
5. If the rule needs a new field, add it to `shared/pageCapture.ts` (with a cap), the extraction script in
   `worker/_lib/pageExtract.ts`, and decide whether it may be stored (`shared/captureRecord.ts` is an allow-list).

### Adding an OAuth / identity pattern

1. A new Microsoft endpoint or cloud: add the host to `MS_IDENTITY_HOSTS` (or the path to `parseMsOAuthUrl`) in
   `shared/oauthMs.ts`, with a parser test in `tests/oauth-ms.test.ts`, including a look-alike host that must not match.
2. A high-risk scope: add it, lowercase, to `RISKY_EXACT`. A first-party client: add it to `FIRST_PARTY_CLIENTS` only
   with a Microsoft source for the GUID, cited in the comment and in the list above. Never guess a GUID.
3. A new kit fingerprint: element/field names go in `MS_KIT_NAMES` (and the extraction script's `L.kit` list, which
   must match), CDN hosts in `MS_SIGNIN_CDNS`, cookie names in `MS_AUTH_COOKIES`.
4. A new parameter oddity: add it to `redirectAnomalies`. A new technique: a rule in `shared/pageAnalysis.ts` with
   group `OAUTH_GROUP`, an entry in `TECHNIQUES`, and a positive and a genuine-page fixture in
   `tests/sandbox-oauth.test.ts`.

## Graph

`shared/graph/normalize/capture.ts` (normaliser key `capture`, source `Sandbox capture`, medium reliability):

* `redirects_to` (observed): the main-frame chain the browser followed (from the requested URL, each hop's
  `Location`), and an in-page redirect to the final page. Other document responses are frames: they appear as
  `loads_from` hosts, never as redirects, and the page status, security headers and cookie flags come from the main
  document of the final URL.
* `loads_from` (observed): final URL → each contacted domain or IP (at most 150).
* `references` (observed, detail "page references it: …"): form actions (with what they ask for), frames, meta-refresh
  targets (at most 40). A reference is what the page names, not a request and never attribution.
* `has_hash` (observed): the favicon SHA-256, as a `hash` entity tagged `sandbox:favicon`. (The rendered-DOM and
  script hashes are no longer collected.)
* The URL entity carries `captureId` when the capture was saved on the device. Live-session events become steps.
* A conclusive combination becomes the step "Conclusive page evidence: <technique>" (result "malicious from page evidence
  alone (not a threat feed)", every signal in the detail) and the tag `sandbox:conclusive-<technique>`; a partial one
  the step "Not conclusive: <technique>" naming the missing signals.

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
