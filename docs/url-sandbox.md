# URL sandbox (Browserless.io)

The URL Intelligence page can render a link in a remote, isolated browser run by [Browserless.io](https://www.browserless.io),
analyse the rendered page, and let the analyst browse it through an embedded live view. The analyst's own browser and
network never contact the site: they only receive a screenshot, derived data, and the Browserless live-view stream.

It is opt-in per URL, after the normal lookup, behind a warning that it actively visits the link.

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

Without the secret the panel still appears, the capture shows a visible "not configured" step, and the link is never
visited.

## Free-plan limits and how Spectrix handles them

Checked in the Browserless docs on 2026-11-22. The pricing page itself could not be fetched from the build environment,
so the plan's concurrency limit is **unverified** (the account dashboard shows it; reported as 2).

| Limit (docs) | What Spectrix does |
| --- | --- |
| Sessions last at most **2 minutes** (`baas/best-practices#session-duration-limits`) | The live view shows a countdown to the browser's end, a warning 20 s before, takes a final screenshot automatically about 8 s before, then closes the browser. "Start new session" is one click. With "Keep the browser open" ticked, the 2 minutes start when the capture starts: the "Open the live sandbox" button then counts down the time left to take over the same browser (the 45-second keep-alive window, or until less than 15 s of the session would be left) and says how much of the session the capture used and how much the live view would start with. When that runs out the app closes the kept browser and the button switches to "new browser", which visits the link again with a full 2-minute session. |
| **1,000 units a month**; 1 unit per started 30 s of browser time; Free plans refuse new requests once spent (`overview/unit-consumption`) | No daily unit cap of Spectrix's own: the monthly allowance is enforced by Browserless, which refuses new sessions once it is spent (shown as "Sandbox busy" or a failed step, never a clean result). Every call still goes through the provider budget `browserless: { unit: 'units' }` in `worker/_lib/ratelimit.ts`, so setting `BROWSERLESS_DAILY` adds a daily cap: each call then draws its worst-case estimate (`shared/sandbox.ts` `UNIT_COST`: capture 2, capture kept for the live view 3, live view on the kept browser +1, fresh live view 4), the panel shows the units left today, and a spent budget is a visible skipped state. Without a cap, a busy day can use a large part of the month's 1,000 units. |
| **429** when the concurrency limit is reached (`browserql/writing-bql/error-handling`) **or** a Free plan's monthly units are used up (`llms.txt`: "A 429 from Browserless itself means the account is out of units or over its concurrency limit"; `overview/dashboard`: "Free plans have no overages, so requests are rejected once your units run out"). No status or body tells the two apart. Paid plans bill overage instead, and pause new sessions at an optional spend limit (`overview/unit-consumption`) | With fallback keys configured (`BROWSERLESS_API_KEY_2`, `_3`), the next key is tried and the refusal is a visible step. Otherwise, or once every key refused, shown as "Sandbox busy" (browser slots in use or monthly units used up). A 429 is refused before anything runs, so per the docs it costs no units; Spectrix's own budget has already drawn the estimate and is not refunded (the fixed-window counters cannot be decremented), so a 429 makes an optional `BROWSERLESS_DAILY` budget slightly conservative. |
| Per-client limits (Spectrix's own) | **Captures:** at most 6 per 10 minutes per client. There is no per-client unit cap. **Live view:** one *running* fresh live browser per client. The slot (KV when bound, per-isolate memory otherwise) is taken only after the URL is validated and pre-traced, given back if the budget refuses or the browser does not start, expires at that browser's deadline and is released at once by "End session" (`/end`; the sealed handle names the slot and the browser that holds it, so one client cannot release another's). While it is held, a new start returns `retryAfter` and the live view shows "wait N s" instead of an error. Handing the capture's kept browser to the live view is not limited by the slot (the capture already passed its limits), and a refused request never closes the kept browser. |
| Live URL timeout does not keep the browser alive; `reconnect(timeout)` does, capped by the session deadline; on Free use `liveURL(timeout: 90000)` with `reconnect(timeout: 115000)` (`browserql/session-management/live-url`) | Exactly those values, capped to what remains of the 2 minutes. |
| `closeLiveURL` closes only the link; the browser is ended with CDP `Browser.close` over `browserWSEndpoint?token=` (`browserql/session-management/reconnect-to-browserless`) | `/api/url/sandbox/end` sends `Browser.close` and reports `closed: true` only when Browserless acknowledged it (no answer within 4 s is reported as unconfirmed). It is called on "End session", at the countdown's end, when the kept browser's window passes or the capture result is replaced (another URL, "Back", "New capture"), on every server error path that leaves a browser behind, and with `fetch(…, { keepalive: true })` when the tab is closed (for both the live browser and the kept one). A kept capture browser is also launched with the Free session length as its session timeout. If none of those arrive, Browserless ends the browser at its keep-alive timeout. |
| Proxies cost 2 to 6 units per MB | Not used. |
| Request logs are searchable for 8 hours on Free (`overview/request-logs`) | Stated in the panel's warning. How long Browserless retains its logs beyond that is not documented. |

## Architecture

The Worker cannot run Puppeteer or Playwright, so it talks to Browserless with **BrowserQL over HTTPS** and, only to
close a browser, one outbound WebSocket for CDP `Browser.close`.

```
analyst browser ──POST──▶ Worker /api/url/sandbox/capture ──▶ validate URL (public host, every redirect hop)
                                                          ──▶ BrowserQL: goto, network idle, responses, evaluate(extract), screenshot[, reconnect]
                         ◀── derived capture + findings + checked screenshot (+ sealed handle if kept)
analyst browser ──POST──▶ /api/url/sandbox/live {handle | q} ──▶ BrowserQL: liveURL(interactive, detached) + reconnect
                         ◀── Live URL + expiry + new sealed handle
iframe (cross-origin, sandboxed) ◀═══ Browserless live viewer (HTTPS + WSS on the region host)
analyst browser ──POST──▶ /api/url/sandbox/snapshot {handle}  (screenshot + current URL, refreshed keep-alive)
analyst browser ──POST──▶ /api/url/sandbox/end {handle}       (CDP Browser.close)
```

| File | Role |
| --- | --- |
| `worker/_lib/browserless.ts` | BrowserQL client, fallback keys (`runBqlNewBrowser`), error mapping (429 → busy, 401/403, 404, 408), token scrubbing, `Browser.close`, sealed handles |
| `worker/_lib/sandbox.ts` | URL validation and redirect pre-trace, per-client limits, page binding |
| `worker/_lib/pageExtract.ts` | The extraction script run inside the remote page |
| `worker/api/url/sandbox/*.ts` | `capture`, `live`, `snapshot`, `end` (all POST, all behind the page token) |
| `shared/pageCapture.ts` | Capture model and the sanitiser that re-validates everything the page returned |
| `shared/pageAnalysis.ts` | Detection rules and the combined verdict |
| `shared/imageCheck.ts` | Screenshot check by magic bytes, size and dimensions |
| `shared/graph/normalize/capture.ts` | Capture → graph delta |
| `shared/captureRecord.ts`, `src/lib/captureStore.ts` | Derived-only record and the opt-in on-device store |
| `src/pages/url/*` | Panel, results, live view, storage settings |

**Why BrowserQL for every data point.** One mutation does the whole capture in a single short session (one browser,
one unit or two): `goto` gives the status, `response(wait: false)` the documents and resources the browser loaded with
their headers, one `evaluate` returns the page structure as JSON (forms, scripts, frames, links, meta, favicon hash, DOM
hash, visible text), `screenshot` a JPEG, and `reconnect` keeps the same browser for the live view. The REST APIs
(`/content`, `/scrape`, `/screenshot`, `/function`) would each start their own browser and bill their own session, and
none of them can hand the browser over to a live view. `response(wait: false)` returning the responses already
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
* **Countdowns:** the Worker sends every deadline also as milliseconds from the moment it answered (`kept.expiresInMs`,
  `kept.sessionEndsInMs`, `kept.elapsedMs`, `expiresInMs`, `linkExpiresInMs`), and the app counts down from the moment
  the answer arrived on its own clock, so a wrong clock on the analyst's machine or the server cannot shift them. The
  browser start is taken just before the browser is requested, and each deadline ends 2 s before Browserless's own
  limit, so the countdowns never run past the real end; the remaining error is the answer's network time (well under a
  second), covered by a 2 s margin before the kept browser is handed over.
* **Live-session addresses:** the URL the live browser is on (snapshot) is reduced to scheme + host + path in the
  Worker, and again in the app, before it is shown, logged or added to investigation steps: after a GET form submit
  the query string holds what the analyst typed. The capture's own final URL (the analyst's indicator) is kept as is.
* **Limits:** goto 15 s, network idle 4 s, extraction 8 s, screenshot 6 s; response 6 MB; 150 contacted hosts, 300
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

* **Verified live** (Browserless Free, through a local Worker): capture, live view, snapshot and end all worked. The
  `liveURL` arguments (`interactable`, `detached`, `resizable`, `showBrowserInterface`, `fileUpload`, `type`,
  `quality`) were accepted, the capture mutation (`waitForNetworkIdle(idleTime, timeout)`, `screenshot(type: jpeg …)`,
  `response(wait: false)`, `evaluate` with top-level `return`/`await`) ran, and in a real browser the iframe loaded
  under the CSP, the countdown and warning appeared and the session ended on its own. Whether `fileUpload: false`
  actually blocks uploads in the viewer is still a manual check.
* Verified against the docs (2026-11-22): BrowserQL endpoint and token parameter, `goto`/`html`/`evaluate`/
  `screenshot`/`response`/`waitForNetworkIdle`/`liveURL`/`reconnect` signatures, Live URL and reconnect timeouts,
  `Browser.close` for teardown, embedding attributes and `frame-src`, error statuses, unit pricing, Free session length.
* Tested with Browserless mocked: validation and SSRF gating, budget and per-client limits, unconfigured key, 429,
  timeouts, failed steps, keep-alive hand-off, handle binding, teardown on every failure path, every rule, graph
  deltas, storage switches and hostile fixtures.
* **Not verified live:** `liveComplete` (not used: Spectrix polls nothing and
  relies on its own countdown), how the live viewer behaves when a BrowserQL reconnect call runs while it is open, the
  Free plan's concurrency number, and Workers' outbound WebSocket upgrade to Browserless in production.
