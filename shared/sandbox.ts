/**
 * Browserless sandbox constants shared by the Worker and the browser app (pure).
 *
 * Numbers come from the Browserless docs (checked 2026-11-22):
 *  - docs.browserless.io/baas/best-practices#session-duration-limits: Free plan sessions last at most 2 minutes.
 *  - docs.browserless.io/browserql/session-management/live-url: on Free use liveURL(timeout: 90000) with
 *    reconnect(timeout: 115000); a reconnect timeout above the plan maximum fails.
 *  - docs.browserless.io/overview/unit-consumption: 1 unit per 30 seconds of browser time, rounded up; Free plans get
 *    1,000 units a month and new requests are rejected once they are spent.
 *  - docs.browserless.io/overview/connection-urls: shared-fleet hosts production-sfo / -lon / -ams.browserless.io.
 *  - docs.browserless.io/baas/monitor-sessions/embedding-live-url: the Live URL page and its stream WebSocket are served
 *    from the region host, so the parent page only needs that host in frame-src.
 */

/** Shared-fleet regions. The Live URL is served from the same host, so these are also the only frame-src entries. */
export const BROWSERLESS_REGIONS = {
  sfo: 'production-sfo.browserless.io',
  lon: 'production-lon.browserless.io',
  ams: 'production-ams.browserless.io',
} as const;
export type BrowserlessRegion = keyof typeof BROWSERLESS_REGIONS;
export const BROWSERLESS_HOSTS: readonly string[] = Object.values(BROWSERLESS_REGIONS);

export function regionHost(region: string | undefined): string {
  const r = (region ?? '').trim().toLowerCase();
  return Object.hasOwn(BROWSERLESS_REGIONS, r) ? BROWSERLESS_REGIONS[r as BrowserlessRegion] : BROWSERLESS_REGIONS.sfo;
}

/** Free plan: absolute browser lifetime. */
export const FREE_SESSION_MS = 120_000;
/** Live URL lifetime the docs recommend on Free (capped by Browserless to the session's remaining time). */
export const LIVE_TIMEOUT_MS = 90_000;
/**
 * The automatic capture asks for this short keep-alive only to get the browser's CDP endpoint, then closes the browser
 * with Browser.close at once. The docs do not say a BrowserQL session without `reconnect` ends when the query returns
 * ("Sessions that are not explicitly closed continue to occupy a concurrency slot until the timeout expires"), so it is
 * ended explicitly; if the close is not confirmed, the browser ends at this keep-alive (or the session timeout).
 */
export const CAPTURE_CLOSE_KEEP_MS = 10_000;
/** Session timeout of the automatic capture's browser (2 units at most: 1 unit per started 30 s). */
export const CAPTURE_SESSION_MS = 60_000;
/** Ask for the live view's keep-alive up to this long (Browserless caps it to the session deadline). */
export const LIVE_RECONNECT_MS = 115_000;
/** Warn the analyst this long before the browser ends. */
export const LIVE_WARN_MS = 20_000;
/**
 * The sandbox takes its final screenshot and re-analyses the page this long before the browser's deadline, then closes
 * the browser. Long enough for the snapshot's steps (screenshot 5 s, location 2 s, extraction 6 s).
 */
export const LIVE_FINISH_EARLY_MS = 16_000;
/** Least browser time worth showing the live view; with less left after the initial analysis the browser is closed. */
export const LIVE_MIN_MS = 25_000;
/** Deadlines handed to the app end this long before Browserless's own limit, so nothing races the hard stop. */
export const DEADLINE_SAFETY_MS = 2_000;

/** Estimated units drawn from the provider budget (1 unit per started 30 s; worst case for each step). */
export const UNIT_COST = {
  /**
   * The automatic capture on URL Intelligence: goto 15 s + idle 4 s + extraction 8 s + screenshot 6 s, then closed at
   * once (at worst its 10 s keep-alive): under 60 s, so up to 2 units.
   */
  capture: 2,
  /**
   * One URL Sandbox session: one browser for the whole 2-minute Free session, which does the initial analysis, the live
   * view and the final re-analysis. No second browser. 4 units.
   */
  live: 4,
} as const;

/** True for an https Live URL on a Browserless shared-fleet host: the only thing the app will put in an iframe. */
export function isBrowserlessLiveUrl(raw: unknown): raw is string {
  if (typeof raw !== 'string' || raw.length > 2048) return false;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  return u.protocol === 'https:' && !u.username && !u.password && !u.port && BROWSERLESS_HOSTS.includes(u.hostname) && /\/live\//.test(u.pathname)
    && !u.searchParams.has('token');
}
