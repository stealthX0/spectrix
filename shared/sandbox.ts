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
/** Idle keep-alive after the capture, so the same browser can be handed to the live view without visiting the link again. */
export const CAPTURE_KEEP_MS = 45_000;
/** Ask for the live view's keep-alive up to this long (Browserless caps it to the session deadline). */
export const LIVE_RECONNECT_MS = 115_000;
/** Warn the analyst this long before the browser ends. */
export const LIVE_WARN_MS = 20_000;

/** Estimated units drawn from the provider budget (1 unit per started 30 s; worst case for each step). */
export const UNIT_COST = {
  /** goto + extraction + screenshot: the step timeouts add up to just over 30 s, so up to 2 units. */
  capture: 2,
  /** The same plus the idle keep-alive (CAPTURE_KEEP_MS) when the browser is kept for the live view. */
  captureKept: 3,
  /** A fresh browser kept for the whole 2-minute Free session. */
  live: 4,
  /** The live view on a kept browser: whatever remains of its 2 minutes beyond what the capture already paid for. */
  liveOnKept: 1,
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
