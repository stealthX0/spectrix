import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { BROWSERLESS_HOSTS } from '../shared/sandbox';
import { captureInvestigation, cleanActivity, liveActivitySteps } from '../src/pages/url/sandboxApi';
import type { SandboxCaptureResult } from '../shared/pageCapture';
import type { UrlLookup } from '../shared/types';

const dir = new URL('../src/pages/url/', import.meta.url);
const sources = Object.fromEntries(readdirSync(dir).map((f) => [f, readFileSync(new URL(f, dir), 'utf8')]));
const headers = readFileSync(new URL('../public/_headers', import.meta.url), 'utf8');
const csp = headers.match(/Content-Security-Policy: (.+)/)![1];
const directive = (name: string) => csp.split(';').map((d) => d.trim()).find((d) => d.startsWith(`${name} `));

describe('sandbox UI: captured content is never rendered or executed', () => {
  it('no HTML injection, srcdoc, eval or script-built code in the sandbox UI', () => {
    for (const [file, src] of Object.entries(sources)) {
      for (const banned of [/dangerouslySetInnerHTML/, /\.innerHTML\b/, /\bouterHTML\b/, /srcdoc/i, /\beval\s*\(/, /new Function\s*\(/, /insertAdjacentHTML/, /document\.write/]) {
        assert.doesNotMatch(src, banned, `${file}: ${banned}`);
      }
    }
  });

  it('captured URLs are shown as text, never as links or image sources other than checked screenshots', () => {
    for (const [file, src] of Object.entries(sources)) {
      assert.doesNotMatch(src, /<a\s[^>]*href=\{/, `${file}: no links built from captured values`);
      for (const m of src.matchAll(/<img[^>]*src=\{([^}]+)\}/g)) assert.match(m[1], /dataUri|view\.text/, `${file}: images come from checked data: URIs only`);
    }
  });

  it('the live view iframe is sandboxed to exactly what the Browserless viewer needs', () => {
    const live = sources['LiveView.tsx'];
    const iframes = live.match(/<iframe[\s\S]*?\/>/g) ?? [];
    assert.equal(iframes.length, 1);
    assert.match(iframes[0], /sandbox="allow-same-origin allow-scripts"/);
    assert.doesNotMatch(iframes[0], /allow-top-navigation|allow-popups|allow-forms|allow-modals|allow-downloads/);
    assert.match(iframes[0], /referrerPolicy="no-referrer"/);
    assert.match(live, /isBrowserlessLiveUrl\(r\.liveUrl\)/, 'only a Live URL on a Browserless host is framed');
  });

  it('raw HTML downloads are plain text with a warning header', () => {
    const s = sources['CaptureSettings.tsx'];
    assert.match(s, /type: 'text\/plain;charset=utf-8'/);
    assert.match(s, /HOSTILE CONTENT/);
    assert.match(s, /\.txt`/);
  });

  it('the sandbox UI stores nothing except through the guarded capture store and settings helpers', () => {
    for (const [file, src] of Object.entries(sources)) {
      assert.doesNotMatch(src, /localStorage|sessionStorage|indexedDB\.open/, file);
    }
  });
});

describe('CSP: frame-src allows only the Browserless hosts', () => {
  it('frame-src lists exactly the shared-fleet region hosts', () => {
    assert.deepEqual(directive('frame-src')!.split(/\s+/).slice(1).sort(), BROWSERLESS_HOSTS.map((h) => `https://${h}`).sort());
  });

  it('every other directive is unchanged', () => {
    assert.equal(directive('default-src'), "default-src 'self'");
    assert.equal(directive('script-src'), "script-src 'self'");
    assert.equal(directive('img-src'), "img-src 'self' data:");
    assert.equal(directive('connect-src'), "connect-src 'self'");
    assert.equal(directive('object-src'), "object-src 'none'");
    assert.equal(directive('frame-ancestors'), "frame-ancestors 'none'");
    assert.match(csp, /style-src 'self' 'sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8='/);
    assert.match(headers, /cytoscape_container \{ position: relative; \}/, 'the style-hash comment is kept');
  });
});

describe('sandbox UI: investigation hand-off', () => {
  it('builds one investigation from the lookup and the capture', () => {
    const lookup = { url: 'https://short.example.com/a', lookupUrl: 'https://short.example.com/a', verdict: 'suspicious', score: 40, providers: [], trace: null, domain: null, intel: { urlhaus: null } } as unknown as UrlLookup;
    const result = {
      status: 'captured', url: 'https://short.example.com/a', signals: [], providers: [{ name: 'Browserless capture', ok: true, ms: 1 }],
      capture: { requestedUrl: 'https://short.example.com/a', finalUrl: 'https://login.example.net/', finalHost: 'login.example.net', documents: [], hosts: ['cdn.example.org'], requests: [], forms: [], iframes: [], scripts: [], metaRefresh: null, domSha256: null, domBytes: 0, favicon: null, truncated: [] },
    } as unknown as SandboxCaptureResult;
    const inv = captureInvestigation(lookup, result, Date.UTC(2026, 10, 22), 'g-test-1', 'c-test-0001');
    assert.equal(inv.seed.kind, 'url');
    assert.ok(Object.values(inv.graph.edges).some((e) => e.relation === 'loads_from'));
    assert.equal(inv.graph.entities['url:https://short.example.com/a'].attrs.captureId, 'c-test-0001');
  });

  it('live-session URLs lose their query and fragment in the activity log and the investigation steps (M6)', () => {
    const lookup = { url: 'https://short.example.com/a', lookupUrl: 'https://short.example.com/a', verdict: 'suspicious', score: 40, providers: [], trace: null, domain: null, intel: { urlhaus: null } } as unknown as UrlLookup;
    const result = {
      status: 'captured', url: 'https://short.example.com/a', signals: [], providers: [],
      capture: { requestedUrl: 'https://short.example.com/a', finalUrl: 'https://short.example.com/a?ref=campaign', finalHost: 'short.example.com', documents: [], hosts: [], requests: [], forms: [], iframes: [], scripts: [], metaRefresh: null, domSha256: null, domBytes: 0, favicon: null, truncated: [] },
    } as unknown as SandboxCaptureResult;
    const typed = 'https://x.example/search?q=secret&pw=hunter2#hunter2';
    const shot = { dataUri: 'data:image/jpeg;base64,AA', mime: 'image/jpeg', width: 1, height: 1, bytes: 1, takenAt: '2026-11-22T00:00:00Z', pageUrl: typed } as const;
    const activity = [cleanActivity({ at: '2026-11-22T00:00:01Z', kind: 'snapshot', pageUrl: typed, note: null, screenshot: shot })];
    assert.equal(activity[0].pageUrl, 'https://x.example/search');
    assert.equal(activity[0].screenshot?.pageUrl, 'https://x.example/search');
    const inv = captureInvestigation(lookup, result, Date.UTC(2026, 10, 22), 'g-test-2', null);
    // Even a raw (unclean) activity entry is reduced when it becomes a step.
    inv.steps.push(...liveActivitySteps([...activity, { at: '2026-11-22T00:00:02Z', kind: 'snapshot', pageUrl: typed, note: null, screenshot: null }], lookup.url, '2026-11-22T00:00:03Z'));
    const json = JSON.stringify(inv);
    assert.doesNotMatch(json, /secret|hunter2/);
    assert.ok(inv.steps.some((st) => st.result === 'hxxps://x[.]example/search' || /x\[\.\]example\/search/.test(st.result ?? '')));
    assert.match(json, /ref=campaign/, "the capture's own final URL (the analyst's indicator) is kept as is");
  });
});

describe('kept-browser countdown and the live button (synced to the capture)', async () => {
  const { keptClock, keptStatus, LIVE_MIN_MS, KEPT_CLICK_MARGIN_MS } = await import('../shared/sandbox');
  const { liveButtonText, liveDeadlines } = await import('../src/pages/url/sandboxApi');
  // A capture that took 14 s: the Worker answered with 43 s of keep-alive window and 104 s of session left.
  const kept = { expiresInMs: 43_000, sessionEndsInMs: 104_000, elapsedMs: 14_000 };
  const T = 1_000_000; // analyst's clock when the answer arrived

  it('counts down on the analyst clock from the moment the answer arrived', () => {
    const c = keptClock(kept, T);
    const s = keptStatus(c, T);
    assert.equal(s.usable, true);
    assert.equal(s.windowLeftMs, 43_000 - KEPT_CLICK_MARGIN_MS);
    assert.equal(s.browserLeftMs, 104_000);
    const later = keptStatus(c, T + 30_000); // the analyst clicks 30 s after the results appeared
    assert.equal(later.windowLeftMs, 13_000 - KEPT_CLICK_MARGIN_MS);
    assert.equal(later.browserLeftMs, 74_000, 'the live view would start with 2:00 minus capture minus waiting');
  });

  it('stops offering the kept browser when its window passes, or when too little session is left', () => {
    const c = keptClock(kept, T);
    const gone = keptStatus(c, T + 41_000);
    assert.deepEqual([gone.usable, gone.windowLeftMs, gone.why], [false, 0, 'window']);
    const slow = keptClock({ expiresInMs: 25_000, sessionEndsInMs: 25_000, elapsedMs: 93_000 }, T); // a 93 s capture
    const s = keptStatus(slow, T);
    assert.equal(s.closeAt, T + 25_000 - LIVE_MIN_MS - KEPT_CLICK_MARGIN_MS);
    assert.equal(keptStatus(slow, s.closeAt).why, 'session');
  });

  it('the button says same browser with the time to open and what the capture used, else a new browser', () => {
    const c = keptClock(kept, T);
    const same = liveButtonText({ status: keptStatus(c, T + 30_000), elapsedMs: kept.elapsedMs });
    assert.equal(same.same, true);
    assert.equal(same.label, 'Open the live sandbox (same browser · 0:11 to open)');
    assert.match(same.detail, /used 0:14 of the browser’s 2-minute session; the live view would start with 1:14 left/);
    const expired = liveButtonText({ status: keptStatus(c, T + 60_000), elapsedMs: kept.elapsedMs });
    assert.equal(expired.same, false);
    assert.equal(expired.label, 'Open the live sandbox (new browser)');
    assert.match(expired.detail, /45-second window passed.*visits the link again/);
    assert.match(liveButtonText(null).detail, /^This starts a new browser/);
  });

  it('live deadlines come from the relative times, so a skewed server clock does not matter', () => {
    const r = { receivedAt: T, expiresInMs: 70_000, linkExpiresInMs: 60_000, expiresAt: T + 999_999, linkExpiresAt: T + 999_999 } as never;
    assert.deepEqual(liveDeadlines(r), { expiresAt: T + 70_000, linkExpiresAt: T + 60_000 });
  });
});

describe('sandbox UI: capture options reach the request', () => {
  it('useAction calls the latest function, so unticking "keep the browser open" is honoured', () => {
    const hooks = readFileSync(new URL('../src/lib/hooks.ts', import.meta.url), 'utf8');
    const body = hooks.slice(hooks.indexOf('export function useAction'));
    assert.match(body, /fnRef\.current = fn;/);
    assert.match(body, /await fnRef\.current\(arg, c\.signal\)/);
    assert.match(sources['SandboxPanel.tsx'], /startCapture\(q, \{ keep, raw: flags\.raw \}/);
  });
});
