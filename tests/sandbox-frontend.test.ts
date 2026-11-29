import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { BROWSERLESS_HOSTS } from '../shared/sandbox';
import { captureInvestigation, cleanActivity, liveActivitySteps } from '../src/components/sandbox/sandboxApi';
import type { SandboxCaptureResult } from '../shared/pageCapture';
import type { UrlLookup } from '../shared/types';

// Every file of the sandbox UI: the shared components, URL Intelligence's automatic capture and the URL Sandbox page.
const dirs = ['../src/components/sandbox/', '../src/pages/url/'].map((d) => new URL(d, import.meta.url));
const sources: Record<string, string> = Object.fromEntries(dirs.flatMap((dir) => readdirSync(dir).map((f) => [f, readFileSync(new URL(f, dir), 'utf8')])));
sources['SandboxPage.tsx'] = readFileSync(new URL('../src/pages/SandboxPage.tsx', import.meta.url), 'utf8');
const urlPage = readFileSync(new URL('../src/pages/UrlPage.tsx', import.meta.url), 'utf8');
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
    assert.match(live, /isBrowserlessLiveUrl\(live\.liveUrl\)/, 'only a Live URL on a Browserless host is framed');
    assert.match(sources['SandboxPage.tsx'], /isBrowserlessLiveUrl\(result\.liveUrl\)/);
    assert.equal(Object.entries(sources).filter(([, src]) => /<iframe/.test(src)).length, 1, 'LiveView holds the only iframe');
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
    // 'wasm-unsafe-eval' only allows WebAssembly compilation (the bundled QR decoder); JavaScript eval stays blocked.
    assert.equal(directive('script-src'), "script-src 'self' 'wasm-unsafe-eval'");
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
      capture: { requestedUrl: 'https://short.example.com/a', finalUrl: 'https://login.example.net/', finalHost: 'login.example.net', documents: [], hosts: ['cdn.example.org'], requests: [], forms: [], iframes: [], page: { headings: [], actions: [], labels: [], noscript: '', images: [], kit: [], identity: { urls: [], clientIds: [], clipboardWrite: false, opensIdentityWindow: false, navigatesToIdentity: false, kitStrings: [] } }, metaRefresh: null, favicon: null, truncated: [] },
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
      capture: { requestedUrl: 'https://short.example.com/a', finalUrl: 'https://short.example.com/a?ref=campaign', finalHost: 'short.example.com', documents: [], hosts: [], requests: [], forms: [], iframes: [], page: { headings: [], actions: [], labels: [], noscript: '', images: [], kit: [], identity: { urls: [], clientIds: [], clipboardWrite: false, opensIdentityWindow: false, navigatesToIdentity: false, kitStrings: [] } }, metaRefresh: null, favicon: null, truncated: [] },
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

describe('URL Intelligence: automatic capture, no live view, no consent click', () => {
  it('the URL page renders the automatic capture; the consent, keep-open and live controls are gone from it', () => {
    assert.match(urlPage, /<AutoCapture lookup=\{d\} onSettled=\{/);
    const auto = sources['AutoCapture.tsx'];
    for (const gone of [/type="checkbox"/, /I understand that this visits the link/, /Keep the browser open/, /Capture and analyse the page/, /LiveView/, /Open the live sandbox/, /Live session activity/]) assert.doesNotMatch(auto, gone);
    assert.match(auto, /Rendering the page in a remote browser…/);
    assert.match(auto, /onRetry/);
    assert.equal(sources['SandboxPanel.tsx'], undefined, 'the old panel was removed');
  });

  it('the capture request never asks to keep the browser', () => {
    assert.doesNotMatch(sources['sandboxApi.ts'], /keep: '1'/);
    assert.match(sources['AutoCapture.tsx'], /startCapture\(l\.lookupUrl, \{ raw: rawRef\.current \}, signal\)/);
  });
});

describe('automatic capture trigger: once per lookup, dropped on URL change', async () => {
  const { createCaptureTrigger, captureBlocked, requestFailure } = await import('../src/components/sandbox/captureTrigger');
  type Deferred = { key: string; signal: AbortSignal; resolve: (v: string) => void; reject: (e: unknown) => void };
  const setup = () => {
    const pending: Deferred[] = [];
    const states: { key: string | null; status: string; result: string | null }[] = [];
    const queue: (() => void)[] = [];
    const t = createCaptureTrigger<string, string>(
      (key, signal) => new Promise((resolve, reject) => pending.push({ key, signal, resolve, reject })),
      (s) => states.push({ key: s.key, status: s.status, result: s.result }),
      (fn) => queue.push(fn),
    );
    const flush = () => { while (queue.length) queue.shift()!(); };
    return { t, pending, states, flush };
  };
  const tick = () => new Promise((r) => setTimeout(r, 0));

  it('fires once: re-renders and a StrictMode mount → unmount → mount start no second browser', async () => {
    const { t, pending, states, flush } = setup();
    assert.equal(t.want('lookup-1'), true);
    t.release('lookup-1'); // StrictMode cleanup…
    assert.equal(t.want('lookup-1'), false); // …and the second mount, before the deferred check
    flush();
    assert.equal(t.want('lookup-1'), false); // a re-render / tab switch
    assert.equal(t.starts, 1);
    assert.equal(pending[0].signal.aborted, false);
    pending[0].resolve('result-1');
    await tick();
    assert.deepEqual(states.at(-1), { key: 'lookup-1', status: 'done', result: 'result-1' });
    assert.equal(t.want('lookup-1'), false, 'a finished capture is not repeated for the same lookup');
    assert.equal(t.starts, 1);
  });

  it('a new lookup aborts the old capture, and its late result is never shown for the new URL', async () => {
    const { t, pending, states, flush } = setup();
    t.want('lookup-a');
    t.release('lookup-a');
    t.want('lookup-b');
    flush();
    assert.equal(pending[0].signal.aborted, true, 'the old request is aborted');
    pending[0].resolve('stale-a');
    pending[1].resolve('fresh-b');
    await tick();
    assert.ok(!states.some((x) => x.result === 'stale-a'), 'the stale result is dropped');
    assert.deepEqual(states.at(-1), { key: 'lookup-b', status: 'done', result: 'fresh-b' });
  });

  it('leaving the page aborts the capture and delivers nothing', async () => {
    const { t, pending, states, flush } = setup();
    t.want('lookup-x');
    t.release('lookup-x');
    flush();
    assert.equal(pending[0].signal.aborted, true);
    pending[0].resolve('late');
    await tick();
    assert.deepEqual(states.at(-1), { key: null, status: 'idle', result: null });
  });

  it('"Re-run capture" starts the current lookup again', async () => {
    const { t, pending, states } = setup();
    t.want('lookup-r');
    pending[0].reject(new Error('boom'));
    await tick();
    assert.equal(states.at(-1)?.status, 'error');
    assert.equal(t.rerun(), true);
    assert.equal(t.starts, 2);
    pending[1].resolve('ok');
    await tick();
    assert.deepEqual(states.at(-1), { key: 'lookup-r', status: 'done', result: 'ok' });
  });

  it('no capture for a lookup that kept its target from external services; limiter and refusals are "skipped"', () => {
    assert.match(captureBlocked({ signals: [{ source: 'scope' }] }) ?? '', /not sent to external services/);
    assert.equal(captureBlocked({ signals: [{ source: 'heuristic' }] }), null);
    const limited = Object.assign(new Error('Too many requests; retry in 20s'), { status: 429 });
    assert.deepEqual(requestFailure(limited), { status: 'skipped', reason: 'Too many requests; retry in 20s' });
    assert.equal(requestFailure(Object.assign(new Error('Target refused'), { status: 403 })).status, 'skipped');
    assert.equal(requestFailure(Object.assign(new Error('Upstream'), { status: 502 })).status, 'failed');
    assert.equal(requestFailure('x').status, 'failed');
  });

  it('the URL page wires the trigger to the lookup object and releases it on cleanup', () => {
    const auto = sources['AutoCapture.tsx'];
    assert.match(auto, /t\.want\(lookup\);\s*return \(\) => t\.release\(lookup\);/);
    assert.match(auto, /state\.key === lookup \? state : null/, 'only the current lookup’s result is shown');
  });
});

describe('URL Sandbox page', () => {
  it('is in the sidebar right after URL Intelligence, routed at /sandbox, and its input stays out of the address bar', async () => {
    const { NAV } = await import('../src/config');
    const tools = NAV.filter((n) => n.group === 'tools').map((n) => n.to);
    assert.equal(tools[tools.indexOf('/url') + 1], '/sandbox');
    assert.equal(NAV.find((n) => n.to === '/sandbox')?.label, 'URL Sandbox');
    const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
    assert.match(app, /path: '\/sandbox', render: \(\) => <SandboxPage \/>/);
    const { isPrivatePath } = await import('../src/lib/privateParams');
    assert.equal(isPrivatePath('/sandbox'), true);
  });

  it('shows the warning and the credentials notice without a confirmation click, and both result states', () => {
    const page = sources['SandboxPage.tsx'];
    assert.match(page, /Never enter real credentials or personal data in the sandbox/);
    assert.doesNotMatch(page, /type="checkbox"/);
    assert.match(page, /'First load'/);
    assert.match(page, /'End of session'/);
    assert.match(page, /startLive\(url/, 'one request starts the session; the analysis comes with it');
    assert.doesNotMatch(page, /startCapture/, 'no separate capture browser');
  });

  it('closes the browser on a new URL, on page leave and for stale answers', () => {
    const page = sources['SandboxPage.tsx'];
    assert.match(page, /if \(closeLive\.current\) await closeLive\.current\(\)/);
    assert.match(page, /if \(result\.handle\) void endSession\(result\.handle\)/);
    const live = sources['LiveView.tsx'];
    assert.match(live, /endOnUnload\(handle\.current\)/);
    assert.match(live, /takeSnapshot\(handle\.current, \{ analyse: final \}\)/, 'the final screenshot moment re-analyses the page');
  });
});
