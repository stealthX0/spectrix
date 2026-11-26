import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  CAPTURE_LIMITS, CAPTURE_RAW_HTML_ENABLED_DEFAULT, CAPTURE_SAVE_ENABLED_DEFAULT, captureSaveEnabled, clearCaptures, clearRawHtml, clearScreenshots, deleteCapture, gunzipCapped, gzip,
  listCaptures, loadCapture, loadRawHtml, loadScreenshot, memoryCaptureStore, rawHtmlEnabled, saveCapture, saveRawHtml, saveScreenshot, setCaptureSaveEnabled, setRawHtmlEnabled,
  type CaptureStore,
} from '../src/lib/captureStore';
import { captureMarkdown, parseCaptureRecord, toCaptureRecord } from '../shared/captureRecord';
import { emptyPage, type PageCapture, type SandboxCaptureResult } from '../shared/pageCapture';
import type { HistoryStore } from '../src/lib/phishingHistory';
import { jpeg, png, svgAsImage } from './fixtures/sandbox';

const flagsStore = (init: Record<string, unknown> = {}): HistoryStore & { map: Map<string, unknown> } => {
  const map = new Map(Object.entries(init));
  return { map, read: <T,>(k: string, f: T) => (map.has(k) ? (map.get(k) as T) : f), write: (k, v) => void map.set(k, v) };
};
const NOW = Date.UTC(2026, 10, 22, 10);

function result(x: Partial<PageCapture> = {}): SandboxCaptureResult {
  const capture: PageCapture = {
    requestedUrl: 'https://login.example.net/', finalUrl: 'https://login.example.net/signin', finalHost: 'login.example.net', status: 200,
    documents: [{ url: 'https://login.example.net/signin', status: 200 }], title: 'Sign in', lang: 'en', meta: [{ name: 'description', content: 'meta text' }], metaRefresh: null, canonical: null,
    headers: [{ name: 'server', value: 'HEADER_VALUE_SECRET' }, { name: 'set-cookie', value: 'sid=[value removed]' }],
    cookies: [{ name: 'sid', secure: true, httpOnly: true, sameSite: null }],
    text: 'FULL_PAGE_TEXT_MUST_NOT_BE_STORED', favicon: { url: 'https://login.example.net/f.ico', sha256: 'b'.repeat(64), bytes: 10, contentType: 'image/x-icon' },
    forms: [{ actionUrl: 'https://c.attacker.example.org/p?token=QUERY_SECRET', actionHost: 'c.attacker.example.org', actionPath: '/p', method: 'post', crossSite: true, scriptedAction: false,
      inputs: [{ tag: 'input', type: 'password', name: 'pw', autocomplete: null }], hiddenNames: ['victim'], hasPassword: true, hasCard: false, hasOtp: false, hasEmail: false, real: true }],
    page: emptyPage(),
    // Fields the capture used to carry (security-header grade, DOM hash, script inventory): a stale or hostile payload
    // may still contain them, and they must never reach a record or the Markdown.
    ...({ securityHeaders: { grade: 'D', score: 40, missing: ['content-security-policy'] }, domSha256: 'a'.repeat(64), domBytes: 10,
      scripts: [{ src: 'https://cdn.example.org/a.js', host: 'cdn.example.org', inline: false, bytes: 99, sha256: 'c'.repeat(64), flags: ['eval×3'], available: true }] } as object),
    iframes: [], links: { total: 1, externalHosts: [] }, requests: [], hosts: ['login.example.net', 'cdn.example.org'], downloads: [], tls: null, truncated: [], ...x,
  };
  return {
    status: 'captured', reason: null, url: 'https://login.example.net/', capturedAt: new Date(NOW).toISOString(), capture,
    signals: [{ id: 'sandbox-form-cross-site', severity: 'high', source: 'sandbox', title: 'password form posts to another site', detail: 'd', confidence: 'high', evidence: ['POST c.attacker.example.org/p'] }],
    screenshot: { dataUri: `data:image/jpeg;base64,${jpeg()}`, mime: 'image/jpeg', width: 32, height: 16, bytes: 23, takenAt: '', pageUrl: null },
    providers: [], trace: null, closed: true, ...({ kept: { handle: 'SEALED_HANDLE', expiresAt: NOW + 1000 } } as object), quota: null, rawHtml: '<html>RAW_HTML_BODY</html>',
  };
}
const id = (n = 1) => `c-test-${String(n).padStart(4, '0')}`;

describe('capture storage: off by default', () => {
  it('every switch is off by default and nothing is written without them', async () => {
    assert.equal(CAPTURE_SAVE_ENABLED_DEFAULT, false);
    assert.equal(CAPTURE_RAW_HTML_ENABLED_DEFAULT, false);
    const flags = flagsStore();
    const store = memoryCaptureStore();
    assert.equal(captureSaveEnabled(flags), false);
    assert.deepEqual(await saveCapture(result(), { store, flags, id: id(), now: NOW }), { ok: false, reason: 'off' });
    assert.deepEqual(await saveScreenshot(id(), result().screenshot!, { store, flags }), { ok: false, reason: 'off' });
    assert.deepEqual(await saveRawHtml(id(), '<p>', { store, flags }), { ok: false, reason: 'off' });
    assert.equal(store.writes, 0);
    assert.deepEqual(await store.list(), []);
  });

  it('raw HTML needs both switches; turning capture saving off turns raw HTML off too', () => {
    const flags = flagsStore();
    setRawHtmlEnabled(true, flags);
    assert.equal(rawHtmlEnabled(flags), false, 'raw HTML alone is not enough');
    setCaptureSaveEnabled(true, flags);
    assert.equal(rawHtmlEnabled(flags), true);
    setCaptureSaveEnabled(false, flags);
    assert.equal(rawHtmlEnabled(flags), false);
  });

  it('a storage that throws is a visible outcome, never an exception', async () => {
    const flags = flagsStore({ 'spectrix.capture.save.enabled': true });
    const broken = { ...memoryCaptureStore(), list: async () => { throw new DOMException('full', 'QuotaExceededError'); } } as CaptureStore;
    assert.deepEqual(await saveCapture(result(), { store: broken, flags, id: id(), now: NOW }), { ok: false, reason: 'quota' });
    const blocked = { ...memoryCaptureStore(), list: async () => { throw new Error('IndexedDB is blocked'); } } as CaptureStore;
    assert.deepEqual(await saveCapture(result(), { store: blocked, flags, id: id(), now: NOW }), { ok: false, reason: 'unavailable' });
    assert.deepEqual(await listCaptures(blocked), []);
  });
});

describe('capture storage: derived data only', () => {
  it('a record holds findings, hashes, form structure and hosts, never page text, HTML, header or cookie values, script source, the handle or the screenshot', async () => {
    const rec = toCaptureRecord(result(), id(), new Date(NOW).toISOString())!;
    const json = JSON.stringify(rec);
    for (const banned of ['FULL_PAGE_TEXT_MUST_NOT_BE_STORED', 'RAW_HTML_BODY', 'HEADER_VALUE_SECRET', 'SEALED_HANDLE', 'base64', 'meta text', 'QUERY_SECRET', 'value removed']) assert.ok(!json.includes(banned), banned);
    assert.equal(rec.findings[0].id, 'sandbox-form-cross-site');
    assert.deepEqual(rec.hashes, { favicon: 'b'.repeat(64) });
    for (const gone of ['securityHeaders', 'scripts']) assert.ok(!(gone in rec), gone);
    for (const banned of ['a'.repeat(64), 'c'.repeat(64), 'content-security-policy', 'eval×3']) assert.ok(!json.includes(banned), banned);
    assert.deepEqual(rec.forms[0], { actionHost: 'c.attacker.example.org', actionPath: '/p', method: 'post', crossSite: true, scriptedAction: false, inputs: [{ type: 'password', name: 'pw' }], hiddenNames: ['victim'], hasPassword: true, hasCard: false, hasOtp: false });
    assert.deepEqual(rec.cookies, [{ name: 'sid', secure: true, httpOnly: true, sameSite: null }]);
    assert.equal(rec.screenshotId, null);
    assert.equal(rec.rawHtmlId, null);
  });

  it('nothing is saved for a capture that did not happen', () => {
    assert.equal(toCaptureRecord({ ...result(), status: 'busy', capture: null }, id(), ''), null);
  });

  it('evidence excerpts are capped and a stored record is re-cleaned on the way out', () => {
    const r = toCaptureRecord({ ...result(), signals: [{ id: 'sandbox-x', severity: 'medium', source: 'sandbox', title: 't', evidence: ['x'.repeat(5000)] }] }, id(), '')!;
    assert.equal(r.findings[0].evidence[0].length, 300);
    const tampered = { ...r, text: 'injected', findings: [{ id: 'z', severity: 'catastrophic', title: 'x' }], hosts: ['<script>', 'ok.example.com'], screenshotId: 'c-other-0001' };
    const back = parseCaptureRecord(tampered)!;
    assert.ok(!('text' in back));
    assert.deepEqual(back.findings, []);
    assert.deepEqual(back.hosts, ['ok.example.com']);
    assert.equal(back.screenshotId, null);
    assert.equal(parseCaptureRecord({ ...r, id: '../../etc' }), null);
  });

  it('saves, lists, loads, deletes one and clears all when switched on', async () => {
    const flags = flagsStore({ 'spectrix.capture.save.enabled': true });
    const store = memoryCaptureStore();
    assert.deepEqual(await saveCapture(result(), { store, flags, id: id(1), now: NOW }), { ok: true, id: id(1) });
    await saveCapture(result(), { store, flags, id: id(2), now: NOW + 1 });
    assert.deepEqual((await listCaptures(store)).map((s) => s.id), [id(2), id(1)]);
    assert.equal((await loadCapture(id(1), store))?.findings.length, 1);
    assert.equal(await deleteCapture(id(1), store), true);
    assert.equal((await listCaptures(store)).length, 1);
    assert.equal(await clearCaptures(store), true);
    assert.equal((await listCaptures(store)).length, 0);
  });

  it(`keeps at most ${CAPTURE_LIMITS.records} records, dropping the oldest`, async () => {
    const flags = flagsStore({ 'spectrix.capture.save.enabled': true });
    const store = memoryCaptureStore();
    for (let i = 0; i < CAPTURE_LIMITS.records + 5; i++) await saveCapture(result(), { store, flags, id: id(i), now: NOW + i });
    const ids = (await listCaptures(store)).map((s) => s.id);
    assert.equal(ids.length, CAPTURE_LIMITS.records);
    assert.ok(!ids.includes(id(0)) && ids.includes(id(CAPTURE_LIMITS.records + 4)));
  });
});

describe('capture storage: screenshots and raw HTML', () => {
  const on = () => flagsStore({ 'spectrix.capture.save.enabled': true, 'spectrix.capture.rawhtml.enabled': true });

  it('a screenshot is saved only on its own action, after the record, and only as a verified image', async () => {
    const flags = on();
    const store = memoryCaptureStore();
    assert.deepEqual(await saveScreenshot(id(), result().screenshot!, { store, flags }), { ok: false, reason: 'nothing' }, 'needs a saved record');
    await saveCapture(result(), { store, flags, id: id(), now: NOW });
    assert.equal((await loadCapture(id(), store))?.screenshotId, null, 'saving the record does not save the screenshot');
    assert.deepEqual(await saveScreenshot(id(), { ...result().screenshot!, dataUri: `data:image/png;base64,${svgAsImage}` }, { store, flags }), { ok: false, reason: 'invalid' });
    assert.deepEqual(await saveScreenshot(id(), { ...result().screenshot!, dataUri: `data:image/svg+xml;base64,${svgAsImage}` }, { store, flags }), { ok: false, reason: 'invalid' });
    assert.deepEqual(await saveScreenshot(id(), { ...result().screenshot!, dataUri: `data:image/jpeg;base64,${png()}` }, { store, flags }), { ok: false, reason: 'invalid' }, 'declared type must match the bytes');
    assert.deepEqual(await saveScreenshot(id(), result().screenshot!, { store, flags }), { ok: true, id: id() });
    assert.match((await loadScreenshot(id(), store)) ?? '', /^data:image\/jpeg;base64,/);
  });

  it(`keeps at most ${CAPTURE_LIMITS.screenshots} screenshots and deletes the evicted bytes, not just the link`, async () => {
    const flags = on();
    const store = memoryCaptureStore();
    const n = CAPTURE_LIMITS.screenshots + 1;
    for (let i = 0; i < n; i++) {
      await saveCapture(result(), { store, flags, id: id(i), now: NOW + i });
      assert.equal((await saveScreenshot(id(i), result().screenshot!, { store, flags })).ok, true);
    }
    assert.equal(await store.getScreenshot(id(0)), null, 'the oldest screenshot bytes are gone');
    assert.equal((await loadCapture(id(0), store))?.screenshotId, null);
    assert.ok(await store.getScreenshot(id(1)), 'the newer ones stay');
    assert.ok(await store.getScreenshot(id(n - 1)));
    assert.equal(await clearScreenshots(store), true);
    assert.equal(await store.getScreenshot(id(n - 1)), null);
    assert.equal((await loadCapture(id(n - 1), store))?.screenshotId, null);
  });

  it('raw HTML is compressed, capped, and refused when it decompresses past the cap (bomb)', async () => {
    const flags = on();
    const store = memoryCaptureStore();
    await saveCapture(result(), { store, flags, id: id(), now: NOW });
    assert.deepEqual(await saveRawHtml(id(), '<html><script>alert(1)</script></html>', { store, flags }), { ok: true, id: id() });
    assert.equal(await loadRawHtml(id(), store), '<html><script>alert(1)</script></html>');
    assert.deepEqual(await saveRawHtml(id(), 'x'.repeat(CAPTURE_LIMITS.rawHtmlDecompressed + 1), { store, flags }), { ok: false, reason: 'too-large' });
    const bomb = await gzip('A'.repeat(CAPTURE_LIMITS.rawHtmlDecompressed * 5));
    assert.ok(bomb.length < CAPTURE_LIMITS.rawHtmlCompressed, 'small when compressed');
    await store.putRawHtml(id(), bomb);
    assert.equal(await loadRawHtml(id(), store), null, 'never inflated past the cap on read');
    assert.equal(await gunzipCapped(new Uint8Array([1, 2, 3]), 100), null, 'damaged data is null');
    assert.equal(await clearRawHtml(store), true);
    assert.equal((await loadCapture(id(), store))?.rawHtmlId, null);
  });
});

describe('capture export', () => {
  it('a record saved before the three fields were hidden comes back without them', () => {
    const fresh = toCaptureRecord(result(), id(), '')!;
    const old = { ...fresh, hashes: { dom: 'a'.repeat(64), favicon: 'b'.repeat(64) }, securityHeaders: { grade: 'F', score: 0, missing: ['x'] }, scripts: [{ host: 'cdn.example.org', inline: false, bytes: 1, sha256: 'c'.repeat(64), flags: [] }] };
    const back = parseCaptureRecord(old)!;
    assert.deepEqual(back.hashes, { favicon: 'b'.repeat(64) });
    assert.ok(!('securityHeaders' in back) && !('scripts' in back));
    const md = captureMarkdown(back);
    assert.ok(!md.includes('a'.repeat(64)) && !md.includes('c'.repeat(64)) && !/security header|rendered DOM|script \(/i.test(md));
  });

  it('Markdown carries derived findings and the favicon hash only, with indicators defanged', () => {
    const md = captureMarkdown(toCaptureRecord(result(), id(), '2026-11-22T10:00:00.000Z')!);
    assert.ok(!md.includes('https://'), 'URLs are defanged');
    assert.match(md, /hxxps:\/\/login\[\.\]example\[\.\]net/);
    assert.match(md, /does not mean the site is safe/);
    assert.ok(md.includes('b'.repeat(64)), 'the favicon hash stays');
    for (const gone of ['a'.repeat(64), 'c'.repeat(64), 'rendered DOM', 'Security headers', 'grade D']) assert.ok(!md.includes(gone), gone);
    for (const banned of ['FULL_PAGE_TEXT_MUST_NOT_BE_STORED', 'RAW_HTML_BODY', 'base64']) assert.ok(!md.includes(banned), banned);
  });
});

describe('raw HTML is capped by bytes in the Worker too', () => {
  it('multi-byte HTML is cut to rawHtmlBytes UTF-8 bytes, on a character boundary, and fits the device cap', async () => {
    const { sanitizeCapture, CAPTURE_LIMITS: SL } = await import('../shared/pageCapture');
    const html = `<html>${'é'.repeat(SL.rawHtmlBytes)}</html>`; // ~2 bytes per character
    const { rawHtml, capture } = await sanitizeCapture('https://login.example.net/', { rawhtml: { html } }, { keepRawHtml: true });
    const bytes = new TextEncoder().encode(rawHtml!).length;
    assert.ok(bytes <= SL.rawHtmlBytes && bytes >= SL.rawHtmlBytes - 3, String(bytes));
    assert.ok(!rawHtml!.includes('�'), 'no split character');
    assert.ok(bytes <= CAPTURE_LIMITS.rawHtmlDecompressed);
    assert.ok(capture.truncated.some((t) => /raw HTML/.test(t)));
  });
});
