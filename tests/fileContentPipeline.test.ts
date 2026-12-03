import assert from 'node:assert/strict';
import { afterEach, describe, it, mock } from 'node:test';
import { costFor } from '../worker/_lib/ratelimit';
import { enrichmentFindings, overviewLine, providerSummary, type HashRow, type UrlRow } from '../shared/fileContent/enrich';
import type { ContentReport, EmbeddedFile, UrlRecord } from '../shared/fileContent/types';
import type { FileReputation, UrlLookup } from '../shared/types';
import type { SandboxCaptureResult } from '../shared/pageCapture';
import { COST, PIPELINE, createPacer, createPipeline, pickLookups, rankEmbedded, type PipelineDeps, type PipelineState } from '../src/lib/fileContentPipeline';
import { mergeContent, NOT_AN_ALL_CLEAR } from '../shared/fileContent/score';
import { analyzeFile } from '../shared/fileAnalysis';
import { cfb, docx, enc, run, vbaProject } from './contentFixtures';
import { jsonRes, mockFetch } from './helpers';

const rec = (i: number, rank = 100 - i): UrlRecord => ({ url: `https://u${i}.example/p`, host: `u${i}.example`, sources: [{ entry: 'f', kind: 'hyperlink' }], hits: 1, rank, reasons: [], hasUserinfo: false });
const emb = (i: number, why = 'executable'): EmbeddedFile => ({ entry: `a › f${i}.bin`, sha256: i.toString(16).padStart(64, '0'), typeLabel: 'x', kind: 'pe', size: 10, flags: [], why });
const report = (urls: number, embedded: EmbeddedFile[] = []): ContentReport => ({ version: 1, name: 'f', size: 1, sha256: 'a'.repeat(64), kind: 'zip', typeLabel: 'ZIP', entries: [], findings: [], urls: Array.from({ length: urls }, (_, i) => rec(i)), urlTotal: urls, urlsCut: 0, urlsRejected: 0, embedded, notOpened: [], truncated: [], excerpt: '', stats: { files: 1, urls, findings: 0, bytesRead: 0, ms: 0 }, complete: true });

const lookupOf = (url: string, extra: Partial<UrlLookup> = {}): UrlLookup => ({ input: url, url, lookupUrl: url, verdict: 'no_detections', score: 0, confidence: 'low', summary: '', checked: 1, attempted: 1, signals: [], providers: [{ name: 'URLhaus', ok: true, ms: 1 }], ...extra } as unknown as UrlLookup);
const captureOf = (url: string, extra: Partial<SandboxCaptureResult> = {}): SandboxCaptureResult => ({ status: 'captured', reason: null, url, capturedAt: '2026-01-01T00:00:00Z', capture: null, signals: [], screenshot: null, providers: [], trace: null, closed: true, quota: null, rawHtml: null, ...extra });
const repOf = (hash: string, malicious = 0): FileReputation => ({ hash, algo: 'sha256', sha256: hash, virustotal: { observed: true, malicious } as never, malwarebazaar: null, circl: null, hybrid: null, flags: [], providers: [] });

/** Fake clock: sleeping advances time instantly, so pacing is observable without waiting. */
function harness(over: Partial<PipelineDeps> = {}) {
  let t = 1_000_000;
  const calls: { kind: string; at: number; arg: string; aborted: () => boolean }[] = [];
  const inflight = { lookup: 0, capture: 0, hash: 0 };
  const maxIn = { lookup: 0, capture: 0, hash: 0 };
  const sleeps: number[] = [];
  const tick = () => new Promise<void>((r) => setTimeout(r, 1));
  const track = async <T,>(kind: 'lookup' | 'capture' | 'hash', arg: string, signal: AbortSignal, f: () => T): Promise<T> => {
    calls.push({ kind, at: t, arg, aborted: () => signal.aborted });
    inflight[kind]++; maxIn[kind] = Math.max(maxIn[kind], inflight[kind]);
    await tick();
    inflight[kind]--;
    return f();
  };
  const deps: PipelineDeps = {
    lookup: (u, s) => track('lookup', u, s, () => lookupOf(u)),
    capture: (u, s) => track('capture', u, s, () => captureOf(u)),
    hash: (h, s) => track('hash', h, s, () => repOf(h)),
    now: () => t,
    // The clock moves when the sleeper wakes (like a real clock: concurrent sleeps overlap). Moving it when sleep() is
    // called let another lane's already-acquired call be stamped later than its slot, which made L-02 flaky under load.
    sleep: async (ms, signal) => { if (signal.aborted) throw new DOMException('Aborted', 'AbortError'); sleeps.push(ms); const wake = t + ms; await tick(); t = Math.max(t, wake); },
    ...over,
  };
  let state: PipelineState | null = null;
  const p = createPipeline(deps, (s) => { state = s; });
  const settle = async () => { for (let i = 0; i < 4000 && (!state || state.busy); i++) await new Promise((r) => setTimeout(r, 1)); return p.getState(); };
  return { p, calls, maxIn, sleeps, settle, now: () => t };
}

describe('constants', () => {
  it('cost weights match the Worker rate limiter', () => {
    assert.equal(COST.lookup, costFor('/api/url/lookup'));
    assert.equal(COST.capture, costFor('/api/url/sandbox/capture'));
    assert.equal(COST.hash, costFor('/api/file/hash'));
    assert.ok(PIPELINE.costPerMinute < 60, 'leaves headroom under the per-client limit');
    assert.ok(PIPELINE.captureTop <= PIPELINE.lookupTop);
  });
});

describe('pacer', () => {
  it('never lets the cost in any rolling window exceed the budget', async () => {
    let t = 0;
    const log: { t: number; c: number }[] = [];
    const pacer = createPacer({ budget: 10, windowMs: 60_000, now: () => t, sleep: async (ms) => { t += ms; } });
    const ac = new AbortController();
    for (let i = 0; i < 40; i++) { await pacer.acquire(3, ac.signal); log.push({ t, c: 3 }); }
    for (const e of log) assert.ok(log.filter((x) => x.t > e.t - 60_000 && x.t <= e.t).reduce((n, x) => n + x.c, 0) <= 10);
    assert.ok(t > 60_000, 'it had to wait');
  });
  it('honours an explicit pause', async () => {
    let t = 0;
    const pacer = createPacer({ budget: 100, windowMs: 60_000, now: () => t, sleep: async (ms) => { t += ms; } });
    pacer.pause(5000);
    await pacer.acquire(1, new AbortController().signal);
    assert.ok(t >= 5000);
  });
});

describe('pipeline', () => {
  it('caps and ranks: top lookups in rank order, captures only for the top URLs, hashes by payload weight', async () => {
    const h = harness();
    const emb2 = [emb(1, 'archive'), emb(2, 'executable'), emb(3, 'script'), emb(4, 'macro document'), emb(5, 'disk image'), emb(6, 'shortcut'), emb(7, 'executable'), emb(8, 'archive')];
    h.p.start(report(15, emb2));
    const s = await h.settle();
    const lookups = h.calls.filter((c) => c.kind === 'lookup').map((c) => c.arg);
    assert.deepEqual(lookups, Array.from({ length: PIPELINE.lookupTop }, (_, i) => `https://u${i}.example/p`));
    assert.deepEqual(h.calls.filter((c) => c.kind === 'capture').map((c) => c.arg).sort(), [0, 1, 2].map((i) => `https://u${i}.example/p`));
    assert.equal(h.calls.filter((c) => c.kind === 'hash').length, PIPELINE.hashTop);
    assert.equal(s.urls.length, 15, 'every URL stays listed');
    assert.equal(s.urls[12].lookup.status, 'idle', 'beyond the cap: a button, not a request');
    assert.equal(s.urls[12].capture.status, 'idle');
    const hashed = h.calls.filter((c) => c.kind === 'hash').map((c) => c.arg);
    assert.ok(hashed.includes(emb(2).sha256) && hashed.includes(emb(7).sha256), 'executables are first');
    assert.ok(!hashed.includes(emb(8).sha256) || !hashed.includes(emb(1).sha256) || hashed.length === 6);
    assert.deepEqual(rankEmbedded([emb(1, 'archive'), emb(2, 'executable'), emb(2, 'executable')]).map((f) => f.why), ['executable', 'archive'], 'ranked and de-duplicated by hash');
  });
  it('respects lane concurrency', async () => {
    const h = harness();
    h.p.start(report(12, [1, 2, 3, 4, 5, 6, 7].map((i) => emb(i))));
    await h.settle();
    assert.ok(h.maxIn.lookup <= PIPELINE.lookupConcurrency && h.maxIn.lookup >= 1);
    assert.ok(h.maxIn.capture <= PIPELINE.captureConcurrency);
    assert.ok(h.maxIn.hash <= PIPELINE.hashConcurrency);
  });
  it('keeps the cost in every rolling minute under the budget', async () => {
    const h = harness();
    h.p.start(report(15, [1, 2, 3, 4, 5, 6, 7, 8].map((i) => emb(i))));
    await h.settle();
    const costs = h.calls.map((c) => ({ at: c.at, c: COST[c.kind as keyof typeof COST] }));
    for (const e of costs) {
      const used = costs.filter((x) => x.at > e.at - 60_000 && x.at <= e.at).reduce((n, x) => n + x.c, 0);
      assert.ok(used <= PIPELINE.costPerMinute, `window ending ${e.at} spent ${used}`);
    }
    assert.ok(h.sleeps.length > 0, 'the pacer waited instead of bursting');
  });
  it('a first 429 pauses for Retry-After and retries; a second stops the automatic work visibly', async () => {
    let n = 0;
    const h = harness({
      lookup: async (u) => { n++; if (n === 1) throw Object.assign(new Error('Too many requests'), { status: 429, retryAfter: 7 }); return lookupOf(u); },
    });
    h.p.start(report(3));
    const s = await h.settle();
    assert.ok(h.sleeps.some((ms) => ms >= 7000), 'honoured Retry-After');
    assert.equal(s.urls.filter((u) => u.lookup.status === 'done').length, 3, 'the retry succeeded');

    const h2 = harness({ lookup: async () => { throw Object.assign(new Error('Too many requests'), { status: 429, retryAfter: 1 }); } });
    h2.p.start(report(6));
    const s2 = await h2.settle();
    assert.ok(s2.stopped && /request limit/i.test(s2.stopped));
    assert.ok(s2.urls.slice(0, 6).every((u) => u.lookup.status === 'skipped' || u.lookup.status === 'failed'));
    assert.ok(s2.urls.some((u) => u.lookup.status === 'skipped' && /limit/i.test((u.lookup as { reason: string }).reason)), 'each skipped URL says why');
  });
  it('caps a hostile Retry-After', async () => {
    const h = harness({ lookup: async () => { throw Object.assign(new Error('slow down'), { status: 429, retryAfter: 100000 }); } });
    h.p.start(report(1));
    await h.settle();
    assert.ok(Math.max(...h.sleeps) <= PIPELINE.maxPauseMs);
  });
  it('a skipped capture stops later automatic captures, each with the reason', async () => {
    let captureCalls = 0;
    const h = harness({ capture: async (u) => { captureCalls++; return captureOf(u, { status: 'skipped', reason: 'Per-client browser allowance used (6 per 10 minutes).' }); } });
    h.p.start(report(5));
    const s = await h.settle();
    const caps = s.urls.slice(0, 3).map((u) => u.capture);
    assert.equal(caps[0].status, 'done');
    assert.ok(caps.slice(1).every((c) => c.status === 'skipped' && /allowance/.test((c as { reason: string }).reason)));
    assert.equal(captureCalls, 1, 'no further browsers were requested');
  });
  it('does not capture a target the lookup says is out of scope', async () => {
    const h = harness({ lookup: async (u) => lookupOf(u, { signals: [{ id: 's', severity: 'info', source: 'scope', title: 'Internal address' }] as never }) });
    h.p.start(report(2));
    const s = await h.settle();
    assert.equal(h.calls.filter((c) => c.kind === 'capture').length, 0);
    assert.ok(s.urls[0].capture.status === 'skipped' && /not sent to external services/.test((s.urls[0].capture as { reason: string }).reason));
  });
  it('a failed lookup means no capture, visibly', async () => {
    const h = harness({ lookup: async () => { throw new Error('boom'); } });
    h.p.start(report(2));
    const s = await h.settle();
    assert.equal(s.urls[0].lookup.status, 'failed');
    assert.equal(s.urls[0].capture.status, 'skipped');
    assert.equal(h.calls.filter((c) => c.kind === 'capture').length, 0);
  });
  it('drops late results from a previous file', async () => {
    const gates: (() => void)[] = [];
    const h = harness({ lookup: (u) => new Promise<UrlLookup>((res) => { gates.push(() => res(lookupOf(u))); }) });
    h.p.start(report(3));
    await new Promise((r) => setTimeout(r, 20));
    const staleCount = gates.length;
    assert.ok(staleCount > 0);
    const second = report(2);
    second.urls = second.urls.map((u, i) => ({ ...u, url: `https://other${i}.example/` }));
    h.p.start(second);
    gates.slice(0, staleCount).forEach((g) => g()); // the first file's lookups answer late
    await new Promise((r) => setTimeout(r, 30));
    const s = h.p.getState();
    assert.ok(s.urls.every((u) => u.record.url.startsWith('https://other')));
    assert.ok(s.urls.every((u) => u.lookup.status !== 'done' || u.lookup.result.url.startsWith('https://other')), 'no result from the old file is attached');
    h.p.abort();
  });
  it('abort stops every lane, aborts in-flight requests and clears the state', async () => {
    const h = harness({ lookup: (u, s) => new Promise<UrlLookup>((res, rej) => { s.addEventListener('abort', () => rej(new DOMException('Aborted', 'AbortError'))); setTimeout(() => res(lookupOf(u)), 500); }) });
    h.p.start(report(8));
    await new Promise((r) => setTimeout(r, 15));
    const before = h.calls.length;
    h.p.abort();
    await new Promise((r) => setTimeout(r, 40));
    assert.ok(h.calls.slice(0, before).every((c) => c.aborted()));
    assert.equal(h.calls.length, before, 'nothing new was requested after abort');
    assert.equal(h.p.getState().urls.length, 0);
  });
  it('F-08: a capture slot whose lookup failed passes to the next candidate', async () => {
    const h = harness({ lookup: async (u) => { if (u === 'https://u0.example/p') throw new Error('boom'); return lookupOf(u); } });
    h.p.start(report(6));
    const s = await h.settle();
    const caps = h.calls.filter((c) => c.kind === 'capture').map((c) => c.arg);
    assert.deepEqual(caps, [1, 2, 3].map((i) => `https://u${i}.example/p`), 'three captures, the failed slot filled from u3');
    assert.equal(s.urls[0].capture.status, 'skipped');
    assert.match((s.urls[0].capture as { reason: string }).reason, /next link/);
  });
  it('F-08: lookups are spread across sites, with slots for hyperlinks', async () => {
    const same = (i: number): UrlRecord => ({ ...rec(i), url: `https://cdn.decoy.example/s${i}`, host: 'cdn.decoy.example', sources: [{ entry: 'f', kind: 'script' }] });
    const urls: UrlRecord[] = [...Array.from({ length: 12 }, (_, i) => same(i)), { ...rec(20, 10), url: 'https://real.example/login' }, { ...rec(21, 5), url: 'https://other.example/x', sources: [{ entry: 'f', kind: 'text' }] }];
    const picks = pickLookups(urls);
    assert.ok(picks.some((u) => u.url === 'https://real.example/login'), 'the hyperlink has a reserved slot');
    assert.ok(picks.some((u) => u.url === 'https://other.example/x'), 'another site gets a turn before the decoy site fills up');
    assert.equal(picks.length, PIPELINE.lookupTop);
  });
  it('F-10: a recipient-specific link is looked up but never captured automatically', async () => {
    const r = report(3);
    r.urls[0] = { ...r.urls[0], url: 'https://phish.example/login?token=abc123SECRETxyz' };
    const h = harness();
    h.p.start(r);
    const s = await h.settle();
    const caps = h.calls.filter((c) => c.kind === 'capture').map((c) => c.arg);
    assert.ok(!caps.includes(r.urls[0].url));
    assert.ok(h.calls.some((c) => c.kind === 'lookup' && c.arg === r.urls[0].url), 'the passive lookup still runs');
    assert.equal(s.urls[0].capture.status, 'skipped');
    assert.match((s.urls[0].capture as { reason: string }).reason, /one recipient/);
  });
  it('L-01: the Capture button captures nothing when its lookup fails', async () => {
    let lookups = 0;
    const h = harness({ lookup: async () => { lookups++; throw new Error('offline'); } });
    h.p.start(report(14));
    await h.settle();
    const before = lookups;
    await h.p.captureUrl('https://u12.example/p');
    assert.equal(lookups, before + 1, 'the lookup was tried first');
    assert.equal(h.calls.filter((c) => c.kind === 'capture').length, 0, 'and nothing was captured');
    const row = h.p.getState().urls.find((u) => u.record.url === 'https://u12.example/p')!;
    assert.equal(row.capture.status, 'skipped');
    assert.match((row.capture as { reason: string }).reason, /lookup did not finish/);
  });
  it('L-02: reloading a file does not get a fresh allowance (one pacer per page)', async () => {
    const h = harness();
    for (let i = 0; i < 5; i++) { h.p.start(report(10)); await new Promise((r) => setTimeout(r, 2)); }
    await h.settle();
    const costs = h.calls.map((c) => ({ at: c.at, c: COST[c.kind as keyof typeof COST] }));
    for (const e of costs) {
      const used = costs.filter((x) => x.at > e.at - 60_000 && x.at <= e.at).reduce((n, x) => n + x.c, 0);
      assert.ok(used <= PIPELINE.costPerMinute, `window ending ${e.at} spent ${used}`);
    }
  });
  it('manual Look up and Capture work beyond the caps and run the lookup first', async () => {
    const h = harness();
    h.p.start(report(14));
    await h.settle();
    const url = 'https://u12.example/p';
    const before = h.calls.length;
    await h.p.captureUrl(url);
    const added = h.calls.slice(before).map((c) => c.kind);
    assert.deepEqual(added, ['lookup', 'capture']);
    const row = h.p.getState().urls.find((u) => u.record.url === url)!;
    assert.equal(row.lookup.status, 'done');
    assert.equal(row.capture.status, 'done');
    h.p.abort();
  });
  it('only ever calls the injected lookup, capture and hash functions; no URL is fetched', async () => {
    const m = mockFetch([]);
    try {
      const h = harness();
      h.p.start(report(4, [emb(1)]));
      await h.settle();
      assert.equal(m.calls.length, 0);
    } finally { m.restore(); }
  });
});

describe('enrichment findings and overview', () => {
  const rows = (verdicts: UrlLookup['verdict'][], cred = false): UrlRow[] => verdicts.map((v, i) => ({
    record: rec(i), lookup: { status: 'done', result: lookupOf(`https://u${i}.example/p`, { verdict: v }) },
    capture: cred && i === 0 ? { status: 'done', result: captureOf(`https://u${i}.example/p`, { signals: [{ id: 'sandbox-form-cross-site', severity: 'high', source: 'sandbox', title: 't', group: 'sandbox-credential-form' }] as never }) } : { status: 'idle' },
  }));
  it('malicious, suspicious and credential-form results raise findings; clean ones add nothing', () => {
    const f = enrichmentFindings(rows(['malicious', 'suspicious', 'no_detections'], true), []);
    assert.deepEqual(f.map((x) => x.severity).sort(), ['high', 'high', 'medium']);
    assert.equal(enrichmentFindings(rows(['no_detections', 'unknown']), []).length, 0);
  });
  it('hash hits raise a finding', () => {
    const h: HashRow[] = [{ file: emb(1), lookup: { status: 'done', result: repOf('a'.repeat(64), 12) } }];
    assert.equal(enrichmentFindings([], h)[0].severity, 'high');
  });
  it('the overview line counts what was found and never calls clean results safe', () => {
    assert.match(overviewLine(14, rows(['malicious', 'suspicious', 'no_detections'], true), []), /^The file contains 14 URLs; 2 look malicious or suspicious; 1 rendered page shows a credential form\.$/);
    assert.match(overviewLine(3, rows(['no_detections']), []), /none flagged \(this does not make them safe\)/);
  });
  it('lists providers that did not answer', () => {
    const l = lookupOf('https://x.example/', { providers: [{ name: 'URLhaus', ok: true, ms: 1 }, { name: 'VirusTotal', ok: false, ms: 0, skipped: true, error: 'Request budget reached (4/min); retry in 20 s' }, { name: 'Pulsedive', ok: false, ms: 5, error: 'not configured' }] as never });
    const s = providerSummary(l);
    assert.equal(s.answered, 1);
    assert.deepEqual(s.notAnswered.map((n) => n.name), ['VirusTotal', 'Pulsedive']);
  });
});

describe('merging into the file score', () => {
  it('a macro document: the content finding replaces the static one once and the level stays high', async () => {
    const bin = cfb(vbaProject([{ name: 'M', code: 'Sub AutoOpen()\r\n Shell "cmd /c calc"\r\nEnd Sub' }]));
    const file = docx({ extra: [{ name: 'word/vbaProject.bin', data: bin }] });
    const base = await analyzeFile(file, 'a.docm');
    const rep = await run(file, 'a.docm');
    const merged = mergeContent(base, rep);
    assert.equal(merged.findings.filter((f) => f.title === 'Contains a VBA macro project').length, 1, 'one finding, not two');
    assert.ok(merged.score >= base.score);
    assert.equal(merged.level, 'high');
  });
  it('a clean document stays at "no findings" and the not-an-all-clear wording exists', async () => {
    const file = docx({ paragraphs: ['Hello'] });
    const merged = mergeContent(await analyzeFile(file, 'a.docx'), await run(file, 'a.docx'));
    assert.equal(merged.level, 'no-findings');
    assert.match(NOT_AN_ALL_CLEAR, /not an all-clear/);
  });
  it('mergeContent: supersedes, never lowers, flags incompleteness', async () => {
    const bytes = enc('Sub AutoOpen()\n');
    const a = await analyzeFile(bytes, 'x.txt');
    const rep = await run('hello', 'x.txt');
    const merged = mergeContent(a, { ...rep, complete: false, findings: [{ rule: 'r', severity: 'high', title: 'X', supersedes: ['No suspicious traits found by this static check'] }] });
    assert.ok(merged.score >= a.score);
    assert.ok(merged.findings.some((f) => /Analysis incomplete/.test(f.title)));
    const same = mergeContent(a, null);
    assert.equal(same.score, a.score);
    const extra = mergeContent(a, rep, [{ rule: 'url-enrichment', severity: 'medium', title: 'm' }]);
    assert.ok(extra.score >= a.score);
    assert.notEqual(extra.level, 'no-findings');
  });
});

describe('browser dependencies', () => {
  const stubWindow = () => { (globalThis as { window?: unknown }).window = { location: { origin: 'https://app.test' } }; };
  afterEach(() => { delete (globalThis as { window?: unknown }).window; });
  it('lookups are passive and the file\'s URL is never fetched by the browser', async () => {
    stubWindow();
    const { browserDeps } = await import('../src/lib/fileContentApi');
    const bodies: string[] = [];
    const m = mockFetch([
      (url) => (url.pathname === '/api/session' ? jsonRes({ ok: true, data: { token: 't', ttlSeconds: 900, expiresAt: Date.now() + 900_000 } }) : undefined),
      (url, init) => { if (url.pathname === '/api/url/lookup') { bodies.push(String(init?.body)); return jsonRes({ ok: true, data: lookupOf('https://evil.example/x') }); } },
      (url) => (url.pathname === '/api/file/hash' ? jsonRes({ ok: true, data: repOf(url.searchParams.get('hash') ?? '') }) : undefined),
    ]);
    try {
      const d = browserDeps();
      const ac = new AbortController();
      await d.lookup('https://evil.example/x?a=1', ac.signal);
      await d.hash('a'.repeat(64), ac.signal);
      assert.deepEqual(JSON.parse(bodies[0]), { q: 'https://evil.example/x?a=1', active: '0' });
      assert.ok(m.calls.every((c) => new URL(c).origin === 'https://app.test'), `only this app is called: ${m.calls.join(' ')}`);
    } finally { m.restore(); mock.restoreAll(); }
  });
});
