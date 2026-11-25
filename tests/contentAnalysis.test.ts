import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { runContentAnalysis, type WorkerLike } from '../src/lib/contentAnalysis';
import { MAX_LOCAL_BYTES } from '../src/lib/fileApi';
import { MAX_LOCAL_BYTES as SHARED } from '../shared/fileContent/limits';
import { analyzeContent } from '../shared/fileContent/analyze';
import { enc } from './contentFixtures';

/** A fake worker: `behave` decides what it does when it receives the job. */
const fake = (behave: (self: FakeWorker, msg: { bytes?: Uint8Array; name: string }) => void) => {
  const w: FakeWorker = { terminated: false, onmessage: null, onerror: null, postMessage(m) { behave(w, m as never); }, terminate() { this.terminated = true; } };
  return w;
};
type FakeWorker = WorkerLike & { terminated: boolean };

describe('content analysis runner', () => {
  it('returns the report and terminates the worker; progress is forwarded', async () => {
    const progress: number[] = [];
    const w = fake((self, m) => {
      self.onmessage?.({ data: { type: 'progress', files: 3, entry: 'a' } });
      analyzeContent(m.bytes!, m.name).then((report) => self.onmessage?.({ data: { type: 'done', report } }));
    });
    const r = await runContentAnalysis(enc('hello http://x.example/a'), 'a.txt', { createWorker: () => w, onProgress: (p) => progress.push(p.files) });
    assert.equal(r.status, 'done');
    assert.ok(r.status === 'done' && r.report.urls.length === 1);
    assert.deepEqual(progress, [3]);
    assert.ok(w.terminated);
  });
  it('a worker that never answers is terminated at the hard timeout', async () => {
    const w = fake(() => { /* hangs */ });
    const t0 = Date.now();
    const r = await runContentAnalysis(enc('x'), 'a.txt', { createWorker: () => w, timeoutMs: 30 });
    assert.equal(r.status, 'timeout');
    assert.ok(w.terminated);
    assert.ok(Date.now() - t0 < 1000);
  });
  it('cancel terminates the worker and a late answer is ignored', async () => {
    const ac = new AbortController();
    let late: (() => void) | null = null;
    const w = fake((self) => { late = () => self.onmessage?.({ data: { type: 'done', report: {} } }); });
    const p = runContentAnalysis(enc('x'), 'a.txt', { createWorker: () => w, signal: ac.signal });
    ac.abort();
    assert.equal((await p).status, 'cancelled');
    assert.ok(w.terminated);
    (late as (() => void) | null)?.();
  });
  it('an already-cancelled signal never starts a worker', async () => {
    const ac = new AbortController(); ac.abort();
    let started = false;
    const r = await runContentAnalysis(enc('x'), 'a.txt', { createWorker: () => { started = true; return fake(() => {}); }, signal: ac.signal });
    assert.equal(r.status, 'cancelled');
    assert.equal(started, false);
  });
  it('worker errors and crashes are reported, not thrown', async () => {
    const a = await runContentAnalysis(enc('x'), 'a.txt', { createWorker: () => fake((s) => s.onmessage?.({ data: { type: 'error', message: 'bad' } })) });
    assert.deepEqual(a, { status: 'failed', message: 'bad' });
    const b = await runContentAnalysis(enc('x'), 'a.txt', { createWorker: () => fake((s) => s.onerror?.({ message: 'crash' })) });
    assert.equal(b.status, 'failed');
    const c = await runContentAnalysis(enc('x'), 'a.txt', { createWorker: () => { throw new Error('no workers'); } });
    assert.equal(c.status, 'failed');
  });
  it('the local size limit is one definition shared with the File page', () => {
    assert.equal(MAX_LOCAL_BYTES, SHARED);
    assert.equal(SHARED, 100 * 1024 * 1024);
  });
});
