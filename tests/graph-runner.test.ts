/** T6: the step runner (src/pages/investigate/runner.ts): concurrency, retry, failures, skips and fallback. */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { makeEntity, makeStep } from '../shared/graph/ids';
import { runSteps } from '../src/pages/investigate/runner';

const NOW = Date.parse('2026-06-01T12:00:00Z');
const AT = new Date(NOW).toISOString();
const seed = makeEntity('domain', 'example.com')!;
const startGraph = () => ({ entities: { [seed.id]: structuredClone(seed) }, edges: {} });
const tick = (ms = 5) => new Promise<void>((r) => setTimeout(r, ms));

type Call = { path: string; opts?: { params?: Record<string, string>; method?: string; body?: unknown } };
const apiError = (status: number, code: string, retryAfter: number | null, message = `${code} error`) => Object.assign(new Error(message), { status, code, retryAfter });

const step = (n: number | string, over: Record<string, unknown> = {}) => ({
  id: `src${n}:${seed.id}`, label: `Source ${n}`, sourceId: `src${n}`, path: `/api/test/${n}`, method: 'GET' as const,
  params: { q: 'example.com' }, normalizer: 'dns' as const, active: false, costly: false, ...over,
});

/** A normalizer stand-in: one new entity per response and one complete step. */
const normalize = (_key: string, data: unknown, ctx: { collectedAt: string }) => {
  const tag = String((data as { tag: string }).tag);
  return {
    entities: [makeEntity('malware', `family ${tag}`)!],
    edges: [],
    steps: [makeStep({ id: `ok:${tag}`, label: `Provider ${tag}`, source: 'Test', status: 'complete', at: ctx.collectedAt, entityId: seed.id })],
  };
};

function harness(handler: (call: Call, n: number) => Promise<unknown> | unknown) {
  const calls: Call[] = [];
  const sleeps: number[] = [];
  const ctxs: { collectedAt: string }[] = [];
  const deps = {
    api: async (path: string, opts?: Call['opts']) => {
      calls.push({ path, opts });
      const data = await handler({ path, opts }, calls.length);
      return { data, cached: false };
    },
    normalize: (key: string, data: unknown, ctx: { collectedAt: string }) => {
      ctxs.push(ctx);
      return normalize(key, data, ctx);
    },
    now: () => NOW,
    sleep: async (ms: number) => void sleeps.push(ms),
  };
  return { calls, sleeps, ctxs, deps: deps as never };
}
const tagOf = (call: Call) => ({ tag: call.path.split('/').pop() });

describe('runSteps: success', () => {
  it('normalizes, merges and stamps the entity', async () => {
    const h = harness((c) => tagOf(c));
    const before = startGraph();
    const r = await runSteps(before, seed.id, [step(1)], h.deps);
    assert.deepEqual(h.calls.map((c) => c.path), ['/api/test/1']);
    assert.deepEqual(h.calls[0].opts?.params, { q: 'example.com' });
    assert.ok(r.graph.entities['malware:family 1']);
    assert.equal(r.graph.entities[seed.id].expanded.src1, AT);
    assert.deepEqual(h.ctxs, [{ collectedAt: AT }]);
    assert.deepEqual(r.steps.map((s) => [s.id, s.status]), [['ok:1', 'complete']]);
    assert.deepEqual(before, startGraph(), 'input graph is not mutated');
  });

  it('sends a POST body', async () => {
    const h = harness((c) => tagOf(c));
    const body = { headers: 'From: a@example.com' };
    await runSteps(startGraph(), null, [step('p', { method: 'POST', params: undefined, body })], h.deps);
    assert.equal(h.calls[0].opts?.method, 'POST');
    assert.deepEqual(h.calls[0].opts?.body, body);
  });

  it('accepts a null entity id', async () => {
    const h = harness((c) => tagOf(c));
    const r = await runSteps(startGraph(), null, [step(1)], h.deps);
    assert.ok(r.graph.entities['malware:family 1']);
    assert.deepEqual(r.graph.entities[seed.id].expanded, {});
  });

  it('returns the graph unchanged for no steps', async () => {
    const h = harness(() => ({}));
    const r = await runSteps(startGraph(), seed.id, [], h.deps);
    assert.deepEqual(r, { graph: startGraph(), steps: [] });
    assert.equal(h.calls.length, 0);
  });
});

describe('runSteps: concurrency', () => {
  const run = async (concurrency?: number) => {
    let inFlight = 0;
    let max = 0;
    const h = harness(async (c) => {
      inFlight++;
      max = Math.max(max, inFlight);
      await tick();
      inFlight--;
      return tagOf(c);
    });
    const deps = concurrency === undefined ? h.deps : ({ ...(h.deps as object), concurrency } as never);
    const r = await runSteps(startGraph(), seed.id, [1, 2, 3, 4, 5, 6, 7].map((n) => step(n)), deps);
    return { max, r, calls: h.calls.length };
  };

  it('runs at most 3 calls at once by default', async () => {
    const { max, r, calls } = await run();
    assert.equal(max, 3);
    assert.equal(calls, 7);
    assert.equal(r.steps.length, 7);
    for (const n of [1, 2, 3, 4, 5, 6, 7]) {
      assert.ok(r.graph.entities[`malware:family ${n}`], `entity ${n}`);
      assert.equal(r.graph.entities[seed.id].expanded[`src${n}`], AT);
    }
  });

  it('honours a custom limit', async () => {
    assert.equal((await run(1)).max, 1);
  });
});

describe('runSteps: retry on 429', () => {
  it('waits for Retry-After and retries once', async () => {
    const h = harness((c, n) => {
      if (n === 1) throw apiError(429, 'RATE_LIMITED', 2);
      return tagOf(c);
    });
    const r = await runSteps(startGraph(), seed.id, [step(1)], h.deps);
    assert.deepEqual(h.sleeps, [2000]);
    assert.equal(h.calls.length, 2);
    assert.deepEqual(r.steps.map((s) => s.status), ['complete']);
    assert.equal(r.graph.entities[seed.id].expanded.src1, AT);
  });

  it('gives up after one retry', async () => {
    const h = harness(() => { throw apiError(429, 'RATE_LIMITED', 1, 'Rate limit exceeded.'); });
    const r = await runSteps(startGraph(), seed.id, [step(1)], h.deps);
    assert.equal(h.calls.length, 2);
    assert.deepEqual(h.sleeps, [1000]);
    assert.deepEqual(r.steps.map((s) => [s.id, s.status, s.detail]), [[`src1:${seed.id}`, 'failed', 'Rate limit exceeded.']]);
  });

  it('does not retry without Retry-After or with a long one', async () => {
    for (const retryAfter of [null, 120]) {
      const h = harness(() => { throw apiError(429, 'RATE_LIMITED', retryAfter); });
      const r = await runSteps(startGraph(), seed.id, [step(1)], h.deps);
      assert.equal(h.calls.length, 1, String(retryAfter));
      assert.deepEqual(h.sleeps, [], String(retryAfter));
      assert.equal(r.steps[0].status, 'failed');
    }
  });
});

describe('runSteps: failures and skips', () => {
  it('turns an error into a failed step and leaves the graph alone', async () => {
    const h = harness(() => { throw apiError(502, 'UPSTREAM_ERROR', null, 'Upstream timed out.'); });
    const r = await runSteps(startGraph(), seed.id, [step(1)], h.deps);
    assert.deepEqual(r.steps, [{ id: `src1:${seed.id}`, label: 'Source 1', source: 'src1', status: 'failed', result: null, detail: 'Upstream timed out.', entityId: seed.id, at: AT }]);
    assert.deepEqual(r.graph, startGraph());
    assert.equal(h.calls.length, 1);
  });

  it('handles a plain Error', async () => {
    const h = harness(() => { throw new Error('boom'); });
    const r = await runSteps(startGraph(), seed.id, [step(1)], h.deps);
    assert.deepEqual(r.steps.map((s) => [s.status, s.detail]), [['failed', 'boom']]);
  });

  it('one failure does not stop the other steps', async () => {
    const h = harness((c) => {
      if (c.path.endsWith('/2')) throw apiError(500, 'INTERNAL', null);
      return tagOf(c);
    });
    const r = await runSteps(startGraph(), seed.id, [step(1), step(2), step(3)], h.deps);
    assert.deepEqual(r.steps.map((s) => s.status).sort(), ['complete', 'complete', 'failed']);
    assert.ok(r.graph.entities['malware:family 1']);
    assert.ok(r.graph.entities['malware:family 3']);
    assert.equal(r.graph.entities[seed.id].expanded.src2, undefined);
  });

  it('an unconfigured source is skipped, not failed', async () => {
    const h = harness(() => { throw apiError(503, 'NOT_CONFIGURED', null, 'UserCheck is not configured.'); });
    const r = await runSteps(startGraph(), seed.id, [step(1)], h.deps);
    assert.deepEqual(r.steps.map((s) => [s.id, s.status, s.detail]), [[`src1:${seed.id}`, 'skipped', 'UserCheck is not configured.']]);
    assert.equal(r.graph.entities[seed.id].expanded.src1, undefined);
  });

  it('a spent provider budget is skipped without a retry', async () => {
    const h = harness(() => { throw apiError(429, 'PROVIDER_BUDGET', null, 'IPQualityScore budget reached.'); });
    const r = await runSteps(startGraph(), seed.id, [step(1)], h.deps);
    assert.equal(h.calls.length, 1);
    assert.deepEqual(r.steps.map((s) => [s.status, s.detail]), [['skipped', 'IPQualityScore budget reached.']]);
  });
});

describe('runSteps: fallback', () => {
  const withFallback = () => step('ipqs', {
    sourceId: 'email-reputation', id: 'email-reputation:x', path: '/api/email/ipqs',
    fallback: step('uc', { sourceId: 'email-reputation', id: 'email-reputation:x:fallback', path: '/api/email/usercheck', label: 'UserCheck' }),
  });

  it('runs the fallback when the first choice is not configured', async () => {
    const h = harness((c) => {
      if (c.path === '/api/email/ipqs') throw apiError(503, 'NOT_CONFIGURED', null, 'IPQualityScore is not configured.');
      return { tag: 'uc' };
    });
    const r = await runSteps(startGraph(), seed.id, [withFallback()], h.deps);
    assert.deepEqual(h.calls.map((c) => c.path), ['/api/email/ipqs', '/api/email/usercheck']);
    assert.deepEqual(r.steps.map((s) => [s.id, s.status]), [['email-reputation:x', 'skipped'], ['ok:uc', 'complete']]);
    assert.ok(r.graph.entities['malware:family uc']);
    assert.equal(r.graph.entities[seed.id].expanded['email-reputation'], AT);
  });

  it('runs the fallback after a failure too', async () => {
    const h = harness((c) => {
      if (c.path === '/api/email/ipqs') throw apiError(502, 'UPSTREAM_ERROR', null, 'IPQS failed.');
      return { tag: 'uc' };
    });
    const r = await runSteps(startGraph(), seed.id, [withFallback()], h.deps);
    assert.deepEqual(r.steps.map((s) => [s.id, s.status]), [['email-reputation:x', 'failed'], ['ok:uc', 'complete']]);
  });

  it('records both steps when the fallback fails as well', async () => {
    const h = harness((c) => {
      if (c.path === '/api/email/ipqs') throw apiError(429, 'PROVIDER_BUDGET', null, 'IPQS budget reached.');
      throw apiError(503, 'NOT_CONFIGURED', null, 'UserCheck is not configured.');
    });
    const r = await runSteps(startGraph(), seed.id, [withFallback()], h.deps);
    assert.deepEqual(r.steps.map((s) => [s.id, s.label, s.status]), [['email-reputation:x', 'Source ipqs', 'skipped'], ['email-reputation:x:fallback', 'UserCheck', 'skipped']]);
    assert.equal(r.graph.entities[seed.id].expanded['email-reputation'], undefined);
  });

  it('does not call the fallback when the first choice succeeds', async () => {
    const h = harness(() => ({ tag: 'ipqs' }));
    const r = await runSteps(startGraph(), seed.id, [withFallback()], h.deps);
    assert.deepEqual(h.calls.map((c) => c.path), ['/api/email/ipqs']);
    assert.deepEqual(r.steps.map((s) => s.id), ['ok:ipqs']);
  });
});
