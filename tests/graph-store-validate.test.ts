/** Stored investigations are re-validated when they are read back (loadInvestigation in src/lib/graphStore.ts). */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { makeEntity } from '../shared/graph/ids';
import { memoryGraphStore, loadInvestigation } from '../src/lib/graphStore';

const AT = '2026-06-01T00:00:00.000Z';
const dom = makeEntity('domain', 'example.com')!;
const ip = makeEntity('ip', '192.0.2.1')!;
const record = (over: Record<string, unknown> = {}) => ({
  schemaVersion: 1, id: 'a', title: 'A', seed: { kind: 'domain', value: 'example.com' }, createdAt: AT, updatedAt: AT,
  graph: { entities: { [dom.id]: dom, [ip.id]: ip }, edges: {} }, steps: [], notes: '', ...over,
});

describe('loadInvestigation re-validates what the store returns', () => {
  it('returns a valid record unchanged', async () => {
    const store = memoryGraphStore();
    await store.put(record() as never);
    assert.deepEqual(await loadInvestigation('a', store), record());
  });

  it('drops unknown fields and entities that do not hold together', async () => {
    const store = memoryGraphStore();
    const damaged = record({ body: 'raw email body' }) as Record<string, any>;
    damaged.graph.entities[ip.id] = { ...ip, value: '198.51.100.9', html: '<script>' };
    await store.put(damaged as never);
    const out = (await loadInvestigation('a', store)) as Record<string, any>;
    assert.equal(out.body, undefined);
    assert.deepEqual(Object.keys(out.graph.entities), [dom.id]);
  });

  it('returns null for a record that is not an investigation', async () => {
    const store = memoryGraphStore();
    await store.put(record({ schemaVersion: 2 }) as never);
    assert.equal(await loadInvestigation('a', store), null);
    await store.put(record({ id: 'b', seed: { kind: 'nonsense', value: 'x' } }) as never);
    assert.equal(await loadInvestigation('b', store), null);
  });
});
