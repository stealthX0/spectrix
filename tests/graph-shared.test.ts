/** T9: indicators shared between investigations (sharedEntities in shared/graph/query.ts, fed by the store index). */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { makeEntity } from '../shared/graph/ids';
import { sharedEntities } from '../shared/graph/query';
import { GRAPH_SAVE_ENABLED_KEY, memoryGraphStore, saveInvestigation, deleteInvestigation, sharedIndex } from '../src/lib/graphStore';

const AT = '2026-06-01T00:00:00.000Z';
const dom = makeEntity('domain', 'example.com')!;
const ip = makeEntity('ip', '192.0.2.1')!;
const other = makeEntity('domain', 'other.example')!;
const third = makeEntity('hash', 'a'.repeat(64))!;

const graphOf = (entities: { id: string }[]) => ({ entities: Object.fromEntries(entities.map((e) => [e.id, e])), edges: {} }) as never;
const inv = (id: string, entities: { id: string }[]) => ({
  schemaVersion: 1 as const, id, title: id, seed: { kind: 'domain' as const, value: 'example.com' }, createdAt: AT, updatedAt: AT, graph: graphOf(entities), steps: [], notes: '',
}) as never;
// Saving switched on (it is off by default).
const flags = { read: <T,>(k: string, fallback: T): T => (k === GRAPH_SAVE_ENABLED_KEY ? (true as T) : fallback), write: () => {} };

describe('sharedEntities', () => {
  it('lists the other investigations per entity', () => {
    const index = { [dom.id]: ['a'], [ip.id]: ['a', 'b', 'c'], [other.id]: ['b'] };
    assert.deepEqual(sharedEntities('a', graphOf([dom, ip]), index), { [ip.id]: ['b', 'c'] });
    assert.deepEqual(sharedEntities('b', graphOf([ip, other]), index), { [ip.id]: ['a', 'c'] });
  });

  it('omits entities that are not shared or not in the graph', () => {
    const index = { [dom.id]: ['a'], [other.id]: ['b'] };
    assert.deepEqual(sharedEntities('a', graphOf([dom, third]), index), {});
    assert.deepEqual(sharedEntities('a', graphOf([dom]), {}), {});
  });

  it('works for an investigation that is not in the index yet', () => {
    assert.deepEqual(sharedEntities('new', graphOf([ip]), { [ip.id]: ['a'] }), { [ip.id]: ['a'] });
  });
});

describe('shared indicators end to end', () => {
  it('are detected across two investigations and cleared after one is deleted', async () => {
    const store = memoryGraphStore();
    await saveInvestigation(inv('a', [dom, ip]), { store, flags });
    await saveInvestigation(inv('b', [ip, other]), { store, flags });

    const graphA = graphOf([dom, ip]);
    assert.deepEqual(sharedEntities('a', graphA, await sharedIndex(store)), { [ip.id]: ['b'] });
    assert.deepEqual(sharedEntities('b', graphOf([ip, other]), await sharedIndex(store)), { [ip.id]: ['a'] });

    await deleteInvestigation('b', store);
    assert.deepEqual(sharedEntities('a', graphA, await sharedIndex(store)), {});
  });
});
