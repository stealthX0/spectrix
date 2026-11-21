/** T8: investigation storage (src/lib/graphStore.ts), exercised through the in-memory store. */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { makeEntity, makeEvidence, makeEdge } from '../shared/graph/ids';
import {
  memoryGraphStore, GRAPH_SAVE_ENABLED_DEFAULT, GRAPH_SAVE_ENABLED_KEY, saveInvestigation, loadInvestigation, listInvestigations,
  deleteInvestigation, clearInvestigations, sharedIndex,
} from '../src/lib/graphStore';

const AT = '2026-06-01T00:00:00.000Z';
const dom = makeEntity('domain', 'example.com')!;
const ip = makeEntity('ip', '192.0.2.1')!;
const other = makeEntity('ip', '198.51.100.7')!;

const inv = (id: string, entities: { id: string }[], updatedAt = AT) => {
  const edges = entities.length >= 2 ? [{ ...makeEdge(entities[0].id, 'resolves_to', entities[1].id, [makeEvidence({ source: 'DNS', basis: 'observed', reliability: 'high', collectedAt: AT })]), confidence: 0.9 }] : [];
  return {
    schemaVersion: 1 as const, id, title: `Investigation ${id}`, seed: { kind: 'domain' as const, value: 'example.com' },
    createdAt: AT, updatedAt,
    graph: { entities: Object.fromEntries(entities.map((e) => [e.id, e])), edges: Object.fromEntries(edges.map((e) => [e.id, e])) },
    steps: [], notes: '',
  } as never;
};
const flagsOf = (values: Record<string, unknown> = {}) => ({
  read: <T,>(key: string, fallback: T): T => (key in values ? (values[key] as T) : fallback),
  write: (key: string, value: unknown) => void (values[key] = value),
});
const on = () => flagsOf({ [GRAPH_SAVE_ENABLED_KEY]: true });
const unset = () => flagsOf();
const off = () => flagsOf({ [GRAPH_SAVE_ENABLED_KEY]: false });

describe('memory store through the wrappers', () => {
  it('round-trips an investigation', async () => {
    const store = memoryGraphStore();
    const a = inv('a', [dom, ip]);
    assert.equal(await saveInvestigation(a, { store, flags: on() }), true);
    assert.deepEqual(await loadInvestigation('a', store), a);
    assert.equal(await loadInvestigation('missing', store), null);
  });

  it('lists summaries, newest first', async () => {
    const store = memoryGraphStore();
    await saveInvestigation(inv('old', [dom], '2026-05-01T00:00:00.000Z'), { store, flags: on() });
    await saveInvestigation(inv('new', [dom, ip], '2026-06-01T00:00:00.000Z'), { store, flags: on() });
    const list = await listInvestigations(store);
    assert.deepEqual(list.map((s) => s.id), ['new', 'old']);
    assert.deepEqual(list[0], { id: 'new', title: 'Investigation new', seed: { kind: 'domain', value: 'example.com' }, updatedAt: '2026-06-01T00:00:00.000Z', entityCount: 2, edgeCount: 1 });
    assert.equal(list[1].entityCount, 1);
    assert.equal(list[1].edgeCount, 0);
  });

  it('replaces an investigation saved under the same id', async () => {
    const store = memoryGraphStore();
    await saveInvestigation(inv('a', [dom, ip]), { store, flags: on() });
    await saveInvestigation(inv('a', [dom]), { store, flags: on() });
    assert.equal((await listInvestigations(store)).length, 1);
    assert.deepEqual(await store.investigationsFor(ip.id), []);
    assert.deepEqual(await store.investigationsFor(dom.id), ['a']);
  });

  it('indexes entities across investigations', async () => {
    const store = memoryGraphStore();
    await saveInvestigation(inv('a', [dom, ip]), { store, flags: on() });
    await saveInvestigation(inv('b', [ip, other]), { store, flags: on() });
    assert.deepEqual((await store.investigationsFor(ip.id)).sort(), ['a', 'b']);
    assert.deepEqual(await store.investigationsFor(dom.id), ['a']);
    assert.deepEqual(await store.investigationsFor('ip:203.0.113.99'), []);
    const index = await sharedIndex(store);
    assert.deepEqual([...index[ip.id]].sort(), ['a', 'b']);
    assert.deepEqual(index[other.id], ['b']);
  });

  it('delete removes the investigation and its index rows', async () => {
    const store = memoryGraphStore();
    await saveInvestigation(inv('a', [dom, ip]), { store, flags: on() });
    await saveInvestigation(inv('b', [ip, other]), { store, flags: on() });
    assert.equal(await deleteInvestigation('b', store), true);
    assert.equal(await loadInvestigation('b', store), null);
    assert.deepEqual((await listInvestigations(store)).map((s) => s.id), ['a']);
    assert.deepEqual(await store.investigationsFor(ip.id), ['a']);
    assert.deepEqual(await store.investigationsFor(other.id), []);
    const index = await sharedIndex(store);
    assert.deepEqual(index[other.id] ?? [], []);
    assert.deepEqual(index[ip.id], ['a']);
  });

  it('clear removes everything', async () => {
    const store = memoryGraphStore();
    await saveInvestigation(inv('a', [dom, ip]), { store, flags: on() });
    assert.equal(await clearInvestigations(store), true);
    assert.deepEqual(await listInvestigations(store), []);
    assert.deepEqual(await store.investigationsFor(dom.id), []);
    assert.deepEqual(Object.values(await sharedIndex(store)).flat(), []);
  });

  it('stores a copy, not the caller’s object', async () => {
    const store = memoryGraphStore();
    const a = inv('a', [dom, ip]) as { title: string };
    await saveInvestigation(a as never, { store, flags: on() });
    a.title = 'changed afterwards';
    assert.equal((await loadInvestigation('a', store))!.title, 'Investigation a');
  });

  it('two memory stores are independent', async () => {
    const one = memoryGraphStore();
    await saveInvestigation(inv('a', [dom]), { store: one, flags: on() });
    assert.deepEqual(await listInvestigations(memoryGraphStore()), []);
  });
});

describe('the save switch', () => {
  it('saves when switched on', async () => {
    const store = memoryGraphStore();
    assert.equal(await saveInvestigation(inv('a', [dom]), { store, flags: on() }), true);
    assert.equal((await store.list()).length, 1);
  });

  it('writes nothing when switched off', async () => {
    const store = memoryGraphStore();
    assert.equal(await saveInvestigation(inv('a', [dom, ip]), { store, flags: off() }), false);
    assert.deepEqual(await store.list(), []);
    assert.equal(await store.get('a'), null);
    assert.deepEqual(await store.investigationsFor(dom.id), []);
  });

  it('uses the agreed storage key', () => {
    assert.equal(GRAPH_SAVE_ENABLED_KEY, 'spectrix.graph.save.enabled');
  });

  it('saves nothing until saving is switched on (off by default)', async () => {
    assert.equal(GRAPH_SAVE_ENABLED_DEFAULT, false);
    const store = memoryGraphStore();
    assert.equal(await saveInvestigation(inv('a', [dom]), { store, flags: unset() }), false);
    assert.deepEqual(await store.list(), []);
  });
});

describe('a broken store never throws into the UI', () => {
  const rejecting = () => {
    const boom = async () => { throw new Error('IndexedDB is unavailable'); };
    return { list: boom, get: boom, put: boom, delete: boom, clear: boom, investigationsFor: boom, entityIndex: boom } as never;
  };
  const throwing = () => {
    const boom = () => { throw new Error('IndexedDB is blocked'); };
    return { list: boom, get: boom, put: boom, delete: boom, clear: boom, investigationsFor: boom, entityIndex: boom } as never;
  };

  for (const [name, make] of [['rejecting', rejecting], ['throwing', throwing]] as const) {
    it(`survives a ${name} store`, async () => {
      const store = make();
      assert.equal(await saveInvestigation(inv('a', [dom]), { store, flags: on() }), false);
      assert.equal(await loadInvestigation('a', store), null);
      assert.deepEqual(await listInvestigations(store), []);
      assert.equal(await deleteInvestigation('a', store), false);
      assert.equal(await clearInvestigations(store), false);
      assert.deepEqual(await sharedIndex(store), {});
    });
  }
});
