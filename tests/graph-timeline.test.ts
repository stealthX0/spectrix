/** T16: timeline events (shared/graph/query.ts) and the date range they drive on the filter. */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { makeEntity, makeEvidence, makeEdge } from '../shared/graph/ids';
import { filterGraph, timelineEvents } from '../shared/graph/query';

const AT = '2026-11-01T00:00:00.000Z';
const dom = makeEntity('domain', 'a.example')!;
const ip1 = makeEntity('ip', '192.0.2.1')!;
const ip2 = makeEntity('ip', '192.0.2.2')!;
const ns = makeEntity('domain', 'ns1.example.net')!;

const eOld = makeEdge(dom.id, 'resolves_to', ip1.id, [
  makeEvidence({ source: 'RIPEstat', basis: 'reported', collectedAt: AT, firstSeen: '2025-03-01T00:00:00.000Z', lastSeen: '2025-06-01T00:00:00.000Z' }),
]);
const eNew = makeEdge(dom.id, 'resolves_to', ip2.id, [
  makeEvidence({ source: 'urlscan.io', basis: 'reported', collectedAt: AT, firstSeen: '2026-02-01T00:00:00.000Z' }),
  makeEvidence({ source: 'RIPEstat', basis: 'reported', collectedAt: AT, firstSeen: '2025-05-01T00:00:00.000Z', lastSeen: '2026-03-01T00:00:00.000Z' }),
]);
const eUndated = makeEdge(dom.id, 'nameserver', ns.id, [makeEvidence({ source: 'DNS', basis: 'observed', collectedAt: AT })]);
const G = {
  entities: Object.fromEntries([dom, ip1, ip2, ns].map((e) => [e.id, e])),
  edges: Object.fromEntries([eNew, eUndated, eOld].map((e) => [e.id, e])),
};

describe('timelineEvents', () => {
  it('returns one event per non-null evidence date, oldest first', () => {
    assert.deepEqual(timelineEvents(G), [
      { at: '2025-03-01T00:00:00.000Z', kind: 'firstSeen', edgeId: eOld.id, source: 'RIPEstat' },
      { at: '2025-05-01T00:00:00.000Z', kind: 'firstSeen', edgeId: eNew.id, source: 'RIPEstat' },
      { at: '2025-06-01T00:00:00.000Z', kind: 'lastSeen', edgeId: eOld.id, source: 'RIPEstat' },
      { at: '2026-02-01T00:00:00.000Z', kind: 'firstSeen', edgeId: eNew.id, source: 'urlscan.io' },
      { at: '2026-03-01T00:00:00.000Z', kind: 'lastSeen', edgeId: eNew.id, source: 'RIPEstat' },
    ]);
  });

  it('has no event for evidence without dates, and none for an empty graph', () => {
    assert.ok(timelineEvents(G).every((e) => e.edgeId !== eUndated.id));
    assert.deepEqual(timelineEvents({ entities: {}, edges: {} }), []);
  });

  it('orders by instant, not by text, and skips dates that do not parse', () => {
    const e = makeEdge(dom.id, 'resolves_to', ip1.id, [
      makeEvidence({ source: 'A', basis: 'reported', collectedAt: AT, firstSeen: '2026-01-01T01:00:00+02:00', lastSeen: 'not a date' }),
      makeEvidence({ source: 'B', basis: 'reported', collectedAt: AT, firstSeen: '2025-12-31T23:30:00Z' }),
    ]);
    const events = timelineEvents({ entities: {}, edges: { [e.id]: e } });
    assert.deepEqual(events.map((x) => x.source), ['A', 'B']);
  });

  it('does not mutate the graph', () => {
    const copy = structuredClone(G);
    timelineEvents(G);
    assert.deepEqual(G, copy);
  });
});

describe('a range dragged on the timeline', () => {
  it('keeps the edges with evidence inside the range of two events', () => {
    const events = timelineEvents(G);
    const g = filterGraph(G, { from: events[0].at, to: events[2].at });
    assert.deepEqual(Object.keys(g.edges).sort(), [eNew.id, eOld.id].sort());
    assert.ok(!g.entities[ns.id]);
  });

  it('drops edges seen only outside the range', () => {
    const g = filterGraph(G, { from: '2026-01-01T00:00:00.000Z', to: '2026-02-15T00:00:00.000Z' });
    assert.deepEqual(Object.keys(g.edges), [eNew.id]);
    assert.deepEqual(Object.keys(g.entities).sort(), [dom.id, ip2.id].sort());
  });
});
