/** T7: graph queries (shared/graph/query.ts): filters, shortest path and bundling. */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { makeEntity, makeEvidence, makeEdge } from '../shared/graph/ids';
import { filterGraph, shortestPath, bundle } from '../shared/graph/query';

const OLD = '2024-01-01T00:00:00.000Z';
type Rel = Parameters<typeof makeEdge>[1];
const edge = (from: string, rel: Rel, to: string, confidence: number, ev: Record<string, unknown>) =>
  ({ ...makeEdge(from, rel, to, [makeEvidence({ source: 'DNS', basis: 'observed', reliability: 'high', collectedAt: OLD, ...ev })]), confidence });
const graphOf = (entities: { id: string }[], edges: { id: string }[]) =>
  ({ entities: Object.fromEntries(entities.map((e) => [e.id, e])), edges: Object.fromEntries(edges.map((e) => [e.id, e])) }) as never;

const url = makeEntity('url', 'https://a.example/x')!;
const dom = makeEntity('domain', 'a.example')!;
const ip = makeEntity('ip', '192.0.2.1')!;
const ns = makeEntity('domain', 'ns1.example.net')!;
const asn = makeEntity('asn', 'AS64500')!;
const lone = makeEntity('hash', 'a'.repeat(64))!;

const eHost = edge(url.id, 'hosted_on', dom.id, 0.4, { source: 'Spectrix', basis: 'inferred' });
const eRes = edge(dom.id, 'resolves_to', ip.id, 0.9, { source: 'DNS', firstSeen: '2026-01-01T00:00:00.000Z', lastSeen: '2026-02-01T00:00:00.000Z' });
const eNs = edge(dom.id, 'nameserver', ns.id, 0.7, { source: 'RDAP', basis: 'reported' });
const eAsn = edge(ip.id, 'announced_by', asn.id, 0.5, { source: 'ipapi.is', basis: 'reported', reliability: 'medium', collectedAt: '2025-06-01T00:00:00.000Z' });
const G = graphOf([url, dom, ip, ns, asn, lone], [eHost, eRes, eNs, eAsn]);
const keys = (o: object) => Object.keys(o).sort();

describe('filterGraph', () => {
  it('returns the graph unchanged for an empty filter', () => {
    assert.deepEqual(filterGraph(G, {}), G);
  });

  it('filters by relation and keeps only the endpoints', () => {
    const g = filterGraph(G, { relations: ['resolves_to'] });
    assert.deepEqual(keys(g.edges), [eRes.id]);
    assert.deepEqual(keys(g.entities), [dom.id, ip.id].sort());
  });

  it('filters by source', () => {
    assert.deepEqual(keys(filterGraph(G, { sources: ['RDAP'] }).edges), [eNs.id]);
    assert.deepEqual(keys(filterGraph(G, { sources: ['RDAP', 'DNS'] }).edges), [eNs.id, eRes.id].sort());
    assert.deepEqual(keys(filterGraph(G, { sources: ['Nobody'] }).edges), []);
  });

  it('filters by minimum confidence', () => {
    assert.deepEqual(keys(filterGraph(G, { minConfidence: 0.6 }).edges), [eNs.id, eRes.id].sort());
    assert.deepEqual(keys(filterGraph(G, { minConfidence: 0.9 }).edges), [eRes.id]);
  });

  it('filters by time range using evidence dates, then collectedAt', () => {
    assert.deepEqual(keys(filterGraph(G, { from: '2026-01-15T00:00:00.000Z', to: '2026-03-01T00:00:00.000Z' }).edges), [eRes.id]);
    assert.deepEqual(keys(filterGraph(G, { from: '2026-02-15T00:00:00.000Z' }).edges), []);
    assert.deepEqual(keys(filterGraph(G, { from: '2025-01-01T00:00:00.000Z', to: '2025-12-31T00:00:00.000Z' }).edges), [eAsn.id]);
    assert.deepEqual(keys(filterGraph(G, { to: '2024-06-01T00:00:00.000Z' }).edges), [eHost.id, eNs.id].sort());
  });

  it('combines filters with AND', () => {
    assert.deepEqual(keys(filterGraph(G, { relations: ['resolves_to', 'nameserver'], minConfidence: 0.8 }).edges), [eRes.id]);
    assert.deepEqual(keys(filterGraph(G, { relations: ['nameserver'], sources: ['DNS'] }).edges), []);
  });

  it('always keeps the listed entities', () => {
    const g = filterGraph(G, { relations: ['resolves_to'], keep: [url.id, lone.id] });
    assert.deepEqual(keys(g.entities), [dom.id, ip.id, url.id, lone.id].sort());
  });

  it('does not mutate the graph', () => {
    const copy = structuredClone(G);
    filterGraph(G, { relations: ['resolves_to'] });
    assert.deepEqual(G, copy);
  });
});

describe('shortestPath', () => {
  it('returns the edge chain from a to b, with its evidence', () => {
    const path = shortestPath(G, url.id, asn.id)!;
    assert.deepEqual(path.map((e) => e.id), [eHost.id, eRes.id, eAsn.id]);
    assert.ok(path.every((e) => e.evidence.length === 1));
    assert.equal(path[1].evidence[0].source, 'DNS');
  });

  it('ignores edge direction', () => {
    assert.deepEqual(shortestPath(G, asn.id, url.id)!.map((e) => e.id), [eAsn.id, eRes.id, eHost.id]);
    assert.deepEqual(shortestPath(G, ns.id, ip.id)!.map((e) => e.id), [eNs.id, eRes.id]);
  });

  it('prefers the path with fewer edges', () => {
    const direct = edge(url.id, 'communicates_with', ip.id, 0.1, {});
    const g = graphOf([url, dom, ip, ns, asn], [eHost, eRes, eNs, eAsn, direct]);
    assert.deepEqual(shortestPath(g, url.id, asn.id)!.map((e) => e.id), [direct.id, eAsn.id]);
  });

  it('handles the same node, unknown ids and unconnected nodes', () => {
    assert.deepEqual(shortestPath(G, dom.id, dom.id), []);
    assert.equal(shortestPath(G, dom.id, 'domain:missing.example'), null);
    assert.equal(shortestPath(G, 'domain:missing.example', dom.id), null);
    assert.equal(shortestPath(G, dom.id, lone.id), null);
  });
});

describe('bundle', () => {
  const hub = makeEntity('domain', 'hub.example')!;
  const leaves = Array.from({ length: 30 }, (_, i) => makeEntity('ip', `198.51.100.${i + 1}`)!);
  // confidence rises with the index, so the lowest indexes are bundled first
  const spokes = leaves.map((l, i) => edge(hub.id, 'resolves_to', l.id, (i + 1) / 100, {}));

  it('collapses leaf neighbours over the limit, weakest first', () => {
    const { graph, bundles } = bundle(graphOf([hub, ...leaves], spokes), 25);
    assert.equal(bundles.length, 1);
    const b = bundles[0];
    assert.equal(b.hub, hub.id);
    assert.equal(b.relation, 'resolves_to');
    assert.equal(b.count, 5);
    assert.deepEqual([...b.members].sort(), leaves.slice(0, 5).map((l) => l.id).sort());
    assert.ok(b.id.length > 0);
    assert.equal(Object.keys(graph.entities).length, 26);
    assert.equal(Object.keys(graph.edges).length, 25);
    for (const l of leaves.slice(0, 5)) assert.equal(graph.entities[l.id], undefined);
    for (const l of leaves.slice(5)) assert.ok(graph.entities[l.id]);
    assert.ok(graph.entities[hub.id]);
  });

  it('uses the default limit of 25', () => {
    const g = graphOf([hub, ...leaves.slice(0, 26)], spokes.slice(0, 26));
    const { bundles } = bundle(g);
    assert.equal(bundles.length, 1);
    assert.equal(bundles[0].count, 1);
    assert.deepEqual(bundles[0].members, [leaves[0].id]);
  });

  it('leaves a small neighbourhood alone', () => {
    const g = graphOf([hub, ...leaves.slice(0, 25)], spokes.slice(0, 25));
    const r = bundle(g, 25);
    assert.deepEqual(r.bundles, []);
    assert.deepEqual(r.graph, g);
  });

  it('never bundles a neighbour that has other edges', () => {
    const extra = edge(leaves[0].id, 'announced_by', asn.id, 0.5, {});
    const { graph, bundles } = bundle(graphOf([hub, asn, ...leaves], [...spokes, extra]), 25);
    assert.equal(bundles.length, 1);
    assert.equal(bundles[0].count, 4);
    assert.ok(!bundles[0].members.includes(leaves[0].id));
    assert.ok(graph.entities[leaves[0].id]);
    assert.ok(graph.edges[extra.id]);
    assert.deepEqual([...bundles[0].members].sort(), leaves.slice(1, 5).map((l) => l.id).sort());
  });

  it('bundles each relation separately', () => {
    const names = Array.from({ length: 4 }, (_, i) => makeEntity('domain', `ns${i}.example.net`)!);
    const nsEdges = names.map((n, i) => edge(hub.id, 'nameserver', n.id, (i + 1) / 10, {}));
    const { bundles } = bundle(graphOf([hub, ...leaves.slice(0, 4), ...names], [...spokes.slice(0, 4), ...nsEdges]), 3);
    assert.equal(bundles.length, 2);
    assert.deepEqual(bundles.map((b) => b.relation).sort(), ['nameserver', 'resolves_to']);
    assert.ok(bundles.every((b) => b.count === 1));
    assert.notEqual(bundles[0].id, bundles[1].id);
  });

  it('does not mutate the graph', () => {
    const g = graphOf([hub, ...leaves], spokes);
    const copy = structuredClone(g);
    bundle(g, 25);
    assert.deepEqual(g, copy);
  });
});
