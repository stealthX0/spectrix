/** T2: merging deltas, edge confidence and source reliability (shared/graph/{merge,confidence,sources}.ts). */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { emptyGraph, GRAPH_LIMITS } from '../shared/graph/types';
import { makeEntity, makeEvidence, makeEdge, makeStep } from '../shared/graph/ids';
import { mergeDelta } from '../shared/graph/merge';
import { edgeConfidence, confidenceLevel } from '../shared/graph/confidence';
import { SRC, SOURCE_RELIABILITY, reliabilityOf } from '../shared/graph/sources';

const NOW = Date.parse('2026-06-01T00:00:00Z');
const AT = '2026-06-01T00:00:00.000Z';
const DAY = 86_400_000;
const iso = (ms: number) => new Date(ms).toISOString();
const near = (a: number, b: number) => assert.ok(Math.abs(a - b) <= 0.002, `${a} is not close to ${b}`);

const dom = makeEntity('domain', 'example.com')!;
const ip = makeEntity('ip', '192.0.2.1')!;
const ev = (source: string, over: Record<string, unknown> = {}) => makeEvidence({ source, basis: 'observed', reliability: 'high', collectedAt: AT, ...over });
const baseDelta = () => ({
  entities: [dom, ip],
  edges: [makeEdge(dom.id, 'resolves_to', ip.id, [ev('DNS')])],
  steps: [makeStep({ id: 's1', label: 'DNS', source: 'DNS', status: 'complete', at: AT })],
});
const EDGE = `${dom.id}|resolves_to|${ip.id}`;

describe('sources', () => {
  it('names sources and rates them', () => {
    assert.equal(SRC.dns, 'DNS');
    assert.equal(SRC.spectrix, 'Spectrix');
    assert.equal(SRC.urlscan, 'urlscan.io');
    assert.equal(SRC.message, 'Submitted message');
    assert.equal(reliabilityOf(SRC.dns), 'high');
    assert.equal(reliabilityOf(SRC.rdap), 'high');
    assert.equal(reliabilityOf(SRC.threatfox), 'high');
    assert.equal(reliabilityOf(SRC.spectrix), 'high');
    assert.equal(reliabilityOf(SRC.virustotal), 'medium');
    assert.equal(reliabilityOf(SRC.urlscan), 'medium');
    assert.equal(reliabilityOf(SRC.otxPdns), 'medium');
    assert.equal(reliabilityOf(SRC.otxPulse), 'low');
    assert.equal(reliabilityOf('Some unknown feed'), 'low');
    assert.equal(SOURCE_RELIABILITY[SRC.dns], 'high');
    for (const s of Object.values(SRC)) assert.ok(s in SOURCE_RELIABILITY, s);
  });
});

describe('edgeConfidence', () => {
  it('weights basis by reliability', () => {
    assert.equal(edgeConfidence(makeEdge(dom.id, 'nameserver', ip.id, [ev('A')]), NOW), 0.9);
    assert.equal(edgeConfidence(makeEdge(dom.id, 'nameserver', ip.id, [ev('A', { basis: 'reported' })]), NOW), 0.7);
    assert.equal(edgeConfidence(makeEdge(dom.id, 'nameserver', ip.id, [ev('A', { basis: 'inferred' })]), NOW), 0.4);
    near(edgeConfidence(makeEdge(dom.id, 'nameserver', ip.id, [ev('A', { basis: 'reported', reliability: 'medium' })]), NOW), 0.525);
    near(edgeConfidence(makeEdge(dom.id, 'nameserver', ip.id, [ev('A', { reliability: 'low' })]), NOW), 0.45);
  });

  it('two sources beat one', () => {
    const one = edgeConfidence(makeEdge(dom.id, 'nameserver', ip.id, [ev('A', { basis: 'reported' })]), NOW);
    const two = edgeConfidence(makeEdge(dom.id, 'nameserver', ip.id, [ev('A', { basis: 'reported' }), ev('B', { basis: 'reported' })]), NOW);
    assert.ok(two > one);
    near(two, 0.91);
  });

  it('counts one source once, at its best weight', () => {
    const e = makeEdge(dom.id, 'nameserver', ip.id, [ev('A'), ev('A', { basis: 'reported' })]);
    assert.equal(edgeConfidence(e, NOW), 0.9);
  });

  it('never rates inferred-only evidence as high', () => {
    const many = ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'].map((s) => ev(s, { basis: 'inferred' }));
    const c = edgeConfidence(makeEdge(dom.id, 'subdomain_of', ip.id, many), NOW);
    assert.ok(c <= 0.75, String(c));
    assert.notEqual(confidenceLevel(c), 'high');
    const mixed = edgeConfidence(makeEdge(dom.id, 'subdomain_of', ip.id, [...many, ev('Z')]), NOW);
    assert.ok(mixed > 0.75);
  });

  it('ages resolves_to and hosted_on only', () => {
    const old = { lastSeen: iso(NOW - 800 * DAY) };
    const mid = { lastSeen: iso(NOW - 200 * DAY) };
    near(edgeConfidence(makeEdge(dom.id, 'resolves_to', ip.id, [ev('A', old)]), NOW), 0.36);
    near(edgeConfidence(makeEdge(dom.id, 'resolves_to', ip.id, [ev('A', mid)]), NOW), 0.63);
    near(edgeConfidence(makeEdge(dom.id, 'hosted_on', ip.id, [ev('A', old)]), NOW), 0.36);
    assert.equal(edgeConfidence(makeEdge(dom.id, 'nameserver', ip.id, [ev('A', old)]), NOW), 0.9);
    assert.equal(edgeConfidence(makeEdge(dom.id, 'resolves_to', ip.id, [ev('A', { lastSeen: iso(NOW - 10 * DAY) })]), NOW), 0.9);
  });

  it('falls back to firstSeen, then collectedAt, for age', () => {
    near(edgeConfidence(makeEdge(dom.id, 'resolves_to', ip.id, [ev('A', { firstSeen: iso(NOW - 800 * DAY) })]), NOW), 0.36);
    near(edgeConfidence(makeEdge(dom.id, 'resolves_to', ip.id, [ev('A', { collectedAt: iso(NOW - 800 * DAY) })]), NOW), 0.36);
  });

  it('is 0 without evidence', () => {
    assert.equal(edgeConfidence(makeEdge(dom.id, 'resolves_to', ip.id, []), NOW), 0);
  });

  it('confidenceLevel uses 0.8 and 0.5', () => {
    assert.equal(confidenceLevel(0.8), 'high');
    assert.equal(confidenceLevel(0.79), 'medium');
    assert.equal(confidenceLevel(0.5), 'medium');
    assert.equal(confidenceLevel(0.49), 'low');
    assert.equal(confidenceLevel(0), 'low');
  });
});

describe('mergeDelta', () => {
  it('adds entities and edges and sets confidence', () => {
    const { graph, steps } = mergeDelta(emptyGraph(), baseDelta(), NOW);
    assert.deepEqual(Object.keys(graph.entities).sort(), [dom.id, ip.id].sort());
    assert.deepEqual(Object.keys(graph.edges), [EDGE]);
    assert.equal(graph.edges[EDGE].confidence, 0.9);
    assert.deepEqual(steps.map((s) => s.id), ['s1']);
  });

  it('is idempotent', () => {
    const g1 = mergeDelta(emptyGraph(), baseDelta(), NOW).graph;
    const g2 = mergeDelta(g1, baseDelta(), NOW).graph;
    assert.deepEqual(g2, g1);
  });

  it('does not mutate its inputs', () => {
    const g0 = emptyGraph();
    const d = baseDelta();
    const dCopy = structuredClone(d);
    const g1 = mergeDelta(g0, d, NOW).graph;
    const g1Copy = structuredClone(g1);
    mergeDelta(g1, { entities: [{ ...dom, tags: ['x'] }], edges: [makeEdge(dom.id, 'resolves_to', ip.id, [ev('urlscan.io', { basis: 'reported' })])], steps: [] }, NOW);
    assert.deepEqual(g0, emptyGraph());
    assert.deepEqual(d, dCopy);
    assert.deepEqual(g1, g1Copy);
  });

  it('replaces evidence with the same source and basis, widening its dates', () => {
    const first = { entities: [dom, ip], edges: [makeEdge(dom.id, 'resolves_to', ip.id, [ev('DNS', { firstSeen: '2026-03-01T00:00:00.000Z', lastSeen: '2026-04-01T00:00:00.000Z', detail: 'old' })])], steps: [] };
    const second = { entities: [], edges: [makeEdge(dom.id, 'resolves_to', ip.id, [ev('DNS', { firstSeen: '2026-03-15T00:00:00.000Z', lastSeen: '2026-05-01T00:00:00.000Z', detail: 'new' })])], steps: [] };
    const g = mergeDelta(mergeDelta(emptyGraph(), first, NOW).graph, second, NOW).graph;
    const evidence = g.edges[EDGE].evidence;
    assert.equal(evidence.length, 1);
    assert.equal(evidence[0].detail, 'new');
    assert.equal(evidence[0].firstSeen, '2026-03-01T00:00:00.000Z');
    assert.equal(evidence[0].lastSeen, '2026-05-01T00:00:00.000Z');
  });

  it('keeps evidence from another source or basis side by side', () => {
    const more = { entities: [], edges: [makeEdge(dom.id, 'resolves_to', ip.id, [ev('DNS', { basis: 'reported' }), ev('urlscan.io', { basis: 'reported', reliability: 'medium' })])], steps: [] };
    const g1 = mergeDelta(emptyGraph(), baseDelta(), NOW).graph;
    const g2 = mergeDelta(g1, more, NOW).graph;
    assert.equal(g2.edges[EDGE].evidence.length, 3);
    assert.ok(g2.edges[EDGE].confidence > g1.edges[EDGE].confidence);
  });

  it('merges entity fields', () => {
    const a = { ...dom, label: 'First', attrs: { registrar: 'A', ageDays: 10, keep: 'yes' }, tags: ['one', 'two'], firstSeen: '2026-02-01T00:00:00.000Z', lastSeen: '2026-03-01T00:00:00.000Z', expanded: { dns: '2026-05-01T00:00:00.000Z', whois: '2026-05-02T00:00:00.000Z' } };
    const b = { ...dom, label: 'Second', attrs: { registrar: 'B', keep: null, extra: true }, tags: ['two', 'three'], firstSeen: '2026-01-01T00:00:00.000Z', lastSeen: null, expanded: { dns: '2026-05-10T00:00:00.000Z', whois: '2026-04-01T00:00:00.000Z' } };
    const g = mergeDelta(mergeDelta(emptyGraph(), { entities: [a], edges: [], steps: [] }, NOW).graph, { entities: [b], edges: [], steps: [] }, NOW).graph;
    const e = g.entities[dom.id];
    assert.equal(e.label, 'First');
    assert.deepEqual(e.attrs, { registrar: 'B', ageDays: 10, keep: 'yes', extra: true });
    assert.deepEqual([...e.tags].sort(), ['one', 'three', 'two']);
    assert.equal(e.firstSeen, '2026-01-01T00:00:00.000Z');
    assert.equal(e.lastSeen, '2026-03-01T00:00:00.000Z');
    assert.deepEqual(e.expanded, { dns: '2026-05-10T00:00:00.000Z', whois: '2026-05-02T00:00:00.000Z' });
  });

  it('drops edges whose endpoints are not in the graph', () => {
    const d = { entities: [dom], edges: [makeEdge(dom.id, 'resolves_to', ip.id, [ev('DNS')])], steps: [] };
    const g = mergeDelta(emptyGraph(), d, NOW).graph;
    assert.deepEqual(Object.keys(g.edges), []);
    assert.deepEqual(Object.keys(g.entities), [dom.id]);
  });

  it('stops at the entity cap and says so', () => {
    const many = Array.from({ length: GRAPH_LIMITS.maxEntities }, (_, i) => makeEntity('malware', `family ${i}`)!);
    const full = mergeDelta(emptyGraph(), { entities: many, edges: [], steps: [] }, NOW);
    assert.equal(Object.keys(full.graph.entities).length, 2000);
    assert.equal(full.steps.length, 0);

    const extra = { entities: [dom, ip, many[0]], edges: [makeEdge(dom.id, 'resolves_to', ip.id, [ev('DNS')])], steps: [makeStep({ id: 's1', label: 'DNS', source: 'DNS', status: 'complete', at: AT })] };
    const over = mergeDelta(full.graph, extra, NOW);
    assert.equal(Object.keys(over.graph.entities).length, 2000);
    assert.equal(over.graph.entities[dom.id], undefined);
    assert.deepEqual(Object.keys(over.graph.edges), []);
    const cap = over.steps.find((s) => s.id === 'graph-cap');
    assert.ok(cap, 'cap step');
    assert.equal(cap.status, 'failed');
    assert.equal(cap.source, 'Spectrix');
    assert.equal(cap.label, 'Graph size limit');
    assert.match(cap.detail ?? '', /2,?000/);
    assert.ok(over.steps.some((s) => s.id === 's1'));
  });

  it('caps a single oversized delta too', () => {
    const many = Array.from({ length: 2005 }, (_, i) => makeEntity('malware', `family ${i}`)!);
    const r = mergeDelta(emptyGraph(), { entities: many, edges: [], steps: [] }, NOW);
    assert.equal(Object.keys(r.graph.entities).length, 2000);
    assert.ok(r.steps.some((s) => s.id === 'graph-cap' && s.status === 'failed'));
  });

  it('keeps the 20 strongest evidence items per edge', () => {
    const strong = Array.from({ length: 20 }, (_, i) => ev(`strong ${i}`));
    const weak = Array.from({ length: 5 }, (_, i) => ev(`weak ${i}`, { basis: 'inferred', reliability: 'low' }));
    const d = { entities: [dom, ip], edges: [makeEdge(dom.id, 'nameserver', ip.id, [...weak, ...strong])], steps: [] };
    const g = mergeDelta(emptyGraph(), d, NOW).graph;
    const kept = g.edges[`${dom.id}|nameserver|${ip.id}`].evidence;
    assert.equal(kept.length, 20);
    assert.ok(kept.every((e) => e.source.startsWith('strong')));
  });
});
