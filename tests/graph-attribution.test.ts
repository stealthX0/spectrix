/** T14: ATT&CK family links and the attribution gate (shared/graph/attribution.ts), and the runner's `attribute` hook. */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { applyAttribution, claimTag, FAMILY_DETAIL, parseClaimTag, type AttackData } from '../shared/graph/attribution';
import { makeEdge, makeEntity, makeEvidence, makeStep } from '../shared/graph/ids';
import { mergeDelta } from '../shared/graph/merge';
import { SRC } from '../shared/graph/sources';
import { emptyGraph, type AttributionClaim, type Graph, type GraphDelta } from '../shared/graph/types';
import { runSteps } from '../src/pages/investigate/runner';

const AT = '2026-06-01T12:00:00.000Z';
const NOW = Date.parse(AT);
const ATTACK: AttackData = {
  groups: [
    { id: 'G0001', name: 'Sample Bear', aliases: ['Group 1', 'BEARCUB'] },
    { id: 'G0002', name: 'Sample Panda', aliases: [] },
  ],
  software: [
    { name: 'RatKit', aliases: ['RK Loader'], groupIds: ['G0001', 'G0002', 'G9999'] },
    { name: 'Other Tool', aliases: [], groupIds: ['G0002'] },
  ],
};
const domain = makeEntity('domain', 'evil.example')!;
const step = makeStep({ id: 's', label: 'Test', source: 'Test', status: 'complete', at: AT, entityId: domain.id });
const familyDelta = (name: string): GraphDelta => {
  const malware = makeEntity('malware', name, { label: name })!;
  const ev = makeEvidence({ source: SRC.threatfox, basis: 'reported', collectedAt: AT });
  return { entities: [structuredClone(domain), malware], edges: [makeEdge(domain.id, 'member_of_family', malware.id, [ev])], steps: [step] };
};
const claim = (source: string, o: Partial<AttributionClaim> = {}): AttributionClaim => ({ kind: 'actor', name: 'Fancy Example', source, subjectId: domain.id, confidence: null, ...o });
const claimDelta = (...claims: AttributionClaim[]): GraphDelta => ({ entities: [structuredClone(domain)], edges: [], steps: [step], claims });
const attributed = (d: GraphDelta) => d.edges.filter((e) => e.relation === 'attributed_to');
const merged = (graph: Graph, d: GraphDelta) => mergeDelta(graph, d, NOW).graph;

describe('applyAttribution: ATT&CK families', () => {
  it('links a family to each group that uses it, by name', () => {
    const before = familyDelta('RatKit');
    const snapshot = structuredClone(before);
    const out = applyAttribution(emptyGraph(), before, ATTACK);
    assert.deepEqual(before, snapshot, 'the input delta is not changed');
    assert.deepEqual(attributed(out).map((e) => [e.from, e.to]), [
      ['malware:ratkit', 'actor:sample bear'],
      ['malware:ratkit', 'actor:sample panda'],
    ]);
    const bear = out.entities.find((e) => e.id === 'actor:sample bear')!;
    assert.equal(bear.label, 'Sample Bear');
    assert.deepEqual(bear.attrs, { attackId: 'G0001', aliases: 'Group 1, BEARCUB' });
    const ev = attributed(out)[0].evidence;
    assert.equal(ev.length, 1);
    assert.deepEqual([ev[0].source, ev[0].basis, ev[0].reliability, ev[0].detail, ev[0].collectedAt], [SRC.attack, 'inferred', 'high', FAMILY_DETAIL, AT]);
    assert.equal(ev[0].detail, 'family is used by this group; this does not attribute the sample');
    assert.equal(ev[0].link, 'https://attack.mitre.org/groups/G0001/');
    assert.ok(out.edges.some((e) => e.relation === 'member_of_family'), 'the original edges are kept');
    assert.ok(!attributed(out).some((e) => e.from === domain.id), 'the indicator itself is not attributed');
  });

  it('matches an alias, in any letter case', () => {
    const out = applyAttribution(emptyGraph(), familyDelta('rk  LOADER'), ATTACK);
    assert.deepEqual(attributed(out).map((e) => e.to), ['actor:sample bear', 'actor:sample panda']);
  });

  it('leaves an unknown family alone and never carries claims out', () => {
    const out = applyAttribution(emptyGraph(), { ...familyDelta('Nobody Stealer'), claims: [] }, ATTACK);
    assert.deepEqual(attributed(out), []);
    assert.ok(!('claims' in out));
    assert.ok(!out.entities.some((e) => e.type === 'actor'));
  });

  it('the merged edge is capped as an inference', () => {
    const g = merged(emptyGraph(), applyAttribution(emptyGraph(), familyDelta('RatKit'), ATTACK));
    const edge = Object.values(g.edges).find((e) => e.relation === 'attributed_to')!;
    assert.ok(edge.confidence > 0 && edge.confidence <= 0.75);
  });
});

describe('applyAttribution: claims', () => {
  it('a single weak claim is a tag on the subject, not a node', () => {
    const out = applyAttribution(emptyGraph(), claimDelta(claim(SRC.otxPulse)), ATTACK);
    assert.ok(!('claims' in out));
    assert.deepEqual(out.edges, []);
    assert.deepEqual(out.entities.map((e) => e.id), [domain.id]);
    assert.deepEqual(out.entities[0].tags, ['actor?:Fancy Example (OTX pulses)']);
  });

  it('the same source twice is still one claim', () => {
    const out = applyAttribution(emptyGraph(), claimDelta(claim(SRC.otxPulse), claim(SRC.otxPulse, { name: 'FANCY  example' })), ATTACK);
    assert.deepEqual(out.edges, []);
    assert.deepEqual(out.entities[0].tags, ['actor?:Fancy Example (OTX pulses)']);
  });

  it('two sources in one delta make a node with an inferred edge', () => {
    const out = applyAttribution(emptyGraph(), claimDelta(claim(SRC.otxPulse), claim(SRC.virustotal, { name: 'fancy example' })), ATTACK);
    assert.deepEqual(attributed(out).map((e) => [e.from, e.to]), [[domain.id, 'actor:fancy example']]);
    const ev = attributed(out)[0].evidence;
    assert.deepEqual(ev.map((e) => e.source).sort(), [SRC.otxPulse, SRC.virustotal].sort());
    assert.ok(ev.every((e) => e.basis === 'inferred'));
    assert.equal(ev.find((e) => e.source === SRC.otxPulse)!.reliability, 'low');
    assert.deepEqual(out.entities.find((e) => e.id === domain.id)!.tags, []);
  });

  it('a second source in a later delta is corroborated by the earlier tag', () => {
    const g1 = merged(emptyGraph(), applyAttribution(emptyGraph(), claimDelta(claim(SRC.otxPulse)), ATTACK));
    assert.deepEqual(g1.entities[domain.id].tags, ['actor?:Fancy Example (OTX pulses)']);
    assert.ok(!Object.values(g1.entities).some((e) => e.type === 'actor'));

    // The same source again changes nothing.
    const again = applyAttribution(g1, claimDelta(claim(SRC.otxPulse)), ATTACK);
    assert.deepEqual(again.edges, []);

    // The subject is not in this delta: it is found in the graph.
    const later: GraphDelta = { entities: [], edges: [], steps: [step], claims: [claim(SRC.virustotal)] };
    const g2 = merged(g1, applyAttribution(g1, later, ATTACK));
    const edge = g2.edges[`${domain.id}|attributed_to|actor:fancy example`];
    assert.ok(edge, 'the edge was merged');
    assert.deepEqual(edge.evidence.map((e) => [e.source, e.basis]).sort(), [[SRC.otxPulse, 'inferred'], [SRC.virustotal, 'inferred']]);
    assert.ok(edge.confidence <= 0.75);
  });

  it('a different name or kind does not corroborate', () => {
    const g1 = merged(emptyGraph(), applyAttribution(emptyGraph(), claimDelta(claim(SRC.otxPulse)), ATTACK));
    const out = applyAttribution(g1, claimDelta(claim(SRC.virustotal, { name: 'Another Crew' }), claim(SRC.pulsedive, { kind: 'campaign' })), ATTACK);
    assert.deepEqual(out.edges, []);
    assert.deepEqual(out.entities[0].tags.sort(), ['actor?:Another Crew (VirusTotal)', 'campaign?:Fancy Example (Pulsedive)']);
  });

  it('a single claim stays a tag whatever its confidence', () => {
    for (const c of [claim(SRC.threatfox, { confidence: 100 }), claim(SRC.threatfox), claim(SRC.otxPulse, { confidence: 100 })]) {
      const out = applyAttribution(emptyGraph(), claimDelta(c), ATTACK);
      assert.deepEqual(out.edges, []);
      assert.deepEqual(out.entities[0].tags, [claimTag(c)]);
    }
  });

  it('a claim-shaped tag counts only when it names a source that emits claims', () => {
    for (const source of ['URLhaus', 'Imported file', SRC.virustotal]) {
      const g = merged(emptyGraph(), { entities: [{ ...structuredClone(domain), tags: [`actor?:Fancy Example (${source})`] }], edges: [], steps: [step] });
      const out = applyAttribution(g, claimDelta(claim(SRC.otxPulse)), ATTACK);
      assert.deepEqual(out.edges, [], source);
      assert.ok(!out.entities.some((e) => e.type === 'actor'), source);
    }
    const g = merged(emptyGraph(), { entities: [{ ...structuredClone(domain), tags: ['actor?:Fancy Example (ThreatFox)'] }], edges: [], steps: [step] });
    assert.equal(attributed(applyAttribution(g, claimDelta(claim(SRC.otxPulse)), ATTACK)).length, 1);
  });

  it('skips a claim with an unusable name or an unknown subject', () => {
    const out = applyAttribution(emptyGraph(), claimDelta(claim(SRC.otxPulse, { name: '  ' }), claim(SRC.otxPulse, { name: 'x'.repeat(200) }), claim(SRC.otxPulse, { subjectId: 'domain:nowhere.example' })), ATTACK);
    assert.deepEqual(out.edges, []);
    assert.deepEqual(out.entities.map((e) => [e.id, e.tags]), [[domain.id, []]]);
  });

  it('tags round-trip', () => {
    const c = { kind: 'campaign' as const, name: 'Op (Blue) Sky', source: SRC.otxPulse };
    assert.deepEqual(parseClaimTag(claimTag(c)), c);
    assert.equal(parseClaimTag('threat:malware_download'), null);
  });
});

describe('runSteps: attribute hook', () => {
  const planStep = { id: `src:${domain.id}`, label: 'Source', sourceId: 'src', path: '/api/test', method: 'GET' as const, normalizer: 'pivot' as const, active: false, costly: false };
  const deps = (attribute?: (g: Graph, d: GraphDelta) => GraphDelta) => ({
    api: async () => ({ data: {} }),
    normalize: () => ({ ...familyDelta('RatKit'), claims: [claim(SRC.otxPulse)] }),
    now: () => NOW,
    sleep: async () => {},
    attribute,
  }) as never;
  const start = (): Graph => ({ entities: { [domain.id]: structuredClone(domain) }, edges: {} });

  it('runs between normalize and merge, with the graph so far', async () => {
    const seen: Graph[] = [];
    const r = await runSteps(start(), domain.id, [planStep], deps((g, d) => {
      seen.push(g);
      return applyAttribution(g, d, ATTACK);
    }));
    assert.equal(seen.length, 1);
    assert.deepEqual(Object.keys(seen[0].entities), [domain.id]);
    assert.ok(r.graph.entities['actor:sample bear']);
    assert.ok(r.graph.edges['malware:ratkit|attributed_to|actor:sample bear']);
    assert.deepEqual(r.graph.entities[domain.id].tags, ['actor?:Fancy Example (OTX pulses)']);
    assert.equal(r.graph.entities[domain.id].expanded.src, AT);
  });

  it('is optional', async () => {
    const r = await runSteps(start(), domain.id, [planStep], deps());
    assert.ok(r.graph.entities['malware:ratkit']);
    assert.ok(!Object.values(r.graph.entities).some((e) => e.type === 'actor'));
  });
});

describe('attack-groups.json', () => {
  const data = JSON.parse(readFileSync(new URL('../src/data/attack-groups.json', import.meta.url), 'utf8')) as AttackData;

  it('has the AttackData shape and every group id resolves', () => {
    assert.ok(data.groups.length > 100 && data.software.length > 300);
    const ids = new Set(data.groups.map((g) => g.id));
    for (const g of data.groups) assert.ok(/^G\d{4}$/.test(g.id) && g.name && Array.isArray(g.aliases), g.id);
    for (const s of data.software) {
      assert.ok(s.name && Array.isArray(s.aliases) && s.groupIds.length > 0, s.name);
      for (const id of s.groupIds) assert.ok(ids.has(id), `${s.name} → ${id}`);
    }
  });

  it('links a known family to its groups', () => {
    const out = applyAttribution(emptyGraph(), familyDelta('Cobalt Strike'), data);
    assert.ok(attributed(out).length > 5);
    assert.ok(attributed(out).every((e) => e.evidence.every((ev) => ev.basis === 'inferred' && ev.source === SRC.attack)));
  });
});
