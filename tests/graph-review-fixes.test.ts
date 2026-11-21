/** Review fixes M2–M7 and L7–L21: import hardening, pivot budgets, link and tag trust, step stamping, ids and digests. */
import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { postCtx, jsonRes, mockFetch } from './helpers';
import { onRequestPost as pivot } from '../worker/api/graph/pivot';
import { costFor, resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { refreshConfidence } from '../shared/graph/confidence';
import { parseStoredGraph, toMarkdown } from '../shared/graph/export';
import { entityId, makeEdge, makeEntity, makeEvidence, makeStep } from '../shared/graph/ids';
import { trustedEvidenceLink } from '../shared/graph/links';
import { mergeDelta, trimSteps } from '../shared/graph/merge';
import { normalizeFileReputation } from '../shared/graph/normalize/file';
import { messageDigest, normalizePhishingParse } from '../shared/graph/normalize/phishing';
import { THREATFOX_LISTED_TAG, threatfoxDelta, urlhausDelta, urlscanDelta, type PivotResult } from '../shared/graph/normalize/pivot';
import { normalizeUrlLookup } from '../shared/graph/normalize/url';
import { SRC } from '../shared/graph/sources';
import { emptyGraph, type GraphStep, type Investigation } from '../shared/graph/types';
import { memoryGraphStore, listInvestigations } from '../src/lib/graphStore';
import { runSteps } from '../src/pages/investigate/runner';

const AT = '2026-06-01T12:00:00.000Z';
const NOW = Date.parse(AT);
const ctx = { collectedAt: AT };
const dom = makeEntity('domain', 'evil.example')!;
const ip = makeEntity('ip', '192.0.2.1')!;

const exported = (over: { entities?: unknown[]; edges?: unknown[]; steps?: unknown[]; updatedAt?: string } = {}) => ({
  schemaVersion: 1, id: 'g-1', title: 'T', seed: { kind: 'domain', value: dom.value }, createdAt: AT, updatedAt: over.updatedAt ?? AT,
  graph: {
    entities: Object.fromEntries((over.entities ?? [dom, ip]).map((e, i) => [String(i), e])),
    edges: Object.fromEntries((over.edges ?? []).map((e, i) => [String(i), e])),
  },
  steps: over.steps ?? [], notes: '',
});

describe('M2: an imported edge needs both endpoints as own entities', () => {
  it('drops an edge whose from is "constructor", "toString" or "__proto__"', () => {
    const edges = ['constructor', 'toString', '__proto__', 'hasOwnProperty'].map((from) => ({
      id: 'x', from, to: dom.id, relation: 'resolves_to', confidence: 1, evidence: [{ source: 'DNS', basis: 'observed', collectedAt: AT }],
    }));
    edges.push({ id: 'y', from: dom.id, to: 'constructor', relation: 'resolves_to', confidence: 1, evidence: [] });
    const out = parseStoredGraph(exported({ edges }))!;
    assert.deepEqual(Object.keys(out.graph.edges), []);
  });

  it('mergeDelta ignores an edge to a prototype member', () => {
    const delta = { entities: [dom], edges: [makeEdge('constructor', 'resolves_to', dom.id, [makeEvidence({ source: SRC.dns, basis: 'observed', collectedAt: AT })])], steps: [] };
    assert.deepEqual(mergeDelta(emptyGraph(), delta, NOW).graph.edges, {});
  });
});

describe('M3: pivot quotas', () => {
  let mf: ReturnType<typeof mockFetch> | undefined;
  beforeEach(() => resetRateLimitMemory());
  afterEach(() => mf?.restore());
  type Fn = (c: never) => Response | Promise<Response>;
  const call = async (source: string, value: string, env: Record<string, unknown>) => {
    const res = await (pivot as unknown as Fn)(postCtx(`/api/graph/pivot?${new URLSearchParams({ source, type: 'domain', value })}`, { env }));
    return (JSON.parse(await res.text()) as { data: PivotResult }).data;
  };

  it('a pivot costs 4 against the per-client limiter', () => assert.equal(costFor('/api/graph/pivot'), 4));

  it('VirusTotal pivots draw on their own vtpivot budget before the shared virustotal one', async () => {
    mf = mockFetch([(u) => (u.hostname === 'www.virustotal.com' ? jsonRes({ data: [] }) : undefined)]);
    const env = { VIRUSTOTAL_API_KEY: 'k', VTPIVOT_DAILY: '2' };
    assert.equal((await call('vt-resolutions', 'a.example', env)).providers[0].ok, true);
    assert.equal((await call('vt-files', 'b.example', env)).providers[0].ok, true);
    const third = await call('vt-resolutions', 'c.example', env);
    assert.equal(third.providers[0].skipped, true);
    assert.match(third.providers[0].error ?? '', /daily request budget reached \(2\/day\)/i);
    assert.equal(mf.calls.length, 2, 'the third pivot sent nothing');
  });
});

describe('M4: evidence links', () => {
  it('only links on the hosts the normalizers generate are clickable', () => {
    for (const ok of ['https://threatfox.abuse.ch/ioc/1/', 'https://urlhaus.abuse.ch/url/2/', 'https://bazaar.abuse.ch/sample/x/', 'https://urlscan.io/result/u/',
      'https://www.virustotal.com/gui/file/a', 'https://attack.mitre.org/groups/G0001/', 'https://www.hybrid-analysis.com/sample/x']) {
      assert.equal(trustedEvidenceLink(ok), ok);
    }
    for (const bad of ['javascript:alert(1)', 'https://evil.example/', 'http://threatfox.abuse.ch/ioc/1/', 'https://threatfox.abuse.ch.evil.example/',
      'https://user@urlscan.io/', 'https://urlscan.io:8443/', 'not a url', '', null]) {
      assert.equal(trustedEvidenceLink(bad), null, String(bad));
    }
  });
});

describe('M5: claim-shaped upstream tags are dropped', () => {
  it('URLhaus tags on a URL lookup', () => {
    const d = normalizeUrlLookup({ url: 'https://evil.example/a', verdict: 'malicious', score: 90, providers: [], intel: { urlhaus: { threat: 'malware_download', tags: ['emotet', 'actor?:APT28 (ThreatFox)', 'Campaign?:x (OTX pulses)'] } } } as never, ctx);
    assert.deepEqual(d.entities.find((e) => e.type === 'url')!.tags, ['threat:malware_download', 'emotet']);
  });

  it('MalwareBazaar tags on a file', () => {
    const d = normalizeFileReputation({ hash: 'a'.repeat(64), algo: 'sha256', sha256: 'a'.repeat(64), providers: [], malwarebazaar: { tags: ['exe', 'actor?:APT28 (ThreatFox)'] } } as never, ctx);
    assert.deepEqual(d.entities[0].tags, ['exe']);
  });
});

describe('M6: a ThreatFox listing without a named family', () => {
  it('still marks the indicator as listed, with its confidence', () => {
    const d = threatfoxDelta(dom, [{ id: 7, ioc: dom.value, malware_printable: 'Unknown malware', confidence_level: 50 }], ctx);
    assert.deepEqual(d.edges, []);
    assert.deepEqual(d.entities.map((e) => [e.id, e.tags, e.attrs]), [[dom.id, [THREATFOX_LISTED_TAG], { threatfoxConfidence: 50 }]]);
  });

  it('a named family is tagged too; no IOC at all is still empty', () => {
    const d = threatfoxDelta(dom, [{ malware_printable: 'RatKit', confidence_level: 90 }], ctx);
    assert.deepEqual(d.entities.find((e) => e.id === dom.id)!.tags, [THREATFOX_LISTED_TAG]);
    assert.equal(d.edges.length, 1);
    assert.deepEqual(threatfoxDelta(dom, [], ctx), { entities: [], edges: [], steps: [] });
  });
});

describe('M7: a partly failed lookup is not stamped', () => {
  const seed = makeEntity('ip', '203.0.113.5')!;
  const graph = () => ({ entities: { [seed.id]: structuredClone(seed) }, edges: {} });
  const plan = { id: 'ip', label: 'IP', sourceId: 'ip-lookup', path: '/api/ip/lookup', method: 'GET' as const, normalizer: 'ip' as const, active: false, costly: false };
  const run = (statuses: GraphStep['status'][]) => runSteps(graph(), seed.id, [plan], {
    api: async () => ({ data: {} }),
    normalize: () => ({ entities: [], edges: [], steps: statuses.map((status, i) => makeStep({ id: `p${i}`, label: `P${i}`, source: 'T', status, at: AT, entityId: seed.id })) }),
    now: () => NOW, sleep: async () => {},
  });

  it('one failed provider leaves the entity unstamped', async () => {
    const out = await run(['complete', 'failed', 'failed', 'failed', 'failed', 'failed']);
    assert.deepEqual(out.graph.entities[seed.id].expanded, {});
  });

  it('complete plus skipped is stamped; all skipped is not', async () => {
    assert.deepEqual((await run(['complete', 'skipped'])).graph.entities[seed.id].expanded, { 'ip-lookup': AT });
    assert.deepEqual((await run(['skipped', 'skipped'])).graph.entities[seed.id].expanded, {});
  });
});

describe('import: dates, reliability, confidence, basis (L7, L8, L18)', () => {
  it('drops unreadable firstSeen and lastSeen on entities and evidence (L7)', () => {
    const out = parseStoredGraph(exported({
      entities: [{ ...dom, firstSeen: 'yesterday-ish', lastSeen: AT }, ip],
      edges: [{ from: dom.id, to: ip.id, relation: 'resolves_to', evidence: [{ source: 'DNS', basis: 'observed', collectedAt: AT, firstSeen: 'garbage', lastSeen: AT }] }],
    }))!;
    assert.equal(out.graph.entities[dom.id].firstSeen, null);
    assert.equal(out.graph.entities[dom.id].lastSeen, AT);
    const ev = Object.values(out.graph.edges)[0].evidence[0];
    assert.deepEqual([ev.firstSeen, ev.lastSeen], [null, AT]);
  });

  it('a garbage date in a graph never wins "earliest" in a merge', () => {
    const g = { entities: { [dom.id]: { ...dom, firstSeen: 'garbage' } }, edges: {} };
    const out = mergeDelta(g, { entities: [{ ...dom, firstSeen: AT }], edges: [], steps: [] }, NOW);
    assert.equal(out.graph.entities[dom.id].firstSeen, AT);
  });

  it('recomputes confidence and reliability instead of trusting them (L8)', () => {
    const out = parseStoredGraph(exported({
      edges: [{ from: dom.id, to: ip.id, relation: 'nameserver', confidence: 1, evidence: [{ source: 'Made-up feed', basis: 'reported', reliability: 'high', collectedAt: AT }] }],
    }))!;
    const edge = Object.values(out.graph.edges)[0];
    assert.equal(edge.evidence[0].reliability, 'low');
    assert.equal(edge.confidence, 0.35); // reported 0.7 × low 0.5
  });

  it('an attributed_to edge is always inferred (L18)', () => {
    const actor = makeEntity('actor', 'Sample Bear')!;
    const out = parseStoredGraph(exported({
      entities: [dom, actor],
      edges: [{ from: dom.id, to: actor.id, relation: 'attributed_to', confidence: 1, evidence: [{ source: SRC.dns, basis: 'observed', collectedAt: AT }] }],
    }))!;
    const edge = Object.values(out.graph.edges)[0];
    assert.equal(edge.evidence[0].basis, 'inferred');
    assert.ok(edge.confidence <= 0.75);
  });
});

describe('L10: one damaged record does not empty the saved list', () => {
  it('skips the record that cannot be summarized', async () => {
    const store = memoryGraphStore();
    const good = parseStoredGraph(exported())!;
    await store.put(good);
    await store.put({ id: 'broken', graph: { entities: {}, edges: {} } } as unknown as Investigation);
    assert.deepEqual((await listInvestigations(store)).map((s) => s.id), ['g-1']);
  });
});

describe('L11: Markdown export escapes markup', () => {
  it('escapes <, >, [, ] and | in free text', () => {
    const inv = parseStoredGraph(exported({ entities: [{ ...dom, tags: ['pulse:<img src=x>', 'pulse:[text](https://x.example)|y'] }] }))!;
    const md = toMarkdown({ ...inv, title: '<b>Title</b>' });
    const line = md.split('\n').find((l) => l.startsWith('- domain'))!.split('(tags:')[1];
    assert.doesNotMatch(line, /(^|[^\\])[<[]/, 'every < and [ is escaped');
    assert.ok(md.includes('# \\<b\\>Title\\</b\\>'));
    assert.ok(md.includes('\\<img src=x\\>'));
    assert.ok(md.includes('\\[text\\]'));
    assert.ok(md.includes('\\|y'));
  });
});

describe('L12: upstream text is clipped', () => {
  const long = 'x'.repeat(500);
  it('URLhaus signature, file type and threat', () => {
    const a = urlhausDelta({ type: 'url', value: 'https://evil.example/a' }, { payloads: [{ response_sha256: 'a'.repeat(64), signature: long, file_type: long }] }, ctx);
    const h = a.entities.find((e) => e.type === 'hash')!;
    assert.equal(String(h.attrs.signature).length, 120);
    assert.equal(String(h.attrs.fileType).length, 120);
    const b = urlhausDelta(dom, { urls: [{ url: 'https://evil.example/b', threat: long }] }, ctx);
    assert.equal(b.entities.find((e) => e.type === 'url')!.tags[0].length, 'threat:'.length + 120);
  });

  it('urlscan asnname', () => {
    const d = urlscanDelta(dom, [{ task: { time: AT }, page: { domain: dom.value, ip: '192.0.2.1', asn: 'AS64500', asnname: long } }], ctx);
    assert.equal(String(d.entities.find((e) => e.type === 'asn')!.attrs.org).length, 120);
  });
});

describe('L15: a later merge does not erase detail or link', () => {
  it('keeps the earlier detail and link when the new evidence has none', () => {
    const ev = (o: object) => makeEvidence({ source: SRC.threatfox, basis: 'reported', collectedAt: AT, ...o });
    const first = mergeDelta(emptyGraph(), { entities: [dom, ip], edges: [makeEdge(dom.id, 'resolves_to', ip.id, [ev({ detail: 'd', link: 'https://threatfox.abuse.ch/ioc/1/' })])], steps: [] }, NOW).graph;
    const second = mergeDelta(first, { entities: [], edges: [makeEdge(dom.id, 'resolves_to', ip.id, [ev({})])], steps: [] }, NOW).graph;
    const kept = Object.values(second.edges)[0].evidence[0];
    assert.deepEqual([kept.detail, kept.link], ['d', 'https://threatfox.abuse.ch/ioc/1/']);
  });
});

describe('L16: confidence ages on a reopened graph', () => {
  it('refreshConfidence recomputes every edge at the given time', () => {
    const g = mergeDelta(emptyGraph(), { entities: [dom, ip], edges: [makeEdge(dom.id, 'resolves_to', ip.id, [makeEvidence({ source: SRC.dns, basis: 'observed', reliability: 'high', collectedAt: AT })])], steps: [] }, NOW).graph;
    const edge = (x: typeof g) => Object.values(x.edges)[0].confidence;
    assert.equal(edge(g), 0.9);
    assert.equal(edge(refreshConfidence(g, NOW + 400 * 86_400_000)), 0.36);
  });
});

describe('L19: the step log keeps failures when trimmed', () => {
  it('drops the oldest complete steps first', () => {
    const s = (id: string, status: GraphStep['status']) => makeStep({ id, label: id, source: 'T', status, at: AT });
    const log = [s('f1', 'failed'), s('c1', 'complete'), s('k1', 'skipped'), s('c2', 'complete'), s('c3', 'complete')];
    assert.deepEqual(trimSteps(log, 3).map((x) => x.id), ['f1', 'k1', 'c3']);
    assert.deepEqual(trimSteps(log, 1).map((x) => x.id), ['k1']);
    assert.equal(trimSteps(log, 10), log);
  });
});

describe('L20: the same indicator under one id', () => {
  it('maps IPv4-mapped IPv6 to IPv4', () => {
    assert.equal(entityId('ip', '::ffff:1.2.3.4'), 'ip:1.2.3.4');
    assert.equal(entityId('ip', '::FFFF:102:304'), 'ip:1.2.3.4');
    assert.equal(entityId('ip', '2001:db8::1'), 'ip:2001:db8::1');
  });

  it('strips a trailing dot from a URL host and drops an empty query', () => {
    assert.equal(entityId('url', 'http://example.com./'), entityId('url', 'http://example.com/'));
    assert.equal(entityId('url', 'http://example.com?'), entityId('url', 'http://example.com/'));
    assert.equal(entityId('url', 'http://example.com./a?b=1'), 'url:http://example.com/a?b=1');
  });
});

describe('L21: messages without subject or date', () => {
  const parse = (emails: { address: string; roles: string[] }[], urls: string[] = []) => ({
    content: { subject: null }, forensics: { summary: { date: null } },
    indicators: { emails, domains: [], ips: [], urls, attachments: [] },
  }) as never;

  it('mixes the sender into the digest so two such messages differ', () => {
    const a = normalizePhishingParse(parse([{ address: 'a@x.example', roles: ['from'] }]), ctx);
    const b = normalizePhishingParse(parse([{ address: 'b@y.example', roles: ['from'] }]), ctx);
    const idOf = (d: typeof a) => d.entities.find((e) => e.type === 'message')!.id;
    assert.notEqual(idOf(a), idOf(b));
    assert.equal(idOf(a), `message:${messageDigest(null, null, 'a@x.example')}`);
  });

  it('a message with nothing to tell it apart gets no message entity, and says so', () => {
    const d = normalizePhishingParse(parse([]), ctx);
    assert.deepEqual(d.entities, []);
    assert.match(d.steps[0].detail ?? '', /nothing to add/);
  });

  it('keeps the old digest when a subject or date exists', () => {
    assert.equal(messageDigest('S', null, 'a@x.example'), messageDigest('S', null));
  });
});
