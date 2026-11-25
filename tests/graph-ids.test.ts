/** T1: canonical entity ids and the make* helpers (shared/graph/types.ts, shared/graph/ids.ts). */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ENTITY_TYPES, RELATIONS, GRAPH_LIMITS, emptyGraph } from '../shared/graph/types';
import { entityId, certValue, edgeId, makeEntity, makeEvidence, makeEdge, makeStep, stepsFromProviders } from '../shared/graph/ids';

const AT = '2026-06-01T00:00:00.000Z';

describe('graph constants', () => {
  it('lists every entity type and relation', () => {
    assert.deepEqual([...ENTITY_TYPES], ['ip', 'domain', 'url', 'hash', 'email', 'cert', 'asn', 'malware', 'actor', 'campaign', 'message']);
    assert.equal(RELATIONS.length, 22); // 21 plus contained_in (file content analysis)
    assert.equal(new Set(RELATIONS).size, 22);
    for (const r of ['resolves_to', 'alias_of', 'hosted_on', 'member_of_family', 'attributed_to', 'contained_in']) assert.ok((RELATIONS as readonly string[]).includes(r), r);
  });

  it('has the agreed limits and an empty graph', () => {
    assert.deepEqual({ ...GRAPH_LIMITS }, { maxEntities: 2000, maxEdges: 10000, maxEvidencePerEdge: 20, bundleThreshold: 25, maxSteps: 500 });
    assert.deepEqual(emptyGraph(), { entities: {}, edges: {} });
    assert.notEqual(emptyGraph(), emptyGraph());
  });
});

describe('entityId', () => {
  it('folds domain case, trailing dot and a leading wildcard', () => {
    assert.equal(entityId('domain', 'Example.COM.'), 'domain:example.com');
    assert.equal(entityId('domain', '  example.com '), 'domain:example.com');
    assert.equal(entityId('domain', '*.Example.com'), 'domain:example.com');
  });

  it('collapses IPv6 forms to one id and trims IPv4', () => {
    const a = entityId('ip', '2001:DB8::1');
    assert.equal(a, 'ip:2001:db8::1');
    assert.equal(entityId('ip', '2001:0db8:0000:0000:0000:0000:0000:0001'), a);
    assert.equal(entityId('ip', '2001:db8:0:0:0:0:0:1'), a);
    assert.equal(entityId('ip', ' 192.0.2.1 '), 'ip:192.0.2.1');
  });

  it('strips URL credentials and fragment, lower-cases scheme and host, keeps path case', () => {
    assert.equal(entityId('url', 'HTTPS://User:Pass@Example.COM/Path?q=1#frag'), 'url:https://example.com/Path?q=1');
    assert.equal(entityId('url', 'http://example.com'), 'url:http://example.com/');
    assert.equal(entityId('url', 'http://198.51.100.7/payload.exe'), 'url:http://198.51.100.7/payload.exe');
  });

  it('lower-cases hashes and e-mail addresses', () => {
    assert.equal(entityId('hash', ' D41D8CD98F00B204E9800998ECF8427E '), 'hash:d41d8cd98f00b204e9800998ecf8427e');
    assert.equal(entityId('hash', 'A'.repeat(40)), `hash:${'a'.repeat(40)}`);
    assert.equal(entityId('hash', 'B'.repeat(64)), `hash:${'b'.repeat(64)}`);
    assert.equal(entityId('email', 'Alice@Example.COM'), 'email:alice@example.com');
  });

  it('formats ASNs as AS<number>', () => {
    assert.equal(entityId('asn', 'as15169'), 'asn:AS15169');
    assert.equal(entityId('asn', '15169'), 'asn:AS15169');
    assert.equal(entityId('asn', 'AS0015169'), 'asn:AS15169');
  });

  it('builds certificate ids from issuer and serial', () => {
    assert.equal(certValue('CN=R3', '03AB'), 'CN=R3|03AB');
    assert.equal(entityId('cert', certValue("C=US,  O=Let's Encrypt, CN=R3", '03AB')), "cert:c=us, o=let's encrypt, cn=r3|03ab");
  });

  it('normalises malware, actor and campaign names', () => {
    assert.equal(entityId('malware', '  Agent   Tesla '), 'malware:agent tesla');
    assert.equal(entityId('actor', 'APT 29'), 'actor:apt 29');
    assert.equal(entityId('campaign', 'Operation  X'), 'campaign:operation x');
  });

  it('accepts only a 32-hex digest for a message', () => {
    assert.equal(entityId('message', 'D41D8CD98F00B204E9800998ECF8427E'), 'message:d41d8cd98f00b204e9800998ecf8427e');
    assert.equal(entityId('message', 'Invoice overdue'), null);
  });

  it('returns null for invalid values', () => {
    const bad: [Parameters<typeof entityId>[0], string][] = [
      ['domain', 'localhost'], ['domain', 'not a domain'], ['domain', '192.0.2.1'],
      ['ip', '999.1.1.1'], ['ip', 'example.com'],
      ['url', 'ftp://example.com/x'], ['url', 'not a url'], ['url', 'example.com'],
      ['hash', 'abc'], ['hash', 'z'.repeat(32)],
      ['email', 'nope'], ['email', 'a@b'],
      ['asn', 'ASX'], ['asn', 'AS'],
      ['cert', 'no-serial'], ['cert', '|03ab'], ['cert', 'CN=R3|'],
      ['malware', 'x'.repeat(121)],
    ];
    for (const [type, raw] of bad) assert.equal(entityId(type, raw), null, `${type} ${raw}`);
    for (const type of ENTITY_TYPES) {
      assert.equal(entityId(type, ''), null, `${type} empty`);
      assert.equal(entityId(type, '   '), null, `${type} blank`);
    }
  });
});

describe('edge ids', () => {
  it('are stable and built from both ends and the relation', () => {
    const a = entityId('domain', 'example.com')!;
    const b = entityId('ip', '192.0.2.1')!;
    assert.equal(edgeId(a, 'resolves_to', b), 'domain:example.com|resolves_to|ip:192.0.2.1');
    assert.equal(edgeId(a, 'resolves_to', b), edgeId(a, 'resolves_to', b));
    assert.notEqual(edgeId(a, 'resolves_to', b), edgeId(b, 'resolves_to', a));
    assert.notEqual(edgeId(a, 'resolves_to', b), edgeId(a, 'hosted_on', b));
  });
});

describe('helpers', () => {
  it('makeEntity fills conservative defaults', () => {
    assert.deepEqual(makeEntity('domain', 'Example.com.'), {
      id: 'domain:example.com', type: 'domain', value: 'example.com', label: 'example.com',
      attrs: {}, tags: [], firstSeen: null, lastSeen: null, expanded: {},
    });
    assert.equal(makeEntity('domain', 'not a domain'), null);
  });

  it('makeEntity accepts overrides', () => {
    const e = makeEntity('malware', 'Agent Tesla', { label: 'Agent Tesla', attrs: { score: 5 }, tags: ['stealer'], firstSeen: AT, lastSeen: AT })!;
    assert.equal(e.id, 'malware:agent tesla');
    assert.equal(e.label, 'Agent Tesla');
    assert.deepEqual(e.attrs, { score: 5 });
    assert.deepEqual(e.tags, ['stealer']);
    assert.equal(e.firstSeen, AT);
    assert.equal(e.lastSeen, AT);
  });

  it('makeEvidence fills conservative defaults', () => {
    assert.deepEqual(makeEvidence({ source: 'DNS', basis: 'observed', collectedAt: AT }), {
      source: 'DNS', basis: 'observed', reliability: 'medium', trust: 'derived', exactness: 'related',
      firstSeen: null, lastSeen: null, collectedAt: AT, detail: null, link: null,
    });
    const ev = makeEvidence({ source: 'DNS', basis: 'observed', collectedAt: AT, reliability: 'high', detail: 'A record', link: 'https://x.example/' });
    assert.equal(ev.reliability, 'high');
    assert.equal(ev.detail, 'A record');
    assert.equal(ev.link, 'https://x.example/');
  });

  it('makeEdge sets the id and starts at confidence 0', () => {
    const ev = makeEvidence({ source: 'DNS', basis: 'observed', collectedAt: AT });
    const e = makeEdge('domain:example.com', 'resolves_to', 'ip:192.0.2.1', [ev]);
    assert.deepEqual(e, { id: 'domain:example.com|resolves_to|ip:192.0.2.1', from: 'domain:example.com', to: 'ip:192.0.2.1', relation: 'resolves_to', evidence: [ev], confidence: 0 });
  });

  it('makeStep fills defaults', () => {
    assert.deepEqual(makeStep({ id: 's1', label: 'DNS', source: 'DNS', status: 'complete', at: AT }), {
      id: 's1', label: 'DNS', source: 'DNS', status: 'complete', result: null, detail: null, entityId: null, at: AT,
    });
  });

  it('stepsFromProviders maps ok, skipped and failed', () => {
    const steps = stepsFromProviders([
      { name: 'DNS PTR', ok: true, ms: 12 },
      { name: 'AbuseIPDB (reputation)', ok: false, ms: 0, skipped: true, error: 'No ABUSEIPDB_API_KEY configured' },
      { name: 'Pulsedive (threat intel)', ok: false, ms: 900, error: 'HTTP 500' },
    ], 'ip:192.0.2.1', AT);
    assert.deepEqual(steps, [
      { id: 'DNS PTR|ip:192.0.2.1', label: 'DNS PTR', source: 'DNS PTR', status: 'complete', result: 'ok', detail: null, entityId: 'ip:192.0.2.1', at: AT },
      { id: 'AbuseIPDB (reputation)|ip:192.0.2.1', label: 'AbuseIPDB (reputation)', source: 'AbuseIPDB (reputation)', status: 'skipped', result: null, detail: 'No ABUSEIPDB_API_KEY configured', entityId: 'ip:192.0.2.1', at: AT },
      { id: 'Pulsedive (threat intel)|ip:192.0.2.1', label: 'Pulsedive (threat intel)', source: 'Pulsedive (threat intel)', status: 'failed', result: null, detail: 'HTTP 500', entityId: 'ip:192.0.2.1', at: AT },
    ]);
    assert.equal(stepsFromProviders([{ name: 'X', ok: true, ms: 1 }], null, AT)[0].id, 'X|');
    assert.deepEqual(stepsFromProviders([], null, AT), []);
  });
});
