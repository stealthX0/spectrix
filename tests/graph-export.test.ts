/** T10: export renderers and the import validator (shared/graph/export.ts). */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { makeEntity, makeEvidence, makeEdge, makeStep } from '../shared/graph/ids';
import { EXPORT_NOTE, toJson, entitiesCsv, edgesCsv, toMarkdown, parseStoredGraph } from '../shared/graph/export';

const AT = '2026-06-01T00:00:00.000Z';
const dom = makeEntity('domain', 'evil.example', { tags: ['phishing', 'new'], firstSeen: '2026-05-01T00:00:00.000Z', lastSeen: AT, attrs: { registrar: 'Example Registrar', ageDays: 3, whoisRegistered: true, expires: null } })!;
const ip = makeEntity('ip', '203.0.113.5')!;
const url = makeEntity('url', 'http://evil.example/login')!;
const fam = makeEntity('malware', '=SUM(A1)', { label: 'Agent "Tesla", v2' })!;
dom.expanded = { dns: AT };

const eRes = { ...makeEdge(dom.id, 'resolves_to', ip.id, [
  makeEvidence({ source: 'DNS', basis: 'observed', reliability: 'high', collectedAt: AT, detail: 'A record' }),
  makeEvidence({ source: 'urlscan.io', basis: 'reported', collectedAt: AT, lastSeen: '2026-05-20T00:00:00.000Z', detail: 'seen at http://evil.example/login', link: 'https://urlscan.io/result/abc/' }),
]), confidence: 0.953 };
const eHost = { ...makeEdge(url.id, 'hosted_on', dom.id, [makeEvidence({ source: 'Spectrix', basis: 'inferred', reliability: 'high', collectedAt: AT })]), confidence: 0.4 };

const investigation = () => structuredClone({
  schemaVersion: 1 as const, id: 'inv-1', title: 'Evil login page', seed: { kind: 'url' as const, value: 'http://evil.example/login' },
  createdAt: AT, updatedAt: AT,
  graph: {
    entities: { [dom.id]: dom, [ip.id]: ip, [url.id]: url, [fam.id]: fam },
    edges: { [eRes.id]: eRes, [eHost.id]: eHost },
  },
  steps: [makeStep({ id: 's1', label: 'DNS', source: 'DNS', status: 'complete', at: AT, result: 'ok', entityId: dom.id })],
  notes: 'Reported by a user.',
});
const inv = () => investigation() as never;
const lines = (csv: string) => csv.trim().split(/\r?\n/);

describe('toJson', () => {
  it('keeps indicators raw and says so in a top-level note', () => {
    const parsed = JSON.parse(toJson(inv()));
    assert.equal(parsed.note, EXPORT_NOTE);
    assert.ok(EXPORT_NOTE.length > 20);
    assert.match(EXPORT_NOTE, /defang/i);
    assert.equal(parsed.graph.entities[url.id].value, 'http://evil.example/login');
    assert.equal(parsed.schemaVersion, 1);
  });

  it('round-trips through parseStoredGraph', () => {
    assert.deepEqual(parseStoredGraph(JSON.parse(toJson(inv()))), investigation());
  });
});

describe('CSV', () => {
  it('writes one entity per row under the agreed header', () => {
    const rows = lines(entitiesCsv(inv()));
    assert.equal(rows[0], 'id,type,value,label,tags,firstSeen,lastSeen');
    assert.equal(rows.length, 5);
  });

  it('writes one row per evidence item under the agreed header', () => {
    const rows = lines(edgesCsv(inv()));
    assert.equal(rows[0], 'from,relation,to,confidence,source,basis,reliability,firstSeen,lastSeen,detail,link');
    assert.equal(rows.length, 4);
    assert.equal(rows.filter((r) => r.includes('resolves_to')).length, 2);
    assert.ok(rows.some((r) => r.includes('urlscan[.]io') && r.includes('0.953')));
  });

  it('defangs every indicator', () => {
    for (const csv of [entitiesCsv(inv()), edgesCsv(inv())]) {
      assert.ok(!csv.includes('evil.example'), 'live domain');
      assert.ok(!csv.includes('http://'), 'live URL');
      assert.ok(!csv.includes('203.0.113.5'), 'live IP');
      assert.ok(csv.includes('evil[.]example'));
    }
    assert.ok(entitiesCsv(inv()).includes('hxxp://evil[.]example/login'));
    assert.ok(entitiesCsv(inv()).includes('203[.]0[.]113[.]5'));
    assert.ok(edgesCsv(inv()).includes('seen at hxxp://evil[.]example/login'));
  });

  it('quotes commas and quotes, and neutralises formulas', () => {
    const csv = entitiesCsv(inv());
    assert.ok(csv.includes('"Agent ""Tesla"", v2"'));
    assert.ok(csv.includes("'=sum(a1)"));
    for (const row of lines(csv)) {
      for (const cell of row.split(',')) assert.ok(!/^"?[=+\-@]/.test(cell), `formula cell: ${cell}`);
    }
  });
});

describe('toMarkdown', () => {
  it('lists entities and evidence, defanged', () => {
    const md = toMarkdown(inv());
    assert.ok(md.includes('Evil login page'));
    assert.ok(md.includes('evil[.]example'));
    assert.ok(md.includes('203[.]0[.]113[.]5'));
    assert.ok(md.includes('resolves_to'));
    assert.ok(md.includes('DNS'));
    assert.ok(md.includes('A record'));
    assert.ok(!md.includes('evil.example'));
    assert.ok(!md.includes('http://'));
    assert.ok(!md.includes('203.0.113.5'));
  });
});

describe('parseStoredGraph', () => {
  it('rejects what is not an investigation', () => {
    for (const raw of [null, undefined, 'text', 42, [], {}, { ...investigation(), schemaVersion: 2 }, { ...investigation(), graph: null }, { ...investigation(), id: 7 }]) {
      assert.equal(parseStoredGraph(raw), null, JSON.stringify(raw)?.slice(0, 60));
    }
  });

  it('rejects oversized input', () => {
    const big = investigation() as { graph: { entities: Record<string, unknown> } };
    for (let i = 0; i < 2001; i++) {
      const e = makeEntity('malware', `family ${i}`)!;
      big.graph.entities[e.id] = e;
    }
    assert.equal(parseStoredGraph(big), null);
  });

  it('drops unknown fields at every level', () => {
    const raw = investigation() as never as Record<string, any>;
    raw.note = 'x';
    raw.evil = { nested: true };
    raw.seed.extra = 1;
    raw.graph.extra = 1;
    raw.graph.entities[dom.id].html = '<script>';
    raw.graph.edges[eRes.id].weight = 5;
    raw.graph.edges[eRes.id].evidence[0].body = 'raw email body';
    raw.steps[0].secret = 'k';
    assert.deepEqual(parseStoredGraph(raw), investigation());
  });

  it('drops entities with a wrong id and edges that lose an endpoint', () => {
    const raw = investigation() as never as Record<string, any>;
    raw.graph.entities[ip.id] = { ...ip, value: '198.51.100.9' };
    raw.graph.entities['domain:bogus'] = { ...dom, id: 'domain:bogus', type: 'nonsense' };
    const out = parseStoredGraph(raw)!;
    assert.equal(out.graph.entities[ip.id], undefined);
    assert.equal(out.graph.entities['domain:bogus'], undefined);
    assert.equal(out.graph.edges[eRes.id], undefined);
    assert.ok(out.graph.edges[eHost.id]);
    assert.equal(Object.keys(out.graph.entities).length, 3);
  });

  it('drops edges with an unknown relation', () => {
    const raw = investigation() as never as Record<string, any>;
    raw.graph.edges[eHost.id].relation = 'owns';
    const out = parseStoredGraph(raw)!;
    assert.deepEqual(Object.keys(out.graph.edges), [eRes.id]);
  });

  it('clips long strings and trims evidence and steps', () => {
    const raw = investigation() as never as Record<string, any>;
    raw.title = 'T'.repeat(300);
    raw.notes = 'N'.repeat(6000);
    raw.graph.entities[dom.id].label = 'L'.repeat(500);
    raw.graph.edges[eRes.id].evidence = Array.from({ length: 30 }, (_, i) => makeEvidence({ source: `S${i}`, basis: 'reported', collectedAt: AT, detail: 'D'.repeat(900) }));
    raw.steps = Array.from({ length: 600 }, (_, i) => makeStep({ id: `s${i}`, label: 'x', source: 'x', status: 'complete', at: AT }));
    const out = parseStoredGraph(raw)!;
    assert.equal(out.title.length, 200);
    assert.equal(out.notes.length, 5000);
    assert.equal(out.graph.entities[dom.id].label.length, 200);
    assert.equal(out.graph.edges[eRes.id].evidence.length, 20);
    assert.equal(out.graph.edges[eRes.id].evidence[0].detail!.length, 500);
    assert.equal(out.steps.length, 500);
  });

  it('falls back to safe values for bad enums and numbers', () => {
    const raw = investigation() as never as Record<string, any>;
    raw.graph.edges[eRes.id].confidence = 7;
    raw.graph.edges[eRes.id].evidence[0].basis = 'certain';
    raw.steps[0].status = 'weird';
    const out = parseStoredGraph(raw)!;
    assert.ok(out.graph.edges[eRes.id].confidence <= 1);
    assert.equal(out.graph.edges[eRes.id].evidence.length, 1);
    assert.equal(out.steps[0].status, 'skipped');
  });
});
