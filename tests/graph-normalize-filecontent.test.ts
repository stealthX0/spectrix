import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { mergeDelta } from '../shared/graph/merge';
import { FILE_GRAPH_LIMITS, normalizeFileContent } from '../shared/graph/normalize/filecontent';
import { RELATIONS, emptyGraph } from '../shared/graph/types';
import { SRC } from '../shared/graph/sources';
import { parseStoredGraph, toJson } from '../shared/graph/export';
import { fileContentInvestigation } from '../src/lib/fileContentGraph';
import { docx, enc, PE_STUB, run, zip } from './contentFixtures';
import type { ContentReport } from '../shared/fileContent/types';

const ctx = { collectedAt: '2026-01-01T00:00:00.000Z' };
const many = (n: number): string => Array.from({ length: n }, (_, i) => `https://h${i}.example/p${i}`).join('\n');

describe('file content → graph', () => {
  it('adds file → contains_link → url edges (observed, with the entry as evidence) and contained_in for embedded hashes', async () => {
    const inner = zip([{ name: 'run.exe', data: PE_STUB }]);
    const r = await run(zip([{ name: 'inner.zip', data: inner }, { name: 'note.txt', data: 'see https://evil.example/a and http://other.example/b' }]), 'outer.zip');
    const d = normalizeFileContent(r, ctx);
    const root = `hash:${r.sha256}`;
    const link = d.edges.filter((e) => e.relation === 'contains_link');
    assert.equal(link.length, 2);
    assert.ok(link.every((e) => e.from === root && e.evidence[0].basis === 'observed' && e.evidence[0].source === SRC.fileContent));
    assert.ok(link.some((e) => /note\.txt/.test(e.evidence[0].detail ?? '')), 'the entry name is the evidence');
    const exe = r.embedded.find((x) => /run\.exe/.test(x.entry))!;
    const contained = d.edges.find((e) => e.relation === 'contained_in' && e.from === `hash:${exe.sha256}`)!;
    assert.ok(contained, 'embedded file contained_in its container');
    const inn = r.entries.find((e) => /inner\.zip$/.test(e.path))!;
    assert.equal(contained.to, `hash:${inn.sha256}`, 'the direct parent, not always the root');
    assert.ok((RELATIONS as readonly string[]).includes('contained_in'));
    assert.ok(d.steps.some((s) => s.id === 'file-content' && s.status === 'complete'));
  });
  it('caps are visible steps, not silent', async () => {
    const r = await run(many(FILE_GRAPH_LIMITS.urls + 30), 'many.txt');
    const d = normalizeFileContent(r, ctx);
    assert.equal(d.edges.filter((e) => e.relation === 'contains_link').length, FILE_GRAPH_LIMITS.urls);
    assert.ok(d.steps.some((s) => s.id.startsWith('graph-cap|file-content-urls') && s.status === 'skipped' && /30 of/.test(s.detail ?? '')));
  });
  it('not-opened parts and truncations become steps', async () => {
    const r = await run(zip([{ name: 'secret.bin', data: 'x', encrypted: true }]), 'enc.zip');
    const d = normalizeFileContent(r, ctx);
    assert.ok(d.steps.some((s) => /Not opened/.test(s.label) && /encrypted/.test(s.detail ?? '')));
  });
  it('contains derived data only: no extracted text or bytes', async () => {
    const r = await run(docx({ paragraphs: ['TOP-SECRET-BODY-TEXT https://x.example/a'] }), 'a.docx');
    const json = JSON.stringify(normalizeFileContent(r, ctx));
    assert.ok(!json.includes('TOP-SECRET-BODY-TEXT'));
  });
  it('merges immutably, and the investigation survives a JSON export round trip', async () => {
    const r = await run(enc('visit https://x.example/a'), 'n.txt');
    const g0 = emptyGraph();
    const frozen = JSON.stringify(g0);
    const { graph } = mergeDelta(g0, normalizeFileContent(r, ctx), Date.parse(ctx.collectedAt));
    assert.equal(JSON.stringify(g0), frozen, 'the input graph is untouched');
    assert.ok(Object.values(graph.edges).some((e) => e.relation === 'contains_link'));
    const inv = fileContentInvestigation(r, [], Date.parse(ctx.collectedAt), 'inv-1');
    assert.equal(inv.seed.kind, 'file');
    const back = parseStoredGraph(JSON.parse(toJson(inv)));
    assert.ok(back);
    assert.equal(Object.keys(back!.graph.edges).length, Object.keys(inv.graph.edges).length);
    assert.ok(!toJson(inv).includes('visit https'), 'no extracted text in the export');
  });
  it('a report without a valid hash yields a visible failed step', () => {
    const d = normalizeFileContent({ sha256: 'zz', name: 'x', size: 1, typeLabel: 't', urls: [], embedded: [], entries: [], notOpened: [], truncated: [], stats: { files: 0 } } as unknown as ContentReport, ctx);
    assert.equal(d.entities.length, 0);
    assert.equal(d.steps[0].status, 'failed');
  });
});
