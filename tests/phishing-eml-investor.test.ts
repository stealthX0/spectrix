/**
 * End to end on a real message (anonymised: tests/fixtures/eml/investor-lure-padded-sender.eml). It authenticates cleanly
 * through Amazon SES, repeats the recipient's company name in the sender address, poses as an investor, links a near-copy
 * of the impersonated firm's domain and carries a 4-byte "PDF". It was once cleared as Likely legitimate.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseEmailFile } from '../src/lib/emailFile';
import { parseSubmission } from '../shared/phishing/parse';
import { analyzeDroppedFile } from '../shared/phishing/attachments';
import { computeVerdict, type CheckRow } from '../shared/phishing/verdict';
import { dedupeFindings } from '../shared/phishing/findings';
import { inspect } from '../shared/fileAnalysis';

const ok = (id: string): CheckRow => ({ id, label: id, status: 'complete', result: 'ok' });

describe('real investor-lure message loaded from an .eml file', () => {
  it('is Suspicious, for the padded sender address, the near-copy link and the fake PDF', async () => {
    const raw = readFileSync('tests/fixtures/eml/investor-lure-padded-sender.eml', 'utf8');
    const file = await parseEmailFile(new File([raw], 'message.eml'));
    const r = await parseSubmission({ headers: file.headers, body: file.body });
    const dropped = await Promise.all(file.attachments.map(async (a, i) => analyzeDroppedFile(new Uint8Array(await a.arrayBuffer()), i, a.name, 'a'.repeat(64))));
    const findings = dedupeFindings([...r.findings, ...dropped.flatMap((d) => d.findings)]);
    const v = computeVerdict({ parse: r, findings, checks: [...r.checks, ok('sender.ip.x'), ok('sender.domain.x'), ok('urls.openphish'), ok('urls.provider.virustotal'), ...dropped.map((d) => d.check)], now: Date.parse('2026-11-20') });

    assert.equal(v.label, 'suspicious', `got ${v.label} (risk ${v.risk}): ${v.reasons.map((x) => x.title).join('; ')}`);
    const ids = new Set(findings.map((f) => f.id));
    const sender = findings.find((f) => f.id === 'sender_address_names_other_org');
    assert.equal(sender?.severity, 'high');
    assert.match(sender!.detail, /recipient's own organisation/);
    assert.ok(findings.some((f) => f.id === 'url_lookalike_domain' && f.indicator?.value === 'http://ww-a-g.example/'));
    assert.ok(ids.has('attachment_type_mismatch'));
    assert.ok(ids.has('content_advance_fee'));
  });
});

describe('a name that promises a signed format the bytes do not have', () => {
  const mismatch = (bytes: string | Uint8Array, name: string) =>
    inspect(typeof bytes === 'string' ? new TextEncoder().encode(bytes) : bytes, name).findings.some((f) => /does not match the content/.test(f.title));
  it('flags a .pdf, .docx or .png that is really text', () => {
    assert.ok(mismatch('owa2', 'acTgtYG6mT.pdf'));
    assert.ok(mismatch('hello world', 'report.docx'));
    assert.ok(mismatch('not an image', 'photo.png'));
  });
  it('accepts genuine files, PDFs with leading junk, plain text and empty files', () => {
    assert.ok(!mismatch('%PDF-1.7\n%%EOF', 'a.pdf'));
    assert.ok(!mismatch('\r\n\r\n%PDF-1.4\n', 'b.pdf'));
    assert.ok(!mismatch(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0]), 'c.png'));
    assert.ok(!mismatch('plain notes', 'notes.txt'));
    assert.ok(!mismatch(new Uint8Array(0), 'empty.pdf'));
  });
});
