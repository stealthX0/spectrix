import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { personNameMismatch } from '../shared/phishing/addresses';
import { analyzeEmailHeaders } from '../shared/phishing/forensics';
import { parseToUnicode, pdfFontMaps, pdfStreamText } from '../shared/fileContent/extract/pdf';
import { analyzeContent } from '../shared/fileContent/analyze';
import { attachmentContentResult } from '../shared/phishing/attachmentContent';
import { parseSubmission } from '../shared/phishing/parse';
import { computeVerdict } from '../shared/phishing/verdict';

describe('display name versus mailbox name', () => {
  it('a person name with no part in the mailbox name is a mismatch', () => {
    assert.equal(personNameMismatch('Sean Rice', 'michelanna435'), 'Sean Rice');
    assert.equal(personNameMismatch('"Mary-Jane O\'Neil"', 'kx99'), "Mary-Jane O'Neil", 'quotes around the name go, the apostrophe in it stays');
    assert.equal(personNameMismatch("'Mary-Jane O'Neil'", 'mjoneil'), null);
    assert.equal(personNameMismatch('Mary Jane Watson', 'payments.dept77'), 'Mary Jane Watson');
  });
  it('initials, either order, surname or first name in the mailbox name match; roles and companies are not names', () => {
    for (const local of ['srice', 'sean.rice88', 'rice.s', 'ricesean', 'sr', 'seanr', 'sean_r2024', 'rs']) assert.equal(personNameMismatch('Sean Rice', local), null, local);
    for (const display of ['Billing Team', 'HR Department', 'Acme Corp', 'Sean', 'Sean 2 Rice', 'sean@x.example', '张 伟']) assert.equal(personNameMismatch(display, 'michelanna435'), null, display);
  });
  it('is a medium finding from a free mailbox and a low one from an organisation', () => {
    const at = (from: string) => analyzeEmailHeaders(`From: ${from}\nTo: payroll@corp.example\nSubject: Sean Rice\nDate: Mon, 23 Nov 2026 22:59:15 +0000`, {}).findings.find((f) => f.id === 'display_name_address_mismatch');
    assert.equal(at('Sean Rice <michelanna435@gmail.com>')?.severity, 'medium');
    assert.match(at('Sean Rice <michelanna435@gmail.com>')!.detail, /free gmail\.com mailbox/);
    assert.equal(at('Sean Rice <frontdesk@vendor.example>')?.severity, 'low');
    assert.equal(at('Sean Rice <sean.rice@gmail.com>'), undefined);
  });
});

/* A Word / Google Docs style PDF: a Type0 font with Identity-H glyph numbers and a ToUnicode map. Streams uncompressed. */
const CMAP = '/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n1 begincodespacerange <0000> <FFFF> endcodespacerange\n'
  + '3 beginbfchar <0003> <0020> <0018> <0049> <002F> <006E> endbfchar\n'
  + '1 beginbfrange <0040> <0042> <0061> endbfrange\n1 beginbfrange <0050> <0051> [<0064> <00650078>] endbfrange\nendcmap end end';
const stream = (n: number, body: string) => `${n} 0 obj\n<< /Length ${body.length} >>\nstream\n${body}\nendstream\nendobj\n`;
const pdf = (content: string) => [
  '%PDF-1.7\n',
  '1 0 obj\n<< /Type /Page /Resources << /Font << /F1 2 0 R >> >> /Contents 4 0 R >>\nendobj\n',
  '2 0 obj\n<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode 3 0 R >>\nendobj\n',
  stream(3, CMAP),
  stream(4, content),
  'trailer\n<< /Root 1 0 R >>\n%%EOF\n',
].join('');

describe('PDF text in fonts with a ToUnicode map', () => {
  it('parses bfchar and both bfrange forms', () => {
    const m = parseToUnicode(CMAP)!;
    assert.equal(m.width, 2);
    assert.deepEqual([0x18, 0x2f, 0x3, 0x40, 0x41, 0x42, 0x50, 0x51].map((c) => m.map.get(c)), ['I', 'n', ' ', 'a', 'b', 'c', 'd', 'ex']);
  });
  it('decodes hex glyph strings with the font in force, and leaves fonts without a map byte for byte', () => {
    const fonts = pdfFontMaps(new Map([[1, '<< /Font << /F1 2 0 R /F2 9 0 R >> >>'], [2, '<< /ToUnicode 3 0 R >>'], [9, '<< /Subtype /TrueType >>']]), new Map([[3, CMAP]]));
    assert.deepEqual([...fonts.keys()], ['F1']);
    assert.equal(pdfStreamText('BT /F1 12 Tf [<0018002F>-2<00030040>3<0041>] TJ /F2 12 Tf (plain) Tj <0018> Tj ET', fonts), 'In ab\nplain\n\u0000\u0018');
  });
  it('the content analysis reads the wording of such a PDF', async () => {
    // "In" + " " + "abc" + " " + "dex": enough to prove the map was applied end to end
    const r = await analyzeContent(new TextEncoder().encode(pdf('BT /F1 12 Tf [<0018002F0003004000410042>-300<005000510003>] TJ ET')), 'letter.pdf');
    assert.match(r.excerpt, /In abc dex/);
  });
});

describe('a money ask written inside an attachment', () => {
  const report = (categories: string[]) => ({
    version: 1, name: 'DIRECT DEPOSIT UPDATE REQUEST.pdf', size: 1, sha256: 'a'.repeat(64), kind: 'pdf', typeLabel: 'PDF document', entries: [], urls: [], urlTotal: 0, urlsCut: 0, urlsRejected: 0,
    embedded: [], notOpened: [], truncated: [], excerpt: '', stats: { files: 1, urls: 0, findings: 1, bytesRead: 1, ms: 1 }, complete: true,
    findings: [{ rule: 'lure-wording', severity: 'medium', title: 'Wording typical of phishing: Payroll diversion', detail: 'd', categories, evidence: [{ entry: 'x.pdf', excerpt: 'Payroll diversion: update my direct deposit checking account' }] }],
  }) as never;
  const subject = { index: 0, filename: 'DIRECT DEPOSIT UPDATE REQUEST.pdf', sha256: 'a'.repeat(64) };

  it('is reported as content_payroll_diversion, with the attachment named and the excerpt as evidence', () => {
    const { findings } = attachmentContentResult(subject, { status: 'done', report: report(['payroll', 'financial']) });
    const f = findings.find((x) => x.id === 'content_payroll_diversion')!;
    assert.equal(f.dimension, 'content');
    assert.match(f.title, /in the attachment DIRECT DEPOSIT UPDATE REQUEST\.pdf/);
    assert.deepEqual(f.evidence, ['Payroll diversion: update my direct deposit checking account']);
    assert.equal(attachmentContentResult(subject, { status: 'done', report: report(['urgency']) }).findings.some((x) => x.id === 'content_payroll_diversion'), false);
  });

  it('with a free-mail sender whose name does not match, the verdict is high-risk payroll diversion', async () => {
    const r = await parseSubmission({ headers: 'From: Sean Rice <michelanna435@gmail.com>\nTo: <payroll@corp.example>\nSubject: Sean Rice\nContent-Type: text/plain', body: 'Sean Rice' });
    const att = attachmentContentResult(subject, { status: 'done', report: report(['payroll']) });
    const findings = [...r.findings, ...att.findings];
    const v = computeVerdict({ parse: r, findings, checks: [...r.checks, ...att.checks].map((c) => ({ id: c.id, label: c.label, status: c.status, result: c.result ?? null })) });
    assert.equal(v.label, 'suspicious');
    assert.equal(v.highRisk?.id, 'impersonated_money_change');
    assert.ok(v.actions.some((a) => /Do not change any bank or payroll details/.test(a)));
  });
});
