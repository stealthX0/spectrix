/**
 * Attachments of a loaded email file (.eml / .msg / .mbox) are the message's own attachments: the form sends their
 * metadata (never their bytes), the parse stage lists them, the browser hashes and inspects them with the Content-Type the
 * email declared, and the inventory, coverage and exported report count them. Hand-dropped files stay "dropped".
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseEmailFile } from '../src/lib/emailFile';
import { EMPTY_FORM, buildInput } from '../src/pages/phishing/formHelpers';
import { localSlots } from '../src/pages/phishing/AttachmentPanel';
import { parseSubmission, validateInput, withEmailFileResults, type BrowserFileResult, type ParseStageResult } from '../shared/phishing/parse';
import { analyzeDroppedFile, EMAIL_FILE_STATIC_DETAIL, unreadableFileCheck } from '../shared/phishing/attachments';
import { hashBytes } from '../shared/fileAnalysis';
import { computeVerdict } from '../shared/phishing/verdict';
import { buildReport, renderMarkdown } from '../shared/phishing/report';
import type { CheckResult } from '../shared/phishing/types';

const FIXTURE = new URL('./fixtures/eml/investor-lure-padded-sender.eml', import.meta.url);
const NAME = 'acTgtYG6mT.pdf';

/** What the page does: load the file, build the input, parse, read the files in the browser and fold the results in. */
async function investigate(extra: File[] = []) {
  const loaded = await parseEmailFile(new File([readFileSync(FIXTURE)], 'investor-lure-padded-sender.eml'));
  const files = [...loaded.attachments, ...extra];
  const fromEmail = new Set(loaded.attachments);
  const input = buildInput({ ...EMPTY_FORM, headers: loaded.headers, body: loaded.body }, files.filter((f) => fromEmail.has(f)));
  const v = validateInput(JSON.parse(JSON.stringify(input)));
  assert.ok(v.ok);
  const parsed = await parseSubmission(v.value);
  const slots = localSlots(parsed, files, fromEmail);
  const browserChecks: CheckResult[] = [];
  const results: BrowserFileResult[] = [];
  const findings = [];
  for (const [k, f] of files.entries()) {
    const { index, source } = slots[k];
    const bytes = new Uint8Array(await f.arrayBuffer());
    const h = await hashBytes(bytes);
    const r = analyzeDroppedFile(bytes, index, f.name, h.sha256, source === 'email_file' ? parsed.attachments[index].declaredType : null);
    browserChecks.push(r.check);
    findings.push(...r.findings);
    if (source === 'email_file') results.push({ index, sha256: h.sha256, size: f.size, summary: r.summary });
    // A hash lookup that answered, as the page's reputation step would report it.
    browserChecks.push({ id: `attach.${index}.hash.circl`, stage: 'attachments', label: 'CIRCL hashlookup', status: 'complete', result: 'not found' });
  }
  const r = withEmailFileResults(parsed, results);
  const checks = [...r.checks, ...browserChecks].map((c) => ({ id: c.id, label: c.label, stage: c.stage, status: c.status, result: c.result, detail: c.detail }));
  const verdict = computeVerdict({ parse: r, findings: [...r.findings, ...findings], checks, now: Date.parse('2026-11-20T00:00:00Z') });
  const report = buildReport({ verdict, findings: [...r.findings, ...findings], checks, parse: r, generatedAt: '2026-11-20T00:00:00Z' });
  return { loaded, input, parsed, slots, r, verdict, report, checks };
}

describe('attachments of a loaded email file', () => {
  it('the form sends their name, declared type and size, never their bytes', async () => {
    const { loaded, input } = await investigate();
    assert.equal(loaded.attachments.length, 1);
    assert.equal(loaded.attachments[0].name, NAME);
    assert.equal(loaded.attachments[0].type, 'application/pdf');
    assert.equal(loaded.attachments[0].size, 4);
    assert.ok(!loaded.body.includes('b3dhMg=='), 'the attachment bytes are not left in the body');
    assert.deepEqual(input.emailAttachments, [{ name: NAME, type: 'application/pdf', size: loaded.attachments[0].size }]);
    assert.ok(!JSON.stringify(input).includes('b3dhMg') && !JSON.stringify(input).includes('owa2'), 'no file content in the request');
  });

  it('the parse stage lists them as the message\'s own attachments, with a visible placeholder for the browser\'s step', async () => {
    const { parsed } = await investigate();
    assert.equal(parsed.attachments.length, 1);
    assert.deepEqual({ ...parsed.attachments[0] }, { filename: NAME, extension: 'pdf', declaredType: 'application/pdf', size: parsed.attachments[0].size, inline: false, hash: null, hashType: null, origin: 'email_file' });
    const inv = parsed.checks.find((c) => c.id === 'parse.attachments')!;
    assert.equal(inv.status, 'complete');
    assert.match(inv.result!, /^1 attachment\(s\) \(1 from the loaded email file\), 0 hashed$/);
    assert.match(inv.detail!, /hashed and inspected in your browser/);
    const st = parsed.checks.find((c) => c.id === 'attach.0.static')!;
    assert.equal(st.status, 'skipped', 'not complete before the browser has looked at it');
    assert.equal(st.detail, EMAIL_FILE_STATIC_DETAIL);
    assert.equal(parsed.indicators.attachments[0].origin, 'email_file');
  });

  it('the wording analysis knows the message has an attachment', async () => {
    const { parsed } = await investigate();
    const rules = parsed.checks.find((c) => c.id === 'content.rules')!;
    assert.doesNotMatch(rules.detail ?? '', /none was included/);
  });

  it('report, inventory and coverage count the attachment; its static and hash checks belong to the message', async () => {
    const { r, report, verdict, checks } = await investigate();
    assert.equal(report.message.attachmentCount, 1);
    assert.match(renderMarkdown(report), /\| Links \/ attachments \| \d+ \/ 1 \|/);
    const inv = report.checks.find((c) => c.id === 'parse.attachments')!;
    assert.equal(inv.status, 'complete');
    assert.equal(inv.result, '1 attachment(s) (1 from the loaded email file), 1 hashed');
    assert.equal(inv.detail, null, 'the "inspected in your browser" note is gone once it has been');
    assert.equal(checks.filter((c) => c.id === 'attach.0.static').length, 1, 'the placeholder is replaced, not duplicated');
    assert.equal(checks.find((c) => c.id === 'attach.0.static')!.status, 'complete');
    assert.equal(r.attachments[0].hash?.length, 64);
    assert.equal(r.indicators.attachments[0].hashType, 'sha256');
    assert.equal(r.attachmentStatic[0].index, 0);
    assert.equal(r.attachmentStatic[0].detectedType, 'Text / script', 'the "PDF" is 4 bytes of text (owa2)');
    const dim = verdict.dimensions.find((d) => d.dimension === 'attachment')!;
    assert.equal(dim.active, true);
    assert.equal(dim.coverage, 1);
    assert.ok(!verdict.gaps.some((g) => /Attachment/.test(g.text)), 'no attachment gap once both checks completed');
  });

  it('the fake PDF is flagged once in the report: by its name, which already promises a signature it lacks', async () => {
    const { report } = await investigate();
    const mm = report.findings.filter((f) => f.id === 'attachment_type_mismatch');
    assert.equal(mm.length, 1, mm.map((f) => f.title).join(' | '));
    assert.equal(mm[0].severity, 'medium');
    assert.match(mm[0].title, /\.pdf/);
  });

  it('nothing in the report carries the file bytes', async () => {
    const { report } = await investigate();
    const json = JSON.stringify(report);
    assert.ok(!json.includes('b3dhMg') && !json.includes('owa2'), 'no file content or base64');
  });

  it('a missing browser result stays a visible gap, never a clean attachment', async () => {
    const { parsed } = await investigate();
    const checks = parsed.checks.map((c) => ({ id: c.id, label: c.label, status: c.status, result: c.result, detail: c.detail }));
    const v = computeVerdict({ parse: parsed, findings: parsed.findings, checks });
    assert.equal(v.dimensions.find((d) => d.dimension === 'attachment')!.coverage, 0);
    assert.ok(v.gaps.some((g) => g.critical && g.text.includes(NAME)), v.gaps.map((g) => g.text).join(' | '));
  });

  it('a file the browser could not read is a failed step under the same index', () => {
    const c = unreadableFileCheck(0, NAME);
    assert.equal(c.id, 'attach.0.static');
    assert.equal(c.status, 'failed');
  });

  it('hand-dropped files are numbered after the message\'s attachments and are not counted as its own', async () => {
    const dropped = new File([new TextEncoder().encode('just some notes')], 'notes.txt', { type: 'text/plain' });
    const { slots, r, report } = await investigate([dropped]);
    assert.deepEqual(slots, [{ index: 0, source: 'email_file' }, { index: 1, source: 'dropped' }]);
    assert.equal(r.attachments.length, 1, 'the dropped file is not folded into the message');
    assert.equal(report.message.attachmentCount, 1);
  });
});

describe('the declared Content-Type of an email file attachment is used', () => {
  const pe = () => { const b = new Uint8Array(1024); b[0] = 0x4d; b[1] = 0x5a; b[0x3c] = 0x80; b.set([0x50, 0x45, 0, 0], 0x80); return b; };

  it('a program labelled application/pdf is a type mismatch', async () => {
    const bytes = pe();
    const h = await hashBytes(bytes);
    const r = analyzeDroppedFile(bytes, 0, 'statement.bin', h.sha256, 'application/pdf');
    const mm = r.findings.find((f) => f.id === 'attachment_type_mismatch');
    assert.ok(mm, r.findings.map((f) => f.id).join(', '));
    assert.match(mm.title, /application\/pdf/);
  });

  it('plain text is only a mismatch for signature formats (PDF, images), not for HTML or Office labels', async () => {
    const bytes = new TextEncoder().encode('owa2 just some words');
    const h = await hashBytes(bytes);
    const ids = (t: string | null) => analyzeDroppedFile(bytes, 0, 'f', h.sha256, t).findings.filter((f) => f.id === 'attachment_type_mismatch').length;
    assert.equal(ids('application/pdf'), 1);
    assert.equal(ids('image/png'), 1);
    assert.equal(ids('text/html'), 0);
    assert.equal(ids('application/msword'), 0);
    assert.equal(ids('text/plain'), 0);
    assert.equal(ids(null), 0, 'a hand-dropped file has no declared type');
  });

  it('with a .pdf name the name-based mismatch stands alone; the declared type adds no second one', async () => {
    const bytes = new TextEncoder().encode('owa2');
    const h = await hashBytes(bytes);
    const mm = analyzeDroppedFile(bytes, 0, 'acTgtYG6mT.pdf', h.sha256, 'application/pdf').findings.filter((f) => f.id === 'attachment_type_mismatch');
    assert.equal(mm.length, 1);
    assert.doesNotMatch(mm[0].title, /Declared type/);
  });

  it('a hand-dropped file has no declared type, so no declared-type rule fires', async () => {
    const bytes = pe();
    const h = await hashBytes(bytes);
    const r = analyzeDroppedFile(bytes, 0, 'statement.bin', h.sha256);
    assert.ok(!r.findings.some((f) => f.id === 'attachment_type_mismatch' && /Declared type/.test(f.title)));
  });
});

describe('emailAttachments validation and merging', () => {
  it('keeps entries one for one, drops bad fields and rejects too many', () => {
    const v = validateInput({ emailAttachments: [{ name: 'a.pdf', type: 'Application/PDF', size: 10 }, { type: 'not a type', size: -1 }, 'junk'] });
    assert.ok(v.ok);
    assert.deepEqual(v.value.emailAttachments, [{ name: 'a.pdf', type: 'application/pdf', size: 10 }, { name: undefined }, { name: undefined }]);
    assert.equal(validateInput({ body: 'x', emailAttachments: 'a.pdf' }).ok, false);
    assert.equal(validateInput({ body: 'x', emailAttachments: Array.from({ length: 21 }, () => ({ name: 'a' })) }).ok, false);
  });

  it('withEmailFileResults ignores indexes that are not email-file attachments and returns the same object with nothing to do', async () => {
    const parsed: ParseStageResult = await parseSubmission({ body: 'hello', attachments: [{ name: 'typed.pdf' }], emailAttachments: [{ name: 'x.pdf', type: 'application/pdf', size: 3 }] });
    assert.deepEqual(parsed.attachments.map((a) => a.origin), ['supplied', 'email_file']);
    assert.equal(withEmailFileResults(parsed, []), parsed);
    assert.equal(withEmailFileResults(parsed, [{ index: 0, sha256: 'a'.repeat(64), size: 3, summary: null }]), parsed, 'a typed entry is not filled in');
    const merged = withEmailFileResults(parsed, [{ index: 1, sha256: 'b'.repeat(64), size: 3, summary: null }]);
    assert.equal(merged.attachments[1].hash, 'b'.repeat(64));
    assert.equal(parsed.attachments[1].hash, null, 'the input is not mutated');
    assert.ok(!merged.checks.some((c) => c.id === 'attach.1.static'), 'the browser reports this row');
    assert.ok(merged.checks.some((c) => c.id === 'attach.0.static'), 'the typed entry keeps its skipped row');
  });
});
