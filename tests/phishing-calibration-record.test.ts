import { test } from 'node:test';
import assert from 'node:assert/strict';
import { computeVerdict } from '../shared/phishing/verdict';
import { parseSubmission } from '../shared/phishing/parse';
import { dedupeFindings, makeFinding } from '../shared/phishing/findings';
import { toCalibrationRecord, replayInput, parseCalibrationFile, digest, type CalibrationRecord } from '../shared/phishing/calibrationRecord';
import { loadLabels, saveLabel } from '../src/lib/phishingLabels';
import { CORPUS } from './fixtures/phishing-corpus';

test('a labelled record replays to the same verdict for every corpus sample', async () => {
  for (const s of CORPUS) {
    const parse = await parseSubmission(s.input);
    const findings = dedupeFindings([...parse.findings, ...(s.findings ?? [])]);
    const checks = [...parse.checks, ...(s.checks ?? [])];
    const v = computeVerdict({ parse, findings, checks });
    const rec = toCalibrationRecord({ analyst: 'phishing', verdict: v, parse, findings, checks });
    const again = computeVerdict(replayInput(JSON.parse(JSON.stringify(rec))));
    assert.equal(again.label, v.label, s.id);
    assert.equal(again.risk, v.risk, s.id);
    assert.equal(again.highRisk?.id ?? null, v.highRisk?.id ?? null, s.id);
  }
});

test('a record carries no message content, addresses or URLs', async () => {
  const s = CORPUS.find((x) => x.id.startsWith('S28'))!;
  const parse = await parseSubmission(s.input);
  const findings = dedupeFindings([...parse.findings, ...(s.findings ?? [])]);
  const v = computeVerdict({ parse, findings, checks: [...parse.checks, ...(s.checks ?? [])] });
  const json = JSON.stringify(toCalibrationRecord({ analyst: 'bec', verdict: v, parse, findings, checks: [...parse.checks, ...(s.checks ?? [])] }));
  for (const leak of ['vendor-ops.example', 'alumni-mail', 'ACH', 'lnvoice', 'Brendan', '@', 'http']) assert.ok(!json.includes(leak), `leaks ${leak}`);
  assert.equal(digest('https://x.example/'), digest('https://x.example/'));
  assert.notEqual(digest('https://x.example/'), digest('https://y.example/'));
});

test('imported files are validated', () => {
  assert.equal(parseCalibrationFile({ records: [{ analyst: 'bec', findings: [], checks: [], message: {} }, { nope: 1 }] }).length, 1);
  assert.equal(parseCalibrationFile('junk').length, 0);
});

/* 26 Nov review (F-18): labels hide indicator values for real, and follow the saving switch. */
test('indicator tokens carry nothing about the value: two records for different IPs are identical in their tokens', async () => {
  const recFor = async (ip: string) => {
    const s = CORPUS.find((x) => x.id.startsWith('S08'))!;
    const parse = await parseSubmission({ ...s.input, headers: (s.input.headers ?? '').replaceAll('203.0.113.77', ip) });
    const findings = dedupeFindings([...parse.findings, makeFinding({ id: 'sender_ip_abuse_reports', dimension: 'infrastructure', severity: 'medium', title: 't', detail: 'd', source: 'AbuseIPDB', exactness: 'exact', reliability: 'high', indicator: { type: 'ip', value: ip } })]);
    const v = computeVerdict({ parse, findings, checks: parse.checks });
    return toCalibrationRecord({ analyst: 'phishing', verdict: v, parse, findings, checks: parse.checks, now: new Date('2026-11-26T00:00:00Z') });
  };
  const a = await recFor('203.0.113.77');
  const b = await recFor('198.51.100.1');
  const tokensOf = (r: Awaited<ReturnType<typeof recFor>>) => r.findings.map((f) => f.indicator?.value ?? null);
  assert.deepEqual(tokensOf(a), tokensOf(b), 'the tokens do not depend on the value, so there is nothing to brute-force');
  assert.ok(tokensOf(a).every((t) => t === null || /^t\d+$/.test(t)));
  assert.ok(!JSON.stringify(a).includes('203.0.113.77'));
});

test('no label is written while saving is off, and one is written while it is on', () => {
  const store = new Map<string, string>();
  const g = globalThis as unknown as { window?: unknown };
  const had = 'window' in g;
  const prev = g.window;
  g.window = { localStorage: { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => { store.set(k, v); }, removeItem: (k: string) => { store.delete(k); } } };
  try {
    const rec = { id: 'r1', labelledAt: '2026-11-26T00:00:00Z', analyst: 'legitimate', engine: { label: 'likely_legitimate', risk: 0, confidence: 50, highRisk: null }, findings: [], checks: [], message: { hasForensics: false, hasText: true, languageSupported: true, linkCount: 0, truncation: { links: false, text: false, mime: false }, attachments: [], indicatorCounts: { emails: 0, domains: 0, ips: 0 }, auth: { dmarcPassReported: false, dkimAligned: false, spfAligned: false } } } as CalibrationRecord;
    assert.deepEqual(saveLabel(rec, false), []);
    assert.equal(store.size, 0, 'nothing reaches localStorage');
    assert.equal(saveLabel(rec, true).length, 1);
    assert.equal(loadLabels().length, 1);
  } finally {
    if (had) g.window = prev; else delete g.window;
  }
});
