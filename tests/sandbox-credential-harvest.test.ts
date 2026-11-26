/**
 * The conclusive credential-harvesting page (shared/pageConclusive.ts `credentialHarvest`): A a brand on a domain it
 * does not operate (or a look-alike host), B a password or one-time-code field, C the form sends what is typed somewhere
 * suspicious, or the domain is under 30 days old (from the URL lookup). All three make the page Malicious from page
 * evidence alone, in URL Intelligence, the URL Sandbox, the phishing verdict and File Analysis. Anything less stays capped.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzePage, combinedAssessment } from '../shared/pageAnalysis';
import { isConclusiveSignal, validCombination } from '../shared/conclusive';
import { emptyPage, type CaptureForm, type PageCapture, type SandboxCaptureResult } from '../shared/pageCapture';
import { renderResult } from '../shared/phishing/renderedPage';
import { enrichmentFindings, type UrlRow } from '../shared/fileContent/enrich';
import type { UrlLookup, UrlSignal } from '../shared/types';

const PAGE = 'https://secure-login.example.net/signin';
function capture(x: Partial<PageCapture> = {}): PageCapture {
  const finalUrl = x.finalUrl ?? PAGE;
  return {
    requestedUrl: finalUrl, finalUrl, finalHost: new URL(finalUrl).hostname, status: 200, documents: [{ url: finalUrl, status: 200 }], title: 'Welcome', lang: 'en',
    meta: [], metaRefresh: null, canonical: null, headers: [], cookies: [], text: '', favicon: null,
    forms: [], page: emptyPage(), iframes: [], links: { total: 0, externalHosts: [] }, requests: [], hosts: [new URL(finalUrl).hostname], downloads: [], tls: null, truncated: [], ...x,
  };
}
const form = (x: Partial<CaptureForm> = {}): CaptureForm => ({
  actionUrl: PAGE, actionHost: 'secure-login.example.net', actionPath: '/signin', method: 'post', crossSite: false, scriptedAction: false,
  inputs: [{ tag: 'input', type: 'email', name: 'user', autocomplete: null }, { tag: 'input', type: 'password', name: 'pass', autocomplete: null }],
  hiddenNames: [], hasPassword: true, hasCard: false, hasOtp: false, hasEmail: true, real: true, ...x,
});
const COLLECTOR = { crossSite: true, actionHost: 'collect.attacker.example.org', actionUrl: 'https://collect.attacker.example.org/p.php' };
const lookup = (signals: UrlSignal[] = []) => ({ signals, checked: 3, attempted: 4 });
const AGE_NEW: UrlSignal = { id: 'age-new', severity: 'high', source: 'rdap', title: 'Domain registered only 3 days ago' };
const AGE_OLD_ENOUGH: UrlSignal[] = [];

const signalsOf = (c: PageCapture) => analyzePage(c, []).signals;
const harvest = (s: UrlSignal[]) => s.find((x) => x.id === 'sandbox-conclusive-credential-harvest' || x.id === 'sandbox-partial-credential-harvest');
const verdict = (c: PageCapture, l = lookup()) => combinedAssessment(l, signalsOf(c), c).verdict;

describe('credential-harvesting page: conclusive when A, B and C all hold', () => {
  it('a PayPal sign-in on a foreign domain posting the password to a collector is Malicious, with A to C as evidence', () => {
    const c = capture({ title: 'PayPal: Log in to your account', forms: [form(COLLECTOR)] });
    const h = harvest(signalsOf(c))!;
    assert.ok(isConclusiveSignal(h));
    assert.equal(h.severity, 'critical');
    const combo = validCombination(h.combination)!;
    assert.match(combo.signals[0].evidence!, /presents itself as paypal/i);
    assert.match(combo.signals[1].evidence!, /password field in a form/);
    assert.match(combo.signals[2].evidence!, /posts to another site, collect\.attacker\.example\.org/);
    const a = combinedAssessment(lookup(), signalsOf(c), c);
    assert.equal(a.verdict, 'malicious');
    assert.ok(a.score >= 80);
  });

  it('each harvesting trait completes C: plain HTTP, a raw IP, a script action, a look-alike destination', () => {
    const brand = { title: 'Microsoft 365: Sign in' };
    for (const [why, f] of [
      ['plain HTTP', form({ actionUrl: 'http://secure-login.example.net/signin' })],
      ['raw IP', form({ crossSite: true, actionHost: '203.0.113.9', actionUrl: 'https://203.0.113.9/p' })],
      ['script action', form({ scriptedAction: true, actionUrl: null, actionHost: null })],
      ['look-alike destination', form({ crossSite: true, actionHost: 'login.micros0ft-online.com', actionUrl: 'https://login.micros0ft-online.com/p' })],
    ] as const) {
      assert.equal(verdict(capture({ ...brand, forms: [f] })), 'malicious', why);
    }
  });

  it('a look-alike page host satisfies A without any brand wording', () => {
    const c = capture({ finalUrl: 'https://paypa1-login.com/signin', title: 'Sign in', forms: [form({ ...COLLECTOR })] });
    assert.equal(verdict(c), 'malicious');
  });

  it('a one-time-code field counts as B', () => {
    const otp = form({ ...COLLECTOR, hasPassword: false, hasOtp: true, inputs: [{ tag: 'input', type: 'text', name: 'otp', autocomplete: 'one-time-code' }] });
    assert.equal(verdict(capture({ title: 'Microsoft: Verify your identity', forms: [otp] })), 'malicious');
  });
});

describe('credential-harvesting page: a domain under 30 days old completes C (from the URL lookup)', () => {
  const ownHost = capture({ title: 'PayPal: Log in to your account', forms: [form()] });
  it('without the lookup it is a partial note naming C and stays Suspicious', () => {
    const h = harvest(signalsOf(ownHost))!;
    assert.equal(h.id, 'sandbox-partial-credential-harvest');
    assert.deepEqual(validCombination(h.combination)!.missing, ['C']);
    assert.equal(verdict(ownHost), 'suspicious');
    assert.equal(verdict(ownHost, lookup(AGE_OLD_ENOUGH)), 'suspicious');
  });
  it('with a domain registered days ago it is conclusive, and the partial note is replaced', () => {
    const a = combinedAssessment(lookup([AGE_NEW]), signalsOf(ownHost), ownHost);
    assert.equal(a.verdict, 'malicious');
    assert.ok(a.signals.some((x) => x.id === 'sandbox-conclusive-credential-harvest' && isConclusiveSignal(x)));
    assert.ok(!a.signals.some((x) => x.id === 'sandbox-partial-credential-harvest'));
    const c = validCombination(a.signals.find((x) => x.id === 'sandbox-conclusive-credential-harvest')!.combination)!;
    assert.match(c.signals[2].evidence!, /the domain is young: Domain registered only 3 days ago/);
  });
});

describe('credential-harvesting page: false-positive safeguards', () => {
  it('the brand on its own domain is never A, whatever the form does', () => {
    const c = capture({ finalUrl: 'https://www.paypal.com/signin', title: 'PayPal: Log in to your account', forms: [form(COLLECTOR)] });
    assert.ok(!harvest(signalsOf(c))?.combination || !isConclusiveSignal(harvest(signalsOf(c))!));
    assert.notEqual(verdict(c), 'malicious');
  });
  it('single sign-on: a company page posting to an identity provider (login.microsoftonline.com) is not C', () => {
    const c = capture({ title: 'Microsoft 365: Sign in', forms: [form({ crossSite: true, actionHost: 'login.microsoftonline.com', actionUrl: 'https://login.microsoftonline.com/common/login' })] });
    assert.notEqual(verdict(c), 'malicious');
  });
  it('a password field outside any form (single-page apps) is B but not C', () => {
    const c = capture({ title: 'PayPal: Log in', forms: [form({ real: false, actionUrl: null, actionHost: null })] });
    assert.notEqual(verdict(c), 'malicious');
  });
  it('no brand and no look-alike: a password form posting elsewhere stays Suspicious', () => {
    const c = capture({ title: 'Members area', forms: [form(COLLECTOR)] });
    assert.notEqual(verdict(c), 'malicious');
    assert.deepEqual(validCombination(harvest(signalsOf(c))!.combination)!.missing, ['A']);
  });
  it('a card-only form is not a credential-harvesting page (no B), so no combination at all', () => {
    const card = form({ ...COLLECTOR, hasPassword: false, hasCard: true, inputs: [{ tag: 'input', type: 'text', name: 'cc', autocomplete: 'cc-number' }] });
    assert.equal(harvest(signalsOf(capture({ title: 'PayPal checkout', forms: [card] }))), undefined);
  });
  it('a brand named only in a title, with no credential field, is never more than the ordinary finding', () => {
    assert.equal(harvest(signalsOf(capture({ title: 'PayPal: our review' }))), undefined);
  });
  it('a forged credential-harvest combination without evidence is not conclusive', () => {
    const forged: UrlSignal = { id: 'sandbox-conclusive-credential-harvest', severity: 'critical', source: 'sandbox', title: 'x', combination: { technique: 'credential-harvest', name: 'x', conclusive: true, missing: [], signals: [{ key: 'A', label: '', matched: true, evidence: 'x' }, { key: 'B', label: '', matched: true, evidence: 'x' }, { key: 'C', label: '', matched: true, evidence: '' }] } };
    assert.equal(isConclusiveSignal(forged), false);
  });
});

describe('credential-harvesting page: the same call everywhere', () => {
  const page = capture({ title: 'Microsoft 365: Sign in', forms: [form()] });
  const result = (c: PageCapture): SandboxCaptureResult => ({ status: 'captured', reason: null, url: c.requestedUrl, capturedAt: '2026-11-26T10:00:00.000Z', capture: c, signals: signalsOf(c), screenshot: null, providers: [], trace: null, closed: true, quota: null, rawHtml: null });

  it('phishing: the rendered page with its lookup (a days-old domain) becomes url_rendered_conclusive; without it, no', () => {
    const t = { role: 'body' as const, url: PAGE };
    const withAge = renderResult(t, { status: 'done', result: result(page) }, [AGE_NEW]);
    assert.equal(withAge.findings.find((f) => f.id === 'url_rendered_conclusive')?.title, 'The rendered page is conclusive Credential harvesting page');
    const without = renderResult(t, { status: 'done', result: result(page) });
    assert.ok(!without.findings.some((f) => f.id === 'url_rendered_conclusive'));
    assert.ok(without.findings.some((f) => f.id === 'url_rendered_credential_form'), 'still the ordinary credential finding');
    // the lookup's own findings are scored by the link stage: only the combined ones are added here
    assert.ok(!withAge.findings.some((f) => /registered only 3 days ago/.test(f.title)));
  });

  it('File Analysis: a link whose rendered page is conclusive is a malicious link, even with a clean lookup', () => {
    const clean = { verdict: 'no_detections', signals: [], checked: 3, attempted: 4 } as unknown as UrlLookup;
    const harvesting = capture({ title: 'PayPal: Log in to your account', forms: [form(COLLECTOR)] });
    const row: UrlRow = { record: { url: PAGE, sources: [{ entry: 'doc.pdf', kind: 'pdf-action' }] } as never, lookup: { status: 'done', result: clean }, capture: { status: 'done', result: result(harvesting) } };
    const f = enrichmentFindings([row], []);
    assert.ok(f.some((x) => x.severity === 'high' && /reported malicious/.test(x.title)));
    const benign: UrlRow = { ...row, capture: { status: 'done', result: result(capture({ title: 'Welcome' })) } };
    assert.ok(!enrichmentFindings([benign], []).some((x) => /malicious/.test(x.title)));
  });
});
