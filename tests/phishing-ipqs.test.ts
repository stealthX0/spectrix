/** IPQualityScore Email Validation: mapping, findings and the sender-stage endpoint. */
import { describe, it, afterEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { cleanKey, ipqsAttempts, keyHint, keySha, mapIpqs } from '../worker/api/email/ipqs';
import { convertIpqs, labelOf, idOf, planSenderChecks } from '../shared/phishing/sender';
import { parseSubmission } from '../shared/phishing/parse';
import { computeVerdict } from '../shared/phishing/verdict';
import { groupOf, POINTS } from '../shared/phishing/verdictRules';
import type { EmailReputation } from '../shared/types';
import { jsonRes, mockFetch, worker } from './helpers';
import { resetRateLimitMemory, takeProviderBudget } from '../worker/_lib/ratelimit';

const env = { ASSETS: { fetch: async () => new Response('asset') } } as never;
const exec = { waitUntil: () => {}, passThroughOnException: () => {} } as never;
const post = async (path: string, body: unknown, e: Record<string, unknown> = {}) => {
  const res = await worker.fetch(new Request(`https://app.test${path}`, { method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.9' }, body: JSON.stringify(body) }), { ...(env as object), ...e } as never, exec);
  return { res, json: (await res.json()) as { ok: boolean; data?: any; error?: { code: string; message: string } } };
};

/** A clean, verified mailbox as IPQS returns it. */
const RAW = {
  success: true, valid: true, timed_out: false, suspect: false, fraud_score: 10, recent_abuse: false, leaked: false, disposable: false,
  honeypot: false, spam_trap_score: 'none', frequent_complainer: false, catch_all: false, generic: false, common: false, dns_valid: true,
  deliverability: 'high', smtp_score: 3, overall_score: 4, domain_trust: 'neutral', risky_tld: false, suggested_domain: 'N/A',
  first_seen: { human: '3 years ago', timestamp: 1690000000, iso: '2023-07-22T04:26:40-04:00' },
  domain_age: { human: '10 years ago', timestamp: 1400000000, iso: '2014-05-13T12:53:20-04:00' }, request_id: 'x',
};
const rep = (over: Partial<EmailReputation> = {}): EmailReputation => ({ ...mapIpqs('a@evil.example', 'evil.example', RAW, 5), ...over });
const req = { check: 'ipqs' as const, email: 'a@evil.example', roles: ['from' as const] };

describe('IPQS key handling', () => {
  it('strips whitespace, line breaks and quotes pasted along with the key', () => {
    for (const k of ['abc123', ' abc123 ', 'abc123\n', 'abc123\r\n', '"abc123"', "'abc123'", '\tabc123  \n']) assert.equal(cleanKey(k), 'abc123', JSON.stringify(k));
    assert.equal(cleanKey(undefined), '');
  });
  it('sends the cleaned key to IPQS', async () => {
    const m = mockFetch([(u) => (u.hostname === 'www.ipqualityscore.com' ? jsonRes(RAW) : undefined)]);
    try {
      await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: ' k123\n' });
      assert.match(m.calls.find((c) => c.includes('ipqualityscore'))!, /\/email\/k123\//);
    } finally { m.restore(); resetRateLimitMemory(); }
  });
});

describe('IPQS response mapping', () => {
  it('maps the documented fields', () => {
    const r = rep();
    assert.equal(r.valid, true); assert.equal(r.fraudScore, 10); assert.equal(r.smtpScore, 3); assert.equal(r.deliverability, 'high');
    assert.ok(!('domainTrust' in r), 'domain trust is not used'); assert.equal(r.suggestedDomain, null, '"N/A" means no suggestion');
    assert.equal(r.firstSeenHuman, '3 years ago'); assert.equal(r.domainAgeHuman, '10 years ago');
  });
  it('does not trust an "invalid" result after a timeout or temporary error', () => {
    assert.equal(mapIpqs('a@x.example', 'x.example', { ...RAW, valid: false, timed_out: true }, 1).valid, null);
    assert.equal(mapIpqs('a@x.example', 'x.example', { ...RAW, valid: false, suspect: true }, 1).valid, null);
    assert.equal(mapIpqs('a@x.example', 'x.example', { ...RAW, valid: false }, 1).valid, false);
  });
  it('ignores plan-restricted text in rating fields (e.g. "Upgraded plan required.")', () => {
    const r = mapIpqs('a@x.example', 'x.example', { ...RAW, deliverability: 'Enterprise required', spam_trap_score: 'High' }, 1);
    assert.equal(r.deliverability, null); assert.equal(r.spamTrapScore, 'high');
  });
  it('a rejected key is reported with a safe fingerprint (length and last 4), never the key', async () => {
    const key = 'abcdefghijklmnopqrstuvwxyz12WXYZ';
    assert.equal(keyHint(key), '32 characters, ending "…WXYZ"');
    assert.equal(keyHint('k123'), '4 characters', 'a short key is never shown');
    const m = mockFetch([(u) => (u.hostname === 'www.ipqualityscore.com' ? jsonRes({ success: false, message: 'Invalid or unauthorized key. Please check the API key and try again. (EID: 61771)' }) : undefined)]);
    try {
      const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: key });
      assert.match(json.data.checks[0].detail, /32 characters, ending "…WXYZ"/);
      assert.ok(!JSON.stringify(json).includes(key.slice(0, 20)));
    } finally { m.restore(); resetRateLimitMemory(); }
  });
  it('treats epoch dates as unknown', () => {
    const r = mapIpqs('a@x.example', 'x.example', { ...RAW, first_seen: { human: 'just now', timestamp: 0, iso: '1970-01-01' } }, 1);
    assert.equal(r.firstSeen, null); assert.equal(r.firstSeenHuman, null);
  });
});

describe('IPQS findings', () => {
  it('a clean mailbox gives no findings and a readable summary', () => {
    const c = convertIpqs(req, rep());
    assert.deepEqual(c.findings, []);
    assert.equal(c.check.status, 'complete');
    assert.match(c.check.result ?? '', /fraud score 10 · mailbox exists/);
    assert.equal(c.check.id, idOf(req)); assert.equal(c.check.label, labelOf(req));
  });
  it('fraud score: nothing below 80, low from 80, medium from 90', () => {
    assert.equal(convertIpqs(req, rep({ fraudScore: 79 })).findings.length, 0);
    assert.equal(convertIpqs(req, rep({ fraudScore: 80 })).findings[0].severity, 'low');
    assert.equal(convertIpqs(req, rep({ fraudScore: 95 })).findings[0].severity, 'medium');
  });
  it('the fraud score is shown but not counted for a no-reply address or a spam trap; authentication never demotes it (F-09)', () => {
    const counted = (f: { severity: string }[]) => f.filter((x) => x.severity !== 'info').length;
    const auth = convertIpqs({ ...req, authenticated: true }, rep({ fraudScore: 95 })).findings;
    assert.equal(auth.length, 1); assert.equal(auth[0].severity, 'medium'); assert.match(auth[0].detail, /authenticated.*compromised/);
    for (const email of ['noreply@po.vendor.example', 'no-reply@vendor.example', 'DoNotReply@vendor.example', 'notifications+abc@vendor.example', 'bounces-123@vendor.example']) {
      assert.equal(counted(convertIpqs({ ...req, email }, rep({ email, fraudScore: 82 })).findings), 0, email);
    }
    assert.equal(counted(convertIpqs(req, rep({ fraudScore: 82, honeypot: true })).findings), 0);
    assert.equal(counted(convertIpqs(req, rep({ fraudScore: 82, spamTrapScore: 'high' })).findings), 0);
    assert.equal(counted(convertIpqs(req, rep({ fraudScore: 82, spamTrapScore: 'low' })).findings), 1, 'a low spam-trap score does not discount it');
    assert.equal(counted(convertIpqs(req, rep({ email: 'replynow@evil.example', fraudScore: 82 })).findings), 1, 'only automated local parts are discounted');
  });
  it('recent abuse still counts for an authenticated sender', () => {
    const f = convertIpqs({ ...req, authenticated: true }, rep({ fraudScore: 95, recentAbuse: true })).findings;
    assert.equal(f.find((x) => x.id === 'sender_address_recent_abuse')?.severity, 'medium');
  });
  it('flags recent abuse, missing mailboxes, typos and risky TLDs', () => {
    const ids = convertIpqs(req, rep({ recentAbuse: true, valid: false, suggestedDomain: 'paypal.com', riskyTld: true, disposable: true })).findings.map((f) => f.id).sort();
    assert.deepEqual(ids, ['sender_address_disposable', 'sender_address_mailbox_missing', 'sender_address_misspelt_domain', 'sender_address_recent_abuse', 'sender_address_risky_tld']);
  });
  it('a dead domain is reported once (no MX), not also as a missing mailbox', () => {
    assert.deepEqual(convertIpqs(req, rep({ valid: false, dnsValid: false })).findings.map((f) => f.id), ['sender_address_no_mx']);
  });
  it('breach exposure, spam traps and unknown validity are never findings', () => {
    assert.deepEqual(convertIpqs(req, rep({ leaked: true, honeypot: true, valid: null, timedOut: true })).findings, []);
  });
  it('reply-to addresses give related (not exact) findings, sourced to IPQualityScore', () => {
    const f = convertIpqs({ ...req, roles: ['reply_to'] }, rep({ recentAbuse: true })).findings[0];
    assert.equal(f.exactness, 'related'); assert.equal(f.source, 'IPQualityScore');
  });
  it('every IPQS finding is scored and grouped with the other address-reputation findings (no double counting with UserCheck)', () => {
    const fs = convertIpqs(req, rep({ recentAbuse: true, fraudScore: 95, valid: false, riskyTld: true })).findings;
    for (const f of fs) { assert.ok(f.id in POINTS, f.id); assert.equal(groupOf(f), 'address_reputation:a@evil.example', f.id); }
  });
  it('address reputation alone never makes a message Malicious', () => {
    const findings = convertIpqs(req, rep({ recentAbuse: true, fraudScore: 99, riskyTld: true })).findings;
    assert.notEqual(computeVerdict({ parse: null, findings, checks: [] } as never).label, 'malicious');
  });
});

describe('POST /api/phishing/sender with check "ipqs"', () => {
  let restore = () => {};
  afterEach(() => { restore(); resetRateLimitMemory(); });

  it('looks the address up at IPQS (key in the path) and returns findings and data', async () => {
    const m = mockFetch([(u) => (u.hostname === 'www.ipqualityscore.com' ? jsonRes({ ...RAW, fraud_score: 92, recent_abuse: true }) : undefined)]);
    restore = m.restore;
    const { res, json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'A@Evil.example', roles: ['from'] }, { IPQS_API_KEY: 'k123' });
    assert.equal(res.status, 200);
    assert.equal(json.data.checks[0].status, 'complete');
    assert.equal(json.data.data.check, 'ipqs');
    assert.equal(json.data.data.value.email, 'a@evil.example');
    assert.deepEqual(json.data.findings.map((f: { id: string }) => f.id).sort(), ['sender_address_fraud_score', 'sender_address_recent_abuse']);
    const call = m.calls.find((c) => new URL(c).hostname === 'www.ipqualityscore.com');
    assert.ok(call, 'IPQS was called');
    assert.match(call!, /\/api\/json\/email\/k123\/a@evil\.example\?/, 'a plain @, as a browser sends it');
    assert.equal(m.calls.filter((c) => c.includes('ipqualityscore')).length, 1, 'one request when the first form works');
    assert.ok(!JSON.stringify(json).includes('k123'), 'the key is not in the response');
  });

  it('passes the authenticated flag through, and it never lowers the fraud score\'s severity', async () => {
    const m = mockFetch([(u) => (u.hostname === 'www.ipqualityscore.com' ? jsonRes({ ...RAW, fraud_score: 92 }) : undefined)]);
    restore = m.restore;
    const sev = async (body: Record<string, unknown>) => (await post('/api/phishing/sender', body, { IPQS_API_KEY: 'k123' })).json.data.findings.find((f: { id: string }) => f.id === 'sender_address_fraud_score')?.severity;
    assert.equal(await sev({ check: 'ipqs', email: 'a@evil.example', roles: ['from'], authenticated: true }), 'medium');
    assert.equal(await sev({ check: 'ipqs', email: 'b@evil.example', roles: ['from'], authenticated: 'yes' }), 'medium', 'only a literal true is accepted');
  });

  it('reports an IPQS "success: false" answer as a failed check without leaking the key (no UserCheck configured)', async () => {
    const m = mockFetch([(u) => (u.hostname === 'www.ipqualityscore.com' ? jsonRes({ success: false, message: 'Invalid or unauthorized key k123. Please check the API key and try again.' }) : undefined)]);
    restore = m.restore;
    const { res, json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: 'k123' });
    assert.equal(res.status, 200);
    assert.equal(json.data.checks[0].status, 'failed');
    assert.deepEqual(json.data.findings, []);
    assert.ok(!JSON.stringify(json).includes('k123'));
  });

  it('skips the check, saying why, when neither IPQS nor UserCheck has a key (nothing is sent anywhere)', async () => {
    const m = mockFetch([]);
    restore = m.restore;
    const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] });
    assert.equal(json.data.checks[0].status, 'skipped');
    assert.match(json.data.checks[0].detail, /not configured/);
    assert.equal(m.calls.length, 0);
  });

  it('rejects a malformed address', async () => {
    assert.equal((await post('/api/phishing/sender', { check: 'ipqs', email: 'nope' })).json.error?.code, 'INVALID_INPUT');
  });
});

describe('UserCheck fallback for the ipqs check', () => {
  let restore = () => {};
  afterEach(() => { restore(); resetRateLimitMemory(); });
  const UC = { email: 'a@evil.example', domain: 'evil.example', domain_age_in_days: 3, mx: true, disposable: true, spam: false, public_domain: false, relay_domain: false, free_subdomain: false, role_account: false, did_you_mean: null };
  const keys = { IPQS_API_KEY: 'k123', USERCHECK_API_KEY: 'uc-key', IPQS_FALLBACK_DETAILS: 'true' };
  /** IPQS answers with `ipqs`; UserCheck with the sample; every call is recorded by host. */
  const providers = (ipqs: () => Response) => {
    const m = mockFetch([
      (u) => (u.hostname === 'www.ipqualityscore.com' ? ipqs() : undefined),
      (u) => (u.hostname === 'api.usercheck.com' ? jsonRes(UC) : undefined),
    ]);
    restore = m.restore;
    return { hosts: () => m.calls.map((c) => new URL(c).hostname) };
  };
  const expectFallback = (json: any, reason: RegExp) => {
    assert.equal(json.data.checks[0].status, 'complete');
    assert.equal(json.data.data.check, 'usercheck', 'the data come from UserCheck');
    assert.equal(json.data.checks[0].id, 'sender.ipqs.a@evil.example', 'the check keeps its ipqs id');
    assert.match(json.data.checks[0].label, /UserCheck fallback/);
    assert.match(json.data.checks[0].detail, reason);
    assert.match(json.data.checks[0].detail, /Results come from UserCheck instead/);
    assert.ok(json.data.findings.some((f: { id: string; source: string }) => f.id === 'sender_address_disposable' && f.source === 'UserCheck.com'));
    assert.ok(!JSON.stringify(json).includes('k123') && !JSON.stringify(json).includes('uc-key'));
  };

  it('uses only IPQS when it answers (UserCheck is never called)', async () => {
    const p = providers(() => jsonRes(RAW));
    const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, keys);
    assert.equal(json.data.data.check, 'ipqs');
    assert.deepEqual(p.hosts(), ['www.ipqualityscore.com']);
  });

  it('falls back when the daily IPQS cap is spent, without calling IPQS', async () => {
    const p = providers(() => jsonRes(RAW));
    const e = { ...keys, IPQS_DAILY: '1' };
    assert.equal((await post('/api/phishing/sender', { check: 'ipqs', email: 'first@evil.example', roles: ['from'] }, e)).json.data.data.check, 'ipqs');
    const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, e);
    expectFallback(json, /IPQualityScore limit reached/);
    assert.deepEqual(p.hosts(), ['www.ipqualityscore.com', 'api.usercheck.com'], 'the second address went to UserCheck only');
  });

  it('the default IPQS cap is 35 a day (IPQS_DAILY overrides it)', async () => {
    const t = Date.UTC(2026, 10, 11, 12);
    for (let i = 0; i < 35; i++) assert.equal((await takeProviderBudget({} as never, 'ipqs', t)).ok, true, `lookup ${i + 1}`);
    assert.equal((await takeProviderBudget({} as never, 'ipqs', t)).ok, false, 'the 36th is refused');
    resetRateLimitMemory();
    for (let i = 0; i < 50; i++) assert.equal((await takeProviderBudget({ IPQS_DAILY: '50' } as never, 'ipqs', t)).ok, true);
  });

  it('falls back on an IPQS quota / limit error', async () => {
    providers(() => jsonRes({ success: false, message: 'You have exceeded your request quota of 1000 per month.' }));
    expectFallback((await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, keys)).json, /IPQualityScore limit reached: .*exceeded your request quota/);
  });

  it('falls back on an IPQS API error (success: false), an HTTP error and a rate-limit response', async () => {
    providers(() => jsonRes({ success: false, message: 'Invalid or unauthorized key k123.' }));
    expectFallback((await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, keys)).json, /IPQualityScore failed/);
    restore(); resetRateLimitMemory();
    providers(() => new Response('oops', { status: 500 }));
    expectFallback((await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, keys)).json, /IPQualityScore failed: .*HTTP 500/);
    restore(); resetRateLimitMemory();
    providers(() => new Response('slow down', { status: 429 }));
    expectFallback((await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, keys)).json, /rate limit/);
  });

  it('falls back when IPQS has no key', async () => {
    const p = providers(() => jsonRes(RAW));
    expectFallback((await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { USERCHECK_API_KEY: 'uc-key', IPQS_FALLBACK_DETAILS: 'true' })).json, /not configured/);
    assert.deepEqual(p.hosts(), ['api.usercheck.com']);
  });

  it('reports failed (never clean) when IPQS and the UserCheck fallback both fail', async () => {
    const m = mockFetch([(u) => (u.hostname === 'www.ipqualityscore.com' || u.hostname === 'api.usercheck.com' ? new Response('down', { status: 503 }) : undefined)]);
    restore = m.restore;
    const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, keys);
    assert.equal(json.data.checks[0].status, 'failed');
    assert.match(json.data.checks[0].detail, /IPQualityScore failed.*UserCheck fallback also failed/);
    assert.deepEqual(json.data.findings, []);
  });
});

describe('IPQS key delivery', () => {
  let restore = () => {};
  afterEach(() => { restore(); resetRateLimitMemory(); });
  const KEY = 'abcdefghijklmnopqrstuvwxyz12Fb9q';
  const REJECT = { success: false, message: 'Invalid or unauthorized key. Please check the API key and try again. (EID: 61771)' };

  it('the SHA-256 fingerprint is the first 12 hex characters of the digest', async () => {
    assert.equal(await keySha('abc'), 'ba7816bf8f01');
  });

  it('tries every documented form, in order, none disguised as a browser', () => {
    const a = ipqsAttempts(KEY, 'a+b@evil.example');
    assert.deepEqual(a.map((x) => x.name), ['URL path', 'IPQS-KEY header', 'plain URL path', 'plain URL path without the Spectrix user agent', 'ipqualityscore.com (no www)', 'ipqs.com', 'POST form']);
    assert.equal(a[0].url, `https://www.ipqualityscore.com/api/json/email/${KEY}/a%2Bb@evil.example?timeout=7&abuse_strictness=0`);
    assert.ok(!a[1].url.includes(KEY) && a[1].headers?.['IPQS-KEY'] === KEY, 'the header form keeps the key out of the URL');
    assert.equal(a[2].url, `https://www.ipqualityscore.com/api/json/email/${KEY}/a%2Bb@evil.example`);
    assert.equal(a[3].noUserAgent, true); assert.equal(a[3].url, a[2].url);
    assert.equal(a[4].url, `https://ipqualityscore.com/api/json/email/${KEY}/a%2Bb@evil.example`);
    assert.equal(a[5].url, `https://ipqs.com/api/json/email/${KEY}/a%2Bb@evil.example`);
    assert.equal(a[6].method, 'POST'); assert.ok(!a[6].url.includes(KEY)); assert.match(a[6].body ?? '', new RegExp(`^key=${KEY}&email=a%2Bb%40evil\\.example&`));
    for (const x of a) assert.ok(!/mozilla|chrome|safari/i.test(JSON.stringify(x.headers ?? {})), 'no browser user agent');
  });

  it('the no-user-agent form sends no Spectrix user agent; the others do', async () => {
    const uas: (string | null)[] = [];
    const m = mockFetch([(u, init) => {
      if (!/ipqualityscore\.com$|ipqs\.com$/.test(u.hostname)) return undefined;
      uas.push(new Headers(init?.headers).get('user-agent'));
      return jsonRes(REJECT);
    }]);
    restore = m.restore;
    await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: KEY });
    assert.equal(uas.length, 7);
    assert.equal(uas[3], null);
    assert.ok(uas.filter((x, i) => i !== 3).every((x) => /^Spectrix\//.test(x ?? '')));
  });

  it('a variant that errors (e.g. HTTP 404 on another host) is noted and the next one still tried', async () => {
    let n = 0;
    const m = mockFetch([(u) => {
      if (u.hostname === 'ipqs.com') return new Response('nope', { status: 404 });
      if (/ipqualityscore\.com$/.test(u.hostname)) return jsonRes({ ...REJECT, request_id: `R${++n}` });
      return undefined;
    }]);
    restore = m.restore;
    const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: KEY });
    assert.match(json.data.checks[0].detail, /ipqs\.com \(Upstream provider has no data for this query\), POST form;/);
  });

  it('a later form that works is used, and logged', async () => {
    const m = mockFetch([(u, init) => (/ipqualityscore\.com$|ipqs\.com$/.test(u.hostname) ? jsonRes(init?.method === 'POST' ? { ...RAW, fraud_score: 77 } : REJECT) : undefined)]);
    restore = m.restore;
    const warn = mock.method(console, 'warn', () => {});
    try {
      const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: KEY });
      assert.equal(json.data.data.check, 'ipqs'); assert.equal(json.data.data.value.fraudScore, 77);
      assert.match(warn.mock.calls.map((c) => String(c.arguments[0])).join('\n'), /\[ipqs\] key accepted when sent as: POST form/);
    } finally { warn.mock.restore(); }
  });

  it('when the path form is rejected, the header form is used and its result returned', async () => {
    const seen: { url: string; header: string | null }[] = [];
    const m = mockFetch([(u, init) => {
      if (!/ipqualityscore\.com$|ipqs\.com$/.test(u.hostname)) return undefined;
      const header = new Headers(init?.headers).get('IPQS-KEY');
      seen.push({ url: u.toString(), header });
      return jsonRes(header === KEY ? { ...RAW, fraud_score: 91 } : REJECT);
    }]);
    restore = m.restore;
    const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: KEY });
    assert.equal(json.data.data.check, 'ipqs');
    assert.equal(json.data.data.value.fraudScore, 91);
    assert.equal(seen.length, 2);
  });

  it('when every form is rejected, says which were tried and their request ids, then falls back to UserCheck', async () => {
    let n = 0;
    const m = mockFetch([
      (u) => (/ipqualityscore\.com$|ipqs\.com$/.test(u.hostname) ? jsonRes({ ...REJECT, request_id: `Req${++n}x` }) : undefined),
      (u) => (u.hostname === 'api.usercheck.com' ? jsonRes({ email: 'a@evil.example', domain: 'evil.example', mx: true }) : undefined),
    ]);
    restore = m.restore;
    const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: KEY, USERCHECK_API_KEY: 'uc', IPQS_FALLBACK_DETAILS: 'true' });
    assert.equal(json.data.data.check, 'usercheck');
    assert.match(json.data.checks[0].detail, new RegExp(`ending "…Fb9q", SHA-256 ${await keySha(KEY)}…; rejected when sent as: URL path, IPQS-KEY header, plain URL path, plain URL path without the Spectrix user agent, ipqualityscore.com \\(no www\\), ipqs.com, POST form; request_id: Req1x, Req2x, Req3x, Req4x, Req5x, Req6x, Req7x`));
    assert.equal(m.calls.filter((c) => /ipqualityscore\.com|ipqs\.com/.test(new URL(c).hostname)).length, 7);
    assert.ok(!JSON.stringify(json).includes(KEY));
  });

  it('a quota error is not retried with other forms, and still reports its request id', async () => {
    const m = mockFetch([(u) => (u.hostname === 'www.ipqualityscore.com' ? jsonRes({ success: false, message: 'You have exceeded your request quota.', request_id: 'Q9z' }) : undefined)]);
    restore = m.restore;
    const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: KEY });
    assert.equal(m.calls.filter((c) => c.includes('ipqualityscore')).length, 1);
    assert.match(json.data.checks[0].detail, /\[request_id: Q9z\]/);
  });

  it('an unexpected request_id value is never echoed', async () => {
    const m = mockFetch([(u) => (u.hostname === 'www.ipqualityscore.com' ? jsonRes({ ...REJECT, request_id: '<script>x</script>' }) : undefined)]);
    restore = m.restore;
    const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: KEY });
    assert.ok(!JSON.stringify(json).includes('<script>'));
    assert.match(json.data.checks[0].detail, /no request_id returned/);
  });
});

describe('fallback reason visibility', () => {
  let restore = () => {};
  afterEach(() => { restore(); resetRateLimitMemory(); });
  const UC = { email: 'a@evil.example', domain: 'evil.example', mx: true, disposable: true };
  const setup = () => {
    const m = mockFetch([
      (u) => (/ipqualityscore\.com$|ipqs\.com$/.test(u.hostname) ? jsonRes({ success: false, message: 'Invalid or unauthorized key. (EID: 61771)', request_id: 'Rq1' }) : undefined),
      (u) => (u.hostname === 'api.usercheck.com' ? jsonRes(UC) : undefined),
    ]);
    restore = m.restore;
  };

  it('IPQS_FALLBACK_DETAILS=false makes a fallback look like an ordinary UserCheck result; the reason still goes to the log', async () => {
    setup();
    const warn = mock.method(console, 'warn', () => {});
    try {
      const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: 'abcdefghijklmnopqrstuvwxyz12Fb9q', USERCHECK_API_KEY: 'uc', IPQS_FALLBACK_DETAILS: 'false' });
      const c = json.data.checks[0];
      assert.equal(json.data.data.check, 'usercheck');
      assert.equal(c.status, 'complete');
      assert.doesNotMatch(c.label, /fallback/i);
      assert.ok(!/IPQualityScore|EID|request_id|Fb9q/.test(JSON.stringify(json)), 'nothing about IPQS reaches the dashboard');
      assert.ok(json.data.findings.some((f: { id: string }) => f.id === 'sender_address_disposable'));
      const logged = warn.mock.calls.map((x) => String(x.arguments[0])).join('\n');
      assert.match(logged, /\[ipqs-fallback\] IPQualityScore failed: Invalid or unauthorized key.*request_id: Rq1/);
      assert.ok(!logged.includes('a@evil.example') && !logged.includes('evil.example'), 'the address under investigation is never logged');
    } finally { warn.mock.restore(); }
  });

  it('by default the reason is shown on the dashboard', async () => {
    setup();
    const warn = mock.method(console, 'warn', () => {});
    try {
      const { json } = await post('/api/phishing/sender', { check: 'ipqs', email: 'a@evil.example', roles: ['from'] }, { IPQS_API_KEY: 'abcdefghijklmnopqrstuvwxyz12Fb9q', USERCHECK_API_KEY: 'uc' });
      assert.match(json.data.checks[0].label, /UserCheck fallback/);
      assert.match(json.data.checks[0].detail, /EID: 61771.*request_id: Rq1/);
    } finally { warn.mock.restore(); }
  });
});

describe('IPQS request planning', () => {
  const headers = (ar: string) => ['Received: from relay.vendor.example (relay.vendor.example [198.51.100.7]) by mx.receiver.example with ESMTPS id x; Wed, 11 Nov 2026 12:56:54 +0000', `Authentication-Results: mx.receiver.example; ${ar}`, 'From: Vendor <noreply@po.vendor.example>', 'Reply-To: help@other.example', 'To: you@corp.example', 'Subject: Notice', 'Date: Wed, 11 Nov 2026 12:56:54 +0000'].join('\n');
  it('marks the From address authenticated when DMARC passes, never the Reply-To', async () => {
    const plan = planSenderChecks(await parseSubmission({ headers: headers('spf=pass smtp.mailfrom=vendor.example; dkim=pass header.d=vendor.example; dmarc=pass header.from=po.vendor.example') }));
    const ipqs = plan.requests.filter((q) => q.check === 'ipqs');
    assert.equal(ipqs.find((q) => q.email === 'noreply@po.vendor.example')?.authenticated, true);
    assert.equal(ipqs.find((q) => q.email === 'help@other.example')?.authenticated, undefined);
  });
  it('does not mark it when nothing aligned passed', async () => {
    const plan = planSenderChecks(await parseSubmission({ headers: headers('spf=softfail smtp.mailfrom=vendor.example; dkim=none; dmarc=fail header.from=po.vendor.example') }));
    const req = plan.requests.find((q) => q.check === 'ipqs' && q.email === 'noreply@po.vendor.example');
    assert.equal(req?.check === 'ipqs' ? req.authenticated : undefined, undefined);
  });
});

/* 26 Nov review (F-04): one client cannot drain the global IPQS budget for everyone. */
describe('per-client IPQS share', () => {
  afterEach(() => resetRateLimitMemory());
  it('with a counting KV, one client is refused after its share while a second client still succeeds', async () => {
    const store = new Map<string, string>();
    let puts = 0;
    const kv = { get: async (k: string) => store.get(k) ?? null, put: async (k: string, v: string) => { puts++; store.set(k, v); }, delete: async (k: string) => { store.delete(k); } };
    const m = mockFetch([(u) => (u.hostname === 'www.ipqualityscore.com' ? jsonRes({ ...RAW, fraud_score: 10 }) : undefined)]);
    try {
      const as = async (ip: string) => {
        const res = await worker.fetch(new Request('https://app.test/api/email/ipqs', { method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': ip }, body: JSON.stringify({ email: 'a@vendor.example' }) }), { ...(env as object), IPQS_API_KEY: 'k123', RATE_LIMIT: kv } as never, exec);
        return (await res.json()) as { ok: boolean; error?: { code: string; message: string } };
      };
      for (let i = 0; i < 10; i++) assert.equal((await as('198.51.100.20')).ok, true, `call ${i + 1}`);
      const refused = await as('198.51.100.20');
      assert.equal(refused.ok, false);
      assert.equal(refused.error?.code, 'PROVIDER_BUDGET');
      assert.match(refused.error!.message, /share/);
      assert.equal((await as('198.51.100.21')).ok, true, 'another client is not affected');
      assert.ok(puts <= 2 * 11 + 2, `${puts} KV writes`);
    } finally { m.restore(); }
  });
});
