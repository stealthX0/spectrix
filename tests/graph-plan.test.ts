/** T5: seed detection and expansion plans (shared/graph/plan.ts). */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { makeEntity } from '../shared/graph/ids';
import { detectSeed, planFor, messagePlan } from '../shared/graph/plan';

const NOW = Date.parse('2026-06-01T12:00:00Z');
const HOUR = 3_600_000;
const iso = (ms: number) => new Date(ms).toISOString();
type Step = ReturnType<typeof planFor>[number];
/** Steps for the existing endpoints. Pivot steps (added by later tasks) are left out so these tests keep passing. */
const core = (steps: Step[]) => steps.filter((s) => s.normalizer !== 'pivot');
const plan = (type: Parameters<typeof makeEntity>[0], raw: string, opts: Record<string, unknown> = {}, expanded: Record<string, string> = {}) =>
  core(planFor({ ...makeEntity(type, raw)!, expanded }, { now: NOW, ...opts }));
const by = (steps: Step[], sourceId: string) => steps.find((s) => s.sourceId === sourceId);

describe('detectSeed', () => {
  it('maps every seed kind', () => {
    assert.deepEqual(detectSeed('8.8.8.8'), { kind: 'ip', value: '8.8.8.8' });
    assert.equal(detectSeed('2001:db8::1')?.kind, 'ip');
    assert.deepEqual(detectSeed(' Example.com '), { kind: 'domain', value: 'example.com' });
    assert.deepEqual(detectSeed('https://example.com/a?b=1'), { kind: 'url', value: 'https://example.com/a?b=1' });
    assert.equal(detectSeed('hxxps://example[.]com/a')?.kind, 'url');
    assert.equal(detectSeed('d41d8cd98f00b204e9800998ecf8427e')?.kind, 'hash');
    assert.equal(detectSeed('a'.repeat(64))?.kind, 'hash');
    assert.equal(detectSeed('alice@example.com')?.kind, 'email');
    assert.deepEqual(detectSeed('as15169'), { kind: 'asn', value: 'AS15169' });
  });

  it('returns null for what cannot be investigated', () => {
    for (const raw of ['', '   ', 'hello world', 'CVE-2024-12345', 'From: someone@example.com']) assert.equal(detectSeed(raw), null, raw);
  });

  it('recognises pasted message headers and keeps the text unchanged', () => {
    const text = 'Received: from mail.evil.example by mx.victim.example\r\nFrom: Billing <billing@evil.example>\r\nSubject: Invoice\r\n\r\nPlease pay.';
    assert.deepEqual(detectSeed(text), { kind: 'message', value: text });
    assert.equal(detectSeed('from: a@example.com\nsubject: hi\n\nbody')?.kind, 'message');
  });

  it('never returns the file kind', () => {
    assert.notEqual(detectSeed('a'.repeat(64))?.kind, 'file');
  });
});

describe('planFor', () => {
  it('plans one lookup for an IP', () => {
    const steps = plan('ip', '8.8.8.8');
    assert.equal(steps.length, 1);
    const s = steps[0];
    assert.deepEqual([s.id, s.sourceId, s.path, s.method, s.normalizer, s.active, s.costly], ['ip-lookup:ip:8.8.8.8', 'ip-lookup', '/api/ip/lookup', 'POST', 'ip', false, false]);
    assert.deepEqual(s.body, { q: '8.8.8.8' });
    assert.equal(s.params, undefined, 'the IP is never put in a query string');
    assert.equal(s.fallback, undefined);
    assert.ok(s.label.length > 0);
  });

  it('plans DNS, WHOIS and certificates for a registrable domain', () => {
    const steps = plan('domain', 'example.com');
    assert.deepEqual(steps.map((s) => s.sourceId).sort(), ['dns', 'ssl', 'whois']);
    assert.equal(by(steps, 'dns')!.path, '/api/dns/lookup');
    assert.deepEqual(by(steps, 'dns')!.body, { name: 'example.com', type: 'ALL' });
    assert.equal(by(steps, 'dns')!.normalizer, 'dns');
    assert.equal(by(steps, 'whois')!.path, '/api/domain/whois');
    assert.deepEqual(by(steps, 'whois')!.body, { domain: 'example.com' });
    assert.equal(by(steps, 'whois')!.normalizer, 'whois');
    assert.equal(by(steps, 'ssl')!.path, '/api/domain/ssl');
    assert.deepEqual(by(steps, 'ssl')!.body, { domain: 'example.com', subdomains: '1' });
    assert.equal(by(steps, 'ssl')!.normalizer, 'ssl');
    assert.equal(by(steps, 'dns')!.id, 'dns:domain:example.com');
  });

  it('a domain has no active or costly step', () => {
    for (const s of plan('domain', 'example.com', { allowActive: true, deep: true })) {
      assert.equal(s.active, false, s.sourceId);
      assert.equal(s.costly, false, s.sourceId);
      assert.equal(s.method, 'POST', s.sourceId); // every lookup sends its input in a body
    }
  });

  it('skips WHOIS for a subdomain', () => {
    assert.deepEqual(plan('domain', 'www.example.com').map((s) => s.sourceId).sort(), ['dns', 'ssl']);
  });

  it('plans a URL lookup only when active checks are allowed', () => {
    assert.deepEqual(plan('url', 'https://example.com/a'), []);
    assert.deepEqual(plan('url', 'https://example.com/a', { allowActive: false }), []);
    const steps = plan('url', 'https://example.com/a', { allowActive: true });
    assert.equal(steps.length, 1);
    assert.equal(steps[0].sourceId, 'url-lookup');
    assert.equal(steps[0].path, '/api/url/lookup');
    assert.equal(steps[0].method, 'POST');
    assert.equal(steps[0].params, undefined, 'the URL is never put in a query string');
    assert.deepEqual(steps[0].body, { q: 'https://example.com/a' });
    assert.equal(steps[0].normalizer, 'url');
    assert.equal(steps[0].active, true);
  });

  it('plans a hash lookup', () => {
    const h = 'a'.repeat(64);
    const steps = plan('hash', h);
    assert.equal(steps.length, 1);
    assert.deepEqual([steps[0].sourceId, steps[0].path, steps[0].normalizer], ['file-hash', '/api/file/hash', 'file']);
    assert.deepEqual(steps[0].body, { hash: h });
  });

  it('plans IPQS with UserCheck as the declared fallback', () => {
    const steps = plan('email', 'alice@example.com');
    assert.equal(steps.length, 1);
    const s = steps[0];
    assert.deepEqual([s.id, s.sourceId, s.path, s.normalizer], ['email-reputation:email:alice@example.com', 'email-reputation', '/api/email/ipqs', 'email']);
    assert.equal(s.method, 'POST');
    assert.equal(s.params, undefined, 'the address is never put in a query string');
    assert.deepEqual(s.body, { email: 'alice@example.com' });
    assert.ok(s.fallback);
    assert.deepEqual([s.fallback.id, s.fallback.sourceId, s.fallback.path, s.fallback.normalizer, s.fallback.method], ['email-reputation:email:alice@example.com:fallback', 'email-reputation', '/api/email/usercheck', 'email', 'POST']);
    assert.equal(s.fallback.params, undefined);
    assert.deepEqual(s.fallback.body, { email: 'alice@example.com' });
    assert.equal(s.fallback.fallback, undefined);
  });

  it('plans nothing for types without an existing endpoint', () => {
    assert.deepEqual(plan('asn', 'AS15169', { allowActive: true, deep: true }), []);
    assert.deepEqual(plan('malware', 'Emotet', { allowActive: true, deep: true }), []);
    assert.deepEqual(plan('actor', 'APT29', { allowActive: true, deep: true }), []);
    assert.deepEqual(plan('cert', 'CN=R3|03ab', { allowActive: true, deep: true }), []);
    assert.deepEqual(plan('message', 'd41d8cd98f00b204e9800998ecf8427e', { allowActive: true, deep: true }), []);
  });

  it('skips a source expanded less than 24 hours ago', () => {
    const fresh = plan('domain', 'example.com', {}, { dns: iso(NOW - HOUR) });
    assert.deepEqual(fresh.map((s) => s.sourceId).sort(), ['ssl', 'whois']);
    const stale = plan('domain', 'example.com', {}, { dns: iso(NOW - 25 * HOUR) });
    assert.deepEqual(stale.map((s) => s.sourceId).sort(), ['dns', 'ssl', 'whois']);
    assert.deepEqual(plan('ip', '8.8.8.8', {}, { 'ip-lookup': iso(NOW - 23 * HOUR) }), []);
    assert.equal(plan('email', 'alice@example.com', {}, { 'email-reputation': iso(NOW - HOUR) }).length, 0);
  });
});

describe('messagePlan', () => {
  it('posts the submission to the parse endpoint', () => {
    const input = { headers: 'From: a@example.com', body: 'hello' };
    const s = messagePlan(input);
    assert.deepEqual([s.id, s.sourceId, s.path, s.method, s.normalizer, s.active, s.costly], ['phishing-parse:seed', 'phishing-parse', '/api/phishing/parse', 'POST', 'phishing', false, false]);
    assert.deepEqual(s.body, input);
    assert.equal(s.params, undefined);
  });
});
