import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { aitmUrlSignals, trustedPlatformOf, victimEmailPlace } from '../shared/aitmUrl';
import { aitmCredentialPost, aitmGate, aitmProxy } from '../shared/pageRules/aitm';
import { CREDENTIAL_GROUP, PAGE_RULES, techniqueOf } from '../shared/pageAnalysis';
import { parseTargetUrl, type ParsedUrl } from '../shared/url';
import { behaviour, pageCapture as capture, pageCtx as ctx, pageForm as form } from './fixtures/sandbox';

const parse = (u: string): ParsedUrl => { const r = parseTargetUrl(u); assert.ok(r.ok, u); return r.value; };
const ids = (u: string) => aitmUrlSignals(parse(u)).map((s) => s.id);
const b64 = (s: string) => Buffer.from(s).toString('base64');

describe('W5: AiTM URL rules', () => {
  it('keeps the fragment on the parsed URL but never in url or lookupUrl', () => {
    const p = parse('https://evil.example.net/x#abc');
    assert.equal(p.fragment, 'abc');
    assert.ok(!p.url.includes('#') && !p.lookupUrl.includes('#'));
  });

  it('a base64 victim address in the fragment is a medium signal; a plain one too', () => {
    const s = aitmUrlSignals(parse(`https://docs-view.example.net/auth/#${b64('jane.doe@contoso.com')}`));
    const hit = s.find((x) => x.id === 'victim-email-in-url');
    assert.equal(hit?.severity, 'medium');
    assert.ok(!JSON.stringify(s).includes('jane.doe'), 'the address itself is never echoed');
    assert.ok(ids('https://x.example.net/#jane@contoso.com').includes('victim-email-in-url'));
  });

  it('an encoded address in the query is low; a plain address in the query (unsubscribe links) is nothing', () => {
    assert.ok(ids(`https://x.example.net/a?e=${encodeURIComponent(b64('jane@contoso.com'))}`).includes('victim-email-in-url-query'));
    assert.deepEqual(ids('https://news.example.org/unsubscribe?email=jane@contoso.com'), []);
  });

  it('Microsoft’s own sign-in links with login_hint are not flagged', () => {
    assert.deepEqual(ids('https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x&login_hint=jane@contoso.com#jane@contoso.com'), []);
  });

  it('a sign-in style host with Microsoft words that Microsoft does not run is high', () => {
    const s = aitmUrlSignals(parse('https://login.microsoft-secure-verify.com/'));
    assert.equal(s.find((x) => x.id === 'ms-lookalike-login-host')?.severity, 'high');
    assert.ok(ids('https://login-office365.example.xyz/').includes('ms-lookalike-login-host'));
    for (const fine of ['https://login.live.com/', 'https://secure.officedepot.com/', 'https://secure.livechat.com/', 'https://account.example.com/office']) {
      assert.ok(!ids(fine).includes('ms-lookalike-login-host'), fine);
    }
  });

  it('a link on an abused trusted platform gets an info note, never a discount', () => {
    assert.equal(trustedPlatformOf('contoso-my.sharepoint.com'), 'SharePoint');
    assert.equal(trustedPlatformOf('notsharepoint.com'), null);
    const s = aitmUrlSignals(parse('https://www.dropbox.com/s/abc/invoice.html'));
    assert.equal(s.find((x) => x.id === 'trusted-platform')?.severity, 'info');
  });

  it('victimEmailPlace caps hostile input and never throws on bad encodings', () => {
    assert.equal(victimEmailPlace({ fragment: '%E0%A4%A', query: 'a=%%%' }), null);
    assert.equal(victimEmailPlace({ fragment: 'x'.repeat(100_000), query: '' }), null);
  });
});

describe('W5: AiTM page rules', () => {
  const PHISH = 'https://login.evil-docs.example/common/login';

  it('are registered and map to the AiTM technique', () => {
    for (const id of ['aitm-gate', 'aitm-proxy', 'aitm-cred-post']) assert.ok(PAGE_RULES.some((r) => r.id === id), id);
  });

  it('a Turnstile gate in front of Microsoft kit names off Microsoft is high and grouped with the credential page', () => {
    const c = capture({ finalUrl: PHISH, hosts: ['login.evil-docs.example', 'challenges.cloudflare.com', 'aadcdn.msftauth.net'] },
      { kit: ['i0116', 'loginfmt'], behaviour: behaviour({ captcha: ['.cf-turnstile'] }) });
    const s = aitmGate(ctx(c));
    assert.equal(s[0].id, 'sandbox-aitm-gate');
    assert.equal(s[0].severity, 'high');
    assert.equal(s[0].group, CREDENTIAL_GROUP);
    assert.equal(techniqueOf(s[0]), 'Cloned Microsoft sign-in / adversary-in-the-middle');
  });

  it('a challenge page with no Microsoft traits, or on Microsoft itself, is nothing', () => {
    assert.deepEqual(aitmGate(ctx(capture({ finalUrl: PHISH }, { behaviour: behaviour({ captcha: ['.cf-turnstile'] }) }))), []);
    const own = capture({ finalUrl: 'https://login.microsoftonline.com/common/login' }, { kit: ['i0116', 'loginfmt'], behaviour: behaviour({ captcha: ['.cf-turnstile'] }) });
    assert.deepEqual(aitmGate(ctx(own)), []);
  });

  it('Microsoft sign-in API paths answered by the phishing host plus Microsoft assets is a relay (high)', () => {
    const c = capture({
      finalUrl: PHISH, hosts: ['login.evil-docs.example', 'aadcdn.msftauth.net'],
      requests: [{ url: 'https://login.evil-docs.example/common/GetCredentialType?mkt=en-US', host: 'login.evil-docs.example', type: 'xhr', method: 'POST', status: 200 }],
    });
    const s = aitmProxy(ctx(c));
    assert.equal(s[0].id, 'sandbox-aitm-proxy');
    assert.equal(s[0].severity, 'high');
    assert.ok(s[0].evidence!.some((e) => e.includes('/common/GetCredentialType')));
  });

  it('the same path with no Microsoft assets is medium; Microsoft’s own host is nothing', () => {
    const c = capture({ finalUrl: 'https://evil.example/common/oauth2/v2.0/authorize' });
    assert.equal(aitmProxy(ctx(c))[0].id, 'sandbox-aitm-proxy-path');
    assert.equal(aitmProxy(ctx(c))[0].severity, 'medium');
    assert.deepEqual(aitmProxy(ctx(capture({ finalUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize' }))), []);
    assert.deepEqual(aitmProxy(ctx(capture({ finalUrl: 'https://shop.example/login' }))), [], 'an ordinary /login path is not a Microsoft path');
  });

  it('a form with loginfmt / passwd that posts to the clone’s own host is high; an ordinary login form is nothing', () => {
    const f = form({ actionUrl: PHISH, actionHost: 'login.evil-docs.example', actionPath: '/common/login', inputs: [{ tag: 'input', type: 'email', name: 'loginfmt', autocomplete: null }, { tag: 'input', type: 'password', name: 'passwd', autocomplete: null }], hiddenNames: ['flowToken'] });
    const s = aitmCredentialPost(ctx(capture({ finalUrl: PHISH, forms: [f] })));
    assert.equal(s[0].id, 'sandbox-aitm-cred-post');
    assert.equal(s[0].severity, 'high');
    assert.deepEqual(aitmCredentialPost(ctx(capture({ forms: [form()] }))), []);
  });
});
