/** shared/oauthMs.ts: Microsoft identity URL recognition and parameter parsing, on its own, including hostile input. */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  FIRST_PARTY_CLIENTS, OAUTH_GROUP, assessOAuth, chainLeavesMicrosoft, emailIn, isMicrosoftHost, isMsIdentityHost, oauthUrlSignals, parseMsOAuthUrl, splitScopes,
} from '../shared/oauthMs';

const APP = '11111111-2222-3333-4444-555555555555';
const CLI = '04b07795-8ddb-461a-bbee-02f9e1bf7b46';
const authz = (q: string, base = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize') => `${base}?${q}`;

describe('oauthMs: endpoints, tenants, versions and clouds', () => {
  it('recognises authorize, token, device and admin-consent endpoints for any tenant, v1 and v2.0', () => {
    const cases: [string, string, string | null, string | null][] = [
      ['https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x', 'authorize', 'common', 'v2.0'],
      ['https://login.microsoftonline.com/organizations/oauth2/authorize', 'authorize', 'organizations', 'v1'],
      ['https://login.microsoftonline.com/consumers/oauth2/v2.0/token', 'token', 'consumers', 'v2.0'],
      ['https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/oauth2/v2.0/devicecode', 'devicecode', '72f988bf-86f1-41af-91ab-2d7cd011db47', 'v2.0'],
      ['https://login.microsoftonline.com/common/oauth2/deviceauth', 'deviceauth', 'common', 'v1'],
      ['https://login.microsoftonline.com/contoso.onmicrosoft.com/adminconsent?client_id=x', 'adminconsent', 'contoso.onmicrosoft.com', 'v1'],
      ['https://login.microsoftonline.com/common/v2.0/adminconsent?client_id=x', 'adminconsent', 'common', 'v2.0'],
      ['https://login.live.com/oauth20_authorize.srf?client_id=x', 'authorize', null, null],
      ['https://microsoft.com/devicelogin', 'devicelogin', null, null],
      ['https://www.microsoft.com/en-us/devicelogin', 'devicelogin', null, null],
      ['https://aka.ms/devicelogin', 'devicelogin', null, null],
    ];
    for (const [u, endpoint, tenant, version] of cases) {
      const p = parseMsOAuthUrl(u);
      assert.ok(p, u);
      assert.deepEqual([p.endpoint, p.tenant, p.version], [endpoint, tenant, version], u);
    }
  });

  it('knows the national clouds and nothing that only looks like them', () => {
    assert.equal(parseMsOAuthUrl('https://login.microsoftonline.us/common/oauth2/v2.0/authorize')?.cloud, 'us-gov');
    assert.equal(parseMsOAuthUrl('https://login.microsoftonline.de/common/oauth2/authorize')?.cloud, 'germany');
    assert.equal(parseMsOAuthUrl('https://login.chinacloudapi.cn/common/oauth2/authorize')?.cloud, 'china');
    assert.equal(parseMsOAuthUrl('https://login.microsoftonline.cn/common/oauth2/authorize')?.cloud, 'china');
    for (const fake of [
      'https://login.microsoftonline.com.evil.example/common/oauth2/v2.0/authorize',
      'https://login-microsoftonline.com/common/oauth2/v2.0/authorize',
      'https://evil.example/login.microsoftonline.com/common/oauth2/v2.0/authorize',
      'https://evil.example/devicelogin',
      'https://login.microsoftonline.com@evil.example/common/oauth2/v2.0/authorize',
      // Cyrillic "о" in "lоgin": the URL parser turns it into punycode, which never matches.
      'https://lоgin.microsoftonline.com/common/oauth2/v2.0/authorize',
      'javascript:alert(1)//login.microsoftonline.com/common/oauth2/authorize',
    ]) assert.equal(parseMsOAuthUrl(fake), null, fake);
    assert.equal(isMsIdentityHost('xn--lgin-3ve.microsoftonline.com'), false);
  });
});

describe('oauthMs: parameters', () => {
  it('parses client_id, scopes (case-insensitive risky table), redirect_uri, prompt, state, hints', () => {
    const p = parseMsOAuthUrl(authz(`client_id=${APP}&scope=openid%20offline_access%20https%3A%2F%2Fgraph.microsoft.com%2FMail.Read%20mail.send%20Files.ReadWrite.All%20Directory.Read.All&redirect_uri=https%3A%2F%2Fcollect.evil.example%2Fcb&response_type=code&response_mode=query&prompt=consent&state=abc&login_hint=victim%40contoso.com&domain_hint=contoso.com`))!;
    assert.equal(p.clientId, APP);
    assert.equal(p.clientIdIsGuid, true);
    assert.equal(p.knownClient, null);
    assert.deepEqual(p.scopes, ['openid', 'offline_access', 'Mail.Read', 'mail.send', 'Files.ReadWrite.All', 'Directory.Read.All']);
    assert.deepEqual(p.riskyScopes, ['Mail.Read', 'mail.send', 'Files.ReadWrite.All', 'Directory.Read.All']);
    assert.equal(p.offlineAccess, true);
    assert.equal(p.redirectHost, 'collect.evil.example');
    assert.equal(p.redirectMicrosoft, false);
    assert.equal(p.prompt, 'consent');
    assert.equal(p.hintEmail, 'victim@contoso.com');
    assert.equal(p.domainHint, 'contoso.com');
    assert.equal(assessOAuth(p).consent?.severity, 'high');
  });

  it('a verified first-party client is named; .default only counts for other apps', () => {
    assert.equal(FIRST_PARTY_CLIENTS[CLI], 'Microsoft Azure CLI');
    const cli = parseMsOAuthUrl(authz(`client_id=${CLI}&scope=https%3A%2F%2Fgraph.microsoft.com%2F.default&redirect_uri=http%3A%2F%2Flocalhost%3A8400`))!;
    assert.equal(cli.knownClient, 'Microsoft Azure CLI');
    assert.equal(cli.defaultScope, false);
    assert.equal(cli.redirectLocalhost, true);
    assert.equal(assessOAuth(cli).localhostFirstParty, true);
    assert.equal(assessOAuth(cli).consent, null, 'a first-party client is not consent phishing by its scopes');
    const other = parseMsOAuthUrl(authz(`client_id=${APP}&scope=https%3A%2F%2Fgraph.microsoft.com%2F.default`))!;
    assert.equal(other.defaultScope, true);
  });

  it('ordinary "Sign in with Microsoft" (User.Read, openid, profile) is not consent phishing', () => {
    const p = parseMsOAuthUrl(authz(`client_id=${APP}&scope=openid%20profile%20email%20User.Read&redirect_uri=https%3A%2F%2Fapp.customer.example%2Fauth%2Fcallback&response_type=code&state=r4nd0m`))!;
    const a = assessOAuth(p);
    assert.equal(a.consent, null);
    assert.equal(a.redirectAbuse, null, 'a customer redirect_uri with no anomaly is the normal code flow');
  });

  it('redirection-abuse anomalies need a redirect off Microsoft', () => {
    const abuse = parseMsOAuthUrl(authz(`client_id=${APP}&scope=xx%3Cscript%3E&prompt=none&redirect_uri=https%3A%2F%2Flanding.evil.example%2F&state=dmljdGltQGNvbnRvc28uY29t`))!;
    assert.equal(abuse.stateEmail, 'victim@contoso.com', 'base64 e-mail in state');
    const r = assessOAuth(abuse).redirectAbuse!;
    assert.ok(r.reasons.some((x) => /prompt=none/.test(x)));
    assert.ok(r.reasons.some((x) => /invalid scope/.test(x)));
    const msBack = parseMsOAuthUrl(authz(`client_id=${APP}&prompt=none&redirect_uri=https%3A%2F%2Flogin.microsoftonline.com%2Fcommon%2Foauth2%2Fnativeclient`))!;
    assert.equal(assessOAuth(msBack).redirectAbuse, null);
  });

  it('nested encodings, long and hostile values are decoded at most three times and capped', () => {
    const triple = encodeURIComponent(encodeURIComponent(encodeURIComponent('https://deep.evil.example/x')));
    assert.equal(parseMsOAuthUrl(authz(`client_id=${APP}&redirect_uri=${triple}`))?.redirectHost, 'deep.evil.example');
    const huge = authz(`client_id=${'a'.repeat(9000)}`);
    assert.equal(parseMsOAuthUrl(huge), null, 'over the URL cap');
    const many = parseMsOAuthUrl(authz(`client_id=${APP}&scope=${Array.from({ length: 500 }, (_, i) => `s${i}`).join('%20')}`))!;
    assert.equal(many.scopes.length, 50);
    const odd = parseMsOAuthUrl(authz(`client_id=not-a-guid%22%3E&response_type=evil&response_mode=web_message`))!;
    assert.equal(odd.clientIdIsGuid, false);
    assert.deepEqual(splitScopes('Mail.Read,<img>').scopes, ['Mail.Read']);
    assert.deepEqual(splitScopes('Mail.Read,<img>').invalid, ['<img>']);
    assert.equal(emailIn('%2576%2569'), null);
    assert.equal(emailIn('eyJ1IjoiYm9iQGV4YW1wbGUuY29tIn0'), 'bob@example.com', 'base64url JSON');
    assert.equal(parseMsOAuthUrl(42 as unknown as string), null);
    assert.equal(parseMsOAuthUrl(''), null);
  });

  it('Microsoft hosts are matched on the host only; customer-content platforms are not Microsoft', () => {
    for (const h of ['login.microsoftonline.com', 'outlook.office.com', 'contoso.sharepoint.com', 'aadcdn.msauth.net', 'copilotstudio.microsoft.com']) assert.ok(isMicrosoftHost(h), h);
    for (const h of ['evil.azurewebsites.net', 'x.blob.core.windows.net', 'microsoft.com.evil.example', 'micros0ft.com', null]) assert.equal(isMicrosoftHost(h), false, String(h));
  });
});

describe('oauthMs: redirect chains and URL-only findings', () => {
  it('a chain from Microsoft sign-in to another host after an error redirect is flagged', () => {
    const start = authz(`client_id=${APP}&prompt=none&scope=openid&redirect_uri=https%3A%2F%2Fland.evil.example%2F`);
    const c = chainLeavesMicrosoft([start, 'https://land.evil.example/?error=interaction_required&state=x']);
    assert.equal(c?.toHost, 'land.evil.example');
    assert.ok(c!.reasons.some((r) => /error=interaction_required/.test(r)));
    assert.equal(chainLeavesMicrosoft([`https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=${APP}&scope=openid&redirect_uri=https%3A%2F%2Fapp.example%2Fcb`, 'https://app.example/cb?code=abc']), null, 'a normal code flow returning to the app');
  });

  it('URL-only signals are heuristic, grouped, and info for the genuine device-login page', () => {
    const s = oauthUrlSignals(authz(`client_id=${APP}&scope=Mail.Read%20Mail.Send%20Files.Read.All&redirect_uri=https%3A%2F%2Fx.evil.example%2Fcb`));
    assert.deepEqual(s.map((x) => [x.id, x.severity, x.source, x.group]), [['oauth-consent-url', 'high', 'heuristic', OAUTH_GROUP]]);
    assert.match(s[0].evidence![0], /client_id 11111111-2222-3333-4444-555555555555 \(not a known Microsoft app\)/);
    assert.deepEqual(oauthUrlSignals('https://microsoft.com/devicelogin').map((x) => [x.id, x.severity]), [['oauth-device-login', 'info']]);
    assert.deepEqual(oauthUrlSignals('https://example.com/'), []);
    assert.deepEqual(oauthUrlSignals(authz(`client_id=${APP}&scope=openid%20User.Read&redirect_uri=https%3A%2F%2Fapp.example%2Fcb`)), []);
  });
});
