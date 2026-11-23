/**
 * Microsoft identity platform URLs: recognition and parameter parsing (pure: no DOM, no network, no clock).
 *
 * Used by the rendered-page rules (consent phishing, device-code lures, redirect abuse, ConsentFix) and by the URL
 * lookup, so a link to a Microsoft authorize endpoint is flagged from its parameters even when no capture ran.
 *
 * Every input is hostile: URLs are length-capped before parsing, percent-encoding is undone at most three times, hosts
 * come from the WHATWG URL parser (so a Unicode look-alike host becomes punycode and never matches a Microsoft host),
 * and every list is capped.
 */
import { registrableOf } from './phishing/domains';
import type { UrlSignal } from './types';

export const OAUTH_LIMITS = { url: 8192, scopes: 50, scope: 200, param: 512 } as const;

/**
 * Sign-in hosts of the Microsoft identity platform, per cloud. `login.microsoftonline.cn` is listed as the task named
 * it; the documented China endpoints are `login.chinacloudapi.cn` and `login.partner.microsoftonline.cn`.
 */
export const MS_IDENTITY_HOSTS: Readonly<Record<string, 'global' | 'consumer' | 'us-gov' | 'germany' | 'china'>> = {
  'login.microsoftonline.com': 'global', 'login.microsoft.com': 'global', 'login.windows.net': 'global', 'sts.windows.net': 'global',
  'login.live.com': 'consumer',
  'login.microsoftonline.us': 'us-gov',
  'login.microsoftonline.de': 'germany',
  'login.microsoftonline.cn': 'china', 'login.chinacloudapi.cn': 'china', 'login.partner.microsoftonline.cn': 'china',
};

/**
 * Registrable domains operated by Microsoft, used to tell a Microsoft redirect_uri or page host from anyone else's.
 * Deliberately excludes customer-content platforms where anyone can publish (azurewebsites.net, blob.core.windows.net is
 * covered by windows.net only for redirect purposes, see isMicrosoftHost).
 */
export const MS_DOMAINS: readonly string[] = [
  'microsoft.com', 'microsoftonline.com', 'microsoftonline.us', 'microsoftonline.de', 'microsoftonline.cn', 'chinacloudapi.cn',
  'live.com', 'office.com', 'office365.com', 'office.net', 'microsoft365.com', 'cloud.microsoft', 'outlook.com', 'sharepoint.com',
  'onedrive.com', 'windows.com', 'azure.com', 'msauth.net', 'msftauth.net', 'msidentity.com', 'aka.ms', 'bing.com', 'skype.com',
  'powerplatform.com', 'powerapps.com', 'dynamics.com', 'msft.net', 'msn.com', 'xbox.com',
];
/** Microsoft sub-trees where tenants publish their own content: never "Microsoft" for these checks. */
const CUSTOMER_CONTENT: readonly string[] = ['azurewebsites.net', 'blob.core.windows.net', 'web.core.windows.net', 'azurestaticapps.net', 'azureedge.net', 'trafficmanager.net', 'cloudapp.net', 'cloudapp.azure.com'];

/** Microsoft identity CDNs whose sign-in assets cloned pages load. */
export const MS_SIGNIN_CDNS: readonly string[] = ['aadcdn.msauth.net', 'aadcdn.msftauth.net', 'logincdn.msauth.net', 'aadcdn.msauthimages.net', 'aadcdn.msftauthimages.net', 'lgincdn.msauth.net'];

/** Element ids / field names of Microsoft's sign-in page that phishing kits copy verbatim. */
export const MS_KIT_NAMES: readonly string[] = ['loginfmt', 'passwd', 'i0116', 'i0118', 'idSIButton9', 'idBtn_Back', 'flowToken', 'canary', 'hpgrequestid', 'i0281', 'lightbox', 'displayName', 'idA_PWD_ForgotPassword'];
/** Cookie names set by Microsoft's sign-in service. */
export const MS_AUTH_COOKIES: readonly string[] = ['ESTSAUTH', 'ESTSAUTHPERSISTENT', 'ESTSAUTHLIGHT', 'SignInStateCookie', 'buid', 'fpc', 'esctx'];

/**
 * First-party Microsoft public clients that attackers abuse (device code, ConsentFix). Only GUIDs verified against
 * Microsoft's own published material are listed (see docs/url-sandbox.md):
 *   - Azure CLI: AZURE_CLI_CLIENT_ID in github.com/Azure/azure-cli, src/azure-cli-core/azure/cli/core/auth/constants.py
 *   - Azure PowerShell: PowerShellClientId in github.com/Azure/azure-powershell, src/Accounts/Authentication/Constants.cs
 *   - Visual Studio Code: github.com/microsoft/vscode, extensions/microsoft-authentication/src/common/scopeData.ts
 * Microsoft Office, Teams, Microsoft Authentication Broker and Outlook Mobile are left out: their IDs could not be
 * checked against a Microsoft source when this was written.
 */
export const FIRST_PARTY_CLIENTS: Readonly<Record<string, string>> = {
  '04b07795-8ddb-461a-bbee-02f9e1bf7b46': 'Microsoft Azure CLI',
  '1950a258-227b-4e31-a9cf-717495945fc2': 'Microsoft Azure PowerShell',
  'aebc6443-996d-45c2-90f0-388ff96faa56': 'Visual Studio Code',
};

/** High-risk delegated scopes (lowercase). `directory.` is a prefix; `.default` is judged separately. */
const RISKY_EXACT = new Set([
  'mail.read', 'mail.readwrite', 'mail.send', 'mail.read.shared', 'mail.readwrite.shared', 'mail.send.shared', 'mailboxsettings.readwrite',
  'files.read.all', 'files.readwrite.all', 'sites.read.all', 'sites.readwrite.all', 'sites.fullcontrol.all', 'contacts.read', 'contacts.readwrite',
  'calendars.readwrite', 'user.read.all', 'user.readwrite.all', 'full_access_as_user', 'ews.accessasuser.all', 'imap.accessasuser.all',
  'notes.read.all', 'chat.read', 'chat.readwrite', 'application.readwrite.all', 'rolemanagement.readwrite.directory',
]);
/** Scopes every ordinary "Sign in with Microsoft" asks for. */
export const BASIC_SCOPES = new Set(['openid', 'profile', 'email', 'user.read', 'offline_access']);

export type MsEndpoint = 'authorize' | 'adminconsent' | 'deviceauth' | 'devicecode' | 'token' | 'devicelogin' | 'login';

export interface MsOAuthUrl {
  url: string;
  host: string;
  cloud: string;
  /** Tenant segment (a GUID, a domain, common, organizations, consumers) or null. */
  tenant: string | null;
  endpoint: MsEndpoint;
  version: 'v1' | 'v2.0' | null;
  clientId: string | null;
  clientIdIsGuid: boolean;
  /** Name of a verified first-party client, else null. */
  knownClient: string | null;
  scopes: string[];
  /** High-risk delegated scopes asked for (offline_access listed separately in `offlineAccess`). */
  riskyScopes: string[];
  offlineAccess: boolean;
  /** `.default` requested by an app that is not a verified first-party client. */
  defaultScope: boolean;
  /** Scopes that are not a plausible scope string (garbage, script, very long). */
  invalidScopes: string[];
  redirectUri: string | null;
  redirectHost: string | null;
  redirectScheme: string | null;
  redirectLocalhost: boolean;
  redirectMicrosoft: boolean;
  responseType: string | null;
  responseMode: string | null;
  prompt: string | null;
  state: string | null;
  loginHint: string | null;
  domainHint: string | null;
  resource: string | null;
  adminConsent: boolean;
  /** An e-mail address carried in state / login_hint (plain or base64), for evidence. */
  stateEmail: string | null;
  hintEmail: string | null;
  error: string | null;
}

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL = /[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}\.[a-z]{2,24}/i;

const cap = (s: string | null, n: number = OAUTH_LIMITS.param): string | null => (s === null ? null : s.slice(0, n));

/** Undoes percent-encoding up to three times (nested encodings), never throwing. */
export function decodeNested(s: string): string {
  let cur = s.slice(0, OAUTH_LIMITS.url);
  for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(cur); i++) {
    try { cur = decodeURIComponent(cur); } catch { break; }
  }
  return cur;
}

const hostOf = (raw: string): { host: string; scheme: string } | null => {
  try {
    const u = new URL(raw);
    return { host: u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, ''), scheme: u.protocol.replace(/:$/, '') };
  } catch { return null; }
};

const inList = (host: string, list: readonly string[]): boolean => list.some((d) => host === d || host.endsWith(`.${d}`));

/** True for a Microsoft identity sign-in host (any cloud). */
export const isMsIdentityHost = (host: string | null | undefined): boolean => !!host && Object.prototype.hasOwnProperty.call(MS_IDENTITY_HOSTS, host.toLowerCase().replace(/\.$/, ''));

/** True for a host Microsoft operates (customer-content platforms excluded). Matched on the host only, never text. */
export function isMicrosoftHost(host: string | null | undefined): boolean {
  if (!host) return false;
  const h = host.toLowerCase().replace(/\.$/, '');
  if (inList(h, CUSTOMER_CONTENT)) return false;
  if (isMsIdentityHost(h) || h === 'windows.net' || h.endsWith('.windows.net')) return true;
  const reg = registrableOf(h) ?? h;
  return MS_DOMAINS.includes(reg) || inList(h, MS_DOMAINS);
}

/** True for localhost, 127.0.0.0/8 or [::1]. */
export const isLoopbackHost = (host: string | null | undefined): boolean => !!host && (host === 'localhost' || host.endsWith('.localhost') || /^127(\.\d{1,3}){3}$/.test(host) || host === '::1');

/** An e-mail address in a parameter value: as is, URL-encoded, or base64 / base64url (nested once), else null. */
export function emailIn(value: string | null): string | null {
  if (!value) return null;
  const v = decodeNested(value).slice(0, OAUTH_LIMITS.param * 2);
  const plain = v.match(EMAIL);
  if (plain) return plain[0].toLowerCase();
  // base64 tokens of 12+ characters anywhere in the value (state often wraps several fields)
  for (const tok of v.match(/[A-Za-z0-9+/_-]{12,}={0,2}/g)?.slice(0, 8) ?? []) {
    let cur = tok;
    for (let depth = 0; depth < 2; depth++) {
      const dec = b64(cur);
      if (!dec) break;
      const m = dec.match(EMAIL);
      if (m) return m[0].toLowerCase();
      cur = dec.trim();
    }
  }
  return null;
}

function b64(s: string): string | null {
  const norm = s.replace(/-/g, '+').replace(/_/g, '/');
  if (norm.length % 4 === 1) return null;
  try {
    const bin = atob(norm + '='.repeat((4 - (norm.length % 4)) % 4));
    // only mostly-printable results count as text
    if (!bin || /[^\x09\x0a\x0d\x20-\x7e]/.test(bin.slice(0, 200))) return null;
    return bin.slice(0, 1024);
  } catch { return null; }
}

/** Splits a scope parameter (space, comma or +) into scope names, taking the part after a resource URI. */
export function splitScopes(raw: string | null): { scopes: string[]; invalid: string[] } {
  if (!raw) return { scopes: [], invalid: [] };
  const parts = decodeNested(raw).split(/[\s,+]+/).filter(Boolean).slice(0, OAUTH_LIMITS.scopes);
  const scopes: string[] = [];
  const invalid: string[] = [];
  for (const p of parts) {
    const s = p.slice(0, OAUTH_LIMITS.scope);
    // https://graph.microsoft.com/Mail.Read and api://x/.default carry a resource prefix
    const name = /^(?:https?|api):\/\//i.test(s) ? s.slice(s.lastIndexOf('/') + 1) || s : s;
    if (/^[A-Za-z0-9._:-]{1,120}$/.test(name)) scopes.push(name);
    else invalid.push(s.slice(0, 60));
  }
  return { scopes, invalid };
}

const isRisky = (s: string): boolean => {
  const l = s.toLowerCase();
  return RISKY_EXACT.has(l) || l.startsWith('directory.');
};

/**
 * Parses a Microsoft identity platform URL. Returns null for anything that is not one of the recognised endpoints on a
 * Microsoft identity host, or microsoft.com/devicelogin, aka.ms/devicelogin.
 */
export function parseMsOAuthUrl(raw: string | null | undefined): MsOAuthUrl | null {
  if (typeof raw !== 'string' || !raw || raw.length > OAUTH_LIMITS.url) return null;
  let u: URL;
  try { u = new URL(raw.trim()); } catch { return null; }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  const path = u.pathname.toLowerCase().replace(/\/+$/, '');
  let endpoint: MsEndpoint | null = null;
  let tenant: string | null = null;
  let version: MsOAuthUrl['version'] = null;

  if ((host === 'microsoft.com' || host === 'www.microsoft.com') && /^(\/[a-z]{2}-[a-z]{2})?\/devicelogin$/.test(path)) endpoint = 'devicelogin';
  else if (host === 'aka.ms' && path === '/devicelogin') endpoint = 'devicelogin';
  else if (isMsIdentityHost(host)) {
    const segs = u.pathname.split('/').filter(Boolean);
    const lower = segs.map((s) => s.toLowerCase());
    if (host === 'login.live.com') {
      if (/^\/oauth20_authorize\.srf$/.test(path)) endpoint = 'authorize';
      else if (/^\/oauth20_token\.srf$/.test(path)) endpoint = 'token';
      else if (/^\/oauth20_remoteconnect\.srf$/.test(path)) endpoint = 'deviceauth';
      else endpoint = 'login';
    } else {
      // /{tenant}/oauth2[/v2.0]/{authorize|token|devicecode|deviceauth}, /{tenant}/adminconsent, /{tenant}/v2.0/adminconsent, /common/oauth2/deviceauth
      const t = lower[0] ?? '';
      if (t && t !== 'oauth2') tenant = segs[0].slice(0, 120);
      const rest = tenant ? lower.slice(1) : lower;
      if (rest[0] === 'oauth2') {
        version = rest[1] === 'v2.0' ? 'v2.0' : 'v1';
        const leaf = version === 'v2.0' ? rest[2] : rest[1];
        if (leaf === 'authorize') endpoint = 'authorize';
        else if (leaf === 'token') endpoint = 'token';
        else if (leaf === 'devicecode') endpoint = 'devicecode';
        else if (leaf === 'deviceauth') endpoint = 'deviceauth';
      } else if (rest[0] === 'adminconsent' || (rest[0] === 'v2.0' && rest[1] === 'adminconsent')) {
        endpoint = 'adminconsent';
        version = rest[0] === 'v2.0' ? 'v2.0' : 'v1';
      }
      endpoint ??= 'login';
    }
  }
  if (!endpoint) return null;

  const q = u.searchParams;
  const get = (n: string): string | null => cap(q.get(n));
  const clientId = get('client_id')?.trim() ?? null;
  const { scopes, invalid } = splitScopes(q.get('scope'));
  const knownClient = clientId && GUID.test(clientId) ? FIRST_PARTY_CLIENTS[clientId.toLowerCase()] ?? null : null;
  const redirectRaw = q.get('redirect_uri');
  const redirectUri = redirectRaw ? cap(decodeNested(redirectRaw), 2048) : null;
  const r = redirectUri ? hostOf(redirectUri) : null;
  const state = get('state');
  const loginHint = get('login_hint');
  return {
    url: u.href.slice(0, 2048), host, cloud: MS_IDENTITY_HOSTS[host] ?? 'global', tenant, endpoint, version,
    clientId: clientId ? clientId.slice(0, 120) : null, clientIdIsGuid: !!clientId && GUID.test(clientId), knownClient,
    scopes,
    riskyScopes: scopes.filter(isRisky),
    offlineAccess: scopes.some((s) => s.toLowerCase() === 'offline_access'),
    defaultScope: !knownClient && scopes.some((s) => s.toLowerCase() === '.default'),
    invalidScopes: invalid,
    redirectUri, redirectHost: r?.host ?? null, redirectScheme: r?.scheme ?? null,
    redirectLocalhost: isLoopbackHost(r?.host),
    redirectMicrosoft: isMicrosoftHost(r?.host) || (r?.scheme === 'ms-appx-web'),
    responseType: get('response_type'), responseMode: get('response_mode'), prompt: get('prompt')?.toLowerCase() ?? null,
    state, loginHint, domainHint: get('domain_hint'), resource: get('resource'),
    adminConsent: endpoint === 'adminconsent' || /^(true|1)$/i.test(q.get('admin_consent') ?? '') || q.get('prompt')?.toLowerCase() === 'admin_consent',
    stateEmail: emailIn(state), hintEmail: emailIn(loginHint),
    error: get('error'),
  };
}

/** Plain-language summary of an authorize URL's notable parameters, for evidence (no full URL, defang-safe). */
export function describeOAuth(p: MsOAuthUrl): string {
  const parts = [
    `${p.host}${p.tenant ? `/${p.tenant}` : ''} ${p.endpoint}${p.version ? ` (${p.version})` : ''}`,
    p.clientId ? `client_id ${p.clientId}${p.knownClient ? ` = ${p.knownClient}` : p.clientIdIsGuid ? ' (not a known Microsoft app)' : ' (not a GUID)'}` : '',
    p.scopes.length ? `scope ${p.scopes.slice(0, 12).join(' ')}` : '',
    p.resource ? `resource ${p.resource}` : '',
    p.redirectUri ? `redirect_uri host ${p.redirectHost ?? 'unreadable'}${p.redirectLocalhost ? ' (localhost)' : p.redirectMicrosoft ? ' (Microsoft)' : ''}` : '',
    p.prompt ? `prompt=${p.prompt}` : '',
    p.responseType ? `response_type=${p.responseType}` : '',
    p.responseMode ? `response_mode=${p.responseMode}` : '',
    p.stateEmail ? `state carries e-mail ${p.stateEmail}` : '',
    p.hintEmail ? `login_hint ${p.hintEmail}` : '',
  ];
  return parts.filter(Boolean).join(' · ');
}

/** Oddities of an authorize URL that, with a redirect off Microsoft, make up the redirection-abuse pattern. */
export function redirectAnomalies(p: MsOAuthUrl): string[] {
  const out: string[] = [];
  if (p.prompt === 'none') out.push('prompt=none (silent: no sign-in page is shown, an error redirect is the expected outcome)');
  if (p.invalidScopes.length) out.push(`invalid scope value (${p.invalidScopes.slice(0, 2).join(', ')})`);
  if (p.endpoint === 'authorize' && !p.scopes.length && !p.resource && p.version === 'v2.0') out.push('no scope on a v2.0 authorize request');
  if (p.clientId && !p.clientIdIsGuid) out.push(`client_id is not a GUID (${p.clientId.slice(0, 40)})`);
  if (p.responseType && !/^(code|token|id_token|code id_token|id_token token|code token|code id_token token)$/i.test(p.responseType.trim())) out.push(`unusual response_type (${p.responseType.slice(0, 30)})`);
  if (p.responseMode && !/^(query|fragment|form_post)$/i.test(p.responseMode.trim())) out.push(`unusual response_mode (${p.responseMode.slice(0, 30)})`);
  if (p.stateEmail) out.push(`state carries an e-mail address (${p.stateEmail})`);
  return out;
}

/** What one authorize URL proves on its own. Shared by the URL lookup and the page rules. */
export interface OAuthAssessment {
  /** Asks a non-first-party app for high-risk scopes: the consent-phishing shape. */
  consent: { severity: 'high' | 'medium'; reasons: string[] } | null;
  /** Off-Microsoft redirect + anomalies: the redirection-abuse shape. */
  redirectAbuse: { reasons: string[] } | null;
  /** First-party public client with a localhost redirect: the ConsentFix / code-copy shape. */
  localhostFirstParty: boolean;
}

export function assessOAuth(p: MsOAuthUrl): OAuthAssessment {
  let consent: OAuthAssessment['consent'] = null;
  if ((p.endpoint === 'authorize' || p.endpoint === 'adminconsent') && !p.knownClient) {
    const strong = p.riskyScopes.length + (p.defaultScope ? 1 : 0);
    if (strong > 0 || (p.adminConsent && p.clientId)) {
      const reasons = [
        p.riskyScopes.length ? `asks for ${p.riskyScopes.join(', ')}` : '',
        p.defaultScope ? 'asks for .default (every permission the app was granted)' : '',
        p.adminConsent ? 'asks for admin consent (tenant-wide)' : '',
        p.offlineAccess ? 'offline_access (long-lived refresh token)' : '',
        p.redirectUri && !p.redirectMicrosoft ? `the code goes to ${p.redirectHost ?? 'an unreadable redirect'}` : '',
      ].filter(Boolean);
      const high = strong >= 3 || (strong >= 1 && p.adminConsent) || (strong >= 2 && p.offlineAccess && !!p.redirectUri && !p.redirectMicrosoft);
      consent = { severity: high ? 'high' : 'medium', reasons };
    }
  }
  const anomalies = redirectAnomalies(p);
  const offMs = !!p.redirectUri && !p.redirectMicrosoft && !p.redirectLocalhost;
  const redirectAbuse = p.endpoint === 'authorize' && offMs && anomalies.length ? { reasons: [`redirect_uri on ${p.redirectHost ?? 'an unreadable host'}`, ...anomalies] } : null;
  return { consent, redirectAbuse, localhostFirstParty: !!p.knownClient && p.redirectLocalhost };
}

/**
 * A redirect chain that starts on a Microsoft identity endpoint and leaves Microsoft. Returns the leaving hop and why it
 * matters (an `error=` redirect, the authorize URL's own redirect_uri), or null.
 */
export function chainLeavesMicrosoft(urls: readonly string[]): { from: MsOAuthUrl; to: string; toHost: string; reasons: string[] } | null {
  let from: MsOAuthUrl | null = null;
  for (const raw of urls.slice(0, 30)) {
    const p = parseMsOAuthUrl(raw);
    if (p && p.endpoint !== 'devicelogin') { from ??= p; continue; }
    if (!from) continue;
    const h = hostOf(raw);
    if (!h || isMicrosoftHost(h.host)) continue;
    let err: string | null = null;
    try { const u = new URL(raw); err = u.searchParams.get('error') ?? new URLSearchParams(u.hash.slice(1)).get('error'); } catch { /* ignore */ }
    const anomalies = redirectAnomalies(from);
    if (!err && !anomalies.length) return null;
    return { from, to: raw.slice(0, 2048), toHost: h.host, reasons: [err ? `came back with error=${err.slice(0, 60)}` : '', ...anomalies].filter(Boolean) };
  }
  return null;
}

/** Group shared by every Microsoft OAuth-abuse finding (URL heuristics and page rules), counted once by assessUrl. */
export const OAUTH_GROUP = 'oauth-ms-phish';

/* ------------------------------------------------------------------ URL lookup (no capture needed) */


/**
 * Findings from the submitted URL and the server-side redirect hops alone (source `heuristic`), so the URL verdict
 * flags Microsoft OAuth abuse even when the capture fails or is skipped. All share OAUTH_GROUP with the page rules.
 */
export function oauthUrlSignals(submitted: string, hops: readonly string[] = []): UrlSignal[] {
  const out: UrlSignal[] = [];
  const s = (id: string, severity: UrlSignal['severity'], title: string, detail: string, evidence: string[]): UrlSignal =>
    ({ id: `oauth-${id}`, severity, source: 'heuristic', title, detail, evidence: evidence.map((e) => e.slice(0, 300)).slice(0, 6), confidence: 'medium', group: OAUTH_GROUP });
  const seen = new Set<string>();
  for (const raw of [submitted, ...hops].slice(0, 20)) {
    const p = parseMsOAuthUrl(raw);
    if (!p || seen.has(p.url)) continue;
    seen.add(p.url);
    const a = assessOAuth(p);
    const ev = describeOAuth(p);
    if (a.redirectAbuse && !out.some((x) => x.id === 'oauth-redirect-abuse')) out.push(s('redirect-abuse', 'high', 'OAuth redirection abuse: a Microsoft sign-in link built to bounce to another site', `The link is on Microsoft’s own sign-in host, but its parameters are set up so Microsoft sends the visitor on to ${p.redirectHost ?? 'another host'}: ${a.redirectAbuse.reasons.join('; ')}. Phishing uses this to start on a trusted Microsoft address and land on the attacker’s page.`, [ev]));
    if (a.consent && !out.some((x) => x.id === 'oauth-consent-url')) out.push(s('consent-url', a.consent.severity, 'OAuth consent phishing: the link asks a third-party app for access to mail or files', `Accepting would grant an app that is not a known Microsoft app ${a.consent.reasons.join('; ')}. Consent phishing does not need the password: the granted token reads the mailbox or files directly.`, [ev]));
    if (a.localhostFirstParty && !out.some((x) => x.id === 'oauth-localhost-first-party')) out.push(s('localhost-first-party', 'medium', `Sign-in link for ${p.knownClient} that returns its code to localhost`, `${p.knownClient} is a Microsoft developer tool. With a localhost redirect, the sign-in code ends up in the browser’s address bar; ConsentFix-style lures ask the victim to copy that address and paste it back to the attacker, who redeems the code.`, [ev]));
    if (p.endpoint === 'devicelogin' || p.endpoint === 'deviceauth') {
      if (!out.some((x) => x.id === 'oauth-device-login')) out.push(s('device-login', 'info', 'A Microsoft device code entry page', 'Only enter a code there that you generated yourself on the device you are signing in to. Device-code phishing sends victims to this genuine page with a code the attacker generated.', [p.url]));
    }
  }
  const chain = chainLeavesMicrosoft([submitted, ...hops]);
  if (chain && !out.some((x) => x.id === 'oauth-redirect-abuse')) out.push(s('redirect-abuse', 'high', 'OAuth redirection abuse: the redirects start on Microsoft’s sign-in and leave it', `The chain starts at ${chain.from.host} and is sent on to ${chain.toHost}: ${chain.reasons.join('; ')}.`, [describeOAuth(chain.from), `left Microsoft at ${chain.toHost}`]));
  return out;
}
