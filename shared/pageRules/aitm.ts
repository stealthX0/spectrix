/**
 * Adversary-in-the-middle (AiTM) traits of a rendered Microsoft sign-in clone (pure). Kits such as Tycoon 2FA and
 * EvilProxy sit between the victim and login.microsoftonline.com: they put a Turnstile / hCaptcha gate in front (to keep
 * scanners out), relay Microsoft's own sign-in API through the phishing host, and post the user name and password back to
 * that host instead of to Microsoft.
 *
 * Matched only on what the browser reported (hosts, request paths, form actions, field names, challenge selectors), never
 * on page wording. Every finding joins the credential group, so these traits and the existing clone rule (msSigninClone)
 * describe one credential page and count once toward the verdict. They only add risk; none is conclusive on its own.
 *
 * No DOM, no network, no clock.
 */
import { MS_KIT_NAMES, MS_SIGNIN_CDNS, isMicrosoftHost, isMsIdentityHost } from '../oauthMs';
import { CREDENTIAL_GROUP, pageOf, safeUrl, sig, type PageContext } from './core';
import type { UrlSignal } from '../types';

/** Challenge widgets reported by the extraction (CAPTCHA_SELECTORS) and the hosts that serve them. */
const GATE_SELECTORS: readonly string[] = ['iframe[src*="challenges.cloudflare.com"]', '.cf-turnstile', 'iframe[src*="hcaptcha.com"]', '.h-captcha'];
const GATE_HOSTS: readonly string[] = ['challenges.cloudflare.com', 'hcaptcha.com', 'js.hcaptcha.com', 'newassets.hcaptcha.com'];

/**
 * Paths of Microsoft's sign-in service. On login.microsoftonline.com they are normal; requested from any other host
 * they mean that host relays Microsoft's sign-in (a reverse proxy) or imitates its API.
 */
export const MS_SIGNIN_PATHS = /^\/(?:common|organizations|consumers|[0-9a-f-]{36}|[a-z0-9-]+\.onmicrosoft\.com)\/(?:oauth2\/(?:v2\.0\/)?(?:authorize|token)|login|reprocess|SAS\/(?:BeginAuth|EndAuth|ProcessAuth)|GetCredentialType)\b|^\/(?:common\/)?GetCredentialType\b|^\/kmsi\b|^\/appverify\b/i;

/**
 * Microsoft-run customer sign-in hosts (Azure AD B2C and Entra External ID): every tenant's page lives on a sub-domain and
 * legitimately answers /{tenant}.onmicrosoft.com/oauth2/... paths, so they are never "a third party relaying Microsoft".
 */
const MS_CUSTOMER_IDENTITY: readonly string[] = ['b2clogin.com', 'ciamlogin.com'];
const isCustomerIdentityHost = (h: string): boolean => MS_CUSTOMER_IDENTITY.some((d) => h === d || h.endsWith(`.${d}`));
const offMicrosoft = (host: string | null | undefined): host is string => !!host && !isMicrosoftHost(host) && !isMsIdentityHost(host) && !isCustomerIdentityHost(host.toLowerCase());
/** A B2C user-flow request (`p=B2C_1_…` or a policy segment): a custom-domain B2C sign-in, not a relay of Microsoft's. */
const isB2cFlow = (u: URL): boolean => /^b2c_1a?_/i.test(u.searchParams.get('p') ?? '') || /\/b2c_1a?_[^/]+\//i.test(u.pathname);
const isGateHost = (h: string): boolean => GATE_HOSTS.some((g) => h === g || h.endsWith(`.${g}`));

/**
 * Names too generic to point at Microsoft's sign-in on their own ("displayName" is a common profile field, "lightbox" a
 * common UI class). The broader clone rule may use them; these AiTM rules need names only Microsoft's page uses.
 */
const GENERIC_KIT_NAMES: ReadonlySet<string> = new Set(['displayName', 'lightbox']);

/** Microsoft sign-in field names and element ids present on the page (generic ones left out). */
function kitNames(ctx: PageContext): string[] {
  const p = pageOf(ctx);
  const fields = ctx.capture.forms.flatMap((f) => [...f.inputs.map((i) => i.name ?? ''), ...f.hiddenNames]);
  return [...new Set([...p.kit, ...fields].filter((n) => MS_KIT_NAMES.includes(n) && !GENERIC_KIT_NAMES.has(n)))];
}

/** 1. A Cloudflare Turnstile or hCaptcha gate on a page that carries Microsoft sign-in kit names, off Microsoft. */
export function aitmGate(ctx: PageContext): UrlSignal[] {
  const c = ctx.capture;
  if (!offMicrosoft(c.finalHost)) return [];
  const widgets = (pageOf(ctx).behaviour?.captcha ?? []).filter((s) => GATE_SELECTORS.includes(s));
  const hosts = [...new Set(c.hosts.filter(isGateHost))];
  if (!widgets.length && !hosts.length) return [];
  const kit = kitNames(ctx);
  const cdn = c.hosts.filter((h) => MS_SIGNIN_CDNS.includes(h));
  if (!kit.length && !cdn.length) return [];
  const strong = kit.length >= 2 || (kit.length >= 1 && cdn.length >= 1);
  return [sig('aitm-gate', strong ? 'high' : 'medium', strong ? 'high' : 'medium', `Challenge-gated Microsoft sign-in clone on ${c.finalHost}`,
    `The page puts a Cloudflare Turnstile or hCaptcha check in front of Microsoft sign-in building blocks, on ${c.finalHost}, which Microsoft does not operate. AiTM kits such as Tycoon 2FA gate their fake sign-in this way so link scanners only ever see the challenge.`,
    [widgets.length ? `challenge widget: ${widgets.join(', ')}` : '', hosts.length ? `challenge loaded from ${hosts.join(', ')}` : '', kit.length ? `Microsoft sign-in names: ${kit.slice(0, 6).join(', ')}` : '', cdn.length ? `loads from ${cdn.join(', ')}` : ''],
    CREDENTIAL_GROUP)];
}

/** 2. The page's own host answers Microsoft sign-in API paths: it relays (reverse-proxies) login.microsoftonline.com. */
export function aitmProxy(ctx: PageContext): UrlSignal[] {
  const c = ctx.capture;
  const host = c.finalHost;
  if (!offMicrosoft(host)) return [];
  const seen = new Set<string>();
  const urls = [c.finalUrl ?? '', ...c.documents.map((d) => d.url), ...c.requests.map((r) => r.url)];
  for (const raw of urls.slice(0, 500)) {
    const u = safeUrl(raw);
    if (!u || u.hostname !== host || isB2cFlow(u)) continue;
    if (MS_SIGNIN_PATHS.test(u.pathname)) seen.add(u.pathname.slice(0, 120));
  }
  if (!seen.size) return [];
  const cdn = c.hosts.filter((h) => MS_SIGNIN_CDNS.includes(h));
  const kit = kitNames(ctx);
  // A Microsoft sign-in path on a third-party host is odd on its own; with Microsoft's sign-in assets or kit names it is a relay.
  if (!cdn.length && !kit.length) {
    return [sig('aitm-proxy-path', 'medium', 'medium', `${host} serves Microsoft sign-in paths`,
      `Requests to ${host} use paths of Microsoft’s own sign-in service. Only Microsoft’s sign-in hosts answer these; a third-party host that does is usually relaying Microsoft’s sign-in.`,
      [...seen].slice(0, 4).map((p) => `path on ${host}: ${p}`), CREDENTIAL_GROUP)];
  }
  return [sig('aitm-proxy', 'high', 'high', `Microsoft sign-in relayed through ${host} (adversary-in-the-middle proxy)`,
    `${host} answers Microsoft sign-in API paths and loads Microsoft’s sign-in assets: it sits between the visitor and Microsoft and passes the real sign-in through. Proxy kits (EvilProxy, Evilginx, Tycoon 2FA) capture the session cookie this way, which defeats MFA. Revoke sessions for anyone who signed in here.`,
    [...[...seen].slice(0, 4).map((p) => `path on ${host}: ${p}`), cdn.length ? `loads from ${cdn.join(', ')}` : '', kit.length ? `Microsoft sign-in names: ${kit.slice(0, 6).join(', ')}` : ''],
    CREDENTIAL_GROUP)];
}

/** 3. A form with Microsoft's user-name / password field names that posts back to the page's own, non-Microsoft host. */
export function aitmCredentialPost(ctx: PageContext): UrlSignal[] {
  const c = ctx.capture;
  const host = c.finalHost;
  if (!offMicrosoft(host)) return [];
  const forms = c.forms.filter((f) => {
    const names = [...f.inputs.map((i) => i.name ?? ''), ...f.hiddenNames];
    // loginfmt / passwd plus a second Microsoft-only name; "passwd" alone is a common password-field name on any site.
    return f.actionHost === host && names.some((n) => n === 'loginfmt' || n === 'passwd') && (names.includes('flowToken') || names.includes('canary') || (names.includes('loginfmt') && names.includes('passwd')));
  });
  // Script-sent credentials: a POST to the page's own host on a Microsoft sign-in path (GetCredentialType, /login).
  const posts = c.requests.filter((r) => r.method.toUpperCase() === 'POST' && r.host === host && (() => { const u = safeUrl(r.url); return !!u && !isB2cFlow(u) && MS_SIGNIN_PATHS.test(u.pathname); })());
  if (!forms.length && !posts.length) return [];
  return [sig('aitm-cred-post', 'high', 'high', `Microsoft sign-in fields are sent to ${host}, not to Microsoft`,
    `The page uses Microsoft’s own sign-in field names (loginfmt, passwd, flowToken) but sends them to ${host}. Microsoft’s real page posts only to its own sign-in hosts; a clone that posts to itself collects the password, and a proxy forwards it on to Microsoft to obtain the session.`,
    [...forms.slice(0, 2).map((f) => `form posts to ${f.actionHost}${f.actionPath ?? ''}`), ...posts.slice(0, 3).map((r) => { const u = safeUrl(r.url); return `script POST to ${host}${u?.pathname ?? ''}`; })],
    CREDENTIAL_GROUP)];
}
