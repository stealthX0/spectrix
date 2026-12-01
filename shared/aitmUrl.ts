/**
 * Targeted-link and adversary-in-the-middle (AiTM) traits read from a URL alone (pure: no DOM, no network, no clock).
 *
 * These catch Tycoon 2FA, EvilProxy and similar kits before any page renders:
 *  - the recipient's e-mail address carried in the link (often base64 in the `#` fragment, which never reaches server
 *    logs or link scanners), so the fake sign-in can pre-fill it;
 *  - a sign-in style host name built from Microsoft words on a host Microsoft does not operate.
 *
 * Kept out of shared/url.ts because it depends on shared/oauthMs.ts, which already imports url.ts indirectly. The
 * findings are local heuristics (source `heuristic`): they can make a link suspicious, never malicious. The address
 * found is never put in a finding, only the fact that one is there.
 */
import { emailIn, isMicrosoftHost, isMsIdentityHost } from './oauthMs';
import type { ParsedUrl } from './url';
import type { UrlSignal } from './types';

const PLAIN_EMAIL = /[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}\.[a-z]{2,24}/i;
/** Host labels (split on '.' and '-') that name Microsoft 365; whole tokens, so "officedepot" or "livechat" never match. */
const MS_TOKENS = new Set(['microsoft', 'microsoftonline', 'msonline', 'office', 'office365', 'o365', 'm365', 'outlook', 'sharepoint', 'onedrive', 'msft', 'azuread', 'entra']);
const msTokenIn = (host: string): boolean => host.split(/[.-]/).some((t) => MS_TOKENS.has(t) || /^(?:microsoft|outlook|sharepoint|onedrive)/.test(t));
const SIGNIN_START = /^(?:login|logon|signin|sign-in|account|accounts|secure|auth|sso|verify|mfa)[.-]/i;

const sig = (id: string, severity: UrlSignal['severity'], title: string, detail: string, evidence: string[] = []): UrlSignal =>
  ({ id, severity, source: 'heuristic', title, detail, confidence: 'medium', ...(evidence.length ? { evidence } : {}) });

const safeDecode = (s: string): string => { try { return decodeURIComponent(s); } catch { return s; } };

/**
 * An OAuth / OIDC token parameter holding a real JWT (header.payload.signature, base64url JSON): its claims carry the
 * signed-in user's address by design. Only JWT-shaped values are exempt, so a kit cannot dodge the rule by naming its
 * own parameter "id_token".
 */
const TOKEN_PARAM = /^(?:access_token|id_token)=eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;

/**
 * True when a `#fragment` (without the '#') carries an e-mail address, plain or encoded. OAuth implicit / hybrid flows
 * return tokens in the fragment, and those JWTs contain the user's address: such parameters are left out of the check.
 */
export function fragmentCarriesEmail(fragment: string | null | undefined): boolean {
  if (!fragment) return false;
  const parts = fragment.slice(0, 2048).split('&').filter((part) => !TOKEN_PARAM.test(part));
  return parts.length > 0 && !!emailIn(parts.join('&'));
}

/** Where in the link an e-mail address sits: 'fragment' (plain or encoded), 'query-encoded', or null. */
export function victimEmailPlace(p: Pick<ParsedUrl, 'fragment' | 'query'>): 'fragment' | 'query-encoded' | null {
  if (fragmentCarriesEmail(p.fragment)) return 'fragment';
  // A plain address in the query is everyday (unsubscribe and tracking links), so only an encoded one counts there.
  for (const part of p.query.slice(0, 2048).split('&').slice(0, 40)) {
    const value = safeDecode(part.slice(part.indexOf('=') + 1));
    if (!value || PLAIN_EMAIL.test(value)) continue;
    if (emailIn(value)) return 'query-encoded';
  }
  return null;
}

/**
 * Trusted platforms that attackers abuse to host lures (living off trusted sites): a curated list in the spirit of the
 * LOTS project (lots-project.com), matched on the host. A link here is not discounted: the report tells the analyst
 * to judge the content, because the domain's good reputation says nothing about the page.
 */
export const TRUSTED_ABUSED: readonly { host: string; name: string }[] = [
  { host: 'sharepoint.com', name: 'SharePoint' }, { host: '1drv.ms', name: 'OneDrive' }, { host: 'onedrive.live.com', name: 'OneDrive' },
  { host: 'forms.office.com', name: 'Microsoft Forms' }, { host: 'forms.microsoft.com', name: 'Microsoft Forms' }, { host: 'sway.cloud.microsoft', name: 'Sway' },
  { host: 'sway.office.com', name: 'Sway' }, { host: 'dropbox.com', name: 'Dropbox' }, { host: 'dropboxusercontent.com', name: 'Dropbox' },
  { host: 'docs.google.com', name: 'Google Docs' }, { host: 'drive.google.com', name: 'Google Drive' }, { host: 'sites.google.com', name: 'Google Sites' },
  { host: 'storage.googleapis.com', name: 'Google Cloud Storage' }, { host: 'firebasestorage.googleapis.com', name: 'Firebase Storage' },
  { host: 'canva.com', name: 'Canva' }, { host: 'notion.site', name: 'Notion' }, { host: 'box.com', name: 'Box' }, { host: 'wetransfer.com', name: 'WeTransfer' },
  { host: 'docsend.com', name: 'DocSend' }, { host: 'adobe.com', name: 'Adobe' }, { host: 'figma.com', name: 'Figma' }, { host: 'webflow.io', name: 'Webflow' },
  { host: 'blob.core.windows.net', name: 'Azure Blob Storage' }, { host: 'web.core.windows.net', name: 'Azure static website' },
  { host: 'r2.dev', name: 'Cloudflare R2' }, { host: 'workers.dev', name: 'Cloudflare Workers' }, { host: 'pages.dev', name: 'Cloudflare Pages' },
  { host: 'github.io', name: 'GitHub Pages' }, { host: 'glitch.me', name: 'Glitch' }, { host: 'airtable.com', name: 'Airtable' },
];

/** The trusted platform a host lives on, or null. */
export function trustedPlatformOf(host: string): string | null {
  const h = host.toLowerCase().replace(/\.$/, '');
  return TRUSTED_ABUSED.find((t) => h === t.host || h.endsWith(`.${t.host}`))?.name ?? null;
}

/**
 * `fragmentEmail`: the link had an e-mail address in its fragment before the fragment was dropped (the phishing pipeline
 * passes lookup URLs, which never carry the fragment, plus this flag; never the address itself).
 */
export function aitmUrlSignals(p: ParsedUrl, opts: { fragmentEmail?: boolean } = {}): UrlSignal[] {
  const out: UrlSignal[] = [];
  const platform = p.isIp ? null : trustedPlatformOf(p.host);
  if (platform) out.push(sig('trusted-platform', 'info', `Hosted on a trusted platform (${platform}): judge the content, not the domain`,
    `${platform} is a legitimate service that attackers also use to host lures and redirect pages, because its reputation passes mail filters. The domain’s good name says nothing about this particular file or page.`));
  if (p.isIp || isMicrosoftHost(p.host) || isMsIdentityHost(p.host)) return out; // Microsoft's own login_hint links are normal

  const place = opts.fragmentEmail ? 'fragment' : victimEmailPlace(p);
  if (place === 'fragment') {
    out.push(sig('victim-email-in-url', 'medium', 'The link carries a recipient e-mail address in its # fragment',
      'Phishing kits put the victim’s address in the fragment (often base64) so the fake sign-in page can show and pre-fill it. Browsers never send the fragment to the server, which also hides it from link scanners. Legitimate mail rarely does this.',
      ['e-mail address found in the URL fragment (not shown)']));
  } else if (place === 'query-encoded') {
    out.push(sig('victim-email-in-url-query', 'low', 'The link carries an encoded recipient e-mail address',
      'A base64-encoded e-mail address in a query parameter is how targeted phishing links pre-fill the victim’s address. Some mailing tools do this too, so it only matters together with other findings.',
      ['encoded e-mail address found in the query (not shown)']));
  }

  if (SIGNIN_START.test(p.host) && msTokenIn(p.host.toLowerCase())) {
    out.push(sig('ms-lookalike-login-host', 'high', 'Sign-in style host name using Microsoft words, not run by Microsoft',
      `${p.host} reads like a Microsoft sign-in address but is not a Microsoft host. Microsoft 365 sign-in happens on login.microsoftonline.com and login.live.com; AiTM kits register look-alike “login.” names so the address bar looks right.`,
      [`host: ${p.host}`]));
  }
  return out;
}
