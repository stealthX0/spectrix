/**
 * Phishing-kit, redirector, hosting and brand-asset catalogue (data, pure). Each list is matched on hosts and paths the
 * browser reported, never on page text, except KIT_LISTING and WEBMAIL_KITS which describe what the page shows.
 */
import { PLATFORM_SUFFIXES } from '../../url';

/**
 * Redirectors abused to put a trusted domain in the link: host (and subdomains) + path that forwards to a URL in its
 * parameters. Mail-security link wrappers (Safe Links, URL Defense) and t.co are left out on purpose: they are how
 * defenders and the platform itself rewrite every link, not an abuse pattern.
 */
export const OPEN_REDIRECTS: readonly { host: string; path: RegExp }[] = [
  { host: 'google.com', path: /^\/(?:url|amp\/s\/|imgres|travel\/clk)/ },
  { host: 'googleadservices.com', path: /^\/pagead\/aclk/ },
  { host: 'doubleclick.net', path: /^\/(?:pcs\/click|searchads\/link\/click|ddm\/clk)/ },
  { host: 'bing.com', path: /^\/ck\/a/ },
  { host: 'linkedin.com', path: /^\/(?:redir|slink)/ },
  { host: 'youtube.com', path: /^\/redirect/ },
  { host: 'l.facebook.com', path: /^\/l\.php/ },
  { host: 'l.instagram.com', path: /^\// },
  { host: 'out.reddit.com', path: /^\// },
  { host: 'away.vk.com', path: /^\/away\.php/ },
  { host: 'r.search.yahoo.com', path: /^\// },
  { host: 'duckduckgo.com', path: /^\/l\// },
  { host: 'slack-redir.net', path: /^\/link/ },
];
/** The redirector URL carries a target: a plain or encoded http(s) URL, or base64 of one (Bing's `u=a1aHR0…`). */
export const REDIRECT_TARGET = /https?(?::|%3A)|a1aHR0|aHR0cHM6|aHR0cDov/i;

/** Traffic-distribution-system paths (Keitaro and similar) seen in malvertising chains. */
export const TDS_PATH = /\/(?:click\.php|go\.php|track(?:ing)?\/|[a-z0-9]{6,10}\?(?:sub_?id\d?|clickid|campaign_?id|cid|zoneid)=)/i;

/** Form actions typical of PHP phishing kits. */
export const KIT_ACTION_PATH = /\/(?:next|post|send|mail(?:er)?|res(?:ult)?|login|action|verify|process|logs?|step\d|ok)\d*\.php$/i;

/** Visible-text signs of an exposed kit: directory listings, kit archives and anti-bot files. */
export const KIT_LISTING = /^\s*index of \/|\.(?:zip|rar|7z)\b[^\n]{0,40}\b\d{1,4}(?:\.\d)?\s?[KM]B?\b|\bantibots?\b|\bblocker\.php\b/im;

/**
 * Free hosting and developer platforms where anyone can publish a page in minutes. Subdomain-tenant platforms come
 * from PLATFORM_SUFFIXES (shared/url.ts) minus the big multi-tenant brands whose own sign-in lives on the bare host
 * (Dropbox, Canva, Typeform, SharePoint …); a page counts only on a customer subdomain, never on the platform host itself.
 */
const NOT_FREE_HOSTS = ['docs.google.com', 'drive.google.com', 'forms.gle', 'sites.google.com', 'storage.googleapis.com', 'forms.office.com', 'sharepoint.com', 'onedrive.live.com', '1drv.ms', 'dropbox.com', 'canva.com', 'typeform.com', 'mailchi.mp'];
export const FREE_HOSTS: readonly string[] = [
  ...PLATFORM_SUFFIXES.filter((p) => !NOT_FREE_HOSTS.includes(p)),
  'dweb.link', 'ipfs.w3s.link', 'nftstorage.link', 'on.fleek.co', 'appspot.com', 'web.core.windows.net', 'pantheonsite.io', 'b-cdn.net', 'zapier.app', 'softr.app', 'glide.page',
];
/**
 * Path-tenant hosts: anyone can publish under a path of the host itself (Google Sites, Google Forms, IPFS gateways,
 * object storage). A password, card or recovery-phrase form there is never the provider's own sign-in.
 */
export const PATH_TENANT_HOSTS: readonly string[] = [
  'sites.google.com', 'docs.google.com', 'storage.googleapis.com', 'firebasestorage.googleapis.com', 'ipfs.io', 'cloudflare-ipfs.com', 'gateway.pinata.cloud', 'forms.office.com',
];

/**
 * Brand identity-asset hosts: logos, style and sign-in scripts served from a brand's own CDN. Hot-linked by a credential
 * page the brand does not operate, they make a kit look exact. Ordinary embeds (fonts, maps, reCAPTCHA, share widgets,
 * S3 and Google Cloud storage) are not listed and never count.
 */
export const BRAND_ASSET_HOSTS: readonly { host: string; brand: string }[] = [
  { host: 'paypalobjects.com', brand: 'paypal' },
  { host: 'fbcdn.net', brand: 'facebook' },
  { host: 'cdninstagram.com', brand: 'instagram' },
  { host: 'cdn-apple.com', brand: 'apple' },
  { host: 'aadcdn.msftauth.net', brand: 'microsoft' },
  { host: 'aadcdn.msauth.net', brand: 'microsoft' },
  { host: 'logincdn.msauth.net', brand: 'microsoft' },
  { host: 'aadcdn.msauthimages.net', brand: 'microsoft' },
  { host: 'nflxext.com', brand: 'netflix' },
  { host: 'nflximg.net', brand: 'netflix' },
  { host: 'licdn.com', brand: 'linkedin' },
  { host: 'dropboxstatic.com', brand: 'dropbox' },
  { host: 'steamstatic.com', brand: 'steam' },
  { host: 'githubassets.com', brand: 'github' },
  { host: 'media-amazon.com', brand: 'amazon' },
  { host: 'ssl-images-amazon.com', brand: 'amazon' },
  { host: 'chasecdn.com', brand: 'chase' },
  { host: 'wellsfargomedia.com', brand: 'wellsfargo' },
  { host: 'docusign.net', brand: 'docusign' },
  { host: 'adobelogin.com', brand: 'adobe' },
];

/**
 * Brand domains that also host anyone's content (object storage, user uploads, static hosting): a favicon or asset from
 * there says nothing about the brand, so they never identify one.
 */
export const GENERIC_BRAND_HOSTS: readonly string[] = [
  'amazonaws.com', 'googleapis.com', 'googleusercontent.com', 'gstatic.com', 'githubusercontent.com', 'github.io', 'dropboxusercontent.com', 'sharepoint.com', 'blogspot.com', 'youtube.com', 'goo.gl', 'g.co', 'a.co', 'amzn.to', 'fb.me', 'wa.me', 't.me', 'lnkd.in',
];

/**
 * Webmail, hosting-panel and VPN sign-ins: legitimately self-hosted on every organisation's own domain, so the look is
 * never a finding alone (shared/pageRules/credential.ts webmailKit needs one more fact). `fields` are form field names
 * the real products use.
 */
export const WEBMAIL_KITS: readonly { name: string; re: RegExp; fields?: readonly string[] }[] = [
  { name: 'Roundcube', re: /\broundcube\b/i, fields: ['_user', '_pass', 'rcmloginuser', 'rcmloginpwd'] },
  { name: 'Zimbra', re: /\bzimbra\b/i, fields: ['ZLoginForm'] },
  { name: 'Outlook Web App', re: /\boutlook web app\b|\/owa\/auth/i, fields: ['forcedownlevel', 'passwordText'] },
  { name: 'cPanel Webmail', re: /\bcpanel\b|\bwebmail login\b|\bhorde\b|\bsquirrelmail\b/i },
  { name: 'Citrix Gateway', re: /\bcitrix gateway\b|\bnetscaler\b/i },
  { name: 'GlobalProtect', re: /\bglobalprotect portal\b/i },
  { name: 'Fortinet SSL-VPN', re: /\bfortigate\b|\bfortinet\b/i },
  { name: 'SonicWall', re: /\bsonicwall\b/i },
  { name: 'Generic webmail', re: /\bwebmail\b[^\n]{0,40}\b(?:sign ?in|log ?in)\b|\bemail (?:account )?(?:verification|upgrade|quota)\b|\bmailbox (?:is )?(?:full|quota)\b/i },
];

/** Hosts whose text is a real sign-in address, for browser-in-the-browser fake address bars. */
export const SIGNIN_HOSTS = /(?:accounts\.google\.com|login\.microsoftonline\.com|login\.live\.com|login\.microsoft\.com|appleid\.apple\.com|facebook\.com\/login|github\.com\/login|steamcommunity\.com\/openid|discord\.com\/(?:login|oauth2)|x\.com\/i\/flow\/login|login\.yahoo\.com)/i;
