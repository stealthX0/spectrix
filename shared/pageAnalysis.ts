/**
 * Rendered-page analysis (pure): small, independent, explainable rules over a sanitised PageCapture.
 *
 * Each rule returns UrlSignal findings with source 'sandbox', a severity, a confidence, a plain-language detail and short
 * evidence strings. Rules only ever ADD risk: nothing on the page (brand logos, "verified" or "secure" badges, "this
 * site is safe" text) can remove a finding or lower a score. Page findings are local evidence: assessUrl treats them
 * like the URL heuristics, so they can make a URL suspicious but never malicious on their own.
 *
 * To add a rule: write a function (ctx) => UrlSignal[] below, give each finding a stable `sandbox-…` id, add it to
 * PAGE_RULES, and add a test in tests/sandbox-analysis.test.ts with a small inline capture (docs/url-sandbox.md).
 */
import { BRANDS, SUSPICIOUS_TLDS, analyzeUrlHeuristics, assessUrl, isOfficial, parseTargetUrl, sortSignals, type Assessment, type ParsedUrl } from './url';
import { registrableOf } from './phishing/domains';
import { parseIP, classifyIP } from './ip';
import type { CaptureForm, PageCapture } from './pageCapture';
import type { UrlSeverity, UrlSignal } from './types';

export const SANDBOX_SOURCE = 'sandbox';
export const EXCERPT_MAX = 300;

export interface PageContext {
  capture: PageCapture;
  /** index into capture.scripts → source (memory only). */
  scripts: Map<number, string>;
  /** The submitted URL and the page's final URL, parsed. */
  requested: ParsedUrl | null;
  final: ParsedUrl | null;
  /** Final URL of the server-side redirect pre-check, to tell server redirects from in-page ones. */
  serverFinalUrl: string | null;
}

type Confidence = NonNullable<UrlSignal['confidence']>;
const sig = (id: string, severity: UrlSeverity, confidence: Confidence, title: string, detail: string, evidence: string[] = [], group?: string): UrlSignal => ({
  id: `sandbox-${id}`, severity, source: SANDBOX_SOURCE, title, detail, confidence,
  evidence: evidence.filter(Boolean).slice(0, 8).map((e) => clip(e, EXCERPT_MAX)),
  ...(group ? { group } : {}),
});

/**
 * Group of every finding about the page's credential forms (where they post, the brand they wear, a look-alike
 * destination, a young domain): shown separately, counted once toward the verdict, at the strongest severity.
 */
export const CREDENTIAL_GROUP = 'sandbox-credential-form';

/**
 * Identity providers and payment processors whose sign-in or payment endpoints legitimately receive forms from other
 * sites (SSO, hosted checkout). Matched on the form ACTION host reported by the browser, never on page text: an entry
 * matches that host and its subdomains (accounts.google.com is listed as a host so the rest of google.com is not).
 * A form posting here hands what is typed to the provider, not to a collection server, so `form-cross-site` is low.
 */
export const FORM_PROVIDERS: readonly string[] = [
  'microsoftonline.com', 'login.live.com', 'okta.com', 'oktapreview.com', 'auth0.com', 'accounts.google.com', 'onelogin.com',
  'pingidentity.com', 'duosecurity.com', 'stripe.com', 'adyen.com', 'paypal.com', 'braintreegateway.com', 'checkout.com', 'squareup.com',
];

/** Well-known analytics and ad frame hosts: a hidden frame from these is routine (low); any other foreign one is medium. */
export const TRACKER_FRAMES: readonly string[] = [
  'doubleclick.net', 'googletagmanager.com', 'google-analytics.com', 'googlesyndication.com', 'googleadservices.com',
  'adnxs.com', 'criteo.com', 'criteo.net', 'rubiconproject.com', 'pubmatic.com', 'casalemedia.com', 'facebook.com', 'hotjar.com', 'demdex.net',
];

/** True when `host` is an entry of `list` or a subdomain of one. */
export function hostInList(host: string | null | undefined, list: readonly string[]): boolean {
  if (!host) return false;
  const h = host.toLowerCase().replace(/\.$/, '');
  return list.some((e) => h === e || h.endsWith(`.${e}`));
}
const clip = (s: string, n: number): string => {
  const t = s.replace(/\s+/g, ' ').trim();
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
};
/** A short plain-text window of `text` around [index, index+len). */
export function excerpt(text: string, index: number, len: number, max = EXCERPT_MAX): string {
  const pad = Math.max(0, Math.floor((max - len) / 2));
  const start = Math.max(0, index - pad);
  return clip(`${start > 0 ? '…' : ''}${text.slice(start, index + len + pad)}`, max);
}
const reg = (host: string | null | undefined): string | null => registrableOf(host ?? null);

/* ------------------------------------------------------------------ forms */

const formKind = (f: CaptureForm): string => [f.hasPassword && 'password', f.hasCard && 'payment-card', f.hasOtp && 'one-time-code'].filter(Boolean).join(' + ');
const sensitive = (f: CaptureForm): boolean => f.hasPassword || f.hasCard || f.hasOtp;
const formEvidence = (f: CaptureForm): string => `${f.method.toUpperCase()} ${f.actionHost ?? '(no action)'}${f.actionPath ?? ''} · inputs: ${f.inputs.map((i) => `${i.type}${i.name ? `:${i.name}` : ''}`).join(', ') || 'none'}${f.hiddenNames.length ? ` · hidden: ${f.hiddenNames.slice(0, 8).join(', ')}` : ''}`;

export function credentialForms(ctx: PageContext): UrlSignal[] {
  const out: UrlSignal[] = [];
  const page = ctx.capture.finalHost;
  for (const f of ctx.capture.forms.filter(sensitive)) {
    const kind = formKind(f);
    if (!f.real) {
      out.push(sig('orphan-inputs', 'low', 'medium', `${kind} field outside any form`, 'The field is not inside a <form>, so whatever is typed is sent by the page’s own script to a destination that cannot be read from the page.', [formEvidence(f)], CREDENTIAL_GROUP));
    } else if (f.scriptedAction) {
      out.push(sig('form-scripted', 'medium', 'medium', `${kind} form submitted by script`, 'The form action is a javascript:/data: URL or unreadable, so the real destination is hidden from the page markup.', [formEvidence(f)], CREDENTIAL_GROUP));
    } else if (f.crossSite && hostInList(f.actionHost, FORM_PROVIDERS) && f.actionUrl?.startsWith('https:')) {
      out.push(sig('form-cross-site', 'low', 'medium', `${kind} form posts to an identity or payment provider (${f.actionHost})`, `The page is on ${page ?? 'an unknown host'} and the form sends what is typed to ${f.actionHost}, a known sign-in or payment provider (single sign-on, hosted checkout). That is how legitimate SSO and payment forms work, so it is listed as context; the brand and look-alike checks still apply.`, [formEvidence(f)], CREDENTIAL_GROUP));
    } else if (f.crossSite) {
      out.push(sig('form-cross-site', 'high', 'high', `${kind} form posts to another site (${f.actionHost})`, `The page is on ${page ?? 'an unknown host'} but the form sends what is typed to ${f.actionHost}. Credential-harvesting kits commonly post to a separate collection server.`, [formEvidence(f)], CREDENTIAL_GROUP));
    } else if (f.actionUrl?.startsWith('http:')) {
      out.push(sig('form-insecure', 'medium', 'high', `${kind} form submits over plain HTTP`, 'What is typed would cross the network unencrypted. Legitimate sign-in pages submit over HTTPS.', [formEvidence(f)], CREDENTIAL_GROUP));
    }
    if (f.actionHost && parseIP(f.actionHost)) {
      out.push(sig('form-to-ip', 'medium', 'high', `${kind} form posts to a raw IP address (${f.actionHost})`, 'Legitimate services post to a named host, not a bare address.', [formEvidence(f)], CREDENTIAL_GROUP));
    }
  }
  return out;
}

/** Look-alike, homoglyph and abused-TLD checks of the final host and of every form destination (reuses the URL heuristics). */
export function lookalikeHosts(ctx: PageContext): UrlSignal[] {
  const out: UrlSignal[] = [];
  const seen = new Set<string>();
  const check = (p: ParsedUrl | null, where: string, key: string, group?: string) => {
    if (!p || seen.has(p.host)) return;
    seen.add(p.host);
    for (const s of analyzeUrlHeuristics(p)) {
      if (s.severity === 'info' || s.severity === 'low') continue;
      out.push(sig(`${key}-${s.id}`, s.severity === 'critical' ? 'high' : s.severity, 'medium', `${where}: ${s.title}`, s.detail ?? `Raised by the URL checks on ${p.host}.`, [p.host], group));
    }
  };
  if (ctx.requested) seen.add(ctx.requested.host); // the URL lookup already ran these checks on the submitted host
  check(ctx.final, 'Final page host', 'final');
  for (const f of ctx.capture.forms) {
    if (!f.actionUrl || !f.crossSite) continue;
    const r = parseTargetUrl(f.actionUrl);
    // Only credential forms: a newsletter or search form posting elsewhere is not what this rule is about.
    if (!sensitive(f)) continue;
    check(r.ok ? r.value : null, 'Form destination', 'form', CREDENTIAL_GROUP);
  }
  return out;
}

/* ------------------------------------------------------------------ brand */

const words = (s: string): string => ` ${s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()} `;

/** Brands named in the page's title, site name or first visible text, on a host that is not the brand's. */
export function brandImpersonation(ctx: PageContext): UrlSignal[] {
  const host = ctx.capture.finalHost;
  if (!host || !ctx.final) return [];
  const registrable = ctx.final.registrableDomain;
  const siteName = ctx.capture.meta.find((m) => m.name === 'og:site_name' || m.name === 'application-name')?.content ?? '';
  const head = words(`${ctx.capture.title} ${siteName}`);
  const lead = words(ctx.capture.text.slice(0, 1500));
  const credential = ctx.capture.forms.some(sensitive);
  const out: UrlSignal[] = [];
  for (const brand of Object.keys(BRANDS)) {
    const inHead = head.includes(` ${brand} `) || (brand.length >= 8 && head.replace(/ /g, '').includes(brand));
    const inLead = lead.includes(` ${brand} `);
    if (!inHead && !(inLead && credential)) continue;
    if (isOfficial(brand, host, registrable)) continue;
    const evidence = [inHead ? `title: ${ctx.capture.title}` : '', siteName ? `site name: ${siteName}` : '', `host: ${host}`];
    // Distinct ids: `brand-<x>` is the credential variant, `brand-title-<x>` a name in the title with no credential form.
    if (credential) out.push(sig(`brand-${brand}`, 'high', inHead ? 'high' : 'medium', `Page presents itself as ${brand} and asks for credentials, on ${host}`, `${brand} does not operate ${registrable ?? host}. A sign-in or payment form wearing another organisation’s name on an unrelated domain is the core pattern of credential phishing.`, evidence, CREDENTIAL_GROUP));
    else out.push(sig(`brand-title-${brand}`, 'medium', 'medium', `Page title names ${brand} but the host is ${host}`, `${brand} does not operate ${registrable ?? host}. Resellers and news sites also name brands, so on its own this is a lead, not proof.`, evidence));
    if (out.length >= 3) break;
  }
  return out;
}

/* ------------------------------------------------------------------ scripts */

export interface ScriptFeatures { flags: string[]; score: number }

/** Obfuscation and execution features of one script source. */
export function scriptFeatures(src: string): ScriptFeatures {
  const count = (re: RegExp) => (src.match(re) ?? []).length;
  const flags: string[] = [];
  let score = 0;
  const add = (flag: string, points: number) => { flags.push(flag); score += points; };
  if (/eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,/.test(src)) add('packer', 3);
  const evals = count(/\beval\s*\(/g) + count(/\bnew\s+Function\s*\(/g) + count(/\bset(?:Timeout|Interval)\s*\(\s*['"`]/g);
  if (evals >= 1) add(`eval×${evals}`, evals >= 3 ? 2 : 1);
  const decoders = count(/\batob\s*\(/g) + count(/\bunescape\s*\(/g) + count(/\bdecodeURIComponent\s*\(\s*escape/g);
  if (decoders >= 2) add(`decoders×${decoders}`, 1);
  const fromChar = count(/String\.fromCharCode/g);
  if (fromChar >= 10) add(`fromCharCode×${fromChar}`, 1);
  const hex = count(/\\x[0-9a-f]{2}/gi) + count(/\\u[0-9a-f]{4}/gi);
  if (hex >= 200) add(`escapes×${hex}`, 1);
  if (/[A-Za-z0-9+/]{2000,}={0,2}/.test(src)) add('long-base64', 1);
  if (/\bdocument\.write\s*\(/.test(src) && (evals || decoders)) add('document.write', 1);
  if (/_0x[0-9a-f]{4,}/.test(src) && count(/_0x[0-9a-f]{4,}/g) >= 30) add('obfuscator-identifiers', 2);
  if (/\b(?:window\.|document\.|top\.)?location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\(/.test(src)) flags.push('redirect');
  return { flags, score };
}

/** Flags every analysed script (returned on the capture's script inventory) and reports obfuscated or eval-heavy code. */
export function obfuscatedScripts(ctx: PageContext): UrlSignal[] {
  const heavy: string[] = [];
  let worst = 0;
  for (const [i, src] of ctx.scripts) {
    const f = scriptFeatures(src);
    const s = ctx.capture.scripts[i];
    if (!s) continue;
    s.flags = f.flags;
    if (f.score >= 3) {
      worst = Math.max(worst, f.score);
      heavy.push(`${s.inline ? 'inline script' : s.src ?? 'script'} (${s.bytes} bytes): ${f.flags.filter((x) => x !== 'redirect').join(', ')}`);
    }
  }
  if (!heavy.length) return [];
  return [sig('obfuscated-js', worst >= 5 ? 'medium' : 'low', worst >= 5 ? 'medium' : 'low', `${heavy.length} script${heavy.length === 1 ? '' : 's'} heavily obfuscated or eval-driven`,
    'Packed or encoded code that builds and runs more code at load time hides what the page does. Some advertising and anti-bot scripts do this too, so it supports other findings rather than standing alone.', heavy)];
}

/* ------------------------------------------------------------------ frames, redirects, downloads */

export function hiddenFrames(ctx: PageContext): UrlSignal[] {
  const pageReg = reg(ctx.capture.finalHost);
  const hidden = ctx.capture.iframes.filter((f) => f.hidden);
  if (!hidden.length) return [];
  const foreign = hidden.filter((f) => f.host && reg(f.host) !== pageReg);
  const unknown = foreign.filter((f) => !hostInList(f.host, TRACKER_FRAMES));
  const ev = hidden.map((f) => `${f.src ?? '(no src)'} ${f.width ?? '?'}×${f.height ?? '?'}${f.sandboxed ? ' sandboxed' : ''}`);
  if (unknown.length) return [sig('hidden-iframe', 'medium', 'medium', `${unknown.length} hidden or zero-size frame${unknown.length === 1 ? '' : 's'} loading another site`, 'Invisible frames from other domains are used to load exploit kits, trackers or click fraud without the visitor seeing them.', ev)];
  if (foreign.length) return [sig('hidden-iframe-tracker', 'low', 'low', `${foreign.length} hidden frame${foreign.length === 1 ? '' : 's'} from well-known analytics or ad services`, `Hidden frames from ${[...new Set(foreign.map((f) => reg(f.host) ?? f.host))].slice(0, 4).join(', ')} are routine tracking and advertising, listed for completeness.`, ev)];
  return [sig('hidden-iframe-local', 'low', 'low', `${hidden.length} hidden frame${hidden.length === 1 ? '' : 's'} on the page`, 'Hidden same-site frames are common (analytics, consent tools) and are listed for completeness.', ev)];
}

export function clientRedirects(ctx: PageContext): UrlSignal[] {
  const out: UrlSignal[] = [];
  const { capture } = ctx;
  const pageReg = reg(capture.finalHost);
  if (capture.metaRefresh?.url && reg(new URL(capture.metaRefresh.url).hostname) !== pageReg) {
    out.push(sig('meta-refresh', 'medium', 'high', `Meta refresh sends the visitor to ${new URL(capture.metaRefresh.url).hostname} after ${capture.metaRefresh.seconds}s`, 'An automatic redirect in the page head hops to another site without a server redirect, which link scanners often miss.', [capture.metaRefresh.url]));
  }
  const serverReg = ctx.serverFinalUrl ? reg(safeHost(ctx.serverFinalUrl)) : null;
  if (serverReg && pageReg && serverReg !== pageReg && !out.length) {
    out.push(sig('client-redirect', 'medium', 'medium', `The browser ended on ${capture.finalHost}, which the server-side redirects never reached`, `The server redirect chain ends on ${serverReg}; the page then moved the browser on by script or meta refresh. In-page redirects are used to show scanners one page and visitors another.`, [ctx.serverFinalUrl!, capture.finalUrl ?? '']));
  }
  return out;
}
const safeHost = (u: string): string | null => { try { return new URL(u).hostname; } catch { return null; } };

const RISKY_DOWNLOAD = /\.(exe|scr|msi|bat|cmd|ps1|vbs|vbe|js|jse|hta|lnk|iso|img|dll|jar|apk|wsf|cpl|msp|pif|docm|xlsm|pptm|one)$/i;
export function forcedDownloads(ctx: PageContext): UrlSignal[] {
  const d = ctx.capture.downloads;
  if (!d.length) return [];
  const risky = d.filter((x) => RISKY_DOWNLOAD.test(x.fileName ?? '') || RISKY_DOWNLOAD.test(new URL(x.url).pathname) || /msdownload|dosexec|portable-executable|x-msi|android\.package|java-archive/.test(x.contentType ?? ''));
  const ev = d.map((x) => `${x.fileName ?? new URL(x.url).pathname.split('/').pop() ?? 'file'} · ${x.contentType ?? 'unknown type'}${x.bytes !== null ? ` · ${x.bytes} bytes` : ''} · from ${x.host}`);
  return [risky.length
    ? sig('download-risky', 'high', 'high', `Visiting the page triggers a download of an executable or script file`, 'The page delivered a file the visitor did not ask for, of a type that runs code when opened. The file was not fetched, opened or hashed by Spectrix.', ev)
    : sig('download', 'medium', 'medium', `Visiting the page triggers a file download`, 'The browser received a file as an attachment on load. The file was not fetched, opened or hashed by Spectrix.', ev)];
}

/* ------------------------------------------------------------------ wording */

const SCAM_RULES: { id: string; label: string; re: RegExp }[] = [
  { id: 'infected', label: 'claims the device is infected or locked', re: /\b(?:your|this) (?:computer|pc|device|mac|iphone|system|windows)\b[^.!\n]{0,40}\b(?:is|has been|may be) (?:infected|compromised|blocked|locked|hacked|at risk)/i },
  { id: 'virus', label: 'virus or malware alert', re: /\b(?:virus(?:es)?|trojan|spyware|malware|pornographic spyware)\b[^.!\n]{0,30}\b(?:detected|found|alert)/i },
  { id: 'call', label: 'urges a phone call to support', re: /\b(?:call|contact|phone)\b[^.!\n]{0,40}\b(?:support|technician|helpline|help desk|microsoft|apple|windows|security team)\b[^\n]{0,40}(?:\+?\d[\d\s().-]{8,}\d)/i },
  { id: 'dont-close', label: 'tells the visitor not to close or restart', re: /\b(?:do not|don't|never)\s+(?:close|restart|shut down|turn off|ignore)\b[^.!\n]{0,30}\b(?:this|your) (?:window|page|browser|computer|pc|device)/i },
  { id: 'error-code', label: 'fake system error code', re: /\b(?:error|ref(?:erence)?)\s*(?:code|#|no\.?)\s*[:#]?\s*(?:0x[0-9a-f]{4,}|#?dw\d{3,}|[a-z]{2,4}\d{3,})/i },
  { id: 'defender', label: 'impersonates a security product alert', re: /\b(?:windows defender|microsoft defender|windows security|mcafee|norton|apple security)\s+(?:alert|warning|notification|has detected)/i },
];
const LURE_RULES: { id: string; label: string; re: RegExp }[] = [
  { id: 'suspended', label: 'account suspension threat', re: /\byour (?:account|mailbox|access|card|wallet)\b[^.!\n]{0,30}\b(?:has been|will be|is) (?:suspended|locked|limited|disabled|closed|deactivated|restricted)/i },
  { id: 'verify', label: 'asks to verify identity or account', re: /\b(?:verify|confirm|validate|re-?activate|unlock)\s+(?:your\s+)?(?:identity|account|mailbox|wallet|payment (?:details|information)|billing)/i },
  { id: 'seed', label: 'asks for a wallet recovery phrase', re: /\b(?:recovery|seed|secret|mnemonic)\s+(?:phrase|words)\b/i },
];

/** Fake security, tech-support and account-threat wording in the visible text. Assurance wording is never credited. */
export function scamLanguage(ctx: PageContext): UrlSignal[] {
  const text = ctx.capture.text;
  if (!text) return [];
  const hits = (rules: typeof SCAM_RULES) => rules.flatMap((r) => {
    const m = r.re.exec(text);
    return m ? [{ label: r.label, ev: `${r.label}: “${excerpt(text, m.index, m[0].length, 200)}”` }] : [];
  });
  const out: UrlSignal[] = [];
  const scam = hits(SCAM_RULES);
  if (scam.length >= 2) out.push(sig('tech-support-scam', 'high', 'high', `Fake security / tech-support scam wording (${scam.length} patterns)`, `The page ${scam.map((h) => h.label).join('; ')}. Together these are the script of tech-support scams, which push the visitor to call a number or install remote-access software.`, scam.map((h) => h.ev)));
  else if (scam.length === 1) out.push(sig('scare-wording', 'medium', 'medium', `Scare wording: the page ${scam[0].label}`, 'A single pattern can appear on legitimate security pages; it matters most alongside other findings.', scam.map((h) => h.ev)));
  const lure = hits(LURE_RULES);
  if (lure.length) {
    const credential = ctx.capture.forms.some(sensitive);
    out.push(sig('account-lure', credential ? 'medium' : 'low', 'medium', `Account-threat wording${credential ? ' next to a credential form' : ''}`, `The page ${lure.map((h) => h.label).join('; ')}. Urgency about an account is how phishing pages push visitors to type credentials without thinking.`, lure.map((h) => h.ev)));
  }
  return out;
}

/* ------------------------------------------------------------------ network */

export function thirdPartyVolume(ctx: PageContext): UrlSignal[] {
  const pageReg = reg(ctx.capture.finalHost);
  const others = [...new Set(ctx.capture.hosts.map(reg).filter((r): r is string => !!r && r !== pageReg))];
  const out: UrlSignal[] = [];
  if (others.length > 50) out.push(sig('third-parties', 'low', 'low', `The page contacted ${others.length} other domains`, 'Heavy pages and ad-funded sites contact many domains too; a long list also hides tracking and malicious loaders.', others.slice(0, 8)));
  const internal = ctx.capture.hosts.filter((h) => parseIP(h) && !classifyIP(h)?.public);
  if (internal.length) out.push(sig('private-address', 'medium', 'medium', 'The page tried to reach private or local network addresses', 'From an analyst’s own browser this would probe their local network (routers, intranet, metadata services). Browserless runs in its own network, so these requests went nowhere.', internal.slice(0, 8)));
  const tldHits = ctx.capture.hosts.filter((h) => SUSPICIOUS_TLDS.has(h.split('.').pop() ?? '') && reg(h) !== pageReg);
  if (tldHits.length >= 3) out.push(sig('abused-tlds', 'low', 'low', `Resources loaded from ${tldHits.length} hosts on frequently abused TLDs`, 'Cheap TLDs are over-represented in malicious infrastructure. Listed as context.', tldHits.slice(0, 8)));
  return out;
}

export function captureLimits(ctx: PageContext): UrlSignal[] {
  return ctx.capture.truncated.length
    ? [sig('truncated', 'info', 'high', 'Capture truncated', `The page exceeded the capture limits, so part of it was not analysed: ${ctx.capture.truncated.join('; ')}.`, ctx.capture.truncated)]
    : [];
}

/* ------------------------------------------------------------------ registry */

export interface PageRule { id: string; title: string; run: (ctx: PageContext) => UrlSignal[] }

export const PAGE_RULES: PageRule[] = [
  { id: 'credential-forms', title: 'Credential, card and one-time-code forms and where they post', run: credentialForms },
  { id: 'brand', title: 'Brand named on a host the brand does not own', run: brandImpersonation },
  { id: 'lookalike', title: 'Look-alike or homoglyph final host and form destinations', run: lookalikeHosts },
  { id: 'scripts', title: 'Obfuscated or eval-heavy JavaScript', run: obfuscatedScripts },
  { id: 'frames', title: 'Hidden or zero-size frames', run: hiddenFrames },
  { id: 'redirects', title: 'Meta-refresh and in-page redirects', run: clientRedirects },
  { id: 'downloads', title: 'Downloads triggered by the visit', run: forcedDownloads },
  { id: 'wording', title: 'Fake security, tech-support and account-threat wording', run: scamLanguage },
  { id: 'network', title: 'Third-party volume, private addresses and abused TLDs', run: thirdPartyVolume },
  { id: 'limits', title: 'Capture limits reached', run: captureLimits },
];

/**
 * Runs every rule. Returns the findings and a copy of the capture whose script inventory carries the feature flags.
 * A rule that throws on odd input is skipped and reported as an info finding, never allowed to fail the analysis.
 */
export function analyzePage(capture: PageCapture, scripts: Map<number, string>, opts: { serverFinalUrl?: string | null } = {}): { signals: UrlSignal[]; capture: PageCapture } {
  const copy: PageCapture = { ...capture, scripts: capture.scripts.map((s) => ({ ...s, flags: [...s.flags] })) };
  const parse = (u: string | null) => { if (!u) return null; const r = parseTargetUrl(u); return r.ok ? r.value : null; };
  const ctx: PageContext = { capture: copy, scripts, requested: parse(capture.requestedUrl), final: parse(capture.finalUrl), serverFinalUrl: opts.serverFinalUrl ?? null };
  const signals: UrlSignal[] = [];
  for (const rule of PAGE_RULES) {
    try {
      signals.push(...rule.run(ctx));
    } catch {
      signals.push(sig(`rule-error-${rule.id}`, 'info', 'low', `Rule not evaluated: ${rule.title}`, 'The capture had data this rule could not read, so it was skipped.'));
    }
  }
  const seen = new Set<string>();
  return { signals: sortSignals(signals.filter((s) => (seen.has(s.id) ? false : (seen.add(s.id), true)))), capture: copy };
}

/** Page findings that are about a credential (password, card or one-time-code) form, by id. */
export const CREDENTIAL_FINDING = /^sandbox-(?:form-(?:cross-site|scripted|insecure|to-ip)|orphan-inputs|brand-(?!title-)[a-z0-9]+)$/;

/**
 * Findings that need both the lookup and the capture: a credential form on a domain registered days ago. With the
 * capture it is based on the forms themselves (a password, card or one-time-code field, wherever the form posts);
 * without it, on the credential finding ids above (never on a title-only brand mention or a non-credential form).
 */
export function combinedFindings(lookupSignals: UrlSignal[], pageSignals: UrlSignal[], capture?: PageCapture | null): UrlSignal[] {
  const young = lookupSignals.find((s) => s.id === 'age-new' || s.id === 'age-young');
  if (!young) return [];
  const finding = pageSignals.find((s) => CREDENTIAL_FINDING.test(s.id));
  const form = capture?.forms.find(sensitive);
  if (capture ? !form : !finding) return [];
  const what = finding?.title ?? `${formKind(form!)} form`;
  return [sig('young-domain-login', young.id === 'age-new' ? 'high' : 'medium', 'high', 'Credential form on a newly registered domain', `${young.title}, and the rendered page asks for credentials (${what}). Legitimate sign-in pages are almost never on domains this young.`, [young.title, what], CREDENTIAL_GROUP)];
}

/**
 * The URL verdict with the capture folded in: the lookup's findings plus the page findings, deduplicated by id, through
 * the same assessUrl rules (page findings count as local evidence, like the URL heuristics; findings about the same
 * credential form share CREDENTIAL_GROUP and count once).
 */
export function combinedAssessment(lookup: { signals: UrlSignal[]; checked: number; attempted: number }, pageSignals: UrlSignal[], capture?: PageCapture | null): Assessment & { signals: UrlSignal[] } {
  const all = [...lookup.signals, ...pageSignals, ...combinedFindings(lookup.signals, pageSignals, capture)];
  const seen = new Set<string>();
  const signals = sortSignals(all.filter((s) => (seen.has(s.id) ? false : (seen.add(s.id), true))));
  return { ...assessUrl(signals, lookup.checked, lookup.attempted), signals };
}
