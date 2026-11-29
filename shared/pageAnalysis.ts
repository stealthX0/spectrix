/**
 * Rendered-page analysis (pure): small, independent, explainable rules over a sanitised PageCapture.
 *
 * Each rule returns UrlSignal findings with source 'sandbox', a severity, a confidence, a plain-language detail and short
 * evidence strings. Rules only ever ADD risk: nothing on the page (brand logos, "verified" or "secure" badges, "this
 * site is safe" text) can remove a finding or lower a score. Page findings are local evidence: assessUrl treats them
 * like the URL heuristics, so they can make a URL suspicious but never malicious on their own. The single exception is
 * the conclusive tier (shared/pageConclusive.ts, shared/conclusive.ts), evaluated separately by analyzePage.
 *
 * To add a rule: write a function (ctx) => UrlSignal[] here or in a family module under shared/pageRules/ (network,
 * brandAssets, hosting, crypto, credential, behaviour; data lists in shared/pageRules/catalogue/), give each finding a
 * stable `sandbox-…` id, add it to PAGE_RULES, and add a test with a small inline capture (docs/url-sandbox.md). Facts
 * several rules need (credential fields, script API tags, exfiltration endpoints, wording hits in the page text or its English translation) come from
 * featuresOf(ctx) (shared/pageRules/features.ts), computed once per analysis.
 */
import { BRANDS, SUSPICIOUS_TLDS, analyzeUrlHeuristics, assessUrl, isOfficial, parseTargetUrl, sortSignals, type Assessment, type ParsedUrl } from './url';
import { registrableOf } from './phishing/domains';
import { parseIP, classifyIP } from './ip';
import { emptyPage, type CaptureForm, type IdentityIndicators, type PageCapture, type PageTranslation, type ScriptSource } from './pageCapture';
import {
  MS_AUTH_COOKIES, MS_KIT_NAMES, MS_SIGNIN_CDNS, OAUTH_GROUP, assessOAuth, chainLeavesMicrosoft, describeOAuth, isMicrosoftHost, isMsIdentityHost, parseMsOAuthUrl,
  type MsOAuthUrl,
} from './oauthMs';
import { evaluateConclusive } from './pageConclusive';
import { combinationLines, conclusiveId, partialId, validCombination } from './conclusive';
import { CREDENTIAL_GROUP, FIRST_PARTY_PAGES, FORM_PROVIDERS, excerpt, hostInList, pageOf, quote, safeHost, safeUrl, sig, visibleCorpus, type PageContext } from './pageRules/core';
import { scamHits, type TranslatedWording } from './pageRules/catalogue/lexicon';
import { featuresOf } from './pageRules/features';
import { scriptApis } from './pageRules/scriptApis';
import { exfilEndpoints, kitTraces, openRedirectChain, tdsChain } from './pageRules/network';
import { faviconBrand, faviconBrandOf, hotlinkedBrandAssets } from './pageRules/brandAssets';
import { freeHostLogin } from './pageRules/hosting';
import { cryptominer, seedHarvest, walletDrainer } from './pageRules/crypto';
import { cardSkimmer, fakeShop, investmentScam, keylogger, webmailKit } from './pageRules/credential';
import { antiAnalysis, bitb, gated, htmlSmuggling, prefilledVictim, pushLure, scarewareTrap } from './pageRules/behaviour';
import { aitmCredentialPost, aitmGate, aitmProxy } from './pageRules/aitm';
import type { Combination, UrlSeverity, UrlSignal } from './types';

// The shared building blocks live in shared/pageRules/core.ts (so the rule modules can use them without an import
// cycle) and are re-exported here, so existing imports keep working.
export { CREDENTIAL_GROUP, EXCERPT_MAX, FORM_PROVIDERS, SANDBOX_SOURCE, excerpt, hostInList, visibleCorpus, type PageContext } from './pageRules/core';
export { featuresOf, type PageFeatures } from './pageRules/features';

/** Well-known analytics and ad frame hosts: a hidden frame from these is routine (low); any other foreign one is medium. */
export const TRACKER_FRAMES: readonly string[] = [
  'doubleclick.net', 'googletagmanager.com', 'google-analytics.com', 'googlesyndication.com', 'googleadservices.com',
  'adnxs.com', 'criteo.com', 'criteo.net', 'rubiconproject.com', 'pubmatic.com', 'casalemedia.com', 'facebook.com', 'hotjar.com', 'demdex.net',
];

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
const SSO_PHRASE = /\b(?:sign|log)\s*(?:in|on|up)\s+with\s+[a-z]+|\bcontinue\s+with\s+[a-z]+|\blogin\s+with\s+[a-z]+/gi;

/** Brands named in the page's title, site name or first visible text, on a host that is not the brand's. */
export function brandImpersonation(ctx: PageContext): UrlSignal[] {
  const host = ctx.capture.finalHost;
  if (!host || !ctx.final) return [];
  const registrable = ctx.final.registrableDomain;
  const siteName = ctx.capture.meta.find((m) => m.name === 'og:site_name' || m.name === 'application-name')?.content ?? '';
  const head = words(`${ctx.capture.title} ${siteName} ${(ctx.capture.page?.headings ?? []).slice(0, 3).join(' ')}`);
  // "Sign in with Microsoft" / "Continue with Google" buttons name a provider the site federates with, not a brand it wears.
  const lead = words(ctx.capture.text.slice(0, 1500).replace(SSO_PHRASE, ' '));
  // Only logo-sized images (or images of unknown size) count: a 20-pixel icon on a "Sign in with …" button is not a brand.
  const images = (ctx.capture.page?.images ?? []).filter((i) => i.width === null || i.height === null || i.width >= 48 || i.height >= 32);
  const ssoNamed = words((ctx.capture.page?.actions ?? []).map((a) => a.text).join(' ').match(SSO_PHRASE)?.join(' ') ?? '');
  const imgText = words(images.map((i) => `${i.alt} ${i.title} ${i.file ?? ''}`).join(' ').replace(SSO_PHRASE, ' '));
  const credential = ctx.capture.forms.some(sensitive);
  // The brand's own favicon (exact hash, or served from its servers) is the same evidence as its name in the title.
  const fav = faviconBrandOf(ctx);
  const out: UrlSignal[] = [];
  for (const brand of Object.keys(BRANDS)) {
    const byFavicon = fav?.brand === brand;
    const inHead = head.includes(` ${brand} `) || (brand.length >= 8 && head.replace(/ /g, '').includes(brand)) || byFavicon;
    const inLead = lead.includes(` ${brand} `);
    const inImg = imgText.includes(` ${brand} `) && !ssoNamed.includes(` ${brand} `);
    if (!inHead && !((inLead || inImg) && credential)) continue;
    if (isOfficial(brand, host, registrable)) continue;
    const img = inImg ? images.find((i) => words(`${i.alt} ${i.title} ${i.file ?? ''}`).includes(` ${brand} `)) : undefined;
    const evidence = [inHead && !byFavicon ? `title: ${ctx.capture.title}` : '', byFavicon ? `favicon: ${brand}’s${fav!.byHash ? ' exact icon' : ' icon from its own servers'}` : '', siteName ? `site name: ${siteName}` : '', img ? `image: ${img.alt || img.title || img.file}` : '', `host: ${host}`];
    // Distinct ids: `brand-<x>` is the credential variant, `brand-title-<x>` a name in the title with no credential form.
    if (credential) out.push(sig(`brand-${brand}`, 'high', inHead ? 'high' : 'medium', `Page presents itself as ${brand} and asks for credentials, on ${host}`, `${brand} does not operate ${registrable ?? host}. A sign-in or payment form wearing another organisation’s name on an unrelated domain is the core pattern of credential phishing.`, evidence, CREDENTIAL_GROUP));
    else out.push(sig(`brand-title-${brand}`, 'medium', 'medium', `Page title names ${brand} but the host is ${host}`, `${brand} does not operate ${registrable ?? host}. Resellers and news sites also name brands, so on its own this is a lead, not proof.`, evidence));
    if (out.length >= 5) break;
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
  // Anti-debugging protection: kits guard their code this way; it pushes heavily protected code to medium.
  const anti = scriptApis([{ inline: true, src: null, host: null, text: src }]);
  if (anti.some((a) => a.tag === 'debugger-loop')) add('debugger-trap', 2);
  if (anti.some((a) => a.tag === 'devtools-trap')) add('devtools-trap', 1);
  if (/\b(?:window\.|document\.|top\.)?location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\(/.test(src)) flags.push('redirect');
  return { flags, score };
}

/** Reports obfuscated or eval-heavy code. Evidence names the script by where it came from and its features only. */
export function obfuscatedScripts(ctx: PageContext): UrlSignal[] {
  const heavy: string[] = [];
  let worst = 0;
  for (const s of ctx.scripts) {
    const f = scriptFeatures(s.text);
    if (f.score >= 3) {
      worst = Math.max(worst, f.score);
      heavy.push(`${s.inline ? 'inline script' : `script from ${s.host ?? 'an unknown host'}`}: ${f.flags.filter((x) => x !== 'redirect').join(', ')}`);
    }
  }
  if (!heavy.length) return [];
  return [sig('obfuscated-js', worst >= 5 ? 'medium' : 'low', worst >= 5 ? 'medium' : 'low', `${heavy.length} script${heavy.length === 1 ? '' : 's'} heavily obfuscated or eval-driven`,
    'Packed or encoded code that builds and runs more code at load time hides what the page does. Some advertising and anti-bot scripts do this too, so it supports other findings rather than standing alone.', heavy)];
}

/* ------------------------------------------------------------------ frames, redirects, downloads */

/**
 * Hidden or zero-size frames, listed for the analyst but never scored (info). Almost every live site has them: CAPTCHA
 * and anti-bot widgets (hCaptcha, reCAPTCHA, Turnstile), consent tools, analytics, ads, payment and chat widgets all load
 * an invisible frame from another domain, so as a trait it flagged genuine sites (a Brazilian government portal with an
 * hCaptcha frame, 29 Nov) far more often than kits. Frames that matter are caught by the rules about what they do
 * (browser-in-the-browser, exfiltration, kit traces).
 */
export function hiddenFrames(ctx: PageContext): UrlSignal[] {
  const pageReg = reg(ctx.capture.finalHost);
  const hidden = ctx.capture.iframes.filter((f) => f.hidden);
  if (!hidden.length) return [];
  const foreign = hidden.filter((f) => f.host && reg(f.host) !== pageReg);
  const unknown = foreign.filter((f) => !hostInList(f.host, TRACKER_FRAMES));
  const ev = hidden.map((f) => `${f.src ?? '(no src)'} ${f.width ?? '?'}×${f.height ?? '?'}${f.sandboxed ? ' sandboxed' : ''}`);
  if (unknown.length) return [sig('hidden-iframe', 'info', 'low', `${unknown.length} hidden or zero-size frame${unknown.length === 1 ? '' : 's'} loading another site`, 'Invisible frames from other domains are routine (CAPTCHA and anti-bot checks, consent tools, analytics, payment and chat widgets), so they are listed for completeness and not counted.', ev)];
  if (foreign.length) return [sig('hidden-iframe-tracker', 'info', 'low', `${foreign.length} hidden frame${foreign.length === 1 ? '' : 's'} from well-known analytics or ad services`, `Hidden frames from ${[...new Set(foreign.map((f) => reg(f.host) ?? f.host))].slice(0, 4).join(', ')} are routine tracking and advertising, listed for completeness.`, ev)];
  return [sig('hidden-iframe-local', 'info', 'low', `${hidden.length} hidden frame${hidden.length === 1 ? '' : 's'} on the page`, 'Hidden same-site frames are common (analytics, consent tools) and are listed for completeness.', ev)];
}

export function clientRedirects(ctx: PageContext): UrlSignal[] {
  const out: UrlSignal[] = [];
  const { capture } = ctx;
  const pageReg = reg(capture.finalHost);
  const refreshHost = safeHost(capture.metaRefresh?.url);
  if (capture.metaRefresh?.url && refreshHost && reg(refreshHost) !== pageReg) {
    out.push(sig('meta-refresh', 'medium', 'high', `Meta refresh sends the visitor to ${refreshHost} after ${capture.metaRefresh.seconds}s`, 'An automatic redirect in the page head hops to another site without a server redirect, which link scanners often miss.', [capture.metaRefresh.url]));
  }
  const serverReg = ctx.serverFinalUrl ? reg(safeHost(ctx.serverFinalUrl)) : null;
  if (serverReg && pageReg && serverReg !== pageReg && !out.length) {
    out.push(sig('client-redirect', 'medium', 'medium', `The browser ended on ${capture.finalHost}, which the server-side redirects never reached`, `The server redirect chain ends on ${serverReg}; the page then moved the browser on by script or meta refresh. In-page redirects are used to show scanners one page and visitors another.`, [ctx.serverFinalUrl!, capture.finalUrl ?? '']));
  }
  return out;
}

const RISKY_DOWNLOAD = /\.(exe|scr|msi|bat|cmd|ps1|vbs|vbe|js|jse|hta|lnk|iso|img|dll|jar|apk|wsf|cpl|msp|pif|docm|xlsm|pptm|one)$/i;
export function forcedDownloads(ctx: PageContext): UrlSignal[] {
  const d = ctx.capture.downloads;
  if (!d.length) return [];
  const path = (u: string) => safeUrl(u)?.pathname ?? '';
  const risky = d.filter((x) => RISKY_DOWNLOAD.test(x.fileName ?? '') || RISKY_DOWNLOAD.test(path(x.url)) || /msdownload|dosexec|portable-executable|x-msi|android\.package|java-archive/.test(x.contentType ?? ''));
  const ev = d.map((x) => `${x.fileName ?? (path(x.url).split('/').pop() || 'file')} · ${x.contentType ?? 'unknown type'}${x.bytes !== null ? ` · ${x.bytes} bytes` : ''} · from ${x.host}`);
  return [risky.length
    ? sig('download-risky', 'high', 'high', `Visiting the page triggers a download of an executable or script file`, 'The page delivered a file the visitor did not ask for, of a type that runs code when opened. The file was not fetched, opened or hashed by Spectrix.', ev)
    : sig('download', 'medium', 'medium', `Visiting the page triggers a file download`, 'The browser received a file as an attachment on load. The file was not fetched, opened or hashed by Spectrix.', ev)];
}

/* ------------------------------------------------------------------ wording */

/** Account-threat lure keys of the wording lexicon (shared/pageRules/catalogue/lexicon.ts) and how they read. */
const LURE_KEYS = [
  { key: 'suspended', label: 'account suspension threat' },
  { key: 'verify', label: 'asks to verify identity or account' },
  { key: 'urgency', label: 'urgent deadline' },
  { key: 'seed', label: 'asks for a wallet recovery phrase' },
] as const;

/** Fake security, tech-support and account-threat wording in the visible text. Assurance wording is never credited. */
export function scamLanguage(ctx: PageContext): UrlSignal[] {
  const text = ctx.capture.text;
  if (!text) return [];
  const out: UrlSignal[] = [];
  const scam = scamHits(text, ctx.translation);
  if (scam.length >= 2) out.push(sig('tech-support-scam', 'high', 'high', `Fake security / tech-support scam wording (${scam.length} patterns)`, `The page ${scam.map((h) => h.label).join('; ')}. Together these are the script of tech-support scams, which push the visitor to call a number or install remote-access software.`, scam.map((h) => h.ev)));
  else if (scam.length === 1) out.push(sig('scare-wording', 'medium', 'medium', `Scare wording: the page ${scam[0].label}`, 'A single pattern can appear on legitimate security pages; it matters most alongside other findings.', scam.map((h) => h.ev)));
  // The page's own text first, else its English machine translation (a hit from the translation says so).
  const { lex, note } = featuresOf(ctx);
  const lure = LURE_KEYS.flatMap(({ key, label }) => { const h = lex[key]; return h ? [{ label, ev: `${label}${note(h)}: ${h.text}` }] : []; });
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

/* ------------------------------------------------------------------ identity and OAuth abuse */

const MS_URL_IN_SCRIPT = /https?:\/\/(?:login\.microsoftonline\.(?:com|us|de|cn)|login\.microsoft\.com|login\.windows\.net|login\.live\.com|login\.chinacloudapi\.cn|login\.partner\.microsoftonline\.cn|(?:www\.)?microsoft\.com\/(?:[a-z]{2}-[a-z]{2}\/)?devicelogin|aka\.ms\/devicelogin)[^\s'"`<>\\)]{0,1500}/gi;
const IDENTITY_TARGET = String.raw`https?:\/\/(?:login\.microsoftonline|login\.microsoft\.com|login\.live\.com|login\.windows\.net|(?:www\.)?microsoft\.com\/(?:[a-z]{2}-[a-z]{2}\/)?devicelogin|aka\.ms\/devicelogin)`;
const OPENS_IDENTITY = new RegExp(String.raw`window\.open\s*\(\s*['"\x60]` + IDENTITY_TARGET, 'i');
const NAVIGATES_IDENTITY = new RegExp(String.raw`(?:location(?:\.href)?\s*=\s*|location\.(?:replace|assign)\s*\(\s*)['"\x60]` + IDENTITY_TARGET, 'i');
const CLIPBOARD_WRITE = /navigator\.clipboard\.writeText\s*\(|execCommand\s*\(\s*['"]copy['"]\s*\)/;
/** Kit names distinctive enough to count when they appear in script text (generic words such as canary are left out). */
const KIT_IN_SCRIPT = ['flowToken', 'i0116', 'i0118', 'idSIButton9', 'hpgrequestid', 'loginfmt', ...MS_SIGNIN_CDNS];

/** Identity indicators in script source: Microsoft identity URLs, client IDs, clipboard writes, identity navigations. */
export function identityFromScripts(scripts: ScriptSource[]): IdentityIndicators {
  const urls = new Set<string>();
  const clientIds = new Set<string>();
  const kit = new Set<string>();
  let clipboardWrite = false, opensIdentityWindow = false, navigatesToIdentity = false;
  for (const { text } of scripts) {
    for (const m of text.matchAll(MS_URL_IN_SCRIPT)) { if (urls.size >= 30) break; if (parseMsOAuthUrl(m[0])) urls.add(m[0].slice(0, 2048)); }
    for (const m of text.matchAll(/client_?id["'\s:=]{1,6}["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi)) { if (clientIds.size >= 10) break; clientIds.add(m[1].toLowerCase()); }
    for (const k of KIT_IN_SCRIPT) if (text.includes(k)) kit.add(k);
    clipboardWrite ||= CLIPBOARD_WRITE.test(text);
    opensIdentityWindow ||= OPENS_IDENTITY.test(text);
    navigatesToIdentity ||= NAVIGATES_IDENTITY.test(text);
  }
  return { urls: [...urls], clientIds: [...clientIds], clipboardWrite, opensIdentityWindow, navigatesToIdentity, kitStrings: [...kit] };
}

function mergeIdentity(a: IdentityIndicators | undefined, b: IdentityIndicators): IdentityIndicators {
  if (!a) return b;
  return {
    urls: [...new Set([...a.urls, ...b.urls])].slice(0, 30), clientIds: [...new Set([...a.clientIds, ...b.clientIds])].slice(0, 10),
    clipboardWrite: a.clipboardWrite || b.clipboardWrite, opensIdentityWindow: a.opensIdentityWindow || b.opensIdentityWindow,
    navigatesToIdentity: a.navigatesToIdentity || b.navigatesToIdentity, kitStrings: [...new Set([...a.kitStrings, ...b.kitStrings])],
  };
}


interface Located { url: string; where: string }
/** Every URL the page or its load names: submitted, redirect hops, final, meta refresh, forms, links and buttons, frames, scripts. */
function pageUrls(ctx: PageContext): Located[] {
  const c = ctx.capture;
  const p = pageOf(ctx);
  const out: Located[] = [{ url: c.requestedUrl, where: 'submitted URL' }];
  for (const d of c.documents) out.push({ url: d.url, where: 'redirect hop' });
  if (c.finalUrl) out.push({ url: c.finalUrl, where: 'final page' });
  if (c.metaRefresh?.url) out.push({ url: c.metaRefresh.url, where: 'meta refresh' });
  for (const f of c.forms) if (f.actionUrl) out.push({ url: f.actionUrl, where: 'form action' });
  for (const a of p.actions) if (a.target) out.push({ url: a.target, where: `${a.kind === 'link' ? 'link' : 'button'}${a.text ? ` “${a.text.slice(0, 60)}”` : ''}` });
  for (const f of c.iframes) if (f.src) out.push({ url: f.src, where: 'frame' });
  for (const u of p.identity.urls) out.push({ url: u, where: 'script' });
  return out.slice(0, 500);
}

interface LocatedOAuth { p: MsOAuthUrl; where: string }
function oauthOnPage(ctx: PageContext): LocatedOAuth[] {
  const seen = new Set<string>();
  const out: LocatedOAuth[] = [];
  for (const l of pageUrls(ctx)) {
    const p = parseMsOAuthUrl(l.url);
    if (!p || seen.has(`${p.url}|${l.where}`)) continue;
    seen.add(`${p.url}|${l.where}`);
    out.push({ p, where: l.where });
  }
  return out.slice(0, 60);
}

/** The page under analysis is on a Microsoft host (by the browser-reported host, never page text). */
const onMicrosoft = (ctx: PageContext): boolean => isMicrosoftHost(ctx.capture.finalHost);

const LURE_BRANDS = /\b(adobe(?: sign| acrobat)?|docusign|sharepoint|onedrive|microsoft 365|office 365|outlook|teams|dropbox|wetransfer)\b/i;
const DOC_LURE = /\b(?:review (?:and|&) sign|document (?:has been )?shared with you|shared (?:a|the) (?:file|document|folder)|secure (?:document|file|message)|view (?:the )?(?:document|file|invoice)|(?:encrypted|protected) (?:document|message|file)|e-?signature|please sign|you have (?:a )?new (?:document|fax|voicemail)|access (?:the )?(?:shared )?(?:file|document)|review (?:the )?document)\b/i;
const CONSENT_SCREEN = /\b(?:permissions requested|wants? (?:to|permission to)|this (?:app|application) would like to|accept(?:ing)? (?:these|this) permissions?|consent on behalf of your organi[sz]ation)\b/i;
const UNVERIFIED = /\bunverified\b|\bpublisher (?:is )?(?:not|un)verified\b/i;
const RISKY_CONSENT_WORDING = /\b(?:read (?:and write )?(?:access to )?your (?:mail|email|files|contacts|calendars?)|send mail as you|have full access to (?:all )?(?:your )?(?:files|mailbox)|read (?:all )?(?:items in )?(?:all )?site collections|maintain access to data you have given it access to|access your mailboxes?)\b/i;

/** 1. OAuth consent phishing: an authorize/consent request for high-risk scopes by an app that is not a known Microsoft app. */
export function oauthConsent(ctx: PageContext): UrlSignal[] {
  const text = visibleCorpus(ctx);
  const ms = onMicrosoft(ctx);
  let best: { sev: UrlSeverity; title: string; detail: string; ev: string[] } | null = null;
  const rank: Record<UrlSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const consider = (sev: UrlSeverity, title: string, detail: string, ev: string[]) => { if (!best || rank[sev] > rank[best.sev]) best = { sev, title, detail, ev }; };

  const brand = !ms ? quote(text, LURE_BRANDS) : null;
  const lure = quote(text, DOC_LURE);
  const unverified = quote(text, UNVERIFIED);
  for (const { p, where } of oauthOnPage(ctx)) {
    const a = assessOAuth(p).consent;
    if (!a) continue;
    let sev: UrlSeverity = a.severity;
    const why = [...a.reasons];
    const viaButton = /^(link|button)/.test(where);
    if (viaButton && !ms && (brand || lure)) { sev = 'high'; why.push(`reached from a ${where} on a page that names ${brand ?? 'a shared document'} on ${ctx.capture.finalHost}`); }
    if (unverified) { sev = 'high'; why.push('the page says the publisher is unverified'); }
    consider(sev, 'OAuth consent phishing: a third-party app asks for access to mail or files',
      `An app that is not a known Microsoft app asks, through Microsoft’s own consent screen, for: ${why.join('; ')}. Consent phishing never needs the password: once accepted, the token reads the mailbox or files directly and survives a password reset.`,
      [`${where}: ${describeOAuth(p)}`, brand ? `brand named: ${brand}` : '', lure ? `lure wording: ${lure}` : '', unverified ? `wording: ${unverified}` : '']);
  }
  // A rendered consent screen (Microsoft's own host): the app name is on the page, the request in its URL.
  const final = parseMsOAuthUrl(ctx.capture.finalUrl);
  const screen = isMsIdentityHost(ctx.capture.finalHost) ? quote(text, CONSENT_SCREEN) : null;
  const risky = screen ? quote(text, RISKY_CONSENT_WORDING) : null;
  if (screen && risky && !final?.knownClient) {
    consider(unverified ? 'high' : 'medium', 'OAuth consent phishing: a consent screen asking for access to mail or files',
      `The page is a Microsoft consent screen asking to grant an app that is not a known Microsoft app ${risky}${unverified ? ', from an unverified publisher' : ''}. Check who publishes the app before accepting; consent phishing does not need the password.`,
      [`consent wording: ${screen}`, `permission wording: ${risky}`, unverified ? `wording: ${unverified}` : '', final ? describeOAuth(final) : '']);
  }
  const b = best as { sev: UrlSeverity; title: string; detail: string; ev: string[] } | null;
  return b ? [sig('oauth-consent', b.sev, b.sev === 'high' ? 'high' : 'medium', b.title, b.detail, b.ev, OAUTH_GROUP)] : [];
}

/** Microsoft hosts that serve content published by tenants or anyone: lures hosted there are not discounted. */
const MS_USER_CONTENT = ['sharepoint.com', 'onedrive.live.com', '1drv.ms', 'forms.office.com', 'forms.cloud.microsoft', 'sway.office.com', 'sway.cloud.microsoft', 'copilotstudio.microsoft.com', 'powerplatform.com', 'powerapps.com'];
const DEVICE_REF = /\b(?:https?:\/\/)?(?:www\.)?microsoft\.com\/(?:[a-z]{2}-[a-z]{2}\/)?devicelogin\b|\baka\.ms\/devicelogin\b|\/oauth2\/deviceauth\b/i;
const DEVICE_PRETEXT = /\b(?:enter (?:this|the|your) (?:code|security code|one-?time code)|verify your identity to (?:view|access|open)|(?:code|this) to (?:view|access|open|join) (?:the )?(?:file|document|meeting)|to access the (?:file|document|shared)|join the meeting|copy (?:the|this) code|use (?:the|this) code)\b/i;
const COUNTDOWN = /\b(?:expires?|expiring|valid|remaining|left|time left)\b[^.\n]{0,40}\b\d{1,2}:\d{2}\b|\b\d{1,2}:\d{2}\b[^.\n]{0,20}\b(?:remaining|left)\b|\b(?:code )?expires? in \d{1,2} ?(?:minutes?|mins?|seconds?)\b/i;
/**
 * A user code as Microsoft shows it. Microsoft documents user_code only as "a short string"; observed codes are 8-9
 * upper-case letters and digits (format unverified), so a token counts only next to the word "code" or when it mixes
 * letters and digits, and the whole rule needs a device-login reference first.
 */
function userCode(text: string): string | null {
  for (const m of text.matchAll(/\b[A-Z0-9]{8,10}\b/g)) {
    const t = m[0];
    if (!/[A-Z]/.test(t)) continue;
    const near = /code/i.test(text.slice(Math.max(0, (m.index ?? 0) - 80), m.index ?? 0));
    if (near || (/\d/.test(t) && /[A-Z].*[A-Z]/.test(t))) return t;
  }
  return null;
}

/** 2. Device code phishing: a page that hands the visitor a device code for Microsoft's device-login page. */
export function deviceCodeLure(ctx: PageContext): UrlSignal[] {
  const final = parseMsOAuthUrl(ctx.capture.finalUrl);
  if (final && (final.endpoint === 'devicelogin' || final.endpoint === 'deviceauth')) {
    return [sig('device-code-entry', 'info', 'high', 'A Microsoft device code entry page', 'This is Microsoft’s own page for entering a device code. Only enter a code you generated yourself on the device you are signing in to: device-code phishing sends victims here with a code the attacker generated.', [ctx.capture.finalHost ?? ''])];
  }
  if (isMsIdentityHost(ctx.capture.finalHost)) return [];
  const text = visibleCorpus(ctx);
  const p = pageOf(ctx);
  const linked = oauthOnPage(ctx).find((o) => o.p.endpoint === 'devicelogin' || o.p.endpoint === 'deviceauth' || o.p.endpoint === 'devicecode');
  const ref = quote(text, DEVICE_REF) ?? (linked ? `${linked.where}: ${linked.p.host}${linked.p.endpoint === 'devicecode' ? ' devicecode endpoint' : ''}` : null);
  if (!ref) return [];
  const code = userCode(ctx.capture.text);
  const copy = p.actions.find((a) => /\bcopy\b/i.test(a.text)) ? 'a “Copy” button' : p.identity.clipboardWrite ? 'script writes to the clipboard' : null;
  const countdown = quote(text, COUNTDOWN);
  const autoOpen = p.identity.opensIdentityWindow || p.identity.navigatesToIdentity ? 'script opens or navigates to the Microsoft sign-in page' : null;
  const pretext = quote(text, DEVICE_PRETEXT);
  const support = [copy, countdown && `countdown: ${countdown}`, autoOpen, pretext && `pretext: ${pretext}`].filter((x): x is string => !!x);
  let sev: UrlSeverity = (code && support.length >= 1) || support.length >= 2 ? 'high' : code || support.length ? 'medium' : 'low';
  // Microsoft's own documentation and product pages explain device login with example codes: on a Microsoft-operated
  // host (matched on the browser-reported host) the finding is low, except where tenants or anyone can publish content.
  if (onMicrosoft(ctx) && !hostInList(ctx.capture.finalHost, MS_USER_CONTENT)) sev = 'low';
  return [sig('device-code', sev, sev === 'high' ? 'high' : 'medium', 'Device code phishing: the page gives the visitor a code to enter at Microsoft’s device login',
    `A page on ${ctx.capture.finalHost ?? 'a non-Microsoft host'} points to Microsoft’s device-login page${code ? ' and shows a code' : ''}. Whoever generated that code receives the sign-in tokens when the visitor enters it and signs in, without ever seeing the password or MFA.`,
    [`device login reference: ${ref}`, code ? `displayed code: ${code}` : '', ...support], OAUTH_GROUP)];
}

/** 3. OAuth redirection abuse: a Microsoft authorize URL set up to bounce to a non-Microsoft host. */
export function oauthRedirectAbuse(ctx: PageContext): UrlSignal[] {
  const c = ctx.capture;
  const chain = chainLeavesMicrosoft([c.requestedUrl, ...c.documents.map((d) => d.url), ...(c.finalUrl ? [c.finalUrl] : [])]);
  if (chain) {
    return [sig('oauth-redirect-abuse', 'high', 'high', `OAuth redirection abuse: the browser started on Microsoft’s sign-in and was sent on to ${chain.toHost}`,
      `The link’s visible domain is Microsoft’s, but its parameters make Microsoft redirect the visitor away (${chain.reasons.join('; ')}). Attackers use this to put a trusted Microsoft address in the email and land the victim on their own page.`,
      [describeOAuth(chain.from), `left Microsoft at ${chain.toHost}`], OAUTH_GROUP)];
  }
  for (const { p, where } of oauthOnPage(ctx)) {
    const a = assessOAuth(p).redirectAbuse;
    if (a) return [sig('oauth-redirect-abuse', 'high', 'medium', 'OAuth redirection abuse: a Microsoft sign-in link built to bounce to another site',
      `The ${where} goes to Microsoft’s sign-in host with parameters that make it redirect elsewhere: ${a.reasons.join('; ')}.`, [`${where}: ${describeOAuth(p)}`], OAUTH_GROUP)];
  }
  return [];
}

const COPY_URL = /\b(?:copy (?:the )?(?:entire |full |whole |complete )?(?:url|address|link)|paste (?:the |that |this )?(?:url|link|address)|from (?:the|your) (?:browser'?s? )?address bar|paste (?:it )?(?:below|here|into the (?:box|field))|localhost)\b/i;

/** 4a. ConsentFix: the visitor is told to copy the localhost URL a first-party sign-in lands on and paste it back. */
export function consentFix(ctx: PageContext): UrlSignal[] {
  if (isMsIdentityHost(ctx.capture.finalHost)) return [];
  const text = visibleCorpus(ctx);
  const copyUrl = quote(text, COPY_URL);
  const urlInput = ctx.capture.forms.flatMap((f) => f.inputs).find((i) => i.type === 'url' || /\b(?:url|link|address|paste)\b/i.test(`${i.name ?? ''} ${i.placeholder ?? ''} ${i.label ?? ''}`));
  const links = oauthOnPage(ctx).filter((o) => o.p.endpoint === 'authorize');
  const fp = links.find((o) => assessOAuth(o.p).localhostFirstParty);
  const anyLocal = links.find((o) => o.p.redirectLocalhost);
  if (!fp && !(anyLocal && copyUrl)) return [];
  const sev: UrlSeverity = (fp && (copyUrl || urlInput)) || (anyLocal && copyUrl && urlInput) ? 'high' : 'medium';
  const o = fp ?? anyLocal!;
  return [sig('consentfix', sev, sev === 'high' ? 'high' : 'medium', `First-party app abuse (ConsentFix): sign-in for ${o.p.knownClient ?? 'an app'} with a localhost redirect${copyUrl ? ', and instructions to copy the address' : ''}`,
    `The page links to a Microsoft sign-in for ${o.p.knownClient ?? `client ${o.p.clientId ?? 'unknown'}`} whose code is returned to a localhost address. After signing in, the code sits in the address bar; the page then asks the visitor to copy that address and paste it back, so the attacker can redeem the code for tokens. No consent screen or password capture is involved.`,
    [`${o.where}: ${describeOAuth(o.p)}`, copyUrl ? `instruction: ${copyUrl}` : '', urlInput ? `input for a URL: ${urlInput.type}${urlInput.name ? `:${urlInput.name}` : ''}${urlInput.placeholder ? ` “${urlInput.placeholder}”` : ''}` : ''], OAUTH_GROUP)];
}

const COPILOT_HOSTS = ['copilotstudio.microsoft.com', 'copilotstudio.preview.microsoft.com', 'powerva.microsoft.com', 'powerplatform.com'];
/** 4b. CoPhish: a Copilot Studio agent page whose sign-in leads to an OAuth consent for a custom app. */
export function coPhish(ctx: PageContext): UrlSignal[] {
  const hosts = [ctx.capture.finalHost, ctx.requested?.host ?? null];
  const on = hosts.find((h) => hostInList(h, COPILOT_HOSTS));
  if (!on) return [];
  const consent = oauthOnPage(ctx).find((o) => assessOAuth(o.p).consent);
  const login = pageOf(ctx).actions.find((a) => /\b(?:log ?in|sign ?in|sign-in|authenticate|connect)\b/i.test(a.text)) ?? null;
  if (!consent && !login) return [];
  return [sig('cophish', consent ? 'medium' : 'low', consent ? 'medium' : 'low', 'First-party app abuse (CoPhish): a Copilot Studio agent that triggers an OAuth consent',
    `The page is a Copilot Studio agent on ${on}, a genuine Microsoft host anyone can publish an agent on. ${consent ? 'Its sign-in leads to a consent request for an app that is not a known Microsoft app' : 'It shows a sign-in button'}; CoPhish agents use this to collect OAuth tokens. The page alone cannot show what the agent does with them, so treat this as a lead.`,
    [`host: ${on}`, login ? `button: “${login.text}”` : '', consent ? `${consent.where}: ${describeOAuth(consent.p)}` : ''], OAUTH_GROUP)];
}

const MS_LOOK = /\b(?:sign in to your account|microsoft|office 365|microsoft 365|outlook|onedrive|sharepoint|enter password|stay signed in|can'?t access your account)\b/i;
/** 5. Adversary-in-the-middle / cloned Microsoft sign-in: Microsoft sign-in kit fingerprints on a non-Microsoft host. */
export function msSigninClone(ctx: PageContext): UrlSignal[] {
  const c = ctx.capture;
  if (!c.finalHost || onMicrosoft(ctx)) return [];
  const p = pageOf(ctx);
  const fieldNames = c.forms.flatMap((f) => [...f.inputs.map((i) => i.name ?? ''), ...f.hiddenNames]);
  const groups: [string, string[]][] = [
    ['loads from', c.hosts.filter((h) => MS_SIGNIN_CDNS.includes(h))],
    ['sets cookie', c.cookies.filter((k) => MS_AUTH_COOKIES.includes(k.name)).map((k) => k.name)],
    ['element', p.kit],
    ['field', [...new Set(fieldNames.filter((n) => MS_KIT_NAMES.includes(n)))]],
    ['script names', p.identity.kitStrings],
  ];
  const uniq = groups.flatMap(([, list]) => list);
  if (!uniq.length) return [];
  const printLines = groups.filter(([, list]) => list.length).map(([what, list]) => `${what} ${list.slice(0, 6).join(', ')}${what === 'sets cookie' ? ` on ${c.finalHost}` : ''}`);
  const look = quote(`${c.title}\n${c.text.slice(0, 3000)}`, MS_LOOK);
  const password = c.forms.some((f) => f.hasPassword) || p.kit.includes('passwd') || p.kit.includes('i0118');
  const userField = c.forms.some((f) => f.hasEmail) || p.kit.includes('loginfmt') || p.kit.includes('i0116');
  const sev: UrlSeverity | null = uniq.length >= 2 && (password || userField) ? 'high' : look && (password || userField) ? 'medium' : look ? 'low' : null;
  if (!sev) return [];
  return [sig('ms-aitm-clone', sev, sev === 'high' ? 'high' : 'medium', `Cloned Microsoft sign-in (possible adversary-in-the-middle) on ${c.finalHost}`,
    `The page carries the building blocks of Microsoft’s own sign-in page (${uniq.length} fingerprint${uniq.length === 1 ? '' : 's'}) but is served from ${c.finalHost}, which Microsoft does not operate. Phishing kits copy or proxy the real page so the visitor sees Microsoft’s look; a proxying (AiTM) kit also captures the session cookie, which defeats MFA.`,
    [...printLines, look ? `wording: ${look}` : '', password ? 'asks for a password' : userField ? 'asks for a user name / e-mail' : ''], CREDENTIAL_GROUP)];
}

/* ------------------------------------------------------------------ general phishing intent (visible content) */

const CAPTCHA = /\b(?:verify (?:that )?you(?:'re| are) (?:a )?human|i'?m not a robot|human verification|verification (?:step|required)|captcha|cloudflare (?:verification|check))\b/i;
const RUN_STEPS: { label: string; re: RegExp }[] = [
  { label: 'Win+R', re: /\b(?:win(?:dows)?(?:\s*key)?\s*\+\s*r|press (?:and hold )?(?:the )?windows (?:key|button)|run dialog)\b/i },
  { label: 'paste', re: /\bctrl\s*\+\s*v\b|\bpaste (?:it|the (?:code|command|text))\b/i },
  { label: 'Enter', re: /\bpress enter\b|\bhit enter\b/i },
  { label: 'terminal', re: /\b(?:powershell|windows terminal|command prompt|cmd\.exe|open (?:the )?terminal)\b/i },
];
const FAKE_UPDATE = /\b(?:(?:update|upgrade) (?:your )?(?:browser|chrome|edge|firefox|flash player)|browser (?:is )?(?:out of date|outdated)|missing (?:font|plugin|codec)|font (?:was )?not found|font wasn'?t found|(?:install|download) (?:the )?(?:required )?(?:update|plugin|font pack))\b/i;
const SCAN_CTA = /\bscan (?:the |this )?(?:qr|code|with your (?:phone|camera))\b|\buse your (?:phone|camera)\b/i;

/** 6. General phishing intent from what the page shows: fake CAPTCHA / ClickFix, document lures, fake updates, prize and QR lures. */
export function phishingLures(ctx: PageContext): UrlSignal[] {
  // The page's own text plus its English machine translation, when there is one; a quote read from the translation says so.
  const f = featuresOf(ctx);
  const text = f.wording;
  if (!text) return [];
  const quote = (t: string, re: RegExp, n = 160): string | null => {
    const m = re.exec(t);
    return m ? `“${excerpt(t, m.index, m[0].length, n)}”${f.note({ translated: m.index > f.corpus.length })}` : null;
  };
  const p = pageOf(ctx);
  const out: UrlSignal[] = [];
  const credential = ctx.capture.forms.some(sensitive);

  const steps = RUN_STEPS.filter((r) => r.re.test(text));
  const captcha = quote(text, CAPTCHA);
  const copyBtn = p.actions.find((a) => /\b(?:copy|verify|i'?m not a robot)\b/i.test(a.text));
  const clip = p.identity.clipboardWrite;
  if (steps.length >= 2 && (clip || captcha || copyBtn)) {
    out.push(sig('clickfix', 'high', 'high', 'Fake verification that tells the visitor to run a command (ClickFix)',
      `The page walks the visitor through ${steps.map((s) => s.label).join(', ')}${clip ? ' after its script puts text on the clipboard' : ''}. Pasting into the Run dialog or a terminal runs whatever the page copied, usually a malware downloader.`,
      [captcha ? `wording: ${captcha}` : '', `steps: ${steps.map((s) => `${s.label} ${quote(text, s.re, 80) ?? ''}`).join(' · ')}`, clip ? 'script writes to the clipboard' : '', copyBtn ? `button: “${copyBtn.text}”` : ''], 'sandbox-paste-lure'));
  } else if (captcha && (steps.length || clip)) {
    out.push(sig('fake-captcha', steps.length ? 'high' : 'medium', 'medium', 'Fake CAPTCHA asking the visitor to paste or run something',
      'A real CAPTCHA never asks you to copy, paste or run anything. This page combines “verify you are human” wording with clipboard or paste steps.',
      [`wording: ${captcha}`, steps.length ? `steps: ${steps.map((s) => s.label).join(', ')}` : '', clip ? 'script writes to the clipboard' : ''], 'sandbox-paste-lure'));
  }

  const { lex, note } = featuresOf(ctx);
  const docHit = lex['doc-shared'];
  const doc = docHit ? `${docHit.text}${note(docHit)}` : null;
  if (doc) {
    const signInButton = p.actions.find((a) => /\b(?:sign in|log ?in|accept|review|open|view|access) ?(?:with microsoft|document|file)?\b/i.test(a.text) && !!a.targetHost && (isMsIdentityHost(a.targetHost) || a.targetHost !== ctx.capture.finalHost));
    const strong = credential || !!signInButton;
    out.push(sig('doc-lure', strong ? 'medium' : 'low', 'medium', `Shared-document or e-signature lure${strong ? (credential ? ' next to a credential form' : ' with a sign-in button that leaves the page') : ''}`,
      'Fake document viewers and “review and sign” pages are the most common pretext for credential and consent phishing. On their own they are only wording; they matter with a sign-in form or button.',
      [`wording: ${doc}`, signInButton ? `button: “${signInButton.text}” → ${signInButton.targetHost}` : '']));
  }
  const upd = quote(text, FAKE_UPDATE);
  if (upd) out.push(sig('fake-update', ctx.capture.downloads.length ? 'high' : 'medium', 'medium', 'Fake browser, font or plugin update prompt',
    'Pages that say the browser is out of date or a font is missing and offer a download are a common malware delivery lure. Browsers update themselves; they never ask a web page to do it.', [`wording: ${upd}`]));
  const prizeHit = lex.prize;
  const prize = prizeHit ? `${prizeHit.text}${note(prizeHit)}` : null;
  if (prize) out.push(sig('prize-lure', credential ? 'medium' : 'low', 'medium', 'Prize, gift or giveaway lure',
    'Prize and giveaway pages are used to collect personal, card or wallet details. Treat any request for payment or a wallet connection here as hostile.', [`wording: ${prize}`]));

  const qrImg = p.images.find((i) => /\bqr\b|qr[-_ ]?code/i.test(`${i.alt} ${i.title} ${i.file ?? ''}`));
  const bigImg = p.images.find((i) => (i.width ?? 0) >= 250 && (i.height ?? 0) >= 250);
  const scan = quote(text, SCAN_CTA);
  if ((qrImg || bigImg) && ctx.capture.text.trim().length < 600 && (scan || qrImg)) {
    out.push(sig('qr-only', scan && qrImg ? 'medium' : 'low', 'medium', 'Page that is little more than a QR code to scan',
      'QR-only pages move the victim to a phone, where the real link is harder to inspect and corporate protections usually do not apply.',
      [qrImg ? `image: ${qrImg.alt || qrImg.file || 'QR image'}` : `large image ${bigImg!.width}×${bigImg!.height}`, scan ? `wording: ${scan}` : '', `visible text: ${ctx.capture.text.trim().length} characters`]));
  }
  return out;
}

/* ------------------------------------------------------------------ techniques (presentation) */

/** Named attack techniques by finding id, for the "Attack technique detected" block. */
export const TECHNIQUES: readonly { re: RegExp; name: string; min?: UrlSeverity }[] = [
  { re: /^(?:sandbox-oauth-consent|oauth-consent-url)$/, name: 'OAuth consent phishing' },
  { re: /^sandbox-device-code$/, name: 'Device code phishing' },
  { re: /^(?:sandbox-oauth-redirect-abuse|oauth-redirect-abuse)$/, name: 'OAuth redirection abuse' },
  { re: /^(?:sandbox-consentfix|oauth-localhost-first-party)$/, name: 'First-party app abuse (ConsentFix)' },
  { re: /^sandbox-cophish$/, name: 'First-party app abuse (CoPhish)' },
  { re: /^sandbox-ms-aitm-clone$/, name: 'Cloned Microsoft sign-in / adversary-in-the-middle' },
  { re: /^sandbox-aitm-(?:gate|proxy|proxy-path|cred-post)$/, name: 'Cloned Microsoft sign-in / adversary-in-the-middle' },
  { re: /^sandbox-(?:clickfix|fake-captcha)$/, name: 'Fake CAPTCHA / ClickFix (paste and run)' },
  { re: /^sandbox-tech-support-scam$/, name: 'Tech-support scam' },
  { re: /^sandbox-brand-(?!title-)[a-z0-9]+$/, name: 'Brand-impersonating credential phishing' },
  { re: /^sandbox-doc-lure$/, name: 'Shared-document / e-signature lure' },
  { re: /^sandbox-fake-update$/, name: 'Fake update / missing font' },
  { re: /^sandbox-prize-lure$/, name: 'Prize or giveaway lure' },
  { re: /^sandbox-qr-only$/, name: 'QR-code lure' },
  // `min`: below that severity the finding is context (a contact form on Formspree, a real dApp's wallet APIs), not a technique.
  { re: /^sandbox-(?:exfil-endpoint|conclusive-telegram-exfil)$/, name: 'Credential exfiltration to a chat bot or webhook', min: 'medium' },
  { re: /^sandbox-(?:wallet-drainer|conclusive-wallet-drainer)$/, name: 'Crypto wallet drainer', min: 'medium' },
  { re: /^sandbox-seed-harvest$/, name: 'Recovery-phrase harvesting' },
  { re: /^sandbox-skimmer$/, name: 'Card skimmer (Magecart)' },
  { re: /^sandbox-keylogger$/, name: 'Keystroke streaming (live harvest)' },
  { re: /^sandbox-webmail-kit$/, name: 'Webmail / VPN credential phishing' },
  { re: /^sandbox-bitb$/, name: 'Browser-in-the-browser' },
  { re: /^sandbox-html-smuggling$/, name: 'HTML smuggling' },
  { re: /^sandbox-scareware-trap$/, name: 'Scareware / browser locker', min: 'medium' },
  { re: /^sandbox-push-lure$/, name: 'Push-notification abuse' },
  { re: /^sandbox-cryptominer$/, name: 'Cryptojacking' },
  { re: /^sandbox-(?:favicon|hotlink)-(?!only-)[a-z0-9]+$/, name: 'Brand-impersonating credential phishing' },
  { re: /^sandbox-prefilled-victim$/, name: 'Personalised (pre-filled) phishing link' },
  { re: /^sandbox-open-redirect$/, name: 'Open-redirect abuse' },
  { re: /^sandbox-tds-chain$/, name: 'Malvertising / traffic-distribution chain', min: 'medium' },
  { re: /^sandbox-fake-shop$/, name: 'Fake shop', min: 'medium' },
  { re: /^sandbox-investment-scam$/, name: 'Investment scam', min: 'medium' },
];
const RANK: Record<UrlSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/** The technique a finding names, or null. Info notes (such as Microsoft's own device-login page) are not techniques. */
export function techniqueOf(s: UrlSignal): string | null {
  if (s.severity === 'info' || s.combination) return null;
  const t = TECHNIQUES.find((x) => x.re.test(s.id));
  return t && (!t.min || RANK[s.severity] >= RANK[t.min]) ? t.name : null;
}

/* ------------------------------------------------------------------ conclusive tier (not part of the ordinary score) */

/**
 * The conclusive-tier finding for one evaluated technique (shared/pageConclusive.ts): `sandbox-conclusive-<t>`
 * (critical) when every required signal matched, else an info `sandbox-partial-<t>` note that names the missing
 * signals. Only analyzePage creates these; PAGE_RULES output never carries a combination.
 */
const COMBINATION_GROUP: Record<string, string | undefined> = { 'device-code': OAUTH_GROUP, 'credential-harvest': CREDENTIAL_GROUP, 'telegram-exfil': CREDENTIAL_GROUP };
export function combinationSignal(c: Combination): UrlSignal {
  const lines = combinationLines(c);
  if (c.conclusive) {
    return { ...sig(conclusiveId(c.technique).replace(/^sandbox-/, ''), 'critical', 'high', `Conclusive: ${c.name}`,
      `Every independent signal this technique needs matched on the same page (${c.signals.map((s) => s.key).join(', ')}). This is the only case in which page evidence alone makes a URL malicious: the verdict comes from the rendered page, not from a threat feed.`,
      lines, COMBINATION_GROUP[c.technique]), combination: c };
  }
  return { ...sig(partialId(c.technique).replace(/^sandbox-/, ''), 'info', 'medium', `Not conclusive: ${c.name} (missing ${c.missing.join(', ')})`,
    `Some of the signals of the conclusive combination matched, but not all of them, so the page stays capped at the ordinary findings. Missing: ${c.signals.filter((s) => !s.matched).map((s) => `${s.key} (${s.label})`).join('; ')}.`,
    lines), combination: c };
}

/* ------------------------------------------------------------------ registry */

export interface PageRule { id: string; title: string; run: (ctx: PageContext) => UrlSignal[] }

export const PAGE_RULES: PageRule[] = [
  { id: 'oauth-consent', title: 'OAuth consent phishing (high-risk scopes for a non-Microsoft app)', run: oauthConsent },
  { id: 'device-code', title: 'Device code phishing', run: deviceCodeLure },
  { id: 'oauth-redirect', title: 'OAuth redirection abuse (Microsoft sign-in that bounces elsewhere)', run: oauthRedirectAbuse },
  { id: 'consentfix', title: 'First-party app abuse: ConsentFix (copy the localhost URL)', run: consentFix },
  { id: 'cophish', title: 'First-party app abuse: CoPhish (Copilot Studio agent consent)', run: coPhish },
  { id: 'ms-clone', title: 'Cloned Microsoft sign-in / adversary-in-the-middle kit', run: msSigninClone },
  { id: 'aitm-gate', title: 'Turnstile / hCaptcha gate in front of a Microsoft sign-in clone', run: aitmGate },
  { id: 'aitm-proxy', title: 'Microsoft sign-in relayed through a third-party host (AiTM proxy)', run: aitmProxy },
  { id: 'aitm-cred-post', title: 'Microsoft sign-in fields posted to the clone’s own host', run: aitmCredentialPost },
  { id: 'credential-forms', title: 'Credential, card and one-time-code forms and where they post', run: credentialForms },
  { id: 'brand', title: 'Brand named on a host the brand does not own', run: brandImpersonation },
  { id: 'lookalike', title: 'Look-alike or homoglyph final host and form destinations', run: lookalikeHosts },
  { id: 'scripts', title: 'Obfuscated or eval-heavy JavaScript', run: obfuscatedScripts },
  { id: 'frames', title: 'Hidden or zero-size frames', run: hiddenFrames },
  { id: 'redirects', title: 'Meta-refresh and in-page redirects', run: clientRedirects },
  { id: 'downloads', title: 'Downloads triggered by the visit', run: forcedDownloads },
  { id: 'wording', title: 'Fake security, tech-support and account-threat wording', run: scamLanguage },
  { id: 'lures', title: 'Fake CAPTCHA / ClickFix, document, update, prize and QR lures', run: phishingLures },
  { id: 'network', title: 'Third-party volume, private addresses and abused TLDs', run: thirdPartyVolume },
  { id: 'exfil', title: 'Telegram, Discord, webhook and form back-end endpoints', run: exfilEndpoints },
  { id: 'favicon', title: 'Brand favicon on a host the brand does not own', run: faviconBrand },
  { id: 'hotlink', title: 'Brand images or scripts hot-linked by a credential page', run: hotlinkedBrandAssets },
  { id: 'free-host', title: 'Credential form on free hosting', run: freeHostLogin },
  { id: 'open-redirect', title: 'Trusted open redirector in the chain', run: openRedirectChain },
  { id: 'tds', title: 'Long multi-site redirect chain (TDS / malvertising)', run: tdsChain },
  { id: 'kit-traces', title: 'Phishing kit file and folder traces', run: kitTraces },
  { id: 'wallet', title: 'Wallet drainer', run: walletDrainer },
  { id: 'seed', title: 'Recovery-phrase harvesting', run: seedHarvest },
  { id: 'miner', title: 'In-browser cryptominer', run: cryptominer },
  { id: 'skimmer', title: 'Card skimmer', run: cardSkimmer },
  { id: 'keylogger', title: 'Keystroke streaming on a credential page', run: keylogger },
  { id: 'webmail', title: 'Webmail, cPanel and VPN look-alikes', run: webmailKit },
  { id: 'anti-analysis', title: 'Anti-analysis and anti-bot code', run: antiAnalysis },
  { id: 'smuggling', title: 'HTML smuggling', run: htmlSmuggling },
  { id: 'scareware', title: 'Full-screen, keyboard and history traps', run: scarewareTrap },
  { id: 'push', title: 'Push-notification lure', run: pushLure },
  { id: 'bitb', title: 'Browser-in-the-browser fake window', run: bitb },
  { id: 'gated', title: 'Cloaking and gated content', run: gated },
  { id: 'prefilled', title: 'Personalised link with the victim’s e-mail', run: prefilledVictim },
  { id: 'fake-shop', title: 'Fake shop', run: fakeShop },
  { id: 'investment', title: 'Investment scam wording', run: investmentScam },
  { id: 'limits', title: 'Capture limits reached', run: captureLimits },
];

/**
 * Runs every rule. Returns the findings and a copy of the capture carrying the identity indicators derived from scripts.
 * A rule that throws on odd input is skipped and reported as an info finding, never allowed to fail the analysis.
 */
export function analyzePage(capture: PageCapture, scripts: ScriptSource[], opts: { serverFinalUrl?: string | null; translation?: PageTranslation | null } = {}): { signals: UrlSignal[]; capture: PageCapture } {
  // Indicators derived from script source are attached here; the sources themselves never leave the Worker.
  const page = capture.page ?? emptyPage();
  const copy: PageCapture = { ...capture, page: { ...page, identity: mergeIdentity(page.identity, identityFromScripts(scripts)) } };
  const parse = (u: string | null) => { if (!u) return null; const r = parseTargetUrl(u); return r.ok ? r.value : null; };
  const tr = opts.translation ?? null;
  const translation: TranslatedWording | null = tr?.status === 'translated' && tr.text ? { text: tr.text, languageName: tr.language.name } : null;
  const ctx: PageContext = { capture: copy, scripts, requested: parse(capture.requestedUrl), final: parse(capture.finalUrl), serverFinalUrl: opts.serverFinalUrl ?? null, translation };
  const signals: UrlSignal[] = [];
  const note = translationNote(tr);
  if (note) signals.push(note);
  for (const rule of PAGE_RULES) {
    try {
      // Ordinary rules can never carry a combination (the conclusive tier is added below, separately).
      signals.push(...rule.run(ctx).map(({ combination: _drop, ...s }) => s));
    } catch {
      signals.push(sig(`rule-error-${rule.id}`, 'info', 'low', `Rule not evaluated: ${rule.title}`, 'The capture had data this rule could not read, so it was skipped.'));
    }
  }
  try {
    signals.push(...evaluateConclusive(ctx, signals).map(combinationSignal));
  } catch {
    signals.push(sig('rule-error-conclusive', 'info', 'low', 'Conclusive combinations not evaluated', 'The capture had data the conclusive-tier check could not read, so only the ordinary, capped findings apply.'));
  }
  const seen = new Set<string>();
  const unique = signals.filter((s) => (seen.has(s.id) ? false : (seen.add(s.id), true)));
  return { signals: sortSignals(firstPartyPage(ctx, unique)), capture: copy };
}

/**
 * Page traits that describe how a page is BUILT (packed scripts, invisible frames, background downloads, a script-driven
 * password field, little visible text). Kits do these things, and so does every large provider's own sign-in page.
 */
const ENGINEERING_TRAITS = new Set(['sandbox-obfuscated-js', 'sandbox-hidden-iframe', 'sandbox-hidden-iframe-tracker', 'sandbox-hidden-iframe-local', 'sandbox-download', 'sandbox-gated', 'sandbox-orphan-inputs', 'sandbox-form-scripted', 'sandbox-anti-analysis', 'sandbox-third-parties', 'sandbox-client-redirect', 'sandbox-meta-refresh']);

/**
 * On a provider's own sign-in or webmail page (FIRST_PARTY_PAGES, the page the browser finally showed), the engineering
 * traits describe the provider's code, not a kit: each is kept for the analyst but lowered to info, and one note says
 * why. Everything about what the page is being USED for still counts: OAuth consent and device-code phishing end on
 * Microsoft's or Google's real page by design (risky scopes, an unverified app, a code to enter), and so do conclusive
 * combinations. The link and its redirects are judged by the URL lookup, not here.
 */
export function firstPartyPage(ctx: Pick<PageContext, 'final' | 'requested'>, signals: UrlSignal[]): UrlSignal[] {
  const host = (ctx.final ?? ctx.requested)?.host?.toLowerCase() ?? '';
  if (!FIRST_PARTY_PAGES.has(host)) return signals;
  let n = 0;
  const lowered = signals.map((s) => {
    if (s.severity === 'info' || !ENGINEERING_TRAITS.has(s.id)) return s;
    n++;
    return { ...s, severity: 'info' as const, detail: `${s.detail} Not scored: this is ${host}, the provider's own page, where this is normal.` };
  });
  if (!n) return signals;
  return [sig('first-party-page', 'info', 'high', `The page is ${host}, the provider's own sign-in / mail page`,
    `The browser ended on ${host}. Its scripts, frames, background requests and script-driven sign-in form are the provider's own, so ${n === 1 ? 'that trait is' : `those ${n} traits are`} shown as information only. What the page asks the visitor to approve (OAuth consent, a device code) is still analysed and still counts. Whether the link that led here is legitimate is answered by the URL lookup and its redirect trace.`,
    [`final page host: ${host}`]), ...lowered];
}

/**
 * The info note about the page's language: which language was machine-translated for the wording rules, or that a
 * non-English page could not be translated (so its wording was not analysed: a visible gap, never a clean result).
 */
export function translationNote(tr: PageTranslation | null): UrlSignal | null {
  if (!tr || tr.status === 'not_needed') return null;
  if (tr.status === 'translated') return sig('translated', 'info', 'high', `Page text machine-translated from ${tr.language.name} for the wording rules`, tr.detail, [`engine: ${tr.engine === 'browser' ? 'browser' : 'Azure Translator'}`, tr.partial ? 'only the first part of the text was translated' : '']);
  return sig('language-not-analysed', 'info', 'high', `Page wording in ${tr.language.name} not analysed: it could not be machine-translated`,
    `${tr.detail} The wording rules read English, so account-threat, lure and scam wording on this page was not checked. Forms, scripts, network and brand checks still ran. This is a gap, not a clean result.`);
}

/** Page findings that are about a credential (password, card or one-time-code) form, by id. */
export const CREDENTIAL_FINDING = /^sandbox-(?:form-(?:cross-site|scripted|insecure|to-ip)|orphan-inputs|brand-(?!title-)[a-z0-9]+|(?:favicon|hotlink)-(?!only-)[a-z0-9]+|bitb|webmail-kit|free-host-login|seed-harvest|prefilled-victim|skimmer|keylogger)$/;

/**
 * Findings that need both the lookup and the capture: a credential form on a domain registered days ago. With the
 * capture it is based on the forms themselves (a password, card or one-time-code field, wherever the form posts);
 * without it, on the credential finding ids above (never on a title-only brand mention or a non-credential form).
 */
export function combinedFindings(lookupSignals: UrlSignal[], pageSignals: UrlSignal[], capture?: PageCapture | null): UrlSignal[] {
  const young = lookupSignals.find((s) => s.id === 'age-new' || s.id === 'age-young');
  if (!young) return [];
  // A credential harvesting page with A and B but not C on the page itself: a domain under 30 days old completes C
  // (the page analysis has no domain age; the URL lookup does). The combination is rebuilt and re-validated.
  const harvest = pageSignals.find((s) => s.id === partialId('credential-harvest'));
  const partial = harvest ? validCombination(harvest.combination) : null;
  const completed: UrlSignal[] = [];
  if (partial && partial.missing.length === 1 && partial.missing[0] === 'C') {
    const c = validCombination({ technique: 'credential-harvest', signals: partial.signals.map((s) => (s.key === 'C' ? { ...s, matched: true, evidence: `the domain is young: ${young.title}` } : s)) });
    if (c?.conclusive) completed.push(combinationSignal(c));
  }
  // The id says what the finding is about; the credential group says it was raised next to a credential field (the
  // personalised-link finding, for one, exists with and without a form).
  const finding = pageSignals.find((s) => CREDENTIAL_FINDING.test(s.id) && (s.group === CREDENTIAL_GROUP || /^sandbox-(?:form-|orphan-|brand-)/.test(s.id)));
  const form = capture?.forms.find(sensitive);
  if (capture ? !form : !finding) return completed;
  const what = finding?.title ?? `${formKind(form!)} form`;
  return [...completed, sig('young-domain-login', young.id === 'age-new' ? 'high' : 'medium', 'high', 'Credential form on a newly registered domain', `${young.title}, and the rendered page asks for credentials (${what}). Legitimate sign-in pages are almost never on domains this young.`, [young.title, what], CREDENTIAL_GROUP)];
}

/**
 * The page findings plus what only the page and the lookup together show (combinedFindings); a technique the lookup's
 * evidence completed replaces its "not conclusive" note. Without the lookup's own findings, so a caller that scores those
 * elsewhere (the phishing link stage) does not count them twice.
 */
export function pageSignalsWithLookup(lookupSignals: UrlSignal[], pageSignals: UrlSignal[], capture?: PageCapture | null): UrlSignal[] {
  const extra = combinedFindings(lookupSignals, pageSignals, capture);
  const completed = new Set(extra.filter((s) => s.id.startsWith('sandbox-conclusive-')).map((s) => s.id.replace('sandbox-conclusive-', 'sandbox-partial-')));
  return [...pageSignals.filter((s) => !completed.has(s.id)), ...extra];
}

/**
 * The URL verdict with the capture folded in: the lookup's findings plus the page findings, deduplicated by id, through
 * the same assessUrl rules (page findings count as local evidence, like the URL heuristics; findings about the same
 * credential form share CREDENTIAL_GROUP and count once).
 */
export function combinedAssessment(lookup: { signals: UrlSignal[]; checked: number; attempted: number }, pageSignals: UrlSignal[], capture?: PageCapture | null): Assessment & { signals: UrlSignal[] } {
  const all = [...lookup.signals, ...pageSignalsWithLookup(lookup.signals, pageSignals, capture)];
  const seen = new Set<string>();
  const signals = sortSignals(all.filter((s) => (seen.has(s.id) ? false : (seen.add(s.id), true))));
  return { ...assessUrl(signals, lookup.checked, lookup.attempted), signals };
}
