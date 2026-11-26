/**
 * Conclusive combinations (pure): the narrow tier that may call a page malicious from page evidence alone.
 *
 * It is NOT part of the ordinary score. `evaluateConclusive(ctx)` checks each hard-coded technique of
 * CONCLUSIVE_TECHNIQUES (shared/conclusive.ts) against the structured extraction (visible text in reading order, link
 * and button targets, behaviour flags derived from scripts, the browser-reported host) and returns, per technique, which
 * independent signals matched and the evidence for each. `conclusiveTechniques(ctx)` keeps only the complete ones.
 * analyzePage turns the result into one finding (`sandbox-conclusive-<technique>`, or an info `sandbox-partial-…` note
 * naming the missing signals); assessUrl re-validates it before it may return "malicious".
 *
 * Everything captured is hostile. The host comes from the browser (capture.finalHost, parsed by the WHATWG URL parser,
 * so a Unicode look-alike is punycode and never Microsoft's), never from page text. Nothing on the page can add a
 * signal by assurance wording or remove an ordinary finding; quoted or code-formatted text and quotation marks only
 * decide whether a piece of text may count toward THIS tier (documentation and training pages quote lures that way).
 * A page that evades the tier still gets the ordinary, capped finding. No DOM, no network, no clock.
 */
import { isMicrosoftHost, isMsIdentityHost, parseMsOAuthUrl } from './oauthMs';
import { parseIP } from './ip';
import { analyzeUrlHeuristics, parseTargetUrl } from './url';
import { CONCLUSIVE_TECHNIQUES, validCombination } from './conclusive';
import { emptyPage } from './pageCapture';
import type { PageContext } from './pageRules/core';
import { featuresOf } from './pageRules/features';
import { LEXICON } from './pageRules/catalogue/lexicon';
import { TAKE_TAGS, cryptoBrandOf } from './pageRules/crypto';
import type { Combination, CombinationSignal, UrlSignal } from './types';

/** A conclusive result: the technique, its matching signals and the evidence per signal. */
export interface ConclusiveFinding { technique: string; name: string; signals: { key: string; label: string; evidence: string }[] }

const EXCERPT = 160;
/** Reading-order distance (characters of visible text) within which B, C and the text parts of D must sit. */
export const CONCLUSIVE_WINDOW = 400;

/**
 * Device user code (signal B). Microsoft documents `user_code` only as "a short string shown to the user"; every
 * Microsoft example (Entra device-code docs and Q&A sample "XXXR9P379", MSAL sample output "XXXXXXXXX", Azure CLI
 * "enter the code XXXXXXXXX") is nine upper-case letters and digits. The narrowest pattern that fits: exactly nine
 * characters A-Z / 0-9, standing alone (not part of a URL, word, path or parameter), with at least one letter and at
 * least one digit (so all-caps words such as IMPORTANT never count). An all-letter or all-digit code is missed: the
 * page then gets the ordinary capped finding. The extraction's quotedCodes uses the same shape.
 */
export const DEVICE_USER_CODE = /(?<![\w\-/.=?&#%@+])[A-Z0-9]{9}(?![\w\-/=?&#%@+])/g;
const isCode = (t: string): boolean => /[A-Z]/.test(t) && /\d/.test(t);

/** A device-login reference in text, not preceded by another host label (evil-microsoft.com, x.microsoft.com.evil). */
const DEVICE_REF_TEXT = /(?<![\w.\-=/@%])(?:https?:\/\/)?(?:www\.)?microsoft\.com\/(?:[a-z]{2}-[a-z]{2}\/)?devicelogin\b|(?<![\w.\-=/@%])(?:https?:\/\/)?aka\.ms\/devicelogin\b|(?<![\w.\-=/@%])(?:https?:\/\/)?login\.microsoftonline\.com\/[\w.-]{1,80}\/oauth2\/deviceauth\b/gi;
/** An instruction to go there and enter it, on the same line as the reference. */
const INSTRUCTION = /\b(?:enter|paste|type|input|go to|visit|open|navigate to|head to|sign in at|click)\b/i;

const COPY_CONTROL = /^\s*(?:copy|copy (?:the |this |your )?(?:code|device code)|copy to clipboard|click to copy|tap to copy)\s*$/i;
/** A running timer: a clock (m:ss) next to expiry or remaining wording. A static "expires in 15 minutes" does not count. */
const LIVE_COUNTDOWN = /\b(?:expires?|expiring|valid|remaining|time left|left)\b[^.\n]{0,40}?\b\d{1,2}:\d{2}\b|\b\d{1,2}:\d{2}\b[^.\n]{0,20}?\b(?:remaining|left)\b/i;
/** Access gating: the code is presented as the key to a document, meeting or the visitor's identity check. */
const ACCESS_GATING = /\b(?:enter|use|type|input)\s+(?:this|the|your|the following|below)?\s*(?:code|security code|verification code|access code)\b[^.\n]{0,40}?\bto\s+(?:view|access|open|download|read|join|unlock|see|review|continue to)\b|\bverify your identity to\s+(?:view|access|open|continue|join|read|download)\b|\bto\s+(?:view|access|open|read|download|unlock)\s+(?:the|this|your)\s+(?:shared\s+)?(?:document|file|message|invoice|voicemail|fax|folder)\b[^.\n]{0,60}?\b(?:enter|code)\b|\bto join the (?:meeting|call|teams meeting)\b[^.\n]{0,60}?\b(?:enter|code)\b/i;

const clip = (s: string, n = EXCERPT): string => { const t = s.replace(/\s+/g, ' ').trim(); return t.length > n ? `${t.slice(0, n - 1)}…` : t; };
const around = (text: string, i: number, len: number, n = EXCERPT): string => {
  const pad = Math.max(0, Math.floor((n - len) / 2));
  const start = Math.max(0, i - pad);
  return clip(`${start > 0 ? '…' : ''}${text.slice(start, i + len + pad)}`, n);
};
const norm = (s: string): string => s.replace(/\s+/g, ' ').trim().toLowerCase();

/** True when position `i` of `text` is inside quotation marks opened earlier on the same line. */
function inQuotes(text: string, i: number): boolean {
  const lineStart = Math.max(text.lastIndexOf('\n', i - 1) + 1, i - 300);
  const before = text.slice(lineStart, i);
  const open = (before.match(/[“«„‘]/g) ?? []).length - (before.match(/[”»’]/g) ?? []).length;
  const straight = (before.match(/"/g) ?? []).length;
  return open > 0 || straight % 2 === 1;
}

/** True when the phrase is (part of) a visible code / pre / blockquote / q text. */
const inQuotedElement = (phrase: string, quoted: readonly string[]): boolean => {
  const p = norm(phrase);
  return p.length >= 6 && quoted.some((q) => norm(q).includes(p));
};

interface Window { start: number; end: number; text: string }

/**
 * Context only, never a required signal: does the page tell the visitor to go to Microsoft's device login (a reference
 * with an instruction, or a visible link/button to the device-login page)? Used to decide whether a page without a
 * code is about device login at all, so the "missing B" note is shown there and not on every page with a countdown.
 */
function deviceLoginReference(ctx: PageContext, text: string, win: Window | null, quoted: readonly string[]): string | null {
  const scope = win ? win.text : text;
  const offset = win ? win.start : 0;
  for (const m of scope.matchAll(DEVICE_REF_TEXT)) {
    const at = offset + (m.index ?? 0);
    const lineStart = text.lastIndexOf('\n', at - 1) + 1;
    const lineEnd = text.indexOf('\n', at); const line = text.slice(lineStart, lineEnd === -1 ? text.length : lineEnd);
    if (!INSTRUCTION.test(line) || inQuotes(text, at) || inQuotedElement(line.slice(0, 200), quoted)) continue;
    return `text: “${around(text, at, m[0].length)}”`;
  }
  for (const a of (ctx.capture.page ?? emptyPage()).actions) {
    if (!a.visible || !a.target) continue;
    const p = parseMsOAuthUrl(a.target);
    if (!p || (p.endpoint !== 'devicelogin' && p.endpoint !== 'deviceauth')) continue;
    const label = a.text.trim();
    // Scoped: the control's own text must sit next to the code in reading order (or no code to scope by).
    if (win && (label.length < 2 || !win.text.toLowerCase().includes(label.toLowerCase()))) continue;
    return `${a.kind === 'link' ? 'link' : 'button'} “${clip(label || '(no text)', 60)}” → ${p.host}${new URL(p.url).pathname}`;
  }
  return null;
}

/** C in a window: copy control, live countdown, auto-opened identity page, or access-gating wording. */
function signalC(ctx: PageContext, text: string, win: Window | null, quoted: readonly string[]): string | null {
  const page = ctx.capture.page ?? emptyPage();
  const scope = win ? win.text : text;
  const offset = win ? win.start : 0;
  const parts: string[] = [];
  const copy = page.actions.find((a) => a.visible && COPY_CONTROL.test(a.text) && (!win || scope.toLowerCase().includes(a.text.trim().toLowerCase())));
  if (copy) parts.push(`copy button “${clip(copy.text, 40)}” next to the code`);
  const cd = LIVE_COUNTDOWN.exec(scope);
  if (cd && !inQuotes(text, offset + cd.index) && !inQuotedElement(cd[0], quoted)) parts.push(`live countdown: “${around(text, offset + cd.index, cd[0].length, 100)}”`);
  if (page.identity.opensIdentityWindow || page.identity.navigatesToIdentity) parts.push('script opens or navigates to the Microsoft sign-in page');
  const gate = ACCESS_GATING.exec(scope);
  if (gate && !inQuotes(text, offset + gate.index) && !inQuotedElement(gate[0], quoted)) parts.push(`access gating: “${around(text, offset + gate.index, gate[0].length)}”`);
  return parts.length ? parts.join(' · ') : null;
}

/** Device-code lure: A non-Microsoft host, B real-format code, C pretext or pressure next to the code. */
function deviceCode(ctx: PageContext): Combination | null {
  const def = CONCLUSIVE_TECHNIQUES['device-code'];
  const host = ctx.capture.finalHost;
  const page = ctx.capture.page ?? emptyPage();
  const quoted = Array.isArray(page.quoted) ? page.quoted : [];
  const quotedCodes = new Set(Array.isArray(page.quotedCodes) ? page.quotedCodes : []);
  const text = ctx.capture.text ?? '';

  const a = host && !isMicrosoftHost(host) && !isMsIdentityHost(host) ? `browser-reported host ${host} is not operated by Microsoft` : null;

  // B candidates: real-format codes in the visible text, not shown as code/quotation, not inside quotation marks.
  const candidates: { code: string; win: Window }[] = [];
  for (const m of text.matchAll(DEVICE_USER_CODE)) {
    if (candidates.length >= 20) break;
    const code = m[0];
    const i = m.index ?? 0;
    if (!isCode(code) || quotedCodes.has(code) || quoted.some((q) => q.includes(code)) || inQuotes(text, i)) continue;
    const start = Math.max(0, i - CONCLUSIVE_WINDOW);
    const end = Math.min(text.length, i + code.length + CONCLUSIVE_WINDOW);
    candidates.push({ code, win: { start, end, text: text.slice(start, end) } });
  }

  // The first candidate whose window carries C (B and C must be in ONE window), else the first candidate.
  let best: { b: string; c: string | null } | null = null;
  for (const { code, win } of candidates) {
    const c = signalC(ctx, text, win, quoted);
    if (!best || (c && !best.c)) best = { b: `displayed code ${code}: “${around(text, win.start + win.text.indexOf(code), code.length)}”`, c };
    if (c) break;
  }
  const b = best?.b ?? null;
  // Without a code, C is looked for page-wide, only to say what is missing (B is required, so never conclusive).
  const c = best ? best.c : signalC(ctx, text, null, quoted);

  const matched = [a, b, c];
  const count = matched.filter(Boolean).length;
  if (count < 2) return null;
  // Without a code, report the missing B only on a page that points to Microsoft's device login.
  if (!b && !deviceLoginReference(ctx, text, null, quoted)) return null;
  const signals: CombinationSignal[] = def.required.map((r, i) => ({ key: r.key, label: r.label, matched: !!matched[i], evidence: matched[i] ?? null }));
  return validCombination({ technique: 'device-code', signals });
}

/*
 * ConsentFix is deliberately NOT in the conclusive tier. Its tightest page-only combination (verified first-party
 * client + localhost redirect_uri + "copy the address bar URL" + a paste target, on a non-Microsoft host) is also
 * exactly what legitimate developer documentation for the Azure CLI / VS Code sign-in and localhost OAuth tutorials
 * show, and the instruction wording cannot be scoped to an access-gating pretext the way a device code can. It stays
 * capped (shared/pageAnalysis.ts consentFix).
 */

/** URL-heuristic ids that mean "this host imitates a brand": homographs, character swaps, a brand name in the host or on an odd TLD. */
const LOOKALIKE_ID = /^(?:homograph-mixed|homograph-skeleton|squat-[a-z0-9]+|brand-[a-z0-9]+|brand-tld-[a-z0-9]+)$/;
const lookalikeOf = (url: string | null): UrlSignal | null => {
  if (!url) return null;
  const p = parseTargetUrl(url);
  return p.ok ? analyzeUrlHeuristics(p.value).find((s) => LOOKALIKE_ID.test(s.id)) ?? null : null;
};

/**
 * Credential harvesting page: A the page wears a brand on a domain that brand does not operate (the credential variant
 * of the brand rule, `sandbox-brand-<x>`, which already excludes official domains and "Sign in with …" buttons) or the
 * browser-reported host is a look-alike; B a password or one-time-code field; C what is typed goes somewhere suspicious
 * from THAT form: another site that is not a known identity or payment provider (the high `sandbox-form-cross-site`),
 * a raw IP, plain HTTP, an explicit javascript:/data: action, or a look-alike destination host. A young domain also
 * completes C, but domain age comes from the URL lookup, so combinedFindings adds it (shared/pageAnalysis.ts).
 *
 * Deliberately NOT C: a password field outside any form (single-page apps do that), a form posting to Microsoft, Okta,
 * Google, Stripe and the other providers in FORM_PROVIDERS (single sign-on), and a page that only names a brand in its
 * text. A card-only form is not B (payment pages are a different pattern). Everything else stays capped.
 */
function credentialHarvest(ctx: PageContext, ordinary: readonly UrlSignal[]): Combination | null {
  const def = CONCLUSIVE_TECHNIQUES['credential-harvest'];
  const brand = ordinary.find((s) => /^sandbox-brand-(?!title-)[a-z0-9]+$/.test(s.id) && s.severity === 'high');
  const look = lookalikeOf(ctx.capture.finalUrl);
  const a = brand ? `${brand.title}` : look ? `browser-reported host ${ctx.capture.finalHost}: ${look.title}` : null;

  const forms = ctx.capture.forms.filter((f) => f.hasPassword || f.hasOtp);
  const kind = (f: (typeof forms)[number]) => [f.hasPassword && 'password', f.hasOtp && 'one-time-code'].filter(Boolean).join(' + ');
  const b = forms.length ? `${kind(forms[0])} field${forms[0].real ? ' in a form' : ' on the page'} (inputs: ${forms[0].inputs.map((i) => i.type).join(', ') || 'none'})` : null;

  const collector = ordinary.filter((s) => s.id === 'sandbox-form-cross-site' && s.severity === 'high');
  let c: string | null = null;
  for (const f of forms) {
    const parts: string[] = [];
    if (f.real && f.scriptedAction) parts.push('the form action is a script (javascript:/data:), so the destination is hidden');
    else if (f.crossSite && f.actionHost && collector.some((s) => s.title.includes(`(${f.actionHost})`))) parts.push(`the form posts to another site, ${f.actionHost}, which is not a known sign-in or payment provider`);
    if (f.actionUrl?.startsWith('http:')) parts.push('the form submits over plain HTTP');
    if (f.actionHost && parseIP(f.actionHost)) parts.push(`the form posts to a raw IP address (${f.actionHost})`);
    const dest = f.crossSite ? lookalikeOf(f.actionUrl) : null;
    if (dest) parts.push(`the form destination ${f.actionHost} imitates a brand (${dest.title})`);
    if (parts.length) { c = `${kind(f)} form: ${parts.join('; ')}`; break; }
  }

  const matched = [a, b, c];
  if (matched.filter(Boolean).length < 2 || !b) return null; // without a credential field this is not about credentials at all
  const signals: CombinationSignal[] = def.required.map((r, i) => ({ key: r.key, label: r.label, matched: !!matched[i], evidence: matched[i] ? clip(matched[i]!, 300) : null }));
  return validCombination({ technique: 'credential-harvest', signals });
}

/**
 * Credential exfiltration to a Telegram bot: A a password, card, one-time-code or recovery-phrase field; B page code, a
 * form, a link or a recorded request targets the Telegram Bot API with a bot token (the token is redacted to the bot id
 * before it reaches any evidence); C the script that names the bot also reads a credential field, or the field cannot
 * leave any other way (it is outside a form, the form action is a script, or the form posts to Telegram itself).
 *
 * Not C: a field in an ordinary same-site form on a page that merely links to a Telegram channel or names a bot in an
 * unrelated script (support widgets). Without B nothing is reported.
 */
function telegramExfil(ctx: PageContext): Combination | null {
  const f = featuresOf(ctx);
  const def = CONCLUSIVE_TECHNIQUES['telegram-exfil'];
  const fields = ctx.capture.forms.filter((x) => x.hasPassword || x.hasCard || x.hasOtp);
  const kind = (x: (typeof fields)[number]) => [x.hasPassword && 'password', x.hasCard && 'card', x.hasOtp && 'one-time code'].filter(Boolean).join(' + ');
  const a = fields.length ? `${kind(fields[0])} field` : f.seedInputs ? `${f.seedInputs} recovery-word fields` : null;
  const tg = f.exfil.filter((h) => h.kind === 'telegram' && /\/bot\d{5,12}:/.test(h.url));
  const reader = tg.find((h) => h.script !== undefined && f.apis.some((x) => x.script === h.script && x.tag === 'input-read'));
  const hit = reader ?? tg[0];
  const b = hit ? `${hit.where}: ${hit.url}` : null;
  const noDest = fields.find((x) => !x.real || x.scriptedAction || x.actionHost === 'api.telegram.org');
  const c = reader ? `${reader.where} reads a credential field and names the bot`
    : noDest ? (noDest.actionHost === 'api.telegram.org' ? 'the form posts straight to the Telegram Bot API' : `the ${kind(noDest)} field has no form destination: only page script can send it`)
    : f.seedInputs && !fields.length && tg.length ? 'the recovery-word fields have no form destination of their own' : null;
  const matched = [a, b, c];
  if (!b || matched.filter(Boolean).length < 2) return null;
  const signals: CombinationSignal[] = def.required.map((r, i) => ({ key: r.key, label: r.label, matched: !!matched[i], evidence: matched[i] ? clip(matched[i]!, 300) : null }));
  return validCombination({ technique: 'telegram-exfil', signals });
}

/**
 * Crypto wallet drainer: A an approval / Permit2 / Seaport or typed-data signature request in page code; B a
 * wallet-connect prompt; C a claim, airdrop or wallet-validation lure in the visible text, not inside quotation marks
 * or code/blockquote text (security blogs and tutorials quote drainer lures); D a crypto brand in the title, site name
 * or first headings on a host that brand does not operate (browser-reported host).
 *
 * A real dApp has A and B on its own domain; it is reported as partial only when C or D is also present.
 */
function walletDrainerCombo(ctx: PageContext): Combination | null {
  const f = featuresOf(ctx);
  const def = CONCLUSIVE_TECHNIQUES['wallet-drainer'];
  const page = ctx.capture.page ?? emptyPage();
  const quoted = Array.isArray(page.quoted) ? page.quoted : [];
  const take = TAKE_TAGS.filter((t) => f.has(t));
  const a = take.length ? `${f.apis.find((x) => take.includes(x.tag))!.label}: ${take.join(', ')}` : null;
  const connect = f.apis.find((x) => x.tag === 'wallet-connect' || x.tag === 'solana-sign');
  const b = connect ? `${connect.label} asks to connect a wallet` : null;
  let c: string | null = null;
  const text = f.corpus;
  for (const re of Object.values(LEXICON.claim)) {
    const m = re ? new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`) : null;
    for (const hit of m ? text.matchAll(m) : []) {
      const i = hit.index ?? 0;
      if (inQuotes(text, i) || inQuotedElement(hit[0], quoted)) continue;
      c = `lure: “${around(text, i, hit[0].length)}”`;
      break;
    }
    if (c) break;
  }
  const brand = cryptoBrandOf(ctx);
  const d = brand ? `presents itself as ${brand} on ${ctx.capture.finalHost}` : null;
  const matched = [a, b, c, d];
  if (matched.filter(Boolean).length < 2 || !(c || d)) return null;
  const signals: CombinationSignal[] = def.required.map((r, i) => ({ key: r.key, label: r.label, matched: !!matched[i], evidence: matched[i] ? clip(matched[i]!, 300) : null }));
  return validCombination({ technique: 'wallet-drainer', signals });
}

type Evaluator = (ctx: PageContext, ordinary: readonly UrlSignal[]) => Combination | null;
const EVALUATORS: readonly Evaluator[] = [deviceCode, credentialHarvest, telegramExfil, walletDrainerCombo];

/**
 * Every conclusive technique's evaluation on this page: complete ones and partial ones (two or more signals).
 * `ordinary` is what the page rules found on the same capture (some techniques are built from those findings).
 */
export function evaluateConclusive(ctx: PageContext, ordinary: readonly UrlSignal[] = []): Combination[] {
  return EVALUATORS.map((e) => e(ctx, ordinary)).filter((c): c is Combination => !!c);
}

/** Only the complete combinations: the technique, its matching signals and the evidence per signal. */
export function conclusiveTechniques(ctx: PageContext, ordinary: readonly UrlSignal[] = []): ConclusiveFinding[] {
  return evaluateConclusive(ctx, ordinary).filter((c) => c.conclusive).map((c) => ({
    technique: c.technique, name: c.name, signals: c.signals.map((s) => ({ key: s.key, label: s.label, evidence: s.evidence ?? '' })),
  }));
}
