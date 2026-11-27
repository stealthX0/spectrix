/**
 * Behaviour rules (pure): what the page's code does to the visitor or to analysts (anti-analysis, traps, smuggled
 * downloads, push-notification lures) and what the extraction's behaviour block saw on the rendered page (fake browser
 * windows, challenge-only pages, the visitor's e-mail carried in the link). Booleans and counts only: no value typed, no
 * e-mail address, no script body ever reaches the evidence.
 */
import { SIGNIN_HOSTS } from './catalogue/kits';
import { scamHits } from './catalogue/lexicon';
import { CREDENTIAL_GROUP, pageOf, sig, type PageContext } from './core';
import { featuresOf } from './features';
import type { ApiTag } from './scriptApis';
import type { UrlSeverity, UrlSignal } from '../types';

const ANTI: readonly ApiTag[] = ['debugger-loop', 'devtools-trap', 'key-block', 'contextmenu-block', 'webdriver-check'];
const ANTI_LABEL: Partial<Record<ApiTag, string>> = { 'debugger-loop': 'debugger trap', 'devtools-trap': 'developer-tools detection', 'key-block': 'F12 / view-source key blocking', 'contextmenu-block': 'right-click blocking', 'webdriver-check': 'automated-browser check' };

export function antiAnalysis(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  const hit = ANTI.filter((t) => f.has(t));
  const ev = hit.map((t) => `${ANTI_LABEL[t]}: ${f.apis.find((a) => a.tag === t)!.label}`);
  if (pageOf(ctx).behaviour?.contextMenuBlocked && !hit.includes('contextmenu-block')) { hit.push('contextmenu-block'); ev.push('right-click blocking: set on the document'); }
  if (!hit.length) return [];
  const sev: UrlSeverity = hit.length >= 3 || (hit.length >= 2 && (f.credential || f.card)) ? 'medium' : 'low';
  return [sig('anti-analysis', sev, 'medium', `The page tries to stop inspection (${hit.map((t) => ANTI_LABEL[t]).join(', ')})`,
    'Blocking right-click, F12 and view-source, trapping the debugger or checking for an automated browser protects a kit from analysts and scanners. A few legitimate sites block right-click; several of these together are a kit habit.', ev)];
}

export function htmlSmuggling(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  const b = pageOf(ctx).behaviour;
  const build = f.has('blob-download') || f.has('ms-save-blob') || (b?.blobDownloads ?? 0) > 0;
  const payload = f.has('embedded-pe') ? 'a Windows executable' : f.has('embedded-archive') ? 'a ZIP, RAR or 7z archive' : null;
  if (!build || !payload) return [];
  return [sig('html-smuggling', 'high', 'high', `HTML smuggling: the page assembles ${payload} in the browser and offers it as a download`,
    'The file is built from data inside the page, so network scanners and mail gateways never see it travel. This is a common first stage for malware loaders.',
    [...f.apis.filter((a) => ['blob-download', 'ms-save-blob', 'embedded-pe', 'embedded-archive'].includes(a.tag)).map((a) => `${a.tag}: ${a.label}`), (b?.blobDownloads ?? 0) > 0 ? `${b!.blobDownloads} blob: / data: download link(s) on the page` : ''])];
}

/**
 * Full screen, keyboard lock, leave blocking and history flooding. One of them alone is ordinary (video players go full
 * screen, editors warn before leaving) and is not reported; with tech-support scam wording any of them is high.
 */
export function scarewareTrap(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  const b = pageOf(ctx).behaviour;
  const traps = new Set<string>((['fullscreen', 'keyboard-lock', 'beforeunload', 'history-flood'] as const).filter((t) => f.has(t)));
  if (b?.fullscreen) traps.add('fullscreen');
  if ((b?.historyLength ?? 0) > 10) traps.add('history-flood');
  const list = [...traps];
  const scare = scamHits(ctx.capture.text, ctx.translation);
  if (!list.length || (list.length < 2 && !scare.length)) return [];
  const sev: UrlSeverity = scare.length ? 'high' : list.length >= 3 ? 'medium' : 'low';
  return [sig('scareware-trap', sev, 'medium', `The page tries to trap the visitor (${list.join(', ')})${scare.length ? ' behind a fake alert' : ''}`,
    'Tech-support scams go full screen, lock the keyboard, block leaving and flood the history so the Back button stops working, to make the fake alarm feel real.',
    [...list.map((t) => `trap: ${t}${t === 'history-flood' && b?.historyLength ? ` (history length ${b.historyLength})` : ''}`), ...scare.slice(0, 2).map((s) => s.ev)])];
}

export function pushLure(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  const allow = f.lex['allow-notifications'];
  if (!f.has('notification') || !allow) return [];
  return [sig('push-lure', 'medium', 'high', 'Fake check that asks to “Allow” notifications',
    '“Click Allow to confirm you are not a robot” tricks visitors into subscribing to push notifications, which then deliver scam and malware ads straight to the desktop.',
    [`wording${f.note(allow)}: ${allow.text}`, `${f.apis.find((a) => a.tag === 'notification')!.label} requests notification permission`])];
}

/** Browser-in-the-browser: a fake pop-up window with a drawn address bar showing a real sign-in host. */
export function bitb(ctx: PageContext): UrlSignal[] {
  const bars = (pageOf(ctx).behaviour?.urlBars ?? []).filter((b) => b.windowLike && SIGNIN_HOSTS.test(b.text));
  const host = ctx.capture.finalHost;
  if (!bars.length || !host || SIGNIN_HOSTS.test(`${host}/`) || SIGNIN_HOSTS.test(ctx.capture.finalUrl ?? '')) return [];
  return [sig('bitb', 'high', 'high', `Fake pop-up window showing ${bars[0].text} in a drawn address bar`,
    `The page draws its own “browser window” with a trusted sign-in address in a fake address bar, but it is part of ${host}. Browser-in-the-browser kits use this to make a credential form look like a genuine Google or Microsoft pop-up.`,
    bars.map((b) => `address bar text: ${b.text}`), CREDENTIAL_GROUP)];
}

/** The page shows little but a challenge widget, or scripts check for automation / the visitor's IP before showing content. */
export function gated(ctx: PageContext): UrlSignal[] {
  const b = pageOf(ctx).behaviour;
  const f = featuresOf(ctx);
  const thin = ctx.capture.text.trim().length < 400;
  const parts: string[] = [];
  if (b?.captcha.length && thin && !f.credential) parts.push(`only a challenge widget is shown (${b.captcha.join(', ')})`);
  if (f.has('webdriver-check')) parts.push('script checks for an automated browser');
  if (f.has('ip-lookup')) parts.push('script looks up the visitor’s IP or location');
  if (thin && (b?.htmlChars ?? 0) > 200_000) parts.push(`large page (${b!.htmlChars} characters of HTML) with almost no visible text`);
  if (!parts.length) return [];
  // A challenge page with a bot check is how Cloudflare and other CDNs protect ordinary sites: low. An IP / location
  // lookup on top (geo-fencing), or three traits together, is how kits choose whom to show the real page.
  const sev: UrlSeverity = parts.length >= 3 || (parts.length >= 2 && f.has('ip-lookup')) ? 'medium' : 'low';
  return [sig('gated', sev, 'medium', 'The page hides its content behind a check (possible cloaking)',
    'Kits show a CAPTCHA, a blank page or a harmless decoy to scanners, bots and visitors from the wrong country, and the real page only to targets. The capture may not show what a victim sees; open it in the URL Sandbox live view to interact.', parts)];
}

/** The victim's e-mail address travels in the link and is filled into the page: a personalised phishing link. */
export function prefilledVictim(ctx: PageContext): UrlSignal[] {
  const b = pageOf(ctx).behaviour;
  if (!b?.emailInUrl || !(b.emailPrefilled || b.emailShown)) return [];
  const f = featuresOf(ctx);
  return [sig('prefilled-victim', f.credential ? 'high' : 'medium', 'high', `Personalised link: the e-mail address in the URL is ${b.emailPrefilled ? 'pre-filled into the form' : 'shown on the page'}`,
    'Targeted kits carry the recipient’s address in the link (often base64 in the fragment, which never reaches the server logs) and pre-fill it so only the password is left to type. The address itself is not stored by Spectrix.',
    [b.emailPrefilled ? 'address from the URL pre-filled into a field' : 'address from the URL shown in the page text', f.credential ? 'next to a password field' : ''], f.credential ? CREDENTIAL_GROUP : undefined)];
}
