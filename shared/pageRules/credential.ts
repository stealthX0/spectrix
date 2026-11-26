/**
 * Credential-collection rules (pure): card skimmers, keystroke streaming, generic webmail / hosting-panel / VPN kits,
 * fake shops and investment scams.
 */
import { registrableOf } from '../phishing/domains';
import { WEBMAIL_KITS } from './catalogue/kits';
import { langNote } from './catalogue/lexicon';
import { CREDENTIAL_GROUP, FORM_PROVIDERS, hostInList, pageOf, sig, type PageContext } from './core';
import { isChat } from './exfil';
import { featuresOf } from './features';
import { freePlatformOf } from './hosting';
import { kitTraces } from './network';
import type { UrlSignal } from '../types';

/** A card form with a script that reads card fields and sends data, or an exfiltration endpoint the browser contacted. */
export function cardSkimmer(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  if (!f.card) return [];
  const pageReg = registrableOf(ctx.capture.finalHost);
  const reader = f.apis.find((a) => a.tag === 'input-read' && f.apis.some((b) => b.script === a.script && (b.tag === 'beacon' || b.tag === 'websocket')));
  const s = reader ? ctx.scripts[reader.script] : null;
  const foreign = !!s && !s.inline && registrableOf(s.host) !== pageReg && !hostInList(s.host, FORM_PROVIDERS);
  const exfil = f.exfil.find((h) => h.observed);
  if (!reader && !exfil) return [];
  return [sig('skimmer', foreign || exfil ? 'high' : 'medium', 'medium', 'Card form with a script that reads the fields and sends data elsewhere (skimmer pattern)',
    'Web skimmers (Magecart) add a script to a real checkout that copies card fields as they are typed and beacons them to the attacker. The store may itself be a victim.',
    [reader ? `${reader.label} reads card fields and sends data${foreign ? ' (served from a third-party host)' : ''}` : '', exfil ? `contacted ${exfil.label}: ${exfil.url}` : ''], CREDENTIAL_GROUP)];
}

/**
 * A credential page whose own script listens to keystrokes and streams data out (beacon or WebSocket). Third-party
 * scripts are left out: session-replay and analytics libraries do the same and are a privacy matter, not a kit.
 */
export function keylogger(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  if (!f.credential) return [];
  const pageReg = registrableOf(ctx.capture.finalHost);
  const own = f.apis.find((x) => x.tag === 'key-listener' && f.apis.some((y) => y.script === x.script && (y.tag === 'beacon' || y.tag === 'websocket'))
    && (ctx.scripts[x.script].inline || registrableOf(ctx.scripts[x.script].host) === pageReg));
  if (!own) return [];
  return [sig('keylogger', 'medium', 'medium', 'Credential page that listens to every keystroke and streams data out',
    'Live-harvest kits send each keystroke as it is typed, so even an abandoned sign-in leaks the password; adversary-in-the-middle kits use the same channel to relay MFA codes.', [own.label], CREDENTIAL_GROUP)];
}

/** The product a webmail / hosting-panel / VPN sign-in looks like, by its wording or the real product's field names. */
export function webmailLook(ctx: PageContext): string | null {
  const head = `${ctx.capture.title}\n${ctx.capture.text.slice(0, 2000)}`;
  const names = ctx.capture.forms.flatMap((x) => [...x.inputs.map((i) => i.name ?? ''), ...x.hiddenNames]);
  return WEBMAIL_KITS.find((k) => k.re.test(head) || k.fields?.some((n) => names.includes(n)))?.name ?? null;
}

/**
 * Webmail, cPanel and VPN look-alikes. These run legitimately on every organisation's own domain, so the look alone is
 * never a finding: it needs one more fact (posts elsewhere, kit file names, a free host, the e-mail pre-filled from the
 * link, or an exfiltration endpoint).
 */
export function webmailKit(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  if (!f.credential) return [];
  const kit = webmailLook(ctx);
  if (!kit) return [];
  const host = ctx.capture.finalHost ?? '';
  const platform = freePlatformOf(host);
  const extra = [
    ctx.capture.forms.some((x) => x.crossSite && !hostInList(x.actionHost, FORM_PROVIDERS) && (x.hasPassword || x.hasOtp)) && 'form posts to another site',
    kitTraces(ctx).length > 0 && 'kit file names',
    platform && `free host ${host}`,
    pageOf(ctx).behaviour?.emailPrefilled && 'e-mail pre-filled from the link',
    f.exfil.length > 0 && `sends to ${f.exfil[0].label}`,
  ].filter((x): x is string => typeof x === 'string');
  if (!extra.length) return [];
  return [sig('webmail-kit', extra.length >= 2 ? 'high' : 'medium', 'medium', `${kit} sign-in look-alike with ${extra.join(', ')}`,
    `Generic webmail and VPN sign-ins are the most cloned pages after Microsoft 365, because every organisation has one and users expect it on odd domains. On its own the look is normal; with ${extra.join(' and ')} it matches a kit.`,
    [`look: ${kit}`, ...extra], CREDENTIAL_GROUP)];
}

const CONTACT = /\b(?:contact|about us|impressum|imprint|privacy|terms|legal|returns?|refund|shipping)\b/i;
const CRYPTO_PAY = /\b(?:pay (?:only )?(?:with|in) (?:bitcoin|btc|usdt|crypto|ethereum)|(?:bitcoin|usdt|crypto)(?: payments?)? only|send (?:btc|usdt|eth) to)\b/i;

/** Steep-discount shop wording with a card form, crypto-only payment or no contact / legal pages at all. */
export function fakeShop(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  const deal = f.lex['shop-discount'];
  if (!deal) return [];
  const p = pageOf(ctx);
  const noContact = p.actions.length >= 5 && !p.actions.some((a) => CONTACT.test(a.text));
  const crypto = CRYPTO_PAY.exec(f.corpus);
  const parts = [f.card && 'card form on the page', crypto && 'payment in crypto only', noContact && 'no contact, legal or returns links'].filter((x): x is string => !!x);
  if (!parts.length) return [];
  return [sig('fake-shop', parts.length >= 2 ? 'medium' : 'low', 'medium', `Steep-discount shop with ${parts.join(', ')}`,
    'Fake shops lure with 70–90 % discounts, take a card or crypto payment and never ship. Real stores run sales too; it matters with the other traits.',
    [`wording${langNote(deal)}: ${deal.text}`, ...parts], f.card ? CREDENTIAL_GROUP : undefined)];
}

/** Guaranteed-returns wording next to a sign-up, wallet connection or crypto payment request. */
export function investmentScam(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  const ret = f.lex['invest-returns'];
  if (!ret) return [];
  const crypto = CRYPTO_PAY.exec(f.corpus) || f.has('wallet-connect') || f.exfil.some(isChat);
  const signup = f.credential || f.card;
  return [sig('investment-scam', crypto || signup ? 'medium' : 'low', 'medium', `Guaranteed-returns investment wording${signup ? ' with a sign-up form' : ''}${crypto ? ' and crypto payment' : ''}`,
    'No legitimate investment guarantees returns, let alone daily percentages. Investment and “pig-butchering” scams use this wording to collect deposits that are never paid out.',
    [`wording${langNote(ret)}: ${ret.text}`, signup ? 'asks for an account or card' : '', crypto ? 'asks for crypto or a wallet connection' : ''])];
}
