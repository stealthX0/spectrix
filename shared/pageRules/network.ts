/**
 * Network and infrastructure rules (pure): exfiltration endpoints, trusted open redirectors and multi-site redirect
 * chains in the load, and the file names of PHP phishing kits.
 */
import { KIT_ACTION_PATH, KIT_LISTING, OPEN_REDIRECTS, REDIRECT_TARGET, TDS_PATH } from './catalogue/kits';
import { registrableOf } from '../phishing/domains';
import { CREDENTIAL_GROUP, hostInList, quote, safeUrl, sig, type PageContext } from './core';
import { isChat } from './exfil';
import { featuresOf, sensitivePage } from './features';
import type { UrlSeverity, UrlSignal } from '../types';

/**
 * Chat bots, webhooks, request bins and hosted form back-ends the page contacted or names. A chat bot or request bin
 * next to a password, card or recovery-phrase field is high; a form back-end on a contact form is low (legitimate
 * sites use them for newsletters); a chat bot only named in a page without such fields (a tutorial) is low.
 */
export function exfilEndpoints(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  const hits = f.exfil;
  if (!hits.length) return [];
  const sensitive = sensitivePage(f);
  const chat = hits.filter(isChat);
  const observedChat = chat.some((h) => h.observed);
  const sev: UrlSeverity = chat.length ? (sensitive ? 'high' : observedChat ? 'medium' : 'low') : sensitive ? 'medium' : 'low';
  const names = [...new Set(hits.map((h) => h.label))].join(', ');
  return [sig('exfil-endpoint', sev, chat.length ? 'high' : 'medium',
    `${sensitive ? 'Sensitive form data can be sent to' : 'The page reports to'} ${names}`,
    `${chat.length ? 'Chat bots and request-capture services are how phishing kits deliver stolen credentials and visitor notifications to the operator.' : 'Hosted form back-ends receive what is typed on behalf of the page owner; legitimate contact forms use them, credential pages should not.'}${hits.some((h) => h.observed) ? ' The browser contacted it while loading the page.' : ' It is named in the page code.'} Bot tokens and webhook secrets are removed from the evidence.`,
    hits.map((h) => `${h.where}: ${h.url}`), sensitive ? CREDENTIAL_GROUP : undefined)];
}

/** The load passed through a well-known redirector (Google, Bing, LinkedIn …) and ended on another site. */
export function openRedirectChain(ctx: PageContext): UrlSignal[] {
  const chain = [ctx.capture.requestedUrl, ...ctx.capture.documents.map((d) => d.url)];
  const end = ctx.capture.finalHost;
  if (!end) return [];
  for (const raw of chain) {
    const u = safeUrl(raw);
    if (!u || !OPEN_REDIRECTS.some((r) => hostInList(u.hostname, [r.host]) && r.path.test(u.pathname))) continue;
    if (!REDIRECT_TARGET.test(`${u.pathname}${u.search}`.slice(1))) continue;
    if (registrableOf(u.hostname) === registrableOf(end)) continue;
    return [sig('open-redirect', 'medium', 'high', `The link passes through a trusted redirector (${u.hostname}) and ends on ${end}`,
      'Open redirectors on well-known domains are used so that the visible link and mail filters see a trusted name while the visitor lands elsewhere.', [raw, `final page: ${ctx.capture.finalUrl ?? end}`])];
  }
  return [];
}

/** A server-side chain through four or more sites, or three with a traffic-distribution path (malvertising, scam rotation). */
export function tdsChain(ctx: PageContext): UrlSignal[] {
  const hops = ctx.capture.documents;
  const parsed = hops.map((d) => ({ d, u: safeUrl(d.url) })).filter((x): x is { d: (typeof hops)[number]; u: URL } => !!x.u);
  const regs = new Set(parsed.map((x) => registrableOf(x.u.hostname) ?? x.u.hostname));
  const tds = parsed.filter((x) => TDS_PATH.test(x.u.pathname + x.u.search));
  if (regs.size < 4 && !(regs.size >= 3 && tds.length)) return [];
  return [sig('tds-chain', regs.size >= 5 || tds.length ? 'medium' : 'low', 'medium', `The visit hopped through ${regs.size} different sites before the final page`,
    `Long redirect chains through ad, tracking and traffic-distribution hosts are how malvertising and scam campaigns rotate landing pages and filter out scanners.${tds.length ? ' At least one hop uses a traffic-distribution (Keitaro-style) path.' : ''}`,
    hops.map((d) => `${d.status ?? '?'} ${d.url}`))];
}

/** PHP kit endpoints on credential forms, directory listings, kit archives and anti-bot files. */
export function kitTraces(ctx: PageContext): UrlSignal[] {
  const ev: string[] = [];
  for (const f of ctx.capture.forms) if (f.actionPath && KIT_ACTION_PATH.test(f.actionPath) && (f.hasPassword || f.hasCard || f.hasOtp)) ev.push(`form posts to ${f.actionHost}${f.actionPath}`);
  const listing = quote(ctx.capture.text.slice(0, 4000), KIT_LISTING);
  if (listing) ev.push(`visible text: ${listing}`);
  if (!ev.length) return [];
  return [sig('kit-traces', listing ? 'medium' : 'low', 'medium', 'Traces of a phishing kit (kit endpoint names, directory listing or anti-bot files)',
    'Kit packages ship with recognisable PHP endpoints and folders. On their own they are weak (many PHP sites use login.php); they support other findings.', ev)];
}
