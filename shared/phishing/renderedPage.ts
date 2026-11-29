/**
 * Rendered-page analysis for the phishing investigation, only when the analyst ticked "Visit the links (active scan)":
 * a remote browser (Browserless, through the existing
 * /api/url/sandbox/capture endpoint, which closes the browser as soon as the page data is back) loads at most
 * RENDER_MAX pages per message, chosen in this order:
 *   1. the top-ranked URL found inside the attachments,
 *   2. the sender's domain (abcd@xyz.com → https://xyz.com/),
 *   3. the top-ranked link in the message body.
 * Each of them also gets a full URL Intelligence lookup in the link stage. Only the page analysis is used here: the
 * rendered page's signals become findings and a verdict line; nothing else of the capture is kept or shown.
 * Pure: no DOM, no network, no clock.
 */
import { combinationLines, conclusiveOf, isConclusiveSignal } from '../conclusive';
import { CREDENTIAL_GROUP, pageSignalsWithLookup } from '../pageAnalysis';
import type { SandboxCaptureResult } from '../pageCapture';
import type { UrlSeverity, UrlSignal } from '../types';
import { parseTargetUrl } from '../url';
import { check, makeFinding } from './findings';
import type { CheckResult, Finding, Severity } from './types';
import { isMessageSource } from './links';
import { canonicalKey, type RankedLink } from './urlTriage';

/** Pages rendered per message. */
export const RENDER_MAX = 4;
/** Browsers at once: Browserless's free plan runs 2 concurrent sessions; the third starts when one has ended. */
export const RENDER_CONCURRENCY = 2;

export type RenderRole = 'attachment' | 'sender' | 'address' | 'body';
export interface RenderTarget { role: RenderRole; url: string }
export const ROLE_LABEL: Record<RenderRole, string> = { attachment: 'top attachment link', sender: 'sender domain', address: 'Reply-To / contact domain', body: 'top message link' };

const keyOf = (url: string): string | null => { const p = parseTargetUrl(url); return p.ok ? canonicalKey(p.value) : null; };

/**
 * The pages to render, in priority order, from the link stage's ranking: the attachment link `attachmentTop` (matched
 * through the same normalisation the triage uses), the link with source "sender", the best-ranked Reply-To or contact
 * address domain at another organisation ("reply_to" / "mailto"), and the best-ranked link from the body (a real link in
 * the message, not an attachment). A URL is rendered once even if it fills two roles.
 */
export function pickRenderTargets(ranked: Pick<RankedLink, 'url' | 'sources'>[], attachmentTop: string | null): RenderTarget[] {
  const out: RenderTarget[] = [];
  const take = (role: RenderRole, url: string | undefined) => { if (url && !out.some((t) => t.url === url) && out.length < RENDER_MAX) out.push({ role, url }); };
  const want = attachmentTop ? keyOf(attachmentTop) : null;
  take('attachment', want ? ranked.find((l) => keyOf(l.url) === want)?.url : undefined);
  take('sender', ranked.find((l) => l.sources.includes('sender'))?.url);
  take('address', ranked.find((l) => l.sources.includes('reply_to') || l.sources.includes('mailto'))?.url);
  take('body', ranked.find((l) => l.sources.some((s) => isMessageSource(s) && s !== 'attachment'))?.url);
  return out;
}

/** How one page render ended: a capture result, or a step that never reached Browserless (with the reason). */
export type RenderOutcome =
  | { status: 'done'; result: SandboxCaptureResult }
  | { status: 'skipped' | 'failed'; reason: string };

const SEV: Record<UrlSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const worst = (list: UrlSignal[]): UrlSeverity => list.reduce<UrlSeverity>((m, s) => (SEV[s.severity] > SEV[m] ? s.severity : m), 'info');
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** The rendered page's verdict in one line. */
export function renderVerdict(signals: UrlSignal[]): { label: 'malicious' | 'suspicious' | 'no findings'; text: string } {
  const real = signals.filter((s) => s.severity !== 'info');
  const cred = real.some((s) => s.group === CREDENTIAL_GROUP);
  const w = worst(real);
  if (SEV[w] >= SEV.high) return { label: 'malicious', text: cred ? 'credential form on the rendered page' : `${real.length} phishing trait${real.length === 1 ? '' : 's'} on the rendered page` };
  if (real.length) return { label: 'suspicious', text: `${real.length} suspicious trait${real.length === 1 ? '' : 's'} on the rendered page` };
  return { label: 'no findings', text: 'no phishing traits on the rendered page (not proof of safety)' };
}

/**
 * Findings and the check row for one rendered page. `lookupSignals` are the URL lookup's findings for the same link
 * (scored by the link stage, not here): they only add what the page and the lookup show together, such as a credential
 * page on a domain registered days ago, which can complete a conclusive combination.
 */
export function renderResult(t: RenderTarget, o: RenderOutcome, lookupSignals: UrlSignal[] = []): { findings: Finding[]; check: CheckResult } {
  const id = `urls.render.${t.role}`;
  const label = `Rendered page (${ROLE_LABEL[t.role]})`;
  if (o.status !== 'done') return { findings: [], check: check(id, 'urls', label, o.status, null, clip(`${t.url}: ${o.reason}`, 400)) };
  const r = o.result;
  if (r.status !== 'captured') return { findings: [], check: check(id, 'urls', label, r.status === 'failed' ? 'failed' : 'skipped', r.status === 'busy' ? 'browser busy' : null, clip(`${t.url}: ${r.reason ?? 'not captured'}`, 400)) };

  const pageSignals = lookupSignals.length ? pageSignalsWithLookup(lookupSignals, r.signals, r.capture) : r.signals;
  const real = pageSignals.filter((s) => s.severity !== 'info');
  // A conclusive combination (every independent signal of a hard-coded technique on the same page, re-validated here)
  // is the one page result that may call a link malicious by itself, as it does in URL Intelligence and the URL Sandbox.
  const conclusive = conclusiveOf(pageSignals);
  const conclusiveIds = new Set(pageSignals.filter(isConclusiveSignal).map((s) => s.id));
  const cred = real.filter((s) => s.group === CREDENTIAL_GROUP && !conclusiveIds.has(s.id));
  const other = real.filter((s) => s.group !== CREDENTIAL_GROUP && !conclusiveIds.has(s.id));
  const where = `${ROLE_LABEL[t.role]} ${t.url}`;
  const findings: Finding[] = [];
  if (conclusive.length) findings.push(makeFinding({
    id: 'url_rendered_conclusive', dimension: 'url', severity: 'critical',
    title: `The rendered page is conclusive ${conclusive[0].name}`,
    detail: `A remote browser loaded the ${where} and every signal ${conclusive[0].name.toLowerCase()} needs matched on that page. This is page evidence, not a threat feed, and the same result is Malicious in URL Intelligence and the URL Sandbox.`,
    source: 'Browserless (rendered page)', exactness: 'exact', reliability: 'high', trust: 'independently_verified',
    evidence: conclusive.flatMap((c) => combinationLines(c)).slice(0, 6).map((x) => clip(x, 200)),
    indicator: { type: 'url', value: t.url },
  }));
  const evidence = (list: UrlSignal[]) => list.slice(0, 5).map((s) => clip(`${s.severity}: ${s.title}${s.evidence?.[0] ? ` (${s.evidence[0]})` : ''}`, 200));
  if (cred.length) findings.push(makeFinding({
    id: 'url_rendered_credential_form', dimension: 'url', severity: worst(cred) as Severity,
    title: `The rendered page asks for credentials: ${cred[0].title}`,
    detail: `A remote browser loaded the ${where} and found a form that collects passwords or codes. A page reached from an e-mail that asks you to sign in is the core of credential phishing.`,
    source: 'Browserless (rendered page)', exactness: 'exact', reliability: cred.some((s) => s.confidence === 'high') ? 'high' : 'medium', trust: 'independently_verified',
    evidence: [...evidence(cred), r.capture?.finalUrl && r.capture.finalUrl !== t.url ? `final page: ${clip(r.capture.finalUrl, 160)}` : ''].filter(Boolean),
    indicator: { type: 'url', value: t.url },
  }));
  if (other.length) findings.push(makeFinding({
    id: 'url_rendered_page_signal', dimension: 'url', severity: worst(other) as Severity,
    title: `The rendered page shows ${other.length === 1 ? 'a phishing trait' : `${other.length} phishing traits`}: ${other[0].title}`,
    detail: `A remote browser loaded the ${where} and analysed what it rendered (scripts, forms, identity-provider tricks, downloads).`,
    source: 'Browserless (rendered page)', exactness: 'exact', reliability: 'medium', trust: 'independently_verified',
    evidence: evidence(other), indicator: { type: 'url', value: t.url },
  }));
  const v = renderVerdict(pageSignals);
  return { findings, check: check(id, 'urls', label, 'complete', v.text, clip(`${t.url}${r.closed === false ? ' (the browser close was not confirmed; it ends at its short keep-alive)' : ''}`, 400)) };
}
