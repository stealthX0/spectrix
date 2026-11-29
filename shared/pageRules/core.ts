/**
 * Shared building blocks of the rendered-page rules (pure): the analysis context, the finding constructor and the text
 * helpers every rule module uses. shared/pageAnalysis.ts re-exports all of these, so existing imports keep working; the
 * rule modules under shared/pageRules/ import them from here to avoid an import cycle with pageAnalysis.ts.
 *
 * No DOM, no network, no clock, no imports from src/ or worker/.
 */
import { emptyPage, type PageCapture, type ScriptSource } from '../pageCapture';
import type { ParsedUrl } from '../url';
import type { TranslatedWording } from './catalogue/lexicon';
import type { UrlSeverity, UrlSignal } from '../types';

export const SANDBOX_SOURCE = 'sandbox';
export const EXCERPT_MAX = 300;

export interface PageContext {
  capture: PageCapture;
  /** Readable script sources (Worker memory only; never returned, stored or hashed). */
  scripts: ScriptSource[];
  /** The submitted URL and the page's final URL, parsed. */
  requested: ParsedUrl | null;
  final: ParsedUrl | null;
  /** Final URL of the server-side redirect pre-check, to tell server redirects from in-page ones. */
  serverFinalUrl: string | null;
  /**
   * The page's visible text machine-translated to English (Azure Translator, in the Worker), when the page is in another
   * language and the translation succeeded. The ordinary wording rules read it besides the original; the conclusive
   * tier never does (its quoting checks work on the page's own text).
   */
  translation?: TranslatedWording | null;
}

export type Confidence = NonNullable<UrlSignal['confidence']>;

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

/**
 * First-party sign-in and webmail pages of the large mailbox and identity providers. The provider writes every byte of
 * these pages, and its own engineering (heavily packed scripts, background requests that download data, invisible
 * frames, a password field driven by script, a huge page with little text) matches what generic page rules look for in
 * phishing kits. Matched on the exact host only: hosts that serve user content (sites.google.com, docs.google.com,
 * forms.office.com, *.sharepoint.com) are never listed, since anyone can publish a phishing page there.
 */
export const FIRST_PARTY_PAGES: ReadonlySet<string> = new Set([
  'accounts.google.com', 'myaccount.google.com', 'mail.google.com',
  'login.microsoftonline.com', 'login.microsoft.com', 'login.live.com', 'account.live.com', 'account.microsoft.com', 'outlook.live.com', 'outlook.office.com', 'outlook.office365.com',
  'login.yahoo.com', 'mail.yahoo.com', 'appleid.apple.com', 'idmsa.apple.com', 'www.icloud.com', 'login.aol.com', 'mail.aol.com',
  'account.proton.me', 'mail.proton.me', 'passport.yandex.ru', 'mail.yandex.ru', 'accounts.zoho.com', 'mail.zoho.com',
]);

export const clip = (s: string, n: number): string => {
  const t = s.replace(/\s+/g, ' ').trim();
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
};

/** A page finding: id `sandbox-<id>`, source sandbox, at most 8 evidence lines of at most 300 characters (empty ones dropped). */
export const sig = (id: string, severity: UrlSeverity, confidence: Confidence, title: string, detail: string, evidence: string[] = [], group?: string): UrlSignal => ({
  id: `sandbox-${id}`, severity, source: SANDBOX_SOURCE, title, detail, confidence,
  evidence: evidence.filter(Boolean).slice(0, 8).map((e) => clip(e, EXCERPT_MAX)),
  ...(group ? { group } : {}),
});

/** True when `host` is an entry of `list` or a subdomain of one. */
export function hostInList(host: string | null | undefined, list: readonly string[]): boolean {
  if (!host) return false;
  const h = host.toLowerCase().replace(/\.$/, '');
  return list.some((e) => h === e || h.endsWith(`.${e}`));
}

/** A short plain-text window of `text` around [index, index+len). */
export function excerpt(text: string, index: number, len: number, max = EXCERPT_MAX): string {
  const pad = Math.max(0, Math.floor((max - len) / 2));
  const start = Math.max(0, index - pad);
  return clip(`${start > 0 ? '…' : ''}${text.slice(start, index + len + pad)}`, max);
}

/** First match of `re` in `text`, as a short quoted excerpt, or null. */
export const quote = (text: string, re: RegExp, n = 160): string | null => {
  const m = re.exec(text);
  return m ? `“${excerpt(text, m.index, m[0].length, n)}”` : null;
};

/** The hostname of a URL, or null when it does not parse (never throws). */
export const safeHost = (u: string | null | undefined): string | null => { if (!u) return null; try { return new URL(u).hostname; } catch { return null; } };
/** A parsed URL, or null (never throws). */
export const safeUrl = (u: string | null | undefined): URL | null => { if (!u) return null; try { return new URL(u); } catch { return null; } };

export const pageOf = (ctx: PageContext) => ctx.capture.page ?? emptyPage();

/** Everything the page shows as text (what a screenshot shows): title, visible text, image alt/title, placeholders, labels. */
export function visibleCorpus(ctx: PageContext): string {
  const p = pageOf(ctx);
  const placeholders = ctx.capture.forms.flatMap((f) => f.inputs.flatMap((i) => [i.placeholder ?? '', i.label ?? '']));
  return [ctx.capture.title, ctx.capture.text, ...p.images.map((i) => `${i.alt} ${i.title}`), ...placeholders, ...p.labels].filter(Boolean).join('\n').slice(0, 40_000);
}

/** How a script is named in evidence: by origin only, never by content. `i` is its index in ctx.scripts. */
export const scriptLabel = (s: ScriptSource, i: number): string => (s.inline ? `inline script ${i + 1}` : `script from ${s.host ?? 'an unknown host'}`);
