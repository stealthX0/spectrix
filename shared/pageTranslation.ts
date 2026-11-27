/**
 * Machine translation of a rendered page's visible text for the wording rules (pure; the translators are injected).
 *
 * The wording patterns (shared/pageRules/catalogue/lexicon.ts and the lure / scam rules) are English. A page in another
 * language is sent through the same translation path as the phishing and File pages (translateForAnalysis in
 * shared/phishing/language.ts; the Worker supplies Azure Translator, which draws on the `azuretranslator` budget and
 * whose attempts are reported). Language detection is local (franc), so an English page costs nothing.
 *
 * Only what the page itself shows is sent: title, visible text, placeholders, labels and image alt text. Never form
 * values, cookies, scripts or anything the analyst typed (the live-view re-analysis is never translated).
 */
import { TRANSLATE_MAX_CHARS, translateForAnalysis, type ServerTranslator } from './phishing/language';
import type { PageCapture, PageTranslation } from './pageCapture';

/** The page text that is translated: what a screenshot shows, without the title (sent as the subject). */
export function pageTextForTranslation(c: PageCapture): string {
  const placeholders = c.forms.flatMap((f) => f.inputs.flatMap((i) => [i.placeholder ?? '', i.label ?? '']));
  const p = c.page;
  return [c.text, ...(p?.labels ?? []), ...placeholders, ...(p?.images ?? []).map((i) => `${i.alt} ${i.title}`.trim())]
    .filter(Boolean).join('\n').slice(0, TRANSLATE_MAX_CHARS * 2);
}

/** Detects the page's language and, when it is not English, translates it with the first translator that can. */
export async function translatePage(c: PageCapture, translators: ServerTranslator[]): Promise<PageTranslation> {
  const tr = await translateForAnalysis(c.title || null, pageTextForTranslation(c), translators);
  const text = tr.status === 'translated' ? [tr.subject, tr.text].filter(Boolean).join('\n') : null;
  return {
    status: tr.status, language: { code: tr.language.code, name: tr.language.name }, partial: tr.partial, detail: tr.detail, text,
    ...(tr.engine ? { engine: tr.engine } : {}),
  };
}
