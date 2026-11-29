/**
 * The wording of a file's readable text: language detection, the English wording rules, and machine translation.
 *
 * The wording rules (shared/phishing/content.ts) read English. When a file's prose is in another language the analysis
 * returns a `WordingSource` (the extracted text only, never the file), the page sends it for machine translation (Azure
 * Translator through /api/file/translate, the same translator the phishing parse uses, with the browser's on-device
 * translator as the fallback), and `applyWordingTranslation` re-runs the wording rules on the English text. When nothing
 * could translate it, the "could not be analysed" finding stays, with the reason, so few findings never look clean.
 * Pure: no DOM, no network, no clock.
 */
import { analyzeContent } from '../phishing/content';
import { detectLanguage, type TranslationAttempt, type TranslationEngine, type TranslationRequest } from '../phishing/language';
import { LIMITS } from './limits';
import { safeName } from './names';
import type { ContentFinding, ContentReport, Evidence, TextBlock } from './types';

/** Readable text a translator should see: the language it looks like and the text the wording rules read. */
export interface WordingSource { language: { code: string | null; name: string }; text: string }

/** How translating a file's wording went (the Worker's answer, or the browser fallback's). */
export interface FileTranslation {
  status: 'translated' | 'unavailable' | 'unsupported' | 'not_needed';
  language: { code: string | null; name: string };
  engine?: TranslationEngine;
  /** The English text, when translated. */
  text?: string;
  /** True when only the first part of the text was translated. */
  partial?: boolean;
  detail: string;
  attempts?: TranslationAttempt[];
}

/** What /api/file/translate returns: `request` is set when no server translator could translate the text (browser fallback). */
export interface FileTranslateResponse extends FileTranslation { partial: boolean; attempts: TranslationAttempt[]; request?: TranslationRequest }

const RULE = 'lure-wording';
const RANK: Record<string, number> = { high: 3, medium: 2, low: 1, info: 0 };

/** The text the wording rules read: every plain-text block, capped. */
export function wordingTextOf(texts: TextBlock[]): string {
  return texts.filter((t) => t.kind === 'text').map((t) => t.text).join('\n').slice(0, 120_000);
}

/** True for real prose. The language detector guesses wildly on junk (binary strings, "AAAA…", one letter per file). */
function isProse(text: string): boolean {
  const sample = text.slice(0, 20_000);
  const letters = sample.match(/\p{L}/gu) ?? [];
  const solid = sample.replace(/\s+/g, '').length;
  // ideographic scripts say in one character what alphabets say in about three
  const weight = letters.length + 2 * (sample.match(/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/gu)?.length ?? 0);
  return weight >= 80 && new Set(letters.map((c) => c.toLowerCase())).size >= 10 && letters.length / Math.max(1, solid) >= 0.6;
}

// capped: the language detector has regexes that are quadratic on long hostile strings
const languageOf = (text: string) => detectLanguage(text.slice(0, 6000));

/** The text to translate when it is prose in a language other than English, else null (English, junk, too short). */
export function wordingSource(texts: TextBlock[]): WordingSource | null {
  const text = wordingTextOf(texts);
  if (text.trim().length < 20 || !isProse(text)) return null;
  const lang = languageOf(text);
  // an unknown language is still worth a try: the translator detects it itself
  if (lang.code === 'en') return null;
  if (!lang.code && !/[^\p{Script=Latin}\p{P}\p{N}\p{S}\s]/u.test(text.slice(0, 6000))) return null;
  return { language: { code: lang.code, name: lang.code ? lang.name : 'an unidentified language' }, text };
}

const ENGINE: Record<TranslationEngine, string> = { azure: 'Azure Translator', browser: "the browser's built-in translator" };

/**
 * The wording findings for a file. `translation` is how translating the text went; without one a foreign-language text
 * is reported as not analysed (never as clean).
 */
export function wordingFindings(name: string, text: string, urlCount: number, translation?: FileTranslation | null): ContentFinding[] {
  if (text.trim().length < 20) return [];
  const prose = isProse(text);
  const lang = languageOf(text);
  const entry = safeName(name, 140);
  const foreign = prose && lang.code !== 'en' && (!!lang.code || translation?.status === 'translated');
  const language = translation?.language ?? { code: lang.code, name: lang.code ? lang.name : 'an unidentified language' };
  const out: ContentFinding[] = [];

  const translated = foreign && translation?.status === 'translated' && !!translation.text?.trim();
  const tr = translated
    ? { language, status: 'translated' as const, engine: translation!.engine, detail: translation!.detail, original: { subject: null, text } }
    : foreign && lang.code
      ? { language: { code: lang.code, name: lang.name }, status: (translation?.status === 'unsupported' ? 'unsupported' : 'unavailable') as 'unsupported' | 'unavailable', detail: translation?.detail ?? `The text looks like ${lang.name}. It was not machine-translated.`, original: { subject: null, text } }
      : undefined;
  const { analysis } = analyzeContent({ subject: null, text: translated ? translation!.text! : text, html: null, linkCount: urlCount, attachments: [], displayName: null, fromDomain: null, fromIsFreeMail: false, translation: tr });

  if (translated) {
    const how = translation!.engine ? ENGINE[translation!.engine] : 'machine translation';
    out.push({ rule: RULE, severity: 'info', title: `Wording machine-translated from ${language.name} (${how})`, detail: `${translation!.detail} Only the extracted text was sent for translation, never the file.`, evidence: [{ entry, excerpt: `translated from ${language.name}${translation!.partial ? ' (first part only)' : ''}` }] });
  } else if (!analysis.languageSupported && prose) {
    const why = translation && translation.status !== 'not_needed' ? ` Translation: ${translation.detail}` : '';
    out.push({ partial: true, rule: RULE, severity: 'info', title: `Wording could not be analysed${lang.code && lang.code !== 'en' ? ` (${lang.name})` : ' in this language'}`, detail: `The wording rules are written for English and the text was not translated, so few or no wording findings here does NOT mean the content is clean. Judge it on its links, macros and structure.${why}`, evidence: [{ entry, excerpt: lang.code && lang.code !== 'en' ? `detected language: ${lang.name}` : 'mostly non-Latin script' }] });
  }

  const cats = analysis.categories.filter((c) => c.matches.length);
  const strong = cats.filter((c) => c.strong);
  if (!strong.length && cats.length < 2) return out;
  const ev: Evidence[] = cats.flatMap((c) => c.matches.slice(0, 2).map((m) => ({ entry, excerpt: `${c.label}: ${m.excerpt}`.slice(0, 200) })));
  out.push({
    rule: RULE, severity: strong.length ? 'medium' : 'low', categories: cats.map((c) => c.id),
    title: `Wording typical of phishing${translated ? ` (translated from ${language.name})` : ''}: ${cats.map((c) => c.label).slice(0, 3).join(', ')}`,
    detail: `The text uses urgency, account, payment or sharing language that scam documents rely on. Ordinary mail can use it too.${translated ? ' Quoted evidence is from the machine translation.' : ''}`,
    evidence: ev.slice(0, LIMITS.maxEvidence),
  });
  return out;
}

/**
 * The report with its wording findings redone on the translation. Every other finding is kept; the report stays partial
 * if anything else is missing, and becomes complete again only if the wording was the one gap.
 */
export function applyWordingTranslation(report: ContentReport, source: WordingSource, translation: FileTranslation): ContentReport {
  const wording = wordingFindings(report.name, source.text, report.urls.length, translation);
  const findings = [...report.findings.filter((f) => f.rule !== RULE), ...wording].sort((a, b) => RANK[b.severity] - RANK[a.severity]).slice(0, LIMITS.maxFindings);
  return {
    ...report, findings,
    stats: { ...report.stats, findings: findings.length },
    complete: report.truncated.length === 0 && report.notOpened.length === 0 && !findings.some((f) => f.partial),
  };
}
