/**
 * The feature pass (pure): facts several rules need, computed once per analysis and memoised on the context object,
 * so dozens of rules do not each re-scan 40,000 characters of text and 768 KB of script.
 */
import { lexicon, translatedNote, type LexHit, type LexHits } from './catalogue/lexicon';
import { visibleCorpus, type PageContext } from './core';
import { exfilHits, type ExfilHit } from './exfil';
import { scriptApis, type ApiTag, type ApiUse } from './scriptApis';

export interface PageFeatures {
  /** A password or one-time-code field anywhere on the page (in a form or not). */
  credential: boolean;
  card: boolean;
  /** Inputs labelled as seed / recovery words (word 1 … word 24), or a 12+ field grid on a page with recovery-phrase wording. */
  seedInputs: number;
  apis: ApiUse[];
  has: (tag: ApiTag) => boolean;
  /** The label of a script that uses both tags (data-flow hint: reads a field and sends it), or null. */
  together: (a: ApiTag, b: ApiTag) => string | null;
  exfil: ExfilHit[];
  /** First hit per lexicon key, in the page's own text or else in its English translation. */
  lex: LexHits;
  /** What the page shows as text, in its own language (the conclusive tier reads only this). */
  corpus: string;
  /** The corpus plus its English translation, when there is one (ordinary wording rules). */
  wording: string;
  /** " (machine-translated from German)" for a hit read from the translation, else "". */
  note: (h: LexHit | { translated: boolean } | undefined) => string;
}

const SEED_FIELD = /\b(?:word|phrase|seed|mnemonic|recovery)\s*[#_-]?\s*\d{1,2}\b/i;
const cache = new WeakMap<PageContext, PageFeatures>();

/** Facts several rules need, computed once per analysis (pure; memoised on the context object). */
export function featuresOf(ctx: PageContext): PageFeatures {
  const hit = cache.get(ctx);
  if (hit) return hit;
  const forms = ctx.capture.forms;
  const inputs = forms.flatMap((f) => f.inputs);
  const corpus = visibleCorpus(ctx);
  const lex = lexicon(corpus, ctx.translation);
  const labelled = inputs.filter((i) => SEED_FIELD.test(`${i.name ?? ''} ${i.placeholder ?? ''} ${i.label ?? ''}`)).length;
  const grid = lex.seed && inputs.filter((i) => i.type === 'text' || i.type === 'password').length >= 12 ? 12 : 0;
  const apis = scriptApis(ctx.scripts);
  const f: PageFeatures = {
    credential: forms.some((x) => x.hasPassword || x.hasOtp),
    card: forms.some((x) => x.hasCard),
    seedInputs: Math.max(labelled >= 3 ? labelled : 0, grid),
    apis,
    has: (t) => apis.some((a) => a.tag === t),
    together: (a, b) => apis.find((x) => x.tag === a && apis.some((y) => y.tag === b && y.script === x.script))?.label ?? null,
    exfil: exfilHits(ctx),
    lex,
    corpus,
    wording: ctx.translation?.text ? `${corpus}\n${ctx.translation.text}` : corpus,
    note: (h) => translatedNote(h, ctx.translation),
  };
  cache.set(ctx, f);
  return f;
}

/** A password, one-time-code, card or recovery-phrase field: what a kit is built to collect. */
export const sensitivePage = (f: PageFeatures): boolean => f.credential || f.card || f.seedInputs > 0;
