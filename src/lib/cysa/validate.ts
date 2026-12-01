import { CHOICE_KEYS, EXPLANATION_SOURCES, SET_IDS, type ChoiceKey, type SetFile } from './types';

/**
 * Schema checks for one generated set file. Pure: used by the build script (which refuses to write invalid data) and
 * by the data-validation test. Returns a list of problems; empty means valid.
 */
export interface ValidateOptions { expectedCount?: number }

const OBJECTIVE = /^[1-4]\.[0-9]$/;
/** Leftover PDF noise: soft hyphens, ligature glyphs, page headers or footers, stray bullets. */
const NOISE: [RegExp, string][] = [
  [/­/, 'soft hyphen'],
  [/[ﬀ-ﬆ]/, 'ligature glyph'],
  [/■/, 'page-header bullet'],
  [/Chapter \d+ +■|Appendix +■|Answers and Explanations/, 'page header'],
  [/\bDomain \d\.0: [A-Z][a-z]+ [A-Z][a-z]+ +\d{1,3}\b/, 'page header with page number'],
];

export function noiseIn(text: string): string | null {
  for (const [re, label] of NOISE) if (re.test(text)) return label;
  return null;
}

export function validateSet(data: SetFile, opts: ValidateOptions = {}): string[] {
  const errs: string[] = [];
  if (!data || typeof data !== 'object') return ['not an object'];
  if (!SET_IDS.includes(data.set)) errs.push(`unknown set ${String(data.set)}`);
  if (!Array.isArray(data.questions)) return [...errs, 'questions is not an array'];
  if (typeof data.version !== 'string' || !data.version) errs.push('missing version');
  if (opts.expectedCount !== undefined && data.questions.length !== opts.expectedCount) {
    errs.push(`expected ${opts.expectedCount} questions, found ${data.questions.length}`);
  }
  const excluded = Array.isArray(data.excluded) ? data.excluded : [];
  if (excluded.some((n) => !Number.isInteger(n) || n < 1)) errs.push('bad excluded list');
  // Numbers run 1, 2, 3… with the excluded numbers skipped.
  const numbers: number[] = [];
  for (let n = 1; numbers.length < data.questions.length; n++) if (!excluded.includes(n)) numbers.push(n);
  const ids = new Set<string>();
  data.questions.forEach((q, i) => {
    const at = q?.id ?? `#${i}`;
    const e = (m: string) => errs.push(`${at}: ${m}`);
    if (ids.has(q.id)) e('duplicate id');
    ids.add(q.id);
    if (q.set !== data.set) e('set mismatch');
    if (q.number !== numbers[i]) e(`numbering not contiguous (expected ${numbers[i]}, got ${q.number})`);
    if (typeof q.question !== 'string' || !q.question.trim()) e('empty question');
    if (!Array.isArray(q.choices) || q.choices.length !== 4) e('does not have exactly 4 choices');
    else q.choices.forEach((c, j) => {
      if (c.key !== CHOICE_KEYS[j]) e(`choice ${j} has key ${c.key}`);
      if (typeof c.text !== 'string' || !c.text.trim()) e(`choice ${c.key} empty`);
    });
    if (!Array.isArray(q.correct) || !q.correct.length) e('empty correct');
    else for (const k of q.correct) if (!CHOICE_KEYS.includes(k)) e(`correct key ${k} does not exist`);
    for (const k of CHOICE_KEYS) {
      const x = q.explanations?.[k as ChoiceKey];
      if (!x || typeof x.text !== 'string' || !x.text.trim()) { e(`missing explanation for ${k}`); continue; }
      if (!EXPLANATION_SOURCES.includes(x.source)) e(`explanation ${k} has invalid source ${String(x.source)}`);
      if (x.source === 'web' && !(typeof x.url === 'string' && /^https:\/\//.test(x.url))) e(`web explanation ${k} has no url`);
      const n = noiseIn(x.text);
      if (n) e(`explanation ${k} contains ${n}`);
    }
    if (q.objective !== null && !(typeof q.objective === 'string' && OBJECTIVE.test(q.objective))) e(`bad objective ${String(q.objective)}`);
    if (q.domain !== null && ![1, 2, 3, 4].includes(q.domain)) e(`bad domain ${String(q.domain)}`);
    if (!Array.isArray(q.flags)) e('flags is not an array');
    for (const [field, text] of [['question', q.question], ['stem', q.stem ?? ''], ...(q.choices ?? []).map((c) => [`choice ${c.key}`, c.text])] as [string, string][]) {
      const n = noiseIn(text ?? '');
      if (n) e(`${field} contains ${n}`);
    }
  });
  return errs;
}

/** Share of each answer key; used to flag a strongly skewed key distribution. */
export function keyDistribution(data: SetFile): Record<ChoiceKey, number> {
  const out: Record<ChoiceKey, number> = { A: 0, B: 0, C: 0, D: 0 };
  for (const q of data.questions) for (const k of q.correct) out[k]++;
  return out;
}

export function skewedKeys(data: SetFile, threshold = 0.4): ChoiceKey[] {
  const d = keyDistribution(data);
  const total = Object.values(d).reduce((a, b) => a + b, 0) || 1;
  return CHOICE_KEYS.filter((k) => d[k] / total > threshold);
}
