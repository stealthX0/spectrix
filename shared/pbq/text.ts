/** Small text helpers so generated sentences read naturally. Pure, deterministic. */

const AN_EXCEPTIONS = /^(hour|honest|honou?r|heir)/i;
const A_EXCEPTIONS = /^(uni([^nmd]|$)|use|usu|uti|eu|one|once|ubiq|ur[aeiou])/i;
/** Acronyms read letter by letter that start with a vowel sound: F, H, L, M, N, R, S, X. */
const ACRONYM_VOWEL_SOUND = /^[AEFHILMNORSX][A-Z0-9]*\b/;

/** "a" or "an" for the word that follows. */
export function article(word: string): 'a' | 'an' {
  const w = word.trim();
  if (!w) return 'a';
  if (/^[A-Z0-9]{2,}\b/.test(w) || /^[A-Z]\b/.test(w)) {
    if (/^\d/.test(w)) return /^(8|11|18|80)/.test(w) ? 'an' : 'a';
    return ACRONYM_VOWEL_SOUND.test(w) ? 'an' : 'a';
  }
  if (/^\d/.test(w)) return /^(8|11|18|80\d?\b)/.test(w) ? 'an' : 'a';
  if (AN_EXCEPTIONS.test(w)) return 'an';
  if (A_EXCEPTIONS.test(w)) return 'a';
  return /^[aeiou]/i.test(w) ? 'an' : 'a';
}
export const withArticle = (word: string) => `${article(word)} ${word}`;

const IRREGULAR: Record<string, string> = { child: 'children', person: 'people', analysis: 'analyses', index: 'indices', entry: 'entries', policy: 'policies', is: 'are', was: 'were', has: 'have' };

export function pluralize(word: string): string {
  const lower = word.toLowerCase();
  if (IRREGULAR[lower]) return IRREGULAR[lower];
  if (/[^aeiou]y$/i.test(word)) return word.slice(0, -1) + 'ies';
  if (/(s|x|z|ch|sh)$/i.test(word)) return word + 'es';
  return word + 's';
}

/** "1 host", "3 hosts", "0 hosts". */
export function plural(n: number, word: string, pluralForm?: string): string {
  return `${n} ${n === 1 ? word : pluralForm ?? pluralize(word)}`;
}

/** "a", "a and b", "a, b and c" (or "or"). */
export function joinList(items: readonly string[], conj: 'and' | 'or' = 'and'): string {
  if (items.length === 0) return '';
  if (items.length === 1) return items[0];
  if (items.length === 2) return `${items[0]} ${conj} ${items[1]}`;
  return `${items.slice(0, -1).join(', ')} ${conj} ${items[items.length - 1]}`;
}

export function sentenceCase(s: string): string {
  const t = s.trim();
  return t ? t[0].toUpperCase() + t.slice(1) : t;
}

/** Ensures a sentence ends with terminal punctuation. */
export function sentence(s: string): string {
  const t = sentenceCase(s);
  return /[.!?]$/.test(t) ? t : `${t}.`;
}

/** Left/right padding for aligned monospace tables. */
export const padRight = (s: string, n: number) => (s.length >= n ? s : s + ' '.repeat(n - s.length));
export const padLeft = (s: string, n: number) => (s.length >= n ? s : ' '.repeat(n - s.length) + s);

/** Renders rows as an aligned monospace table: header, a dash rule, then rows. */
export function table(head: readonly string[], rows: readonly (readonly string[])[], gap = 2): string[] {
  const widths = head.map((h, i) => Math.max(h.length, ...rows.map((r) => (r[i] ?? '').length)));
  const fmt = (r: readonly string[]) => r.map((c, i) => (i === r.length - 1 ? c : padRight(c, widths[i] + gap))).join('').trimEnd();
  return [fmt(head), fmt(widths.map((w) => '-'.repeat(w))), ...rows.map(fmt)];
}

/** Normalizes a string for duplicate detection. */
export const normalize = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
