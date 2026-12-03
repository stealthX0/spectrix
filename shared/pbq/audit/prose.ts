/**
 * Prose checks (independent audit, Part 1): grammar patterns that generated text gets wrong (a/an, singular and plural
 * after a number, a doubled word) and duplicated sentences, over every text a candidate reads: title, intro, context,
 * prompts, options, rows, hints, reasons, explanations, takeaways, "explain more" and walkthrough steps.
 *
 * Acronyms are skipped by the a/an check: some are read letter by letter ("an SMB share") and some as words ("a SYN
 * scan", "a SQL query"), so no rule decides them without a pronunciation list.
 */
import { article } from '../text';
import type { GeneratedPbq } from '../types';

/** Countable nouns that generated prose puts after a number. */
const NOUNS = ['host', 'user', 'line', 'event', 'account', 'file', 'request', 'connection', 'minute', 'second', 'hour', 'day',
  'query', 'rule', 'finding', 'record', 'message', 'recipient', 'attempt', 'failure', 'server', 'device', 'address', 'domain',
  'invoice', 'ID', 'packet', 'port', 'service', 'task', 'alert', 'ticket', 'indicator', 'session', 'login', 'logon', 'click', 'share', 'row'];
const PLURAL_OF = (n: string) => (n.endsWith('y') ? `${n.slice(0, -1)}ies` : /(s|x|ch|sh)$/.test(n) ? `${n}es` : `${n}s`);
const ONE_PLURAL = new RegExp(`(?<![\\d.,:/-])\\b1 (${NOUNS.map(PLURAL_OF).join('|')})\\b`, 'g');
// Up to 3 digits: 4-digit numbers before a noun are event ids or ports ("4625 logon"), and "type 3 logon" is a label.
const MANY_SINGULAR = new RegExp(`(?<![\\d.,:/-]|type )\\b(?:[2-9]|[1-9]\\d{1,2}) (${NOUNS.join('|')})\\b(?![-\\w])`, 'g');
const ARTICLE = /(?<![\w-])(a|an|A|An) ([A-Za-z0-9][\w-]*)/g;
/** Lower-case words only: upper-case repeats are rule or table text ("ANY ANY"). */
const DOUBLED = /\b([a-z]{2,})\s+\1\b/g;
/** Acronyms, numbers and letter labels are not checked (see the file comment). */
// Also words with no vowel, which are read letter by letter ("an sshd").
const ARTICLE_SKIP = /^(?:[A-Z0-9]{2,}|[A-Z])(?:\b|$)|^\d|^[^aeiouyAEIOUY]+$/;
/** Words article() reads by spelling but are said otherwise ("an onerror handler"). */
const ARTICLE_WORDS: Record<string, 'a' | 'an'> = { onerror: 'an', onload: 'an', onclick: 'an' };

const sentencesOf = (s: string) => s.split(/(?<=[.!?])\s+/).map((x) => x.trim().toLowerCase().replace(/\s+/g, ' ')).filter((x) => x.length > 20);

export function proseTexts(pbq: GeneratedPbq): [string, string][] {
  const out: [string, string][] = [['title', pbq.title], ['intro', pbq.intro], ['context', pbq.context]];
  for (const t of pbq.tasks) {
    out.push([`task ${t.id} prompt`, t.prompt], [`task ${t.id} reason`, t.reason], [`task ${t.id} takeaway`, t.takeaway]);
    t.hints.forEach((h, i) => out.push([`task ${t.id} hint ${i + 1}`, h]));
    if (t.more) out.push([`task ${t.id} more`, t.more]);
    t.options.forEach((o) => out.push([`task ${t.id} option ${o.id}`, o.text]));
    (t.rows ?? []).forEach((r) => out.push([`task ${t.id} row ${r.id}`, r.label]));
    for (const [k, v] of Object.entries(t.explanations)) out.push([`task ${t.id} explanation ${k}`, v]);
  }
  pbq.walkthrough.forEach((w, i) => out.push([`walkthrough ${i + 1}`, w.text]));
  return out;
}

/** Grammar problems in one piece of prose. */
export function grammarProblems(text: string): string[] {
  const p: string[] = [];
  for (const m of text.matchAll(ARTICLE)) {
    const word = m[2];
    if (ARTICLE_SKIP.test(word)) continue;
    // "a" used as a label or a letter ("option a", "Exhibit A") is not an article: only check after a space or start.
    const before = text.slice(Math.max(0, (m.index ?? 0) - 9), m.index ?? 0);
    if (/(exhibit|option|item|row|type|class|plan|step|zone|group|part|section|vector|level)\s*$/i.test(before)) continue;
    const want = ARTICLE_WORDS[word.toLowerCase()] ?? article(word);
    if (m[1].toLowerCase() !== want) p.push(`"${m[1]} ${word}" should be "${want} ${word}"`);
  }
  for (const m of text.matchAll(ONE_PLURAL)) p.push(`"${m[0]}" should be singular`);
  for (const m of text.matchAll(MANY_SINGULAR)) p.push(`"${m[0]}" should be plural`);
  for (const m of text.matchAll(DOUBLED)) if (!/^(that|had|is|no)$/i.test(m[1])) p.push(`doubled word "${m[0]}"`);
  return p;
}

/** Grammar problems and duplicated sentences anywhere a candidate reads. */
export function proseProblems(pbq: GeneratedPbq): string[] {
  const p: string[] = [];
  const texts = proseTexts(pbq);
  for (const [where, text] of texts) {
    for (const g of grammarProblems(text)) p.push(`${where}: ${g}`);
    const s = sentencesOf(text);
    const dup = s.find((x, i) => s.indexOf(x) !== i);
    if (dup) p.push(`${where}: duplicated sentence "${dup.slice(0, 50)}"`);
  }
  // A sentence repeated across walkthrough steps, or a hint that repeats the other hint.
  const walk = pbq.walkthrough.flatMap((w) => sentencesOf(w.text));
  const wd = walk.find((x, i) => walk.indexOf(x) !== i);
  if (wd) p.push(`walkthrough: duplicated sentence "${wd.slice(0, 50)}"`);
  for (const t of pbq.tasks) if (t.hints[0].trim().toLowerCase() === t.hints[1].trim().toLowerCase()) p.push(`task ${t.id}: both hints are the same`);
  return p;
}
