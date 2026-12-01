/**
 * Builds the CySA+ Study question data from the question-bank PDF (one-off, run by a maintainer; see docs/cysa-study.md).
 *
 *   npx tsx scripts/build-cysa-data.ts --inventory         parse and report counts per set and appendix (writes nothing in src/)
 *   npx tsx scripts/build-cysa-data.ts --show <set> <from> <to>   print a batch for writing explanations
 *   npx tsx scripts/build-cysa-data.ts                     full build: parse, merge explanations, check, write src/data/cysa/
 *
 * Inputs live in the gitignored private/cysa/ folder: QUESTION_BANK.pdf, NOTES_1.pdf, NOTES_2.pdf, authored/<set>/*.txt
 * (explanations, objective tags, flags) and overrides.json (exhibit splits and transcriptions). Needs `pdftotext`
 * (poppler-utils). Output goes to src/data/cysa/ (committed so the git-based deploy ships it). Never prints question content in a full build.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  CHOICE_KEYS, SET_IDS, SET_TITLES, setDomain,
  type ChoiceKey, type Explanation, type ExplanationSource, type Question, type QuestionFlag, type SetFile, type SetId, type SetIndex,
} from '../src/lib/cysa/types';
import { keyDistribution, skewedKeys, validateSet } from '../src/lib/cysa/validate';

const ROOT = new URL('..', import.meta.url).pathname;
const PRIV = join(ROOT, 'private/cysa');
const RAW = join(PRIV, 'raw');
const OUT = join(ROOT, 'src/data/cysa');
const PDF = join(PRIV, 'QUESTION_BANK.pdf');

const PREFIX: Record<SetId, string> = { 'domain-1': 'd1', 'domain-2': 'd2', 'domain-3': 'd3', 'domain-4': 'd4', 'practice-1': 'p1', 'practice-2': 'p2' };
const CHAPTER_SET: SetId[] = ['domain-1', 'domain-2', 'domain-3', 'domain-4', 'practice-1', 'practice-2'];

// ---------------------------------------------------------------------------------------------------------------
// Text extraction and clean-up

function pdftotext(pdf: string, layout: boolean): string {
  mkdirSync(RAW, { recursive: true });
  const name = pdf.split('/').pop()!.replace(/\.pdf$/i, '') + (layout ? '.layout.txt' : '.txt');
  const out = join(RAW, name);
  if (!existsSync(out)) {
    execFileSync('pdftotext', [...(layout ? ['-layout'] : []), pdf, out], { stdio: ['ignore', 'ignore', 'ignore'] });
  }
  return readFileSync(out, 'utf8');
}

/** True for a running page header (book chapter or appendix title with a page number). */
function isHeader(line: string): boolean {
  const t = line.trim();
  if (!t) return false;
  if (t.includes('■')) return true;
  if (/^Chapter \d+(:.*)?\s{2,}\d{1,3}$/.test(t)) return true;
  if (/^\d{1,3}\s{2,}(Chapter|Appendix)\b/.test(t)) return true;
  return false;
}

interface Line { text: string; page: number }

/** All lines of the given pages with the running header of each page removed. */
function pageLines(pages: string[], from: number, to: number): Line[] {
  const out: Line[] = [];
  for (let p = from; p <= to; p++) {
    const lines = (pages[p - 1] ?? '').split('\n');
    const first = lines.findIndex((l) => l.trim());
    if (first >= 0 && isHeader(lines[first])) lines.splice(first, 1);
    for (const text of lines) out.push({ text: text.replace(/\s+$/, ''), page: p });
  }
  return out;
}

const LIGATURES: Record<string, string> = { '\ufb00': 'ff', '\ufb01': 'fi', '\ufb02': 'fl', '\ufb03': 'ffi', '\ufb04': 'ffl', '\ufb05': 'st', '\ufb06': 'st' };

/** Characters-only clean-up shared by prose and code: soft hyphens and ligature glyphs are extraction artifacts. */
export function cleanChars(s: string): string {
  return s.replace(/-\u00ad[ \t]+(?=\S)/g, '-').replace(/\u00ad/g, '').replace(/[\ufb00-\ufb06]/g, (c) => LIGATURES[c]);
}

/** Prose clean-up: quotes, bullets, whitespace. Not applied to code. */
function cleanProse(s: string): string {
  return cleanChars(s)
    .replace(/[\u2018\u2019\u201b\u2032]/g, "'")
    .replace(/[\u201c\u201d\u201f\u2033]/g, '"')
    .replace(/[\u2022\u25aa\u25cf]/g, '-')
    .replace(/\u00a0/g, ' ')
    .replace(/[ \t]+/g, ' ')
    .trim();
}

/**
 * Joins wrapped lines into one paragraph. The book marks real hyphens as hyphen + soft hyphen ("-\u00ad"), so a
 * plain hyphen at the end of a line is a line-break hyphenation and is removed; a real hyphen joins without a space.
 */
export function joinProse(lines: string[]): string {
  let out = '';
  for (const raw of lines) {
    const l = raw.trim();
    if (!l) continue;
    if (!out) { out = l; continue; }
    if (/-\u00ad$/.test(out)) out += l;
    else if (/[A-Za-z]-$/.test(out) && /^[a-z]/.test(l)) out = out.slice(0, -1) + l;
    else if (/[\u2014/]$/.test(out)) out += l;
    else out += ' ' + l;
  }
  return cleanProse(out);
}

/** Dedents a block of exhibit lines and keeps its whitespace; only character artifacts are removed. */
function codeBlock(lines: string[]): string {
  const keep = lines.map((l) => cleanChars(l).replace(/\s+$/, ''));
  while (keep.length && !keep[0].trim()) keep.shift();
  while (keep.length && !keep[keep.length - 1].trim()) keep.pop();
  const indent = Math.min(...keep.filter((l) => l.trim()).map((l) => l.match(/^ */)![0].length));
  return keep.map((l) => l.slice(Math.min(indent, l.match(/^ */)![0].length))).join('\n');
}

/** Whitespace-normalized text for the mechanical verbatim check (independent raw extraction, same character rules). */
export function forCompare(s: string): string {
  return cleanProse(
    s.replace(/-\u00ad\s*\n\s*/g, '-').replace(/([A-Za-z])-\n\s*([a-z])/g, '$1$2'),
  ).replace(/\s+/g, ' ').toLowerCase();
}

// ---------------------------------------------------------------------------------------------------------------
// Parsing

interface ParsedQuestion {
  set: SetId;
  number: number;
  page: number;
  /** Layout lines between the question number and choice A (question prose plus any exhibit). */
  body: string[];
  choices: { key: ChoiceKey; lines: string[] }[];
  answer?: ChoiceKey[];
  /** Shared scenario (layout lines, intro sentence removed) when the book says it applies to a range of questions. */
  stem?: { key: string; from: number; to: number; lines: string[] };
  appendix?: string;
  appendixPage?: number;
}

interface Layout { chapters: { set: SetId; from: number; to: number }[]; appendix: { from: number; to: number } }

function findLayout(pages: string[]): Layout {
  const starts: number[] = [];
  let appendix = 0;
  let index = 0;
  pages.forEach((p, i) => {
    const head = p.split('\n').filter((l) => l.trim()).slice(0, 3).map((l) => l.trim()).join(' ');
    if (/^Chapter\s+(Domain|Practice|Reporting)|^Chapter\s+\d\s*$|^Chapter\s{2,}/.test(head) && !/■/.test(head)) starts.push(i + 1);
    if (/^Appendix\s+Answers and/.test(head)) appendix = i + 1;
    if (!index && appendix && /^Index\b/.test(head)) index = i + 1;
  });
  if (starts.length !== 5 || !appendix) {
    // Chapter 1 starts on page 1 with questions and no title page in this PDF; chapters 2 to 6 have title pages.
    throw new Error(`unexpected layout: chapter title pages ${starts.join(',')} appendix ${appendix}`);
  }
  const bounds = [1, ...starts];
  const chapters = CHAPTER_SET.map((set, i) => ({ set, from: bounds[i], to: (i < 5 ? bounds[i + 1] : appendix) - 1 }));
  return { chapters, appendix: { from: appendix, to: (index || pages.length + 1) - 1 } };
}

const Q_START = /^ ?(\d{1,3})\.\s+(\S.*)?$/;
/** "Use the following scenario for questions 51–53." / "Questions 300 and 301 refer to the following scenario:" */
export const STEM_INTRO = /^\s*(?:Use the .*?questions|Questions|Refer to the image shown here for questions)\s+(\d+)\s*(?:–|-|and|through)\s*(\d+)\b.*$/;
const CHOICE = /^\s{2,}([A-D])\.(?:\s+(.*))?$/;

function parseChapter(set: SetId, lines: Line[]): ParsedQuestion[] {
  const qs: ParsedQuestion[] = [];
  let cur: (ParsedQuestion & { all: Line[] }) | null = null;
  const finish = () => {
    if (!cur) return;
    const all = cur.all;
    // The last A..D run in order is the choice list.
    let a = -1;
    for (let i = all.length - 1; i >= 0; i--) {
      const m = CHOICE.exec(all[i].text);
      if (m && m[1] === 'A') {
        const keys: string[] = [];
        for (let j = i; j < all.length; j++) { const n = CHOICE.exec(all[j].text); if (n) keys.push(n[1]); }
        if (keys.join('') === 'ABCD') { a = i; break; }
      }
    }
    if (a < 0) throw new Error(`${set} #${cur.number}: no A-D choice list found`);
    cur.body = all.slice(0, a).map((l) => l.text);
    let c: { key: ChoiceKey; lines: string[] } | null = null;
    for (let j = a; j < all.length; j++) {
      const m = CHOICE.exec(all[j].text);
      if (m) { c = { key: m[1] as ChoiceKey, lines: m[2] ? [m[2]] : [] }; cur.choices.push(c); }
      else if (all[j].text.trim()) c!.lines.push(all[j].text);
    }
    const { all: _drop, ...q } = cur;
    qs.push(q);
    cur = null;
  };
  let sawD = false;
  let stem: { key: string; from: number; to: number; lines: string[] } | null = null;
  let inStem = false;
  for (const line of lines) {
    const m = Q_START.exec(line.text);
    const expected = qs.length + (cur ? 2 : 1);
    if (m && Number(m[1]) === expected && (!cur || sawD)) {
      finish();
      cur = { set, number: expected, page: line.page, body: [], choices: [], all: [] };
      if (stem && expected >= stem.from && expected <= stem.to) cur.stem = stem;
      inStem = false;
      sawD = false;
      // Keep the first line's text with the indentation of the text column.
      const col = line.text.indexOf(m[2] ?? '');
      if (m[2]) cur.all.push({ text: ' '.repeat(Math.max(col, 5)) + m[2], page: line.page });
      continue;
    }
    const si = STEM_INTRO.exec(line.text);
    if (si && (!cur || sawD) && Number(si[1]) === expected) {
      stem = { key: `${set}:${si[1]}`, from: Number(si[1]), to: Number(si[2]), lines: [] };
      inStem = true;
      continue;
    }
    if (inStem) { stem!.lines.push(line.text); continue; }
    if (!cur) continue;
    cur.all.push(line);
    const c = CHOICE.exec(line.text);
    if (c?.[1] === 'D') sawD = true;
  }
  finish();
  return qs;
}

interface AppendixEntry { set: SetId; number: number; answer: ChoiceKey[]; lines: string[]; page: number }

const A_START = /^(\d{1,3})\.\s+([A-D](?:\s*,\s*[A-D])*(?:,?\s+and\s+[A-D])?)\.(?:\s+(.*))?$/;

function parseAppendix(lines: Line[]): AppendixEntry[] {
  const out: AppendixEntry[] = [];
  let setIdx = -1;
  let cur: AppendixEntry | null = null;
  for (const line of lines) {
    const t = line.text;
    const h = /^Chapter (\d):/.exec(t.trim());
    if (h && Number(h[1]) === setIdx + 2 && !/\s{2,}\d{1,3}$/.test(t.trim())) {
      if (cur) out.push(cur);
      cur = null;
      setIdx++;
      continue;
    }
    if (setIdx < 0) continue;
    const set = CHAPTER_SET[setIdx];
    const m = A_START.exec(t.trim());
    const expected = (cur && cur.set === set ? cur.number : 0) + 1;
    if (m && Number(m[1]) === expected && !/^\s{6,}/.test(t)) {
      if (cur) out.push(cur);
      const answer = m[2].split(/\s*(?:,|and)\s*/).map((s) => s.trim()).filter(Boolean) as ChoiceKey[];
      cur = { set, number: expected, answer, lines: m[3] ? [m[3]] : [], page: line.page };
      continue;
    }
    if (cur && cur.set === set) {
      // Section headings ("Chapter 2: Domain 2.0: Vulnerability" + "Management") are not explanation text.
      if (/^Chapter \d:/.test(t.trim())) continue;
      cur.lines.push(t);
    }
  }
  if (cur) out.push(cur);
  return out;
}

export interface Parsed { sets: Record<SetId, ParsedQuestion[]>; appendix: AppendixEntry[]; layout: Layout }

function parseAll(): Parsed {
  const pages = pdftotext(PDF, true).split('\f');
  const layout = findLayout(pages);
  const sets = {} as Record<SetId, ParsedQuestion[]>;
  for (const ch of layout.chapters) sets[ch.set] = parseChapter(ch.set, pageLines(pages, ch.from, ch.to));
  const appendix = parseAppendix(pageLines(pages, layout.appendix.from, layout.appendix.to));
  // Drop a trailing set-heading continuation line such as "Management" or "Operations" from the previous entry.
  for (const e of appendix) {
    while (e.lines.length && /^\s*(Operations|Management|Response and Management|Communication)\s*$/.test(e.lines[e.lines.length - 1])) e.lines.pop();
  }
  for (const e of appendix) {
    const q = sets[e.set]?.[e.number - 1];
    if (q && q.number === e.number) { q.answer = e.answer; q.appendix = joinProse(e.lines); q.appendixPage = e.page; }
  }
  return { sets, appendix, layout };
}

// ---------------------------------------------------------------------------------------------------------------
// Authored explanations and overrides (private/cysa)

interface AuthoredExplanation { t: string; s: ExplanationSource; u?: string }
interface AuthoredQuestion {
  /** Explanations per choice. The correct choice defaults to the appendix explanation when absent. */
  x?: Partial<Record<ChoiceKey, AuthoredExplanation>>;
  o?: string | null;
  d?: 1 | 2 | 3 | 4 | null;
  f?: QuestionFlag[];
}
interface Override {
  /** Body line ranges [from, to] (inclusive, 0-based) that are the question prose; all other body lines are exhibit. */
  prose?: [number, number][];
  /** Body line ranges [from, to] (inclusive, 0-based) that are an exhibit, rendered as code. */
  code?: [number, number][];
  /** Body line ranges to drop (figure labels of an image that cannot be transcribed). */
  drop?: [number, number][];
  /** Exhibit transcribed by hand from the page image (the PDF has no text for it). */
  codeText?: string;
  /** Exhibit lines treated as the shared stem instead of code. */
  stem?: string;
  /** "After her discovery in the previous question…": the referenced question's text becomes this question's stem. */
  stemFrom?: string;
  /** Choices whose layout text is an exhibit: keep whitespace (rendered monospace in the choice). */
  rawChoices?: boolean;
  flags?: QuestionFlag[];
  /** Extraction artifacts fixed by hand in question or choice text, [from, to]; listed in the report. */
  textFixes?: [string, string][];
  /** Keep only the first n layout lines of a choice (a figure printed after the choices leaked into it). */
  trimChoice?: Partial<Record<ChoiceKey, number>>;
  /** Why a transcription cannot match the extracted text (for example a damaged glyph); listed in the report. */
  verbatimExempt?: string;
  /** Leave the question out of the quiz entirely (why, listed in the report). Its number is kept as a gap. */
  exclude?: string;
  /** Exhibit images printed under this question that belong to another question: moved there by cysa-images.py. */
  imagesTo?: string;
}

function readJSON<T>(path: string, fallback: T): T {
  try { return JSON.parse(readFileSync(path, 'utf8')) as T; } catch { return fallback; }
}

/**
 * Explanations are written in batches: private/cysa/authored/<set>/<batch>.txt, merged here. Format:
 *   #17 o=1.2 d=3 f=ambiguous,needs-image
 *   A n|explanation text            (source letter: a appendix, n notes, m model; web is "w https://url|text")
 * The correct choice uses the appendix explanation unless a line for it is given (a lightly tightened appendix text).
 */
const SRC: Record<string, ExplanationSource> = { a: 'appendix', n: 'notes', w: 'web', m: 'model' };

export function parseAuthored(txt: string): Record<string, AuthoredQuestion> {
  const out: Record<string, AuthoredQuestion> = {};
  let cur: AuthoredQuestion | null = null;
  for (const line of txt.split('\n')) {
    const t = line.trim();
    if (!t || t.startsWith('//')) continue;
    const h = /^#(\d+)\s*(.*)$/.exec(t);
    if (h) {
      cur = { x: {} };
      out[h[1]] = cur;
      for (const kv of h[2].split(/\s+/).filter(Boolean)) {
        const [k, v] = kv.split('=');
        if (k === 'o') cur.o = v === 'null' ? null : v;
        else if (k === 'd') cur.d = v === 'null' ? null : (Number(v) as 1 | 2 | 3 | 4);
        else if (k === 'f') cur.f = v.split(',') as QuestionFlag[];
        else throw new Error(`bad header field ${kv} in ${t}`);
      }
      continue;
    }
    const m = /^([A-D])\s+([anmw])(?:\s+(https:\/\/\S+))?\|(.+)$/.exec(t);
    if (!m || !cur) throw new Error(`bad authored line: ${t.slice(0, 60)}`);
    cur.x![m[1] as ChoiceKey] = { t: m[4].trim(), s: SRC[m[2]], ...(m[3] ? { u: m[3] } : {}) };
  }
  return out;
}

function readAuthored(set: SetId): Record<string, AuthoredQuestion> {
  const dir = join(PRIV, 'authored', set);
  if (!existsSync(dir)) return {};
  const out: Record<string, AuthoredQuestion> = {};
  for (const f of readdirSync(dir).filter((n) => n.endsWith('.txt')).sort()) Object.assign(out, parseAuthored(readFileSync(join(dir, f), 'utf8')));
  return out;
}

/**
 * Concise correct-answer explanations: private/cysa/concise/<set>.txt, one line per question, "#17 text". Each is the
 * appendix explanation condensed to why the answer is right (the other choices have their own explanations); it adds
 * nothing the appendix does not say, so the source stays "appendix".
 */
function readConcise(set: SetId): Record<string, string> {
  const f = join(PRIV, 'concise', `${set}.txt`);
  if (!existsSync(f)) return {};
  const out: Record<string, string> = {};
  for (const line of readFileSync(f, 'utf8').split('\n')) {
    const t = line.trim();
    if (!t || t.startsWith('//')) continue;
    const m = /^#(\d+)\s+(.+)$/.exec(t);
    if (!m) throw new Error(`bad concise line: ${t.slice(0, 40)}`);
    out[m[1]] = m[2];
  }
  return out;
}

const idOf = (set: SetId, n: number) => `${PREFIX[set]}-${String(n).padStart(3, '0')}`;

function stemText(p: ParsedQuestion, ov: Override | undefined): string | null {
  if (!p.stem) return null;
  const isProse = (i: number) => (ov?.prose ? ov.prose.some(([a, b]) => i >= a && i <= b) : true);
  return joinProse(p.stem.lines.filter((_, i) => isProse(i))) || null;
}

function assemble(p: ParsedQuestion, authored: AuthoredQuestion | undefined, ov: Override | undefined, images: string[] = [], stemOv?: Override, concise?: string): Question {
  const inCode = (i: number) => (ov?.code ?? []).some(([a, b]) => i >= a && i <= b);
  const dropped = (i: number) => (ov?.drop ?? []).some(([a, b]) => i >= a && i <= b);
  const isProse = (i: number) => (ov?.prose ? ov.prose.some(([a, b]) => i >= a && i <= b) : !inCode(i) && !dropped(i));
  const prose = p.body.filter((_, i) => isProse(i));
  const codeLines = (ov?.code ?? []).map(([a, b]) => codeBlock(p.body.slice(a, b + 1)));
  const fix = (t: string) => (ov?.textFixes ?? []).reduce((acc, [a, b]) => acc.split(a).join(b), t);
  const own = ov?.codeText ?? (codeLines.length ? codeLines.join('\n\n') : null);
  const code = [stemOv?.codeText ?? null, own].filter(Boolean).join('\n\n') || null;
  const correct = p.answer ?? [];
  const explanations = {} as Record<ChoiceKey, Explanation>;
  for (const k of CHOICE_KEYS) {
    const a = authored?.x?.[k];
    if (a) explanations[k] = { text: cleanProse(a.t), source: a.s, ...(a.u ? { url: a.u } : {}) };
    else if (correct.includes(k) && p.appendix) explanations[k] = { text: p.appendix, source: 'appendix' };
    else explanations[k] = { text: '', source: 'model' };
    if (concise && correct.length === 1 && correct[0] === k) explanations[k] = { text: cleanProse(concise), source: 'appendix' };
  }
  const flags = [...new Set([...(ov?.flags ?? []), ...(authored?.f ?? [])])];
  if ((ov?.codeText || stemOv?.codeText) && !flags.includes('transcribed-exhibit')) flags.push('transcribed-exhibit');
  for (const f of stemOv?.flags ?? []) if (!flags.includes(f)) flags.push(f);
  return {
    id: idOf(p.set, p.number),
    set: p.set,
    number: p.number,
    stem: ov?.stem ?? stemOv?.stem ?? stemText(p, stemOv),
    question: fix(joinProse(prose)),
    code,
    images,
    choices: p.choices.map((c) => {
      const lines = ov?.trimChoice?.[c.key] ? c.lines.slice(0, ov.trimChoice[c.key]) : c.lines;
      return { key: c.key, text: fix(ov?.rawChoices ? codeBlock(lines) : joinProse(lines)) };
    }),
    correct,
    explanations,
    objective: authored?.o ?? null,
    domain: setDomain(p.set) ?? authored?.d ?? null,
    flags,
    page: p.page,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Commands

const args = process.argv.slice(2);

/** Appendix entries that do not mention anything distinctive from their question are listed for a manual check. */
function alignmentScore(p: ParsedQuestion): number {
  if (!p.appendix) return 0;
  const exp = p.appendix.toLowerCase();
  const text = joinProse([...p.body, ...p.choices.flatMap((c) => c.lines)]);
  const words = new Set((text.match(/[A-Za-z][A-Za-z0-9-]{3,}/g) ?? []).map((w) => w.toLowerCase()));
  const stop = new Set(['which', 'following', 'what', 'that', 'this', 'should', 'would', 'with', 'from', 'have', 'they', 'their', 'there', 'about', 'most', 'best', 'likely', 'will', 'when', 'does', 'into', 'been', 'being', 'them', 'these', 'those', 'used', 'using', 'type', 'types']);
  let hit = 0;
  let n = 0;
  for (const w of words) { if (stop.has(w)) continue; n++; if (exp.includes(w)) hit++; }
  // Names of the people in the scenario are a strong signal.
  const names = (joinProse(p.body).match(/^([A-Z][a-z]+)/) ?? [])[1];
  return (n ? hit / n : 0) + (names && exp.includes(names.toLowerCase()) ? 0.5 : 0);
}

function inventory(parsed: Parsed) {
  const lines: string[] = [];
  let ok = true;
  for (const set of SET_IDS) {
    const qs = parsed.sets[set];
    const app = parsed.appendix.filter((e) => e.set === set);
    const missing = qs.filter((q) => !q.answer).map((q) => q.number);
    const contiguous = qs.every((q, i) => q.number === i + 1) && app.every((e, i) => e.number === i + 1);
    const match = qs.length === app.length && !missing.length && contiguous;
    ok &&= match;
    lines.push(`${set}: ${qs.length} questions (pages ${parsed.layout.chapters.find((c) => c.set === set)!.from}-${parsed.layout.chapters.find((c) => c.set === set)!.to}), ${app.length} appendix entries${match ? ', match' : `, MISMATCH${missing.length ? ` (no answer for ${missing.join(',')})` : ''}`}`);
    const multi = qs.filter((q) => (q.answer?.length ?? 0) > 1).map((q) => q.number);
    if (multi.length) lines.push(`  multi-answer: ${multi.join(', ')}`);
    const weak = qs.filter((q) => alignmentScore(q) < 0.15).map((q) => `${q.number}(${alignmentScore(q).toFixed(2)})`);
    if (weak.length) lines.push(`  appendix alignment to check by hand: ${weak.join(' ')}`);
    const emptyChoice = qs.filter((q) => q.choices.some((c) => !c.lines.length)).map((q) => q.number);
    if (emptyChoice.length) lines.push(`  choices with no text (image?): ${emptyChoice.join(', ')}`);
  }
  console.log(lines.join('\n'));
  console.log(ok ? 'INVENTORY OK' : 'INVENTORY MISMATCH');
  return ok;
}

/** Notes search for the --show batch view: short snippets around a term, revision notes first. */
function notesIndex(): { file: string; page: number; text: string }[] {
  const out: { file: string; page: number; text: string }[] = [];
  for (const file of ['NOTES_2', 'NOTES_1']) {
    const pdf = join(PRIV, `${file}.pdf`);
    if (!existsSync(pdf)) continue;
    pdftotext(pdf, false).split('\f').forEach((p, i) => out.push({ file, page: i + 1, text: forCompare(p) }));
  }
  return out;
}

function snippet(idx: ReturnType<typeof notesIndex>, term: string, max = 2): string[] {
  const t = term.toLowerCase().replace(/[.?]$/, '').trim();
  if (t.length < 3) return [];
  const esc = t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`(^|[^a-z0-9])${esc}([^a-z0-9]|$)`);
  const out: string[] = [];
  for (const p of idx) {
    const m = re.exec(p.text);
    if (!m) continue;
    const at = m.index;
    out.push(`[${p.file} p${p.page}] …${p.text.slice(Math.max(0, at - 60), at + 200)}…`);
    if (out.length >= max) break;
  }
  return out;
}

/** Body lines that look like an exhibit (table, log, figure labels or an image gap) rather than wrapped prose. */
export function hasExhibit(p: ParsedQuestion): boolean {
  const body = [...p.body];
  while (body.length && !body[body.length - 1].trim()) body.pop();
  const lines = body.filter((l) => l.trim());
  const ind = lines.map((l) => l.length - l.trimStart().length);
  const counts = new Map<number, number>();
  for (const i of ind) counts.set(i, (counts.get(i) ?? 0) + 1);
  const mode = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? 0;
  return body.some((l) => !l.trim()) || lines.some((l) => /\S\s{3,}\S/.test(l.trim())) || ind.some((i) => Math.abs(i - mode) > 2);
}

function show(parsed: Parsed, set: SetId, from: number, to: number) {
  const idx = notesIndex();
  const overrides = readJSON<Record<string, Override>>(join(PRIV, 'overrides.json'), {});
  for (const p of parsed.sets[set].slice(from - 1, to)) {
    const id = idOf(set, p.number);
    const stemKey = p.stem ? `stem:${p.stem.key}` : '';
    const q = assemble(p, undefined, overrides[id], [], stemKey ? overrides[stemKey] : undefined);
    if (p.stem && p.stem.from === p.number) {
      console.log(`\n### STEM ${stemKey} (questions ${p.stem.from}-${p.stem.to})${(readJSON<Record<string, string[]>>(join(PRIV, 'images.json'), {})[stemKey] ?? []).length ? ' IMAGE' : ''}`);
      if (overrides[stemKey]) console.log(`STEM: ${q.stem}`);
      else p.stem.lines.forEach((l, i) => console.log(`  ${String(i).padStart(2)}| ${l}`));
    } else if (p.stem) console.log(`(uses ${stemKey})`);
    const imgs = readJSON<Record<string, string[]>>(join(PRIV, 'images.json'), {})[id] ?? [];
    console.log(`\n=== ${id} (p${p.page}, answer ${p.answer?.join(',')}, appendix p${p.appendixPage})${imgs.length ? ` IMAGE x${imgs.length}` : ''}`);
    if (hasExhibit(p) && !overrides[id]) p.body.forEach((l, i) => console.log(`  ${String(i).padStart(2)}| ${l}`));
    else console.log(`Q: ${q.question}`);
    if (q.code) console.log(`CODE:\n${q.code}`);
    for (const c of q.choices) console.log(`  ${c.key}. ${c.text}`);
    for (const c of p.choices) if (c.lines.some((l) => /\S\s{3,}\S/.test(l.trim()))) console.log(`  RAW ${c.key}|${c.lines.join('\n     |')}`);
    console.log(`APPENDIX: ${p.appendix}`);
    const exp = (p.appendix ?? '').toLowerCase();
    for (const c of q.choices) {
      if (p.answer?.includes(c.key)) continue;
      if (c.text.split(' ').length > 7) continue;
      if (exp.includes(c.text.toLowerCase().replace(/[.?]$/, ''))) continue;
      for (const s of snippet(idx, c.text, 1)) console.log(`  notes(${c.key}): ${s}`);
    }
  }
}

function hash(qs: Question[]): string {
  return createHash('sha256').update(JSON.stringify(qs)).digest('hex').slice(0, 16);
}

/** Removes the running header lines at the top of each page of the raw (non-layout) extraction. */
function stripRawHeaders(raw: string): string {
  const HEAD = /^(Chapter \d+(:.*)?|■|Domain \d\.0:.*|\d{1,3}|Practice Test \d|Reporting and Communication|Appendix|Answers and Explanations)$/;
  return raw.split('\f').map((page) => {
    const lines = page.split('\n');
    let i = 0;
    let seen = 0;
    while (i < lines.length && seen < 8 && (!lines[i].trim() || HEAD.test(lines[i].trim()))) { if (lines[i].trim()) seen++; i++; }
    return lines.slice(i).join('\n');
  }).join('\n');
}

/** Mechanical verbatim check: question and choice text must appear in an independent raw (non-layout) extraction. */
function verbatimFailures(qs: Question[], raw: string, overrides: Record<string, Override>): string[] {
  const fails: string[] = [];
  for (const q of qs) {
    const parts: [string, string][] = [['question', q.question], ...q.choices.map((c) => [`choice ${c.key}`, c.text] as [string, string])];
    for (const [label, text] of parts) {
      if (!text) continue;
      if (overrides[q.id]?.textFixes?.some(([, b]) => text.includes(b))) continue;
      if (overrides[q.id]?.rawChoices && label.startsWith('choice')) continue;
      // A question split around an exhibit is checked sentence by sentence.
      const pieces = text.split(/(?<=[.?!:]["']?)\s+/).map(forCompare).filter((s) => s.length > 0);
      for (const piece of pieces) {
        if (!raw.includes(piece)) { fails.push(`${q.id} ${label}`); break; }
      }
    }
  }
  // Hand-transcribed exhibits: every token must occur in the raw text (whitespace ignored, since tables wrap).
  const flat = raw.replace(/\s+/g, '');
  for (const q of qs) {
    const ov = overrides[q.id];
    if (!ov?.codeText || ov.verbatimExempt) continue;
    // "[Diagram labels: ...]" and similar bracketed prefixes are editorial; tokens are checked whole or, for wrapped
    // paths, piece by piece between slashes.
    const text = ov.codeText.replace(/\[(Diagram labels|Figure|Note)[^:]*:/g, ' ').replace(/[;\]]\s*$/gm, ' ');
    const found = (t: string) => flat.includes(forCompare(t).replace(/\s+/g, ''));
    const bad = text.split(/\s+/).map((t) => t.replace(/[;]$/, '')).filter((t) => t && !found(t) && !t.split('/').filter(Boolean).every(found));
    if (bad.length) fails.push(`${q.id} transcription tokens not in PDF: ${bad.slice(0, 5).join(' ')}`);
  }
  return fails;
}

function build(parsed: Parsed) {
  const overrides = readJSON<Record<string, Override>>(join(PRIV, 'overrides.json'), {});
  const images = readJSON<Record<string, string[]>>(join(PRIV, 'images.json'), {});
  const raw = forCompare(stripRawHeaders(pdftotext(PDF, false)));
  mkdirSync(OUT, { recursive: true });
  const index: SetIndex = { generated: new Date().toISOString(), sets: [] };
  const report: string[] = [];
  let failed = false;
  for (const set of SET_IDS) {
    const authored = readAuthored(set);
    const concise = readConcise(set);
    const textOf = (id: string) => { const n = Number(id.slice(3)); const q = parsed.sets[set][n - 1]; return joinProse(q.body.filter((_, i) => { const o = overrides[id]; return o?.prose ? o.prose.some(([a, b]) => i >= a && i <= b) : true; })); };
    for (const [id, o] of Object.entries(overrides)) if (o.stemFrom && id.startsWith(PREFIX[set])) o.stem = textOf(o.stemFrom);
    const excluded = parsed.sets[set].filter((p) => overrides[idOf(set, p.number)]?.exclude).map((p) => p.number);
    const questions = parsed.sets[set].filter((p) => !excluded.includes(p.number)).map((p) => {
      const stemKey = p.stem ? `stem:${p.stem.key}` : '';
      const imgs = [...(stemKey ? images[stemKey] ?? [] : []), ...(images[idOf(set, p.number)] ?? [])];
      return assemble(p, authored[String(p.number)], overrides[idOf(set, p.number)], imgs, stemKey ? overrides[stemKey] : undefined, concise[String(p.number)]);
    });
    const file: SetFile = { set, title: SET_TITLES[set], version: hash(questions), ...(excluded.length ? { excluded } : {}), questions };
    const errs = validateSet(file, { expectedCount: parsed.appendix.filter((e) => e.set === set).length - excluded.length });
    const verbatim = verbatimFailures(questions, raw, overrides);
    const dist = keyDistribution(file);
    const long = questions.filter((q) => q.explanations[q.correct[0]].text.split(/\s+/).length > 40).length;
    report.push(`${set}: ${long} correct-answer explanations over 40 words`);
    report.push(`${set}: ${questions.length} questions${excluded.length ? ` (${excluded.length} excluded)` : ''}, ${errs.length} schema problems, ${verbatim.length} verbatim mismatches, keys ${JSON.stringify(dist)}${skewedKeys(file).length ? ' SKEWED' : ''}`);
    if (args.includes('--verbose')) {
      for (const e of errs.slice(0, 400)) report.push(`  ${e}`);
      for (const v of verbatim) report.push(`  verbatim: ${v}`);
    }
    if (errs.length) failed = true;
    if (!errs.length || args.includes('--force')) {
      writeFileSync(join(OUT, `${set}.json`), JSON.stringify(file));
      index.sets.push({ set, title: file.title, count: questions.length, version: file.version });
    }
  }
  writeFileSync(join(OUT, 'index.json'), JSON.stringify(index, null, 2));
  console.log(report.join('\n'));
  if (failed) { console.log('BUILD FAILED VALIDATION (sets with problems were not written; --force writes them anyway)'); process.exitCode = 1; }
}

const parsed = parseAll();
if (args[0] === '--inventory') { if (!inventory(parsed)) process.exitCode = 1; }
else if (args[0] === '--progress') {
  const progress: Record<string, unknown> = { updated: new Date().toISOString(), sets: {} };
  for (const set of SET_IDS) {
    const a = readAuthored(set);
    const total = parsed.sets[set].length;
    const done = parsed.sets[set].filter((p) => {
      const x = a[String(p.number)]?.x ?? {};
      return CHOICE_KEYS.every((k) => x[k] || p.answer?.includes(k));
    }).map((p) => p.number);
    (progress.sets as Record<string, unknown>)[set] = { total, explained: done.length, lastCompleted: done.length ? Math.max(...done) : 0, missing: total - done.length };
  }
  writeFileSync(join(PRIV, 'progress.json'), JSON.stringify(progress, null, 2));
  console.log(JSON.stringify(progress.sets));
} else if (args[0] === '--show') show(parsed, args[1] as SetId, Number(args[2]), Number(args[3]));
else if (args[0] === '--dump') {
  // Writes the parsed (pre-explanation) data for the working scripts in private/cysa; never under src/.
  writeFileSync(join(PRIV, 'parsed.json'), JSON.stringify(parsed.sets, null, 1));
  console.log('wrote private/cysa/parsed.json');
} else build(parsed);
