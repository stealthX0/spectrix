/**
 * Cross-exhibit consistency (audit B3): every scenario fact quoted in a task prompt, hint, reason, explanation or
 * walkthrough step must appear in what the candidate can see (the exhibits, the intro and the context). Facts are
 * IPv4 addresses and CIDRs, host and record ids (WS-FIN-014, F-03, INC-2404), user names (first.last, svc_x),
 * reserved-suffix domains, clock times, "port N" / "N/tcp" ports and 4-digit Windows event ids. Explanations may also
 * quote their own task's option text (a distractor's value).
 *
 * Times: an exhibit with UTC offsets also "contains" the same instant in UTC, so an explanation may say "14:05 UTC" for
 * a "16:05+02:00" row. Durations are not times: "after 00:15" is skipped by requiring a clock-like context.
 */
import { lineTime } from './timeOrder';
import type { GeneratedPbq, Task } from '../types';

const p2 = (n: number) => String(n).padStart(2, '0');

/** Knowledge, not scenario facts: rule ids, ATT&CK ids, CVE ids and standard names that need not be in an exhibit. */
const ID_ALLOW = /^(CS0-003|CT-\d+|RR-\d+|IR-\d+|VM-\d+|BN-\d+|AN-\d+|TA\d{4}|T\d{4}|CVE-\d{4}-\d+|TLP|SHA-\d+|MD-5|X-[A-Za-z-]+|UTF-8|ISO-\d+|RFC-\d+|NIST-\d+|SP-\d+|A\d{2}-\d{4}|SA-\d+|IPv\d|AES-\d+|RSA-\d+|SHA\d+|PCI-DSS|COVID-\d+|HTTP-\d+|E-\d+|S-1-[\d-]+|ACL-\d+)$/;
const ID = /\b[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*-[A-Z]*\d[A-Z0-9]*\b/g;
const IP = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?(?![\d.]*\d)/g;
const USER = /\b(?:[a-z]+\.[a-z]+(?:\d+)?|svc_[a-z0-9_]+|[a-z]+_adm|[a-z]+_svc\d*)\b(?!\.\w)/g;
const DOMAIN = /\b(?:[a-z0-9-]+\.)+(?:test|example|invalid)\b|\b(?:[a-z0-9-]+\.)*example\.(?:com|net|org)\b/gi;
const CLOCK = /(?<![\d:.])([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?(?![\d:])/g;
const PORT = /\bport (\d{1,5})\b|\b(\d{1,5})\/(?:tcp|udp)\b/gi;
const FILE_EXT = /\.(exe|dll|ps1|bat|cmd|vbs|js|hta|lnk|iso|zip|docx?|xlsx?|pdf|jpg|png|html?|php|txt|log|csv|json|xml|sys|msi|sh|py|conf|tmp|db|evtx|eml|gz|tar|img|7z|rar|one|svg)$/i;
/** Common words that look like first.last tokens in prose (e.g. "e.g", "i.e"). */
const USER_STOP = new Set(['e.g', 'i.e', 'vs.x', 'header.from', 'header.d', 'smtp.mailfrom', 'header.i']);

export interface Fact { kind: 'ip' | 'id' | 'user' | 'domain' | 'time' | 'port'; value: string }

export function factsIn(text: string): Fact[] {
  const out: Fact[] = [];
  for (const m of text.matchAll(IP)) out.push({ kind: 'ip', value: m[0] });
  for (const m of text.matchAll(ID)) if (!ID_ALLOW.test(m[0]) && !/^\d/.test(m[0])) out.push({ kind: 'id', value: m[0] });
  for (const m of text.matchAll(DOMAIN)) out.push({ kind: 'domain', value: m[0].toLowerCase() });
  for (const m of text.matchAll(USER)) {
    const v = m[0];
    if (USER_STOP.has(v) || FILE_EXT.test(v) || /\.(test|example|invalid|com|net|org)$/.test(v)) continue;
    // Skip tokens that are part of a domain or file name (followed by more name characters).
    const after = text.slice((m.index ?? 0) + v.length, (m.index ?? 0) + v.length + 1);
    if (after === '-' || after === '/' || after === '@') continue;
    out.push({ kind: 'user', value: v });
  }
  for (const m of text.matchAll(CLOCK)) {
    const before = text.slice(Math.max(0, (m.index ?? 0) - 12), m.index);
    // A duration ("took 01:30", "dwell 02:15") is not a clock time; only check times that read as clock readings.
    if (/(took|lasted|duration|dwell|elapsed|for|every|after|within|\+|-)\s*$/i.test(before)) continue;
    out.push({ kind: 'time', value: m[3] ? `${m[1]}:${m[2]}:${m[3]}` : `${m[1]}:${m[2]}` });
  }
  for (const m of text.matchAll(PORT)) out.push({ kind: 'port', value: m[1] ?? m[2] });
  return out;
}

/** The text a candidate can see, plus UTC renderings of every offset timestamp in it. */
function visibleCorpus(pbq: GeneratedPbq): string {
  const lines = pbq.artifacts.flatMap((a) => [a.title, a.source ?? '', ...a.lines]);
  const utc: string[] = [];
  for (const l of lines) {
    const t = lineTime(l);
    if (t === null) continue;
    const d = new Date(t);
    utc.push(`${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`);
  }
  // Defanged indicators (hxxps, [.]) count as the plain value.
  return [pbq.title, pbq.intro, pbq.context, ...lines, ...utc].join('\n').replace(/\[\.\]/g, '.').replace(/\bhxxp/g, 'http');
}

export function present(f: Fact, corpus: string): boolean {
  if (f.kind === 'ip') {
    const base = f.value.split('/')[0];
    return new RegExp(`(?<![\\d.])${base.replace(/\./g, '\\.')}(?![\\d])`).test(corpus);
  }
  if (f.kind === 'port') return new RegExp(`(?<![\\d.])${f.value}(?!\\d)`).test(corpus);
  if (f.kind === 'domain') return corpus.toLowerCase().includes(f.value);
  if (f.kind === 'time') return corpus.includes(f.value);
  // Ids need boundaries: "C-5" must not match inside "INC-5123".
  if (f.kind === 'id') return new RegExp(`(?<![\\w-])${f.value.replace(/[-]/g, '\\-')}(?![\\w])`).test(corpus);
  return corpus.includes(f.value);
}

/** Problems: facts quoted in task or walkthrough text that the candidate cannot see. */
export function consistencyProblems(pbq: GeneratedPbq): string[] {
  const corpus = visibleCorpus(pbq);
  const problems = new Set<string>();
  const check = (where: string, text: string, extra = '', ports = false) => {
    // Port numbers in hints and explanations are usually knowledge ("DNS uses port 53"); prompts must match exhibits.
    for (const f of factsIn(text)) if (f.kind === 'port' && !ports) continue; else if (!present(f, corpus) && !(extra && present(f, extra))) problems.add(`${where}: ${f.kind} "${f.value}" is not in any exhibit`);
  };
  for (const t of pbq.tasks) {
    const own = taskOwnText(t);
    check(`task ${t.id} prompt`, t.prompt, '', true);
    t.hints.forEach((h, i) => check(`task ${t.id} hint ${i + 1}`, h));
    check(`task ${t.id} reason`, t.reason, own);
    if (t.more) check(`task ${t.id} more`, t.more, own);
    for (const [k, v] of Object.entries(t.explanations)) check(`task ${t.id} explanation ${k}`, v, own);
    // The answer itself (independent audit): a keyed option or row label must not quote a fact no exhibit shows.
    const keyIds = new Set(t.key.ids ?? []);
    for (const o of t.options) if (keyIds.has(o.id) || Object.values(t.key.rows ?? {}).includes(o.id)) check(`task ${t.id} keyed option`, o.text);
    for (const r of t.rows ?? []) check(`task ${t.id} row`, r.label);
  }
  pbq.walkthrough.forEach((w, i) => check(`walkthrough ${i + 1}`, w.text));
  return [...problems];
}

/** Options and rows of a task: explanations may quote them. */
function taskOwnText(t: Task): string {
  return [...t.options.map((o) => o.text), ...(t.rows ?? []).map((r) => r.label)].join('\n');
}

/**
 * Evidence support: when the key of a single/multi task names a concrete value (an IP, host id, user or domain), at
 * least one evidence line of that task must contain it. Catches evidence refs pointing at the wrong line.
 */
export function evidenceSupportProblems(pbq: GeneratedPbq): string[] {
  const p: string[] = [];
  const art = new Map(pbq.artifacts.map((a) => [a.id, a]));
  for (const t of pbq.tasks) {
    if ((t.type !== 'single' && t.type !== 'multi') || !t.evidenceRefs.length) continue;
    const evText = t.evidenceRefs.flatMap((e) => e.lines.map((l) => art.get(e.artifactId)?.lines[l - 1] ?? '')).join('\n').replace(/\[\.\]/g, '.').replace(/\bhxxp/g, 'http');
    for (const id of t.key.ids ?? []) {
      const text = t.options.find((o) => o.id === id)?.text ?? '';
      // Only options that ARE a value (or start with one), not prose that happens to mention one.
      const facts = factsIn(text).filter((f) => f.kind !== 'time' && f.kind !== 'port' && text.trim().startsWith(f.value));
      for (const f of facts) if (!present(f, evText)) p.push(`task ${t.id}: key "${f.value}" is not on any evidence line`);
    }
  }
  return p;
}

/**
 * Giveaway distractors (audit D1): in a single/multi task whose options are values (an IP, host id, user or domain),
 * every option value should appear in the exhibits. A value that appears nowhere can be eliminated without analysis.
 */
export function giveawayOptionProblems(pbq: GeneratedPbq): string[] {
  const corpus = visibleCorpus(pbq);
  const p: string[] = [];
  for (const t of pbq.tasks) {
    if (t.type !== 'single' && t.type !== 'multi') continue;
    for (const o of t.options) {
      // Options that are a value or start with one ("WS-FIN-014 (10.1.2.3)", "203.0.113.5 → ...").
      const f = factsIn(o.text).find((x) => x.kind !== 'time' && x.kind !== 'port' && o.text.trim().startsWith(x.value));
      if (f && !present(f, corpus)) p.push(`task ${t.id}: option "${o.text}" appears in no exhibit (eliminable without analysis)`);
    }
    // Row-text options: when most options quote exhibit text verbatim, one that quotes nothing stands out.
    // Single-select only: in a multi-select "which of these happened" task, checking each option against the log IS
    // the skill, so absent-but-plausible options are fair there.
    const long = t.type === 'single' ? t.options.filter((o) => o.text.length >= 20) : [];
    const verbatim = long.filter((o) => corpus.includes(o.text));
    if (long.length >= 3 && verbatim.length >= Math.ceil(long.length * 0.6) && verbatim.length < long.length) {
      for (const o of long) if (!corpus.includes(o.text)) p.push(`task ${t.id}: option "${o.text.slice(0, 60)}" quotes no exhibit text while the other options do`);
    }
  }
  return p;
}

/**
 * Title leaks (audit D1): the key's value is named in an exhibit title while no distractor value is, so the answer can
 * be read off the heading (e.g. "Share audit for WS-SAL-139" when the task asks which client encrypted the share).
 */
export function titleLeakProblems(pbq: GeneratedPbq): string[] {
  const titles = pbq.artifacts.map((a) => a.title).join('\n');
  const p: string[] = [];
  const lead = (text: string) => factsIn(text).find((x) => x.kind !== 'time' && x.kind !== 'port' && text.trim().startsWith(x.value));
  for (const t of pbq.tasks) {
    if (t.type !== 'single' && t.type !== 'multi') continue;
    const keyIds = new Set(t.key.ids ?? []);
    const inTitle = (id: string) => { const f = lead(t.options.find((o) => o.id === id)?.text ?? ''); return !!f && present(f, titles); };
    const keyHit = [...keyIds].some(inTitle);
    const distractorHit = t.options.some((o) => !keyIds.has(o.id) && inTitle(o.id));
    if (keyHit && !distractorHit && t.options.filter((o) => lead(o.text)).length >= 3) p.push(`task ${t.id}: the answer is named in an exhibit title and no distractor is`);
  }
  return p;
}
