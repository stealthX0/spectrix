/**
 * Evidence-line signal (independent audit, Part 1): every line a task cites as evidence must carry something the task
 * talks about. A cited line passes when it shares a distinctive token with the task's answer side (prompt, keyed
 * options or rows, reason): a token that is on at most half of its exhibit's lines, so a column value repeated on every
 * row (a host name, an event id, "DENY") does not count. Catches evidence references that point at the wrong line and
 * evidence lines whose signal value was changed.
 *
 * Coverage, the other direction: a scenario value (IP, host id, user, domain, clock time) that a task's keyed options or
 * reason quote and that the exhibits show must be on at least one of that task's evidence lines, so the debrief's
 * highlighted lines support what the explanation claims.
 */
import type { Artifact, GeneratedPbq, Task } from '../types';
import { factsIn, present } from './consistency';

/**
 * Tasks whose evidence is context rather than a quoted value, so neither test below can judge them (reviewed in the
 * independent audit, 3 December 2026): the answer is a judgment or a concept and the cited lines name it in other words
 * ("launched" vs "launches", TCP flag notation, advisory sentences, a design table read row by row), or the reason names
 * the affected host or user as context for a response step without that name being the evidence.
 */
export const CONTEXT_EVIDENCE: Record<string, readonly string[]> = {
  'fw-rules': ['fix', 'flows', 'reach'],
  'fw-segment': ['flows'],
  'ir-cloud': ['order'],
  'mal-ransom': ['order'],
  'mal-static': ['dynamic'],
  'malware-sandbox': ['type'],
  'phish-attach': ['control'],
  'recon-scan': ['pcap'],
  'siem-auth': ['post'],
  'siem-beacon': ['respond'],
  'siem-dns': ['respond'],
  'vuln-cred': ['whymiss'],
  'vuln-cvss': ['metrics'],
  'web-remed': ['verify'],
  'win-proc': ['parents'],
  'win-service': ['order'],
};
const contextTask = (pbq: GeneratedPbq, t: Task) => pbq.templateIds.some((tpl) => (CONTEXT_EVIDENCE[tpl] ?? []).some((id) => t.id === id || /^s\d+-/.test(t.id) && t.id.replace(/^s\d+-/, '') === id));

const TOKEN = /[A-Za-z0-9][A-Za-z0-9._:/@-]*[A-Za-z0-9]|[A-Za-z0-9]/g;
const STOP = new Set(['the', 'and', 'for', 'from', 'with', 'that', 'this', 'are', 'was', 'not', 'has', 'line', 'lines', 'exhibit', 'which', 'what', 'into', 'then', 'than', 'only', 'one', 'two', 'its', 'were']);
const clean = (s: string) => s.replace(/\[\.\]/g, '.').replace(/\bhxxp/g, 'http');
// Hyphens are dropped ("SHA-256" and "SHA256" are one token); one-digit numbers are too common to mean anything.
const tokens = (s: string) => new Set((clean(s).match(TOKEN) ?? []).map((t) => t.toLowerCase().replace(/[.:]+$/, '').replace(/-/g, '')).filter((t) => t.length >= 2 && !STOP.has(t) && !/^\d$/.test(t)));

/** Tokens on at most half of an exhibit's non-empty lines (at least 1 line), with sub-tokens of compound values. */
function distinctive(a: Artifact): Map<number, Set<string>> {
  const per = a.lines.map((l) => expand(tokens(l)));
  const df = new Map<string, number>();
  for (const s of per) for (const t of s) df.set(t, (df.get(t) ?? 0) + 1);
  const n = Math.max(1, a.lines.filter((l) => l.trim()).length);
  return new Map(per.map((s, i) => [i, new Set([...s].filter((t) => (df.get(t) ?? 0) < n || n === 1))]));
}

/** "user=alice.ng" also yields "alice.ng"; "10.0.0.5:443" also yields "10.0.0.5" and "443"; paths yield their parts. */
function expand(s: Set<string>): Set<string> {
  const out = new Set(s);
  for (const t of s) for (const part of t.split(/[=/:@,]+/)) if (part.length >= 2 && !/^\d$/.test(part)) out.add(part);
  return out;
}

export function answerSideText(t: Task): string {
  const keyIds = new Set([...(t.key.ids ?? []), ...Object.values(t.key.rows ?? {})]);
  const keyed = t.type === 'order' ? t.options : t.options.filter((o) => keyIds.has(o.id));
  return [t.prompt, t.reason, t.key.text ?? '', ...keyed.map((o) => o.text), ...(t.rows ?? []).map((r) => r.label)].join('\n');
}

/** Everything the task says, plus walkthrough steps that cite one of its evidence lines. */
export function taskSideText(t: Task, pbq: GeneratedPbq): string {
  const cited = new Set(t.evidenceRefs.flatMap((e) => e.lines.map((l) => `${e.artifactId}:${l}`)));
  const walk = pbq.walkthrough.filter((w) => (w.evidenceRefs ?? []).some((e) => e.lines.some((l) => cited.has(`${e.artifactId}:${l}`)))).map((w) => w.text);
  return [answerSideText(t), ...t.options.map((o) => o.text), ...Object.values(t.explanations), ...t.hints, t.takeaway, t.more ?? '', ...walk].join('\n');
}

export function evidenceSignalProblems(pbq: GeneratedPbq): string[] {
  const p: string[] = [];
  const dist = new Map(pbq.artifacts.map((a) => [a.id, distinctive(a)]));
  const corpus = clean(pbq.artifacts.flatMap((a) => a.lines).join('\n'));
  const art = new Map(pbq.artifacts.map((a) => [a.id, a]));
  for (const t of pbq.tasks) {
    // A table's header row (the line directly above a "----" separator) names columns, never the signal.
    for (const e of t.evidenceRefs) for (const l of e.lines) {
      const next = art.get(e.artifactId)?.lines[l];
      if (next !== undefined && /^[\s-]*-{2,}[\s-]*$/.test(next)) p.push(`task ${t.id}: evidence ${e.artifactId}:${l} is a table header row`);
    }
    if (contextTask(pbq, t)) continue;
    const side = expand(tokens(taskSideText(t, pbq)));
    for (const e of t.evidenceRefs) for (const l of e.lines) {
      const line = art.get(e.artifactId)?.lines[l - 1];
      if (line === undefined) continue;
      if (!line.trim()) { p.push(`task ${t.id}: evidence ${e.artifactId}:${l} is a blank line`); continue; }
      const d = dist.get(e.artifactId)?.get(l - 1) ?? new Set();
      if (![...d].some((x) => side.has(x))) p.push(`task ${t.id}: evidence ${e.artifactId}:${l} shares nothing distinctive with the task ("${line.trim().slice(0, 70)}")`);
    }
    if (!t.evidenceRefs.some((e) => e.lines.length)) continue;
    const keyIds = new Set([...(t.key.ids ?? []), ...Object.values(t.key.rows ?? {})]);
    const claims = [t.reason, ...t.options.filter((o) => keyIds.has(o.id) || t.type === 'order').map((o) => o.text), ...(t.rows ?? []).map((r) => r.label)].join('\n');
    const ev = clean(t.evidenceRefs.flatMap((e) => e.lines.map((l) => art.get(e.artifactId)?.lines[l - 1] ?? '')).join('\n'));
    for (const f of factsIn(claims)) if (f.kind !== 'port' && present(f, corpus) && !present(f, ev)) p.push(`task ${t.id}: ${f.kind} "${f.value}" in the answer or reason is on none of its evidence lines`);
  }
  return p;
}
