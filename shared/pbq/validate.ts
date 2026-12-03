/** Schema and quality validation of a generated PBQ. Returns problems; an empty list means valid. */
import { DIFFICULTY } from './difficulty';
import { safetyProblems } from './safety';
import { normalize } from './text';
import { DOMAINS, isTopic } from './topics';
import type { GeneratedPbq, Level, Task } from './types';

const TYPES = ['single', 'multi', 'dropdown', 'order', 'match', 'hotspot', 'terminal'];
// A brace is a leftover template placeholder unless it is a regex quantifier such as {36,} (regex tasks show patterns).
const PROSE_BAD = /\$\{|\{\{|\{(?!\d+(?:,\d*)?\})|\bundefined\b|\bNaN\b/;
const ART_BAD = /\$\{|\{\{|\bundefined\b|\bNaN\b/;

export function taskTexts(t: Task): string[] {
  return [t.prompt, t.reason, t.takeaway, ...t.hints, ...(t.more ? [t.more] : []), ...t.options.map((o) => o.text), ...(t.rows ?? []).map((r) => r.label), ...Object.values(t.explanations)];
}

const sentences = (s: string) => s.split(/(?<=[.!?])\s+/).map((x) => normalize(x)).filter((x) => x.length > 12);

export function validateTask(t: Task, artifactIds: Set<string>, lineCounts: Map<string, number>): string[] {
  const p: string[] = [];
  const where = `task ${t.id}`;
  if (!TYPES.includes(t.type)) p.push(`${where}: bad type`);
  if (!t.prompt || t.prompt.length < 20) p.push(`${where}: prompt too short`);
  if (!(t.points > 0)) p.push(`${where}: points must be positive`);
  if (!isTopic(t.topic)) p.push(`${where}: bad topic`);
  if (!DOMAINS.includes(t.domain)) p.push(`${where}: bad domain`);
  if (!t.concept) p.push(`${where}: missing concept`);
  if (t.hints.length !== 2 || t.hints.some((h) => h.length < 15)) p.push(`${where}: needs two hints`);
  if (!t.takeaway || t.takeaway.length < 15) p.push(`${where}: missing takeaway`);
  if (!t.reason || t.reason.length < 40) p.push(`${where}: reason too short`);
  for (const r of t.exhibitRefs) if (!artifactIds.has(r)) p.push(`${where}: exhibitRef ${r} missing`);
  for (const e of t.evidenceRefs) {
    const n = lineCounts.get(e.artifactId);
    if (n === undefined) p.push(`${where}: evidence artifact ${e.artifactId} missing`);
    else for (const l of e.lines) if (!Number.isInteger(l) || l < 1 || l > n) p.push(`${where}: evidence line ${e.artifactId}:${l} out of range`);
  }
  for (const s of taskTexts(t)) if (PROSE_BAD.test(s)) p.push(`${where}: unresolved placeholder in "${s.slice(0, 60)}"`);

  const optIds = t.options.map((o) => o.id);
  if (new Set(optIds).size !== optIds.length) p.push(`${where}: duplicate option ids`);
  // Regex options differ only in punctuation, which normalize() strips, so compare them exactly.
  const norm = t.options.map((o) => (t.concept === 'regex-filtering' ? o.text : normalize(o.text)));
  if (new Set(norm).size !== norm.length) p.push(`${where}: duplicate option text`);
  const has = (id: string) => optIds.includes(id);

  if (t.type === 'terminal') {
    if (!t.key.text || !t.key.text.trim()) p.push(`${where}: terminal needs a typed answer key`);
    if (t.options.length) p.push(`${where}: terminal takes no options`);
    if (!t.exhibitRefs.length) p.push(`${where}: terminal needs an exhibit to search`);
    if (!t.answerHint) p.push(`${where}: terminal needs an answer hint`);
    if (!t.explanations.answer || t.explanations.answer.length < 25) p.push(`${where}: terminal explanation missing`);
  } else if (t.type === 'dropdown' || t.type === 'match') {
    const rows = t.rows ?? [];
    if (rows.length < 2) p.push(`${where}: needs 2+ rows`);
    if (t.options.length < 2) p.push(`${where}: needs 2+ choices`);
    const rk = t.key.rows ?? {};
    for (const r of rows) {
      if (!rk[r.id] || !has(rk[r.id])) p.push(`${where}: row ${r.id} key missing or not an option`);
      if (!t.explanations[r.id] || t.explanations[r.id].length < 25) p.push(`${where}: row ${r.id} explanation missing`);
    }
    if (Object.keys(rk).length !== rows.length) p.push(`${where}: key rows mismatch`);
    const rl = rows.map((r) => normalize(r.label));
    if (new Set(rl).size !== rl.length) p.push(`${where}: duplicate row labels`);
  } else {
    const ids = t.key.ids ?? [];
    if (!ids.length) p.push(`${where}: empty key`);
    for (const id of ids) if (!has(id)) p.push(`${where}: key id ${id} not an option`);
    if (new Set(ids).size !== ids.length) p.push(`${where}: duplicate key ids`);
    if (t.type === 'single' && ids.length !== 1) p.push(`${where}: single needs exactly one key`);
    if (t.type === 'single' && t.options.length < 3) p.push(`${where}: single needs 3+ options`);
    if (t.type === 'multi') {
      if (t.options.length < 4) p.push(`${where}: multi needs 4+ options`);
      if (ids.length < 1 || ids.length >= t.options.length) p.push(`${where}: multi key size`);
      if (t.selectCount !== undefined && t.selectCount !== ids.length) p.push(`${where}: selectCount mismatch`);
    }
    if (t.type === 'order') {
      if (t.options.length < 3 || ids.length !== t.options.length) p.push(`${where}: order needs 3+ items, all keyed`);
      if (ids.join() === optIds.join()) p.push(`${where}: presented order equals key`);
    }
    if (t.type === 'hotspot') {
      const nodes = t.diagram?.nodes.map((n) => n.id) ?? [];
      if (!t.diagram) p.push(`${where}: hotspot without diagram`);
      for (const id of optIds) if (!nodes.includes(id)) p.push(`${where}: hotspot target ${id} not in diagram`);
    }
    for (const o of t.options) if (!t.explanations[o.id] || t.explanations[o.id].length < 25) p.push(`${where}: explanation missing for ${o.id}`);
    const wrong = t.options.filter((o) => !ids.includes(o.id)).map((o) => normalize(t.explanations[o.id] ?? ''));
    if (t.type !== 'order' && new Set(wrong).size !== wrong.length) p.push(`${where}: wrong-option explanations not distinct`);
  }
  const all = [t.reason, ...Object.values(t.explanations)].flatMap(sentences);
  const dup = all.filter((s, i) => all.indexOf(s) !== i);
  if (dup.length) p.push(`${where}: duplicated sentence "${dup[0].slice(0, 50)}"`);
  return p;
}

export function validatePbq(pbq: GeneratedPbq, opts: { checkDifficulty?: boolean } = {}): string[] {
  const p: string[] = [];
  const level = pbq.level as Level;
  const k = DIFFICULTY[level];
  if (!k) return ['bad level'];
  // Single templates: up to three evidence exhibits plus a reference exhibit (review 3).
  if (pbq.artifacts.length < 1 || pbq.artifacts.length > (pbq.templateIds.length > 1 ? 8 : 4)) p.push('artifact count out of range');
  const ids = new Set(pbq.artifacts.map((a) => a.id));
  if (ids.size !== pbq.artifacts.length) p.push('duplicate artifact ids');
  const lineCounts = new Map(pbq.artifacts.map((a) => [a.id, a.lines.length]));
  for (const a of pbq.artifacts) {
    // Logs and tables: the review-3 target is the only limit (exam-sized); a table's header and rule lines add two.
    // Other exhibits (tool output, reports, email) stay within one screen of 40 lines.
    const max = a.kind === 'log' ? k.targets.logLines[1] : a.kind === 'table' ? k.targets.logLines[1] + 2 : 40;
    const min = a.kind === 'log' ? 8 : 3;
    if (a.lines.length < min || a.lines.length > max) p.push(`exhibit ${a.id}: ${a.lines.length} lines (allowed ${min}-${max})`);
    for (const l of a.lines) if (ART_BAD.test(l)) p.push(`exhibit ${a.id}: placeholder in "${l.slice(0, 60)}"`);
    if (!a.title) p.push(`exhibit ${a.id}: missing title`);
  }
  if (pbq.tasks.length < k.tasks[0] || pbq.tasks.length > k.tasks[1]) p.push(`task count ${pbq.tasks.length} outside ${k.tasks.join('-')}`);
  const taskIds = pbq.tasks.map((t) => t.id);
  if (new Set(taskIds).size !== taskIds.length) p.push('duplicate task ids');
  for (const t of pbq.tasks) p.push(...validateTask(t, ids, lineCounts));
  for (const s of [pbq.title, pbq.intro, pbq.context, ...pbq.walkthrough.map((w) => w.text)]) if (PROSE_BAD.test(s)) p.push(`placeholder in "${s.slice(0, 60)}"`);
  for (const w of pbq.walkthrough) for (const e of w.evidenceRefs ?? []) {
    const n = lineCounts.get(e.artifactId);
    if (n === undefined || e.lines.some((l) => l < 1 || l > n)) p.push('walkthrough evidence out of range');
  }
  if (pbq.walkthrough.length < 3) p.push('walkthrough needs 3+ steps');
  const text = [pbq.title, pbq.intro, ...pbq.artifacts.flatMap((a) => [a.title, ...a.lines]), ...pbq.tasks.flatMap(taskTexts), ...pbq.walkthrough.map((w) => w.text)].join('\n');
  p.push(...safetyProblems(text));
  if (opts.checkDifficulty !== false && pbq.templateIds.length === 1) {
    const plausible = pbq.tasks.filter((t) => (t.plausible?.length ?? 0) > 0).length;
    const fp = pbq.metas[0]?.falsePositives ?? -1;
    if (fp < k.falsePositives[0] || fp > k.falsePositives[1]) p.push(`false positives ${fp} outside ${k.falsePositives.join('-')}`);
    if (k.mixedFormat && !pbq.metas[0]?.mixedFormat) p.push('L3 needs mixed time zones or formats');
    if (plausible < k.plausibleMin) p.push(`only ${plausible} tasks with plausible distractors (need ${k.plausibleMin})`);
  }
  return p;
}
