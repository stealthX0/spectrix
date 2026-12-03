/**
 * Mutation testing for the PBQ checks (audit B2). Each mutant corrupts ONE thing in a freshly built single-template PBQ
 * (the stored key, or an evidence line's IP, timestamp, HTTP status, rule id / verdict, host or user, or the whole line;
 * an evidence reference moved to another line; or a fact quoted in a prompt, hint, reason, explanation or walkthrough
 * step) and then runs checkBuilt(): validation + audit checks + the independent solver on the redacted view. A mutant is
 * "caught" when any problem is reported. Used by tests/pbq-mutation.test.ts and scripts/pbq-mutation-report.ts.
 */
import { assemble, buildSegments, type BuiltSegment } from '../shared/pbq/generate';
import { checkBuilt } from '../shared/pbq/guard';
import { createRng, deriveSeed, type Rng } from '../shared/pbq/rng';
import { factsIn, present } from '../shared/pbq/audit/consistency';
import { answerSideText, CONTEXT_EVIDENCE } from '../shared/pbq/audit/evidence';
import type { GeneratedPbq, Level, PbqTemplate, Task } from '../shared/pbq/types';

export const MUTATIONS = ['key', 'ip', 'timestamp', 'status', 'rule', 'name', 'line', 'evidence', 'fact'] as const;
export type MutationKind = typeof MUTATIONS[number];

/**
 * loadBearing (an oracle that does not use the checks): the mutant removes from the exhibits a value that a citing task's
 * answer side (prompt, keyed options, reason) quotes, or moves the only evidence line of a task that holds such a value,
 * or (fact) puts a value in task text that no exhibit shows, or (key) changes the key. A mutant that is not load-bearing
 * leaves a PBQ whose quoted claims are all still visible (e.g. one of twelve spray attempts now has a different source
 * IP), which no text-only check can tell from a valid PBQ.
 */
export interface MutantResult { kind: MutationKind; applicable: boolean; caught: boolean; loadBearing: boolean; detail: string; code: string }

const corpusOf = (pbq: { artifacts: { lines: string[] }[] }) => pbq.artifacts.flatMap((a) => a.lines).join('\n').replace(/\[\.\]/g, '.').replace(/\bhxxp/g, 'http');
const valueFacts = (text: string) => factsIn(text).filter((f) => f.kind !== 'port');

/** Does replacing line `before` with `after` remove a value that a citing task's answer side quotes from all exhibits? */
function removesQuoted(tasks: readonly Task[], aid: string, lineNo: number, before: string, after: string, corpusAfter: string): boolean {
  const citing = tasks.filter((t) => t.evidenceRefs.some((e) => e.artifactId === aid && e.lines.includes(lineNo)));
  const gone = valueFacts(before).filter((f) => !present(f, after) && !present(f, corpusAfter));
  return gone.some((f) => citing.some((t) => present(f, answerSideText(t))));
}

const IP = /(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})(?![\d.]*\d)/;
const TS = /\b(\d{4}-\d{2}-\d{2}[T ])(\d{2})(:\d{2}:\d{2})|(\b[A-Z][a-z]{2} +\d{1,2} )(\d{2})(:\d{2}:\d{2})|(\/\d{4}:)(\d{2})(:\d{2}:\d{2})/;
const STATUS = /(" |\s)(200|302|403|404|500)( \d+)/;
const RULE = /^(\s*)(\d{1,3})(\s{2,}(?:ALLOW|DENY|PERMIT|DROP|ACCEPT)\b)|\b(ALLOW|DENY|ACCEPT|DROP)\b/;
const NAME = /\b((?:WS|SRV|LAP|VM|DC|FS)-[A-Z0-9]+-\d+)\b|\b([a-z]+\.[a-z]+)(?=[\s,;)]|$)(?!\.)/;

function clone<T>(x: T): T { return JSON.parse(JSON.stringify(x)) as T; }

/** Lines (artifact id, 0-based index) that some task cites as evidence. */
function evidenceLines(tasks: readonly Task[]): [string, number][] {
  const seen = new Set<string>();
  const out: [string, number][] = [];
  for (const t of tasks) for (const e of t.evidenceRefs) for (const l of e.lines) {
    const k = `${e.artifactId}:${l}`;
    if (!seen.has(k)) { seen.add(k); out.push([e.artifactId, l - 1]); }
  }
  return out;
}

function mutateKey(t: Task, rng: Rng): string | null {
  const ids = t.options.map((o) => o.id);
  if (t.type === 'terminal') { t.key = { text: `${t.key.text}1` }; return 'terminal answer +1'; }
  if (t.type === 'dropdown' || t.type === 'match') {
    const rows = Object.keys(t.key.rows ?? {});
    if (!rows.length || ids.length < 2) return null;
    const r = rng.pick(rows);
    const other = ids.filter((i) => i !== t.key.rows![r]);
    t.key = { rows: { ...t.key.rows, [r]: rng.pick(other) } };
    return `row ${r} changed`;
  }
  const k = [...(t.key.ids ?? [])];
  if (t.type === 'order') { if (k.length < 2) return null; const i = rng.int(0, k.length - 2); [k[i], k[i + 1]] = [k[i + 1], k[i]]; t.key = { ids: k }; return `swapped items ${i + 1}/${i + 2}`; }
  if (t.type === 'single') { const other = ids.filter((i) => i !== k[0]); t.key = { ids: [rng.pick(other)] }; return 'other option keyed'; }
  // multi / hotspot: toggle one option in or out of the key.
  const o = rng.pick(ids);
  t.key = { ids: k.includes(o) && k.length > 1 ? k.filter((x) => x !== o) : k.includes(o) ? [...k, ids.find((x) => !k.includes(x))!] : [...k, o] };
  return `toggled ${o}`;
}

function mutateLine(kind: MutationKind, line: string, pbq: GeneratedPbq, rng: Rng): string | null {
  switch (kind) {
    case 'ip': {
      const m = IP.exec(line);
      if (!m) return null;
      const used = new Set(pbq.artifacts.flatMap((a) => a.lines).join('\n').match(/\d+\.\d+\.\d+\.\d+/g) ?? []);
      let last = Number(m[2]);
      for (let i = 0; i < 300 && used.has(`${m[1]}${last}`); i++) last = 2 + ((last + 37) % 250);
      return line.replace(IP, `${m[1]}${last}`);
    }
    case 'timestamp': {
      const m = TS.exec(line);
      if (!m) return null;
      return line.replace(TS, (_all, a, h, b, c, h2, d, e, h3, f) => {
        const shift = (x: string) => String((Number(x) + 3 + rng.int(0, 5)) % 24).padStart(2, '0');
        return a ? `${a}${shift(h)}${b}` : c ? `${c}${shift(h2)}${d}` : `${e}${shift(h3)}${f}`;
      });
    }
    case 'status': {
      const m = STATUS.exec(line);
      if (!m) return null;
      return line.replace(STATUS, `${m[1]}${m[2] === '200' ? '403' : '200'}${m[3]}`);
    }
    case 'rule': {
      const m = RULE.exec(line);
      if (!m) return null;
      // A rule row: flip its verdict (renumbering a row that keeps its position changes nothing, since rules are
      // evaluated in table order). A log line: flip the logged verdict.
      if (m[2]) return line.replace(RULE, `${m[1]}${m[2]}${m[3].replace(/ALLOW|DENY|PERMIT|DROP|ACCEPT/, (v) => ({ ALLOW: 'DENY', DENY: 'ALLOW', PERMIT: 'DENY', DROP: 'ACCEPT', ACCEPT: 'DROP' } as Record<string, string>)[v])}`);
      const flip: Record<string, string> = { ALLOW: 'DENY', DENY: 'ALLOW', ACCEPT: 'DROP', DROP: 'ACCEPT' };
      return line.replace(RULE, flip[m[4]]);
    }
    case 'name': {
      const m = NAME.exec(line);
      if (!m) return null;
      return m[1] ? line.replace(m[1], m[1].replace(/\d+$/, (d) => String((Number(d) + 7) % 1000).padStart(d.length, '0'))) : line.replace(m[2], `${m[2]}x`);
    }
    default: return null;
  }
}

const FACT = /(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})(?![\d.]*\d)|\b((?:WS|SRV|LAP|VM|DC|FS)-[A-Z0-9]+-)(\d+)\b|\b([a-z]+\.[a-z]+)@|(?<![\d:])([01]\d|2[0-3])(:[0-5]\d)(?![\d])/;

/** One fact in prose, changed to a value of the same kind (IP last octet, host number, clock hour). */
function mutateFact(text: string, rng: Rng): string | null {
  const m = FACT.exec(text);
  if (!m) return null;
  if (m[1]) return text.replace(m[0], `${m[1]}${2 + ((Number(m[2]) + 101 + rng.int(0, 50)) % 250)}`);
  if (m[3]) return text.replace(m[0], `${m[3]}${String((Number(m[4]) + 7) % 1000).padStart(m[4].length, '0')}`);
  if (m[5]) return text.replace(m[0], `${m[5]}x@`);
  return text.replace(m[0], `${String((Number(m[6]) + 5) % 24).padStart(2, '0')}${m[7]}`);
}

export function runMutant(tpl: PbqTemplate, seed: number, level: Level, kind: MutationKind): MutantResult {
  const built: BuiltSegment[] = clone(buildSegments([tpl], seed, level)).map((b: BuiltSegment) => ({ ...b, template: tpl }));
  const pbq = assemble(built, seed, level);
  const code = pbq.code;
  const rng = createRng(deriveSeed(seed, `mutant-${kind}-${level}`));
  const seg = built[0].segment;
  // Sanity: the unmutated PBQ must be clean, or the mutant says nothing.
  if (checkBuilt(built, pbq, level).length) return { kind, applicable: false, caught: false, loadBearing: false, detail: 'baseline not clean', code };
  let detail: string | null = null;
  let loadBearing = false;
  if (kind === 'evidence') {
    // Move one evidence reference to a line of the same exhibit that no task cites (a wrong line reference).
    const cited = new Set(evidenceLines(pbq.tasks).map(([a, i]) => `${a}:${i}`));
    const tasks = rng.shuffle(seg.tasks.filter((t) => pbq.tasks.some((x) => x.id === t.id) && t.evidenceRefs.some((e) => e.lines.length)));
    for (const t of tasks) {
      const e = rng.pick(t.evidenceRefs.filter((x) => x.lines.length));
      const a = seg.artifacts.find((x) => x.id === e.artifactId)!;
      const free = a.lines.map((_, j) => j).filter((j) => !cited.has(`${a.id}:${j}`) && a.lines[j].trim());
      if (!free.length) continue;
      const k = rng.int(0, e.lines.length - 1);
      const to = rng.pick(free) + 1;
      detail = `task ${t.id}: evidence ${a.id}:${e.lines[k]} moved to ${a.id}:${to}`;
      const fromLine = a.lines[e.lines[k] - 1];
      const others = t.evidenceRefs.flatMap((x) => x.lines.filter((l, i) => !(x === e && i === k)).map((l) => seg.artifacts.find((y) => y.id === x.artifactId)!.lines[l - 1])).join('\n');
      const side = answerSideText(t);
      // Tasks declared as context evidence (CONTEXT_EVIDENCE) are exempt by declaration: the checks skip them on purpose.
      const exempt = (CONTEXT_EVIDENCE[tpl.id] ?? []).includes(t.id);
      loadBearing = !exempt && valueFacts(fromLine).some((f) => present(f, side) && !present(f, others) && !present(f, a.lines[to - 1]));
      e.lines[k] = to;
      break;
    }
    if (!detail) return { kind, applicable: false, caught: false, loadBearing: false, detail: 'no movable evidence', code };
    return { kind, applicable: true, caught: checkBuilt(built, assemble(built, seed, level), level).length > 0, loadBearing, detail, code };
  }
  if (kind === 'fact') {
    // Change one scenario fact (IP, host id, user, domain or clock time) quoted in a task text or walkthrough step.
    const texts: { get: () => string; set: (s: string) => void; where: string }[] = [];
    for (const t of seg.tasks.filter((x) => pbq.tasks.some((y) => y.id === x.id))) {
      texts.push({ get: () => t.prompt, set: (v) => { t.prompt = v; }, where: `task ${t.id} prompt` });
      texts.push({ get: () => t.reason, set: (v) => { t.reason = v; }, where: `task ${t.id} reason` });
      t.hints.forEach((_, i) => texts.push({ get: () => t.hints[i], set: (v) => { t.hints[i] = v; }, where: `task ${t.id} hint ${i + 1}` }));
      for (const k of Object.keys(t.explanations)) texts.push({ get: () => t.explanations[k], set: (v) => { t.explanations[k] = v; }, where: `task ${t.id} explanation ${k}` });
    }
    seg.walkthrough.forEach((w, i) => texts.push({ get: () => w.text, set: (v) => { w.text = v; }, where: `walkthrough ${i + 1}` }));
    for (const x of rng.shuffle(texts)) {
      const next = mutateFact(x.get(), rng);
      if (next && next !== x.get()) {
        detail = `${x.where}: ${x.get().slice(0, 80)} => ${next.slice(0, 80)}`;
        const corpus = [pbq.title, pbq.intro, pbq.context, ...pbq.artifacts.flatMap((a) => [a.title, ...a.lines])].join('\n');
        const added = valueFacts(next).filter((f) => !valueFacts(x.get()).some((g) => g.value === f.value));
        loadBearing = added.some((f) => !present(f, corpus));
        x.set(next);
        break;
      }
    }
    if (!detail) return { kind, applicable: false, caught: false, loadBearing: false, detail: 'no quoted fact', code };
    return { kind, applicable: true, caught: checkBuilt(built, assemble(built, seed, level), level).length > 0, loadBearing, detail, code };
  }
  if (kind === 'key') {
    const t = rng.pick(pbq.tasks);
    detail = mutateKey(t, rng);
    if (detail) detail = `task ${t.id}: ${detail}`;
    loadBearing = true;
  } else {
    const lines = rng.shuffle(evidenceLines(pbq.tasks));
    for (const [aid, i] of lines) {
      const a = seg.artifacts.find((x) => x.id === aid)!;
      if (kind === 'line') {
        const cited = new Set(lines.filter(([x]) => x === aid).map(([, j]) => j));
        const noise = a.lines.map((_, j) => j).filter((j) => !cited.has(j) && j >= 2 && a.lines[j].trim() && a.lines[j] !== a.lines[i]);
        if (!noise.length) continue;
        const j = rng.pick(noise);
        detail = `${aid}:${i + 1} replaced by a copy of ${aid}:${j + 1}`;
        const before = a.lines[i];
        a.lines[i] = a.lines[j];
        loadBearing = removesQuoted(pbq.tasks, aid, i + 1, before, a.lines[i], corpusOf(seg));
        break;
      }
      const next = mutateLine(kind, a.lines[i], pbq, rng);
      if (next && next !== a.lines[i]) {
        detail = `${aid}:${i + 1}: ${a.lines[i].trim()} => ${next.trim()}`;
        const before = a.lines[i];
        a.lines[i] = next;
        loadBearing = removesQuoted(pbq.tasks, aid, i + 1, before, next, corpusOf(seg));
        break;
      }
    }
  }
  if (!detail) return { kind, applicable: false, caught: false, loadBearing: false, detail: 'no applicable line', code };
  const problems = checkBuilt(built, pbq, level);
  return { kind, applicable: true, caught: problems.length > 0, loadBearing, detail, code };
}

export interface MutationStats { kind: MutationKind; applied: number; caught: number; misses: MutantResult[]; bearing: number; bearingCaught: number }

export function mutationStats(templates: readonly PbqTemplate[], seeds: number): Map<string, MutationStats[]> {
  const out = new Map<string, MutationStats[]>();
  for (const tpl of templates) {
    const stats: MutationStats[] = MUTATIONS.map((kind) => ({ kind, applied: 0, caught: 0, misses: [] as MutantResult[], bearing: 0, bearingCaught: 0 }));
    for (let seed = 1; seed <= seeds; seed++) for (const level of [1, 2, 3] as Level[]) {
      for (const s of stats) {
        const r = runMutant(tpl, seed, level, s.kind);
        if (!r.applicable) continue;
        s.applied++;
        if (r.loadBearing) { s.bearing++; if (r.caught) s.bearingCaught++; }
        if (r.caught) s.caught++; else s.misses.push(r);
      }
    }
    out.set(tpl.id, stats);
  }
  return out;
}
