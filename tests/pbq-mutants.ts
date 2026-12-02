/**
 * Mutation testing for the PBQ checks (audit B2). Each mutant corrupts ONE thing in a freshly built single-template PBQ
 * (the stored key, or an evidence line's IP, timestamp, HTTP status, rule id / verdict, host or user, or the whole line)
 * and then runs checkBuilt(): validation + audit checks + the independent solver on the redacted view. A mutant is
 * "caught" when any problem is reported. Used by tests/pbq-mutation.test.ts and scripts/pbq-mutation-report.ts.
 */
import { assemble, buildSegments, type BuiltSegment } from '../shared/pbq/generate';
import { checkBuilt } from '../shared/pbq/guard';
import { createRng, deriveSeed, type Rng } from '../shared/pbq/rng';
import type { GeneratedPbq, Level, PbqTemplate, Task } from '../shared/pbq/types';

export const MUTATIONS = ['key', 'ip', 'timestamp', 'status', 'rule', 'name', 'line'] as const;
export type MutationKind = typeof MUTATIONS[number];

export interface MutantResult { kind: MutationKind; applicable: boolean; caught: boolean; detail: string; code: string }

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

export function runMutant(tpl: PbqTemplate, seed: number, level: Level, kind: MutationKind): MutantResult {
  const built: BuiltSegment[] = clone(buildSegments([tpl], seed, level)).map((b: BuiltSegment) => ({ ...b, template: tpl }));
  const pbq = assemble(built, seed, level);
  const code = pbq.code;
  const rng = createRng(deriveSeed(seed, `mutant-${kind}-${level}`));
  const seg = built[0].segment;
  // Sanity: the unmutated PBQ must be clean, or the mutant says nothing.
  if (checkBuilt(built, pbq, level).length) return { kind, applicable: false, caught: false, detail: 'baseline not clean', code };
  let detail: string | null = null;
  if (kind === 'key') {
    const t = rng.pick(pbq.tasks);
    detail = mutateKey(t, rng);
    if (detail) detail = `task ${t.id}: ${detail}`;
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
        a.lines[i] = a.lines[j];
        break;
      }
      const next = mutateLine(kind, a.lines[i], pbq, rng);
      if (next && next !== a.lines[i]) { detail = `${aid}:${i + 1}: ${a.lines[i].trim()} => ${next.trim()}`; a.lines[i] = next; break; }
    }
  }
  if (!detail) return { kind, applicable: false, caught: false, detail: 'no applicable line', code };
  const problems = checkBuilt(built, pbq, level);
  return { kind, applicable: true, caught: problems.length > 0, detail, code };
}

export interface MutationStats { kind: MutationKind; applied: number; caught: number; misses: MutantResult[] }

export function mutationStats(templates: readonly PbqTemplate[], seeds: number): Map<string, MutationStats[]> {
  const out = new Map<string, MutationStats[]>();
  for (const tpl of templates) {
    const stats = MUTATIONS.map((kind) => ({ kind, applied: 0, caught: 0, misses: [] as MutantResult[] }));
    for (let seed = 1; seed <= seeds; seed++) for (const level of [1, 2, 3] as Level[]) {
      for (const s of stats) {
        const r = runMutant(tpl, seed, level, s.kind);
        if (!r.applicable) continue;
        s.applied++;
        if (r.caught) s.caught++; else s.misses.push(r);
      }
    }
    out.set(tpl.id, stats);
  }
  return out;
}
