/**
 * What an independent solver may read: the rendered exhibits and the public task text, nothing else. Keys,
 * explanations, hints, evidence references, walkthroughs, variant labels and facts are left out, and every option, row
 * and hotspot id is replaced by an opaque id (o1, o2 ... in display order), so a solver cannot read an answer from a
 * meaningful id such as "act-isolate" or "n-key". Solvers find options by their text and map choices through the rule
 * tables; the guard maps the opaque ids in their answers back to the real ids.
 */
import { toPublicTask } from './public';
import type { AnswerKey, Diagram, PbqSegment, PublicTask, SolverResult, SolverView } from './types';

export type { SolverView };

interface IdMaps { opt: Map<string, string>; row: Map<string, string> }

function renameDiagram(d: Diagram, m: Map<string, string>): Diagram {
  const r = (id: string) => m.get(id) ?? id;
  return { ...d, nodes: d.nodes.map((n) => ({ ...n, id: r(n.id) })), links: d.links.map(([a, b]) => [r(a), r(b)] as [string, string]), zones: d.zones?.map((z) => ({ ...z })) };
}

/** Builds the redacted view and a function that maps a solver's answers (opaque ids) back to real ids. */
export function solverView(seg: PbqSegment): { view: SolverView; unmap: (res: SolverResult) => SolverResult } {
  const maps = new Map<string, IdMaps>();
  const tasks = seg.tasks.map((t) => {
    const p = toPublicTask(t);
    const opt = new Map<string, string>();
    const back = new Map<string, string>();
    // Non-target diagram nodes keep their id unless it could collide with an opaque id.
    p.options.forEach((o, i) => { opt.set(o.id, `o${i + 1}`); back.set(`o${i + 1}`, o.id); });
    const row = new Map<string, string>();
    const rowBack = new Map<string, string>();
    (p.rows ?? []).forEach((r, i) => { row.set(r.id, `r${i + 1}`); rowBack.set(`r${i + 1}`, r.id); });
    maps.set(t.id, { opt: back, row: rowBack });
    return {
      ...p,
      options: p.options.map((o) => ({ id: opt.get(o.id)!, text: o.text })),
      rows: p.rows?.map((r) => ({ id: row.get(r.id)!, label: r.label })),
      diagram: p.diagram ? renameDiagram(p.diagram, opt) : undefined,
    } satisfies PublicTask;
  });
  const view: SolverView = {
    templateId: seg.templateId, title: seg.title, intro: seg.intro, context: seg.context,
    artifacts: seg.artifacts.map((a) => ({ id: a.id, kind: a.kind, title: a.title, source: a.source, lines: [...a.lines], ordered: a.ordered })),
    tasks,
  };
  const unmapKey = (taskId: string, k: AnswerKey): AnswerKey => {
    const m = maps.get(taskId);
    if (!m) return k;
    const out: AnswerKey = {};
    if (k.ids) out.ids = k.ids.map((id) => m.opt.get(id) ?? `?${id}`);
    if (k.rows) out.rows = Object.fromEntries(Object.entries(k.rows).map(([r, o]) => [m.row.get(r) ?? `?${r}`, m.opt.get(o) ?? `?${o}`]));
    if (k.text !== undefined) out.text = k.text;
    return out;
  };
  const unmap = (res: SolverResult): SolverResult => ({
    problems: res.problems,
    keys: Object.fromEntries(Object.entries(res.keys).map(([id, k]) => [id, unmapKey(id, k)])),
  });
  return { view, unmap };
}

/** Option id by exact text (solvers use this instead of semantic ids). */
export function optionByText(t: PublicTask | undefined, text: string): string | undefined {
  return t?.options.find((o) => o.text === text)?.id;
}

/** Dropdown / match choice id by its label (case-insensitive), e.g. "True positive". */
export function choiceByLabel(t: PublicTask | undefined, label: string): string | undefined {
  const l = label.toLowerCase();
  return t?.options.find((o) => o.text.toLowerCase() === l)?.id;
}
