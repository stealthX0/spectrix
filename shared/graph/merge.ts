/** Folds a GraphDelta into a Graph without mutating either (pure). */
import { edgeConfidence, evidenceWeight } from './confidence';
import { makeStep } from './ids';
import { SRC } from './sources';
import { GRAPH_LIMITS } from './types';
import type { Edge, Entity, Evidence, Graph, GraphDelta, GraphStep } from './types';

const time = (s: string): number => {
  const t = Date.parse(s);
  return Number.isNaN(t) ? 0 : t;
};
/** A date that cannot be read counts as unknown, so it never wins a comparison. */
const known = (s: string | null): string | null => (s !== null && !Number.isNaN(Date.parse(s)) ? s : null);
const earliest = (x: string | null, y: string | null): string | null => {
  const a = known(x), b = known(y);
  return a === null ? b : b === null ? a : time(b) < time(a) ? b : a;
};
const latest = (x: string | null, y: string | null): string | null => {
  const a = known(x), b = known(y);
  return a === null ? b : b === null ? a : time(b) > time(a) ? b : a;
};
/** Own keys only: an id such as "constructor" must not find a prototype member. */
const own = <T>(rec: Record<string, T>, id: string): T | undefined => (Object.hasOwn(rec, id) ? rec[id] : undefined);

const cloneEntity = (e: Entity): Entity => ({ ...e, attrs: { ...e.attrs }, tags: [...new Set(e.tags)], expanded: { ...e.expanded } });

function mergeEntity(old: Entity, next: Entity): Entity {
  const attrs = { ...old.attrs };
  for (const [k, v] of Object.entries(next.attrs)) if (v !== null || !(k in attrs)) attrs[k] = v;
  const expanded = { ...old.expanded };
  for (const [k, v] of Object.entries(next.expanded)) expanded[k] = latest(expanded[k] ?? null, v) ?? v;
  return {
    ...old,
    attrs,
    tags: [...new Set([...old.tags, ...next.tags])],
    firstSeen: earliest(old.firstSeen, next.firstSeen),
    lastSeen: latest(old.lastSeen, next.lastSeen),
    expanded,
  };
}

function mergeEvidence(old: Evidence[], next: Evidence[]): Evidence[] {
  const out = old.map((ev) => ({ ...ev }));
  for (const ev of next) {
    const i = out.findIndex((o) => o.source === ev.source && o.basis === ev.basis);
    if (i < 0) out.push({ ...ev });
    // A later answer without a detail or link does not erase the earlier one.
    else out[i] = { ...ev, detail: ev.detail ?? out[i].detail, link: ev.link ?? out[i].link, firstSeen: earliest(out[i].firstSeen, ev.firstSeen), lastSeen: latest(out[i].lastSeen, ev.lastSeen) };
  }
  return out;
}

function capEvidence(edge: Edge, now: number): Evidence[] {
  if (edge.evidence.length <= GRAPH_LIMITS.maxEvidencePerEdge) return edge.evidence;
  const ranked = edge.evidence.map((ev, i) => ({ ev, i, w: evidenceWeight(edge.relation, ev, now) }));
  ranked.sort((a, b) => b.w - a.w || time(b.ev.collectedAt) - time(a.ev.collectedAt) || a.i - b.i);
  // Keep the survivors in their original order so a repeated merge gives the same edge.
  return ranked.slice(0, GRAPH_LIMITS.maxEvidencePerEdge).sort((a, b) => a.i - b.i).map((r) => r.ev);
}

export function mergeDelta(graph: Graph, delta: GraphDelta, now: number): { graph: Graph; steps: GraphStep[] } {
  const entities: Record<string, Entity> = { ...graph.entities };
  const edges: Record<string, Edge> = { ...graph.edges };
  let count = Object.keys(entities).length;
  const dropped = new Set<string>();

  for (const e of delta.entities) {
    const old = own(entities, e.id);
    if (old) entities[e.id] = mergeEntity(old, e);
    else if (count < GRAPH_LIMITS.maxEntities) {
      entities[e.id] = cloneEntity(e);
      count++;
    } else dropped.add(e.id);
  }

  let edgeCount = Object.keys(edges).length;
  let droppedEdges = 0;
  for (const e of delta.edges) {
    if (!own(entities, e.from) || !own(entities, e.to)) continue;
    const old = own(edges, e.id);
    if (!old && edgeCount >= GRAPH_LIMITS.maxEdges) {
      droppedEdges++;
      continue;
    }
    if (!old) edgeCount++;
    const merged: Edge = { ...e, evidence: mergeEvidence(old ? old.evidence : [], e.evidence) };
    merged.evidence = capEvidence(merged, now);
    merged.confidence = edgeConfidence(merged, now);
    edges[e.id] = merged;
  }

  const steps = [...delta.steps];
  if (dropped.size > 0 || droppedEdges > 0) {
    const parts: string[] = [];
    if (dropped.size > 0) parts.push(`the graph is at its limit of ${GRAPH_LIMITS.maxEntities.toLocaleString('en-US')} entities; ${dropped.size.toLocaleString('en-US')} new ${dropped.size === 1 ? 'entity was' : 'entities were'} dropped`);
    if (droppedEdges > 0) parts.push(`the graph is at its limit of ${GRAPH_LIMITS.maxEdges.toLocaleString('en-US')} edges; ${droppedEdges.toLocaleString('en-US')} new ${droppedEdges === 1 ? 'edge was' : 'edges were'} dropped`);
    const detail = parts.join('. ');
    const at = delta.steps[0]?.at ?? new Date(now).toISOString();
    steps.push(makeStep({ id: 'graph-cap', label: 'Graph size limit', source: SRC.spectrix, status: 'failed', detail: detail[0].toUpperCase() + detail.slice(1), at }));
  }
  return { graph: { entities, edges }, steps };
}

/**
 * At most `GRAPH_LIMITS.maxSteps`, oldest first. When the log is over the cap, the oldest complete steps go first: a failed
 * or skipped source stays visible for as long as possible, since it is the one an analyst may need to retry.
 */
export function trimSteps(log: GraphStep[], max: number = GRAPH_LIMITS.maxSteps): GraphStep[] {
  if (log.length <= max) return log;
  let drop = log.length - max;
  const gone = new Set<number>();
  for (let i = 0; i < log.length && drop > 0; i++) if (log[i].status === 'complete' || log[i].status === 'not_applicable') { gone.add(i); drop--; }
  for (let i = 0; i < log.length && drop > 0; i++) if (!gone.has(i)) { gone.add(i); drop--; }
  return log.filter((_, i) => !gone.has(i));
}
