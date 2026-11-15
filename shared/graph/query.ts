/** Read-only views of a graph: filtering, shortest path, bundling of large fans and indicators shared with other investigations (pure). */
import { GRAPH_LIMITS } from './types';
import type { Edge, Entity, Evidence, Graph, Relation } from './types';

export interface GraphFilter {
  relations?: Relation[];
  /** At least one evidence item must come from one of these sources. */
  sources?: string[];
  /** ISO 8601 bounds; an edge stays when one of its evidence items overlaps the range. */
  from?: string;
  to?: string;
  minConfidence?: number;
  /** Entity ids that stay even when none of their edges do. */
  keep?: string[];
}

function inRange(ev: Evidence, from: number | null, to: number | null): boolean {
  const a = Date.parse(ev.firstSeen ?? ev.collectedAt);
  const b = Date.parse(ev.lastSeen ?? ev.collectedAt);
  if (Number.isNaN(a) || Number.isNaN(b)) return false;
  const start = Math.min(a, b);
  const end = Math.max(a, b);
  return (to === null || start <= to) && (from === null || end >= from);
}

export function filterGraph(graph: Graph, f: GraphFilter): Graph {
  const from = f.from ? Date.parse(f.from) : null;
  const to = f.to ? Date.parse(f.to) : null;
  const timed = (from !== null && !Number.isNaN(from)) || (to !== null && !Number.isNaN(to));
  if (!f.relations && !f.sources && !timed && f.minConfidence === undefined) return graph;

  const relations = f.relations ? new Set<Relation>(f.relations) : null;
  const sources = f.sources ? new Set(f.sources) : null;
  const lo = from !== null && !Number.isNaN(from) ? from : null;
  const hi = to !== null && !Number.isNaN(to) ? to : null;

  const edges: Record<string, Edge> = {};
  const entities: Record<string, Entity> = {};
  const keepEntity = (id: string) => {
    const e = graph.entities[id];
    if (e) entities[id] = e;
  };
  for (const edge of Object.values(graph.edges)) {
    if (relations && !relations.has(edge.relation)) continue;
    if (sources && !edge.evidence.some((ev) => sources.has(ev.source))) continue;
    if (timed && !edge.evidence.some((ev) => inRange(ev, lo, hi))) continue;
    if (f.minConfidence !== undefined && edge.confidence < f.minConfidence) continue;
    edges[edge.id] = edge;
    keepEntity(edge.from);
    keepEntity(edge.to);
  }
  for (const id of f.keep ?? []) keepEntity(id);
  return { entities, edges };
}

/** Fewest edges between two entities, ignoring direction. `[]` for the same entity, null when unconnected or unknown. */
export function shortestPath(graph: Graph, a: string, b: string): Edge[] | null {
  if (!graph.entities[a] || !graph.entities[b]) return null;
  if (a === b) return [];
  const adjacent = new Map<string, { edge: Edge; other: string }[]>();
  const add = (id: string, edge: Edge, other: string) => {
    const list = adjacent.get(id);
    if (list) list.push({ edge, other });
    else adjacent.set(id, [{ edge, other }]);
  };
  for (const edge of Object.values(graph.edges)) {
    add(edge.from, edge, edge.to);
    add(edge.to, edge, edge.from);
  }
  const cameBy = new Map<string, { edge: Edge; prev: string }>();
  const seen = new Set([a]);
  let frontier = [a];
  while (frontier.length > 0 && !seen.has(b)) {
    const next: string[] = [];
    for (const id of frontier) {
      for (const { edge, other } of adjacent.get(id) ?? []) {
        if (seen.has(other)) continue;
        seen.add(other);
        cameBy.set(other, { edge, prev: id });
        next.push(other);
      }
    }
    frontier = next;
  }
  if (!seen.has(b)) return null;
  const path: Edge[] = [];
  for (let at = b; at !== a; ) {
    const step = cameBy.get(at)!;
    path.unshift(step.edge);
    at = step.prev;
  }
  return path;
}

export interface Bundle {
  id: string;
  /** The entity the bundled leaves hang off. */
  hub: string;
  relation: Relation;
  count: number;
  /** Ids of the entities removed from the returned graph. */
  members: string[];
}

/**
 * Collapses large fans. Per hub and relation, only leaf neighbours (entities with exactly one edge) are considered;
 * above `limit`, the strongest `limit` stay and the rest are removed and listed in a Bundle.
 */
export function bundle(graph: Graph, limit: number = GRAPH_LIMITS.bundleThreshold): { graph: Graph; bundles: Bundle[] } {
  const degree = new Map<string, number>();
  for (const e of Object.values(graph.edges)) {
    degree.set(e.from, (degree.get(e.from) ?? 0) + 1);
    degree.set(e.to, (degree.get(e.to) ?? 0) + 1);
  }
  const groups = new Map<string, { hub: string; relation: Relation; spokes: { leaf: string; edge: Edge }[] }>();
  for (const e of Object.values(graph.edges)) {
    if (e.from === e.to) continue;
    const fromLeaf = degree.get(e.from) === 1;
    const toLeaf = degree.get(e.to) === 1;
    if (fromLeaf === toLeaf) continue; // neither end is a leaf, or the edge is an isolated pair
    const hub = fromLeaf ? e.to : e.from;
    const leaf = fromLeaf ? e.from : e.to;
    const key = `${hub}|${e.relation}`;
    const group = groups.get(key);
    if (group) group.spokes.push({ leaf, edge: e });
    else groups.set(key, { hub, relation: e.relation, spokes: [{ leaf, edge: e }] });
  }

  const bundles: Bundle[] = [];
  const goneEntities = new Set<string>();
  const goneEdges = new Set<string>();
  for (const [key, group] of groups) {
    if (group.spokes.length <= limit) continue;
    const ranked = [...group.spokes].sort((x, y) => y.edge.confidence - x.edge.confidence || (x.leaf < y.leaf ? -1 : x.leaf > y.leaf ? 1 : 0));
    const removed = ranked.slice(Math.max(0, limit));
    for (const r of removed) {
      goneEntities.add(r.leaf);
      goneEdges.add(r.edge.id);
    }
    bundles.push({ id: `bundle:${key}`, hub: group.hub, relation: group.relation, count: removed.length, members: removed.map((r) => r.leaf) });
  }
  if (bundles.length === 0) return { graph, bundles };
  return {
    graph: {
      entities: Object.fromEntries(Object.entries(graph.entities).filter(([id]) => !goneEntities.has(id))),
      edges: Object.fromEntries(Object.entries(graph.edges).filter(([id]) => !goneEdges.has(id))),
    },
    bundles,
  };
}

/**
 * Indicators this graph has in common with other saved investigations: entity id → the other investigation ids.
 * `index` maps an entity id to every investigation that contains it; `currentId` is left out, and entities found
 * nowhere else are omitted.
 */
export function sharedEntities(currentId: string, graph: Graph, index: Record<string, string[]>): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const id of Object.keys(graph.entities)) {
    if (!Object.hasOwn(index, id)) continue;
    const others = index[id].filter((inv) => inv !== currentId);
    if (others.length > 0) out[id] = others;
  }
  return out;
}

export interface TimelineEvent {
  at: string;
  kind: 'firstSeen' | 'lastSeen';
  edgeId: string;
  source: string;
}

/** One event per non-null evidence date, oldest first. Dates that do not parse are left out. */
export function timelineEvents(graph: Graph): TimelineEvent[] {
  const out: { event: TimelineEvent; t: number }[] = [];
  for (const edge of Object.values(graph.edges)) {
    for (const ev of edge.evidence) {
      for (const kind of ['firstSeen', 'lastSeen'] as const) {
        const at = ev[kind];
        if (at === null) continue;
        const t = Date.parse(at);
        if (!Number.isNaN(t)) out.push({ event: { at, kind, edgeId: edge.id, source: ev.source }, t });
      }
    }
  }
  const text = (e: TimelineEvent) => `${e.edgeId}|${e.source}|${e.kind}`;
  out.sort((a, b) => a.t - b.t || (text(a.event) < text(b.event) ? -1 : text(a.event) > text(b.event) ? 1 : 0));
  return out.map((o) => o.event);
}
