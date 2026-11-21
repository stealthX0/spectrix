/** Edge confidence from its evidence (pure). */
import type { Reliability } from '../phishing/types';
import type { Basis, Edge, Evidence, Graph, Relation } from './types';

const BASIS_WEIGHT: Record<Basis, number> = { observed: 0.9, reported: 0.7, inferred: 0.4 };
const RELIABILITY_WEIGHT: Record<Reliability, number> = { high: 1, medium: 0.75, low: 0.5 };
const DAY = 86_400_000;
/** Relations that go stale: an address or host seen long ago may no longer hold. */
const AGING: ReadonlySet<Relation> = new Set<Relation>(['resolves_to', 'hosted_on']);
const INFERRED_CAP = 0.75;

function freshness(ev: Evidence, now: number): number {
  const t = Date.parse(ev.lastSeen ?? ev.firstSeen ?? ev.collectedAt);
  if (Number.isNaN(t)) return 1;
  const age = now - t;
  if (age < 90 * DAY) return 1;
  if (age < 365 * DAY) return 0.7;
  return 0.4;
}

/** Weight of one evidence item on an edge of the given relation. */
export function evidenceWeight(relation: Relation, ev: Evidence, now: number): number {
  return BASIS_WEIGHT[ev.basis] * RELIABILITY_WEIGHT[ev.reliability] * (AGING.has(relation) ? freshness(ev, now) : 1);
}

/** 0–1, rounded to 3 decimals. Each source counts once, at its best weight. */
export function edgeConfidence(edge: Edge, now: number): number {
  if (edge.evidence.length === 0) return 0;
  const best = new Map<string, number>();
  for (const ev of edge.evidence) {
    const w = evidenceWeight(edge.relation, ev, now);
    if (w > (best.get(ev.source) ?? 0)) best.set(ev.source, w);
  }
  let miss = 1;
  for (const w of best.values()) miss *= 1 - w;
  let c = 1 - miss;
  if (edge.evidence.every((ev) => ev.basis === 'inferred')) c = Math.min(c, INFERRED_CAP);
  return Math.round(c * 1000) / 1000;
}

export function confidenceLevel(c: number): 'high' | 'medium' | 'low' {
  if (c >= 0.8) return 'high';
  if (c >= 0.5) return 'medium';
  return 'low';
}

/** Every connection's confidence at `now`: a saved graph is reopened with scores that have aged since it was saved. */
export function refreshConfidence(graph: Graph, now: number): Graph {
  const edges: Graph['edges'] = {};
  for (const [id, e] of Object.entries(graph.edges)) edges[id] = { ...e, confidence: edgeConfidence(e, now) };
  return { ...graph, edges };
}
