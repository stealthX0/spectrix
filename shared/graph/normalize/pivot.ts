/** Pivot sources → graph delta (pure). The worker builds the delta with the `*Delta` functions; the browser reads it with `normalizePivot`. */
import type { ProviderStatus } from '../../types';
import { makeEdge, makeEntity, makeEvidence, stepsFromProviders } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import type { Edge, Entity, EntityType, GraphDelta, NormalizeCtx } from '../types';

/** Response of `GET /api/graph/pivot`. */
export interface PivotResult {
  source: string;
  entity: { id: string; type: EntityType; value: string };
  delta: GraphDelta;
  providers: ProviderStatus[];
}

/** The entity a pivot was asked about. */
export type PivotRoot = Pick<Entity, 'type' | 'value'>;

/** The worker's delta plus one visible step per provider, so a skipped or failed source is never an empty clean result. */
export function normalizePivot(data: PivotResult, ctx: NormalizeCtx): GraphDelta {
  return { ...data.delta, steps: [...data.delta.steps, ...stepsFromProviders(data.providers, data.entity.id, ctx.collectedAt)] };
}

const EMPTY = (): GraphDelta => ({ entities: [], edges: [], steps: [] });

/** abuse.ch dates look like `2020-12-08 13:36:27 UTC`; anything that does not parse becomes null. */
export function abusechDate(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const m = raw.trim().match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?: ?UTC|Z)?$/);
  if (!m) return null;
  const t = Date.parse(`${m[1]}T${m[2]}Z`);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

const time = (s: string): number => Date.parse(s);
const earliest = (a: string | null, b: string | null): string | null => (a === null ? b : b === null ? a : time(b) < time(a) ? b : a);
const latest = (a: string | null, b: string | null): string | null => (a === null ? b : b === null ? a : time(b) > time(a) ? b : a);
const httpLink = (raw: unknown, prefix: string): string | null => (typeof raw === 'string' && raw.startsWith(prefix) ? raw : null);

/** Collects entities and dated edges; a repeated edge keeps the widest date range and the first link. */
function collector(root: Entity, source: string, ctx: NormalizeCtx) {
  const entities = new Map<string, Entity>([[root.id, root]]);
  const edges = new Map<string, Edge>();
  return {
    put(e: Entity | null): string | null {
      if (!e) return null;
      if (!entities.has(e.id)) entities.set(e.id, e);
      return e.id;
    },
    link(from: string | null, relation: Edge['relation'], to: string | null, seen: { first?: string | null; last?: string | null; detail?: string | null; link?: string | null } = {}): void {
      if (!from || !to || from === to) return;
      const first = seen.first ?? null;
      const last = seen.last ?? null;
      const edge = makeEdge(from, relation, to, []);
      const old = edges.get(edge.id)?.evidence[0];
      edge.evidence = [makeEvidence({
        source, basis: 'reported', reliability: reliabilityOf(source), collectedAt: ctx.collectedAt,
        firstSeen: earliest(old?.firstSeen ?? null, earliest(first, last)),
        lastSeen: latest(old?.lastSeen ?? null, latest(first, last)),
        detail: old?.detail ?? seen.detail ?? null,
        link: old?.link ?? seen.link ?? null,
      })];
      edges.set(edge.id, edge);
    },
    delta: (): GraphDelta => ({ entities: [...entities.values()], edges: [...edges.values()], steps: [] }),
  };
}

/* ------------------------------------------------------------------ ThreatFox */

/** One item of ThreatFox's `data` array; every field is optional because the response is not ours. */
export interface ThreatfoxIoc {
  id?: string | number; ioc?: string; threat_type_desc?: string | null;
  malware_printable?: string | null; malware_malpedia?: string | null;
  confidence_level?: number | null; first_seen?: string | null; last_seen?: string | null; reference?: string | null;
}

/**
 * ThreatFox IOCs for the indicator → `member_of_family` edges to malware entities.
 * `threatfoxConfidence` (0–100, the highest of the matching IOCs) is set on the indicator: it rates the IOC, not the family.
 */
export function threatfoxDelta(entity: PivotRoot, iocs: ThreatfoxIoc[], ctx: NormalizeCtx): GraphDelta {
  const named = iocs.filter((i) => typeof i.malware_printable === 'string' && i.malware_printable.trim() !== '' && !/^unknown( malware)?$/i.test(i.malware_printable.trim()));
  if (named.length === 0) return EMPTY();
  const levels = iocs.map((i) => i.confidence_level).filter((n): n is number => typeof n === 'number' && Number.isFinite(n));
  const root = makeEntity(entity.type, entity.value, { attrs: levels.length ? { threatfoxConfidence: Math.max(...levels) } : {} });
  if (!root) return EMPTY();
  const c = collector(root, SRC.threatfox, ctx);
  for (const i of named) {
    const name = i.malware_printable!.trim();
    const malware = c.put(makeEntity('malware', name, { label: name, attrs: { malpedia: httpLink(i.malware_malpedia, 'https://malpedia.caad.fkie.fraunhofer.de/') } }));
    const detail = [i.threat_type_desc, typeof i.confidence_level === 'number' ? `confidence ${i.confidence_level}%` : null].filter(Boolean).join(', ') || null;
    const link = httpLink(i.reference, 'https://') ?? (i.id !== undefined && /^\d+$/.test(String(i.id)) ? `https://threatfox.abuse.ch/ioc/${i.id}/` : null);
    c.link(root.id, 'member_of_family', malware, { first: abusechDate(i.first_seen), last: abusechDate(i.last_seen), detail, link });
  }
  return c.delta();
}
