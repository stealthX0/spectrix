/** DNS lookup → graph delta (pure). */
import { registrableOf } from '../../phishing/domains';
import type { DnsLookup } from '../../types';
import { makeEdge, makeEntity, makeEvidence, stepsFromProviders } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import type { Edge, Entity, EntityType, GraphDelta, NormalizeCtx, Relation } from '../types';

const RECORDS: Record<string, { relation: Relation; target: EntityType }> = {
  A: { relation: 'resolves_to', target: 'ip' },
  AAAA: { relation: 'resolves_to', target: 'ip' },
  NS: { relation: 'nameserver', target: 'domain' },
  CNAME: { relation: 'alias_of', target: 'domain' },
  MX: { relation: 'mail_server', target: 'domain' },
};

export function normalizeDnsLookup(data: DnsLookup, ctx: NormalizeCtx): GraphDelta {
  const root = makeEntity('domain', data.name);
  const steps = stepsFromProviders(data.providers, root?.id ?? null, ctx.collectedAt);
  if (!root) return { entities: [], edges: [], steps };

  const entities = new Map<string, Entity>([[root.id, root]]);
  const put = (e: Entity | null): string | null => {
    if (!e) return null;
    if (!entities.has(e.id)) entities.set(e.id, e);
    return e.id;
  };
  const edges = new Map<string, Edge>();
  const link = (from: string, relation: Relation, to: string, source: string, basis: 'observed' | 'inferred') => {
    if (from === to) return;
    const edge = makeEdge(from, relation, to, [makeEvidence({ source, basis, reliability: reliabilityOf(source), collectedAt: ctx.collectedAt })]);
    if (!edges.has(edge.id)) edges.set(edge.id, edge);
  };

  for (const result of data.results) {
    for (const rec of result.records) {
      const kind = RECORDS[rec.type.toUpperCase()];
      if (!kind) continue;
      // An MX record's data is "<priority> <host>".
      const value = rec.type.toUpperCase() === 'MX' ? (rec.data.trim().split(/\s+/).pop() ?? '') : rec.data;
      const target = makeEntity(kind.target, value);
      if (!target) continue;
      const from = put(makeEntity('domain', rec.name)) ?? root.id;
      link(from, kind.relation, put(target)!, SRC.dns, 'observed');
    }
  }

  const registrable = registrableOf(root.value);
  if (registrable && registrable !== root.value) {
    const parent = put(makeEntity('domain', registrable));
    if (parent) link(root.id, 'subdomain_of', parent, SRC.spectrix, 'inferred');
  }
  return { entities: [...entities.values()], edges: [...edges.values()], steps };
}
