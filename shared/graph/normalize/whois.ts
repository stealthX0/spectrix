/** WHOIS / RDAP result → graph delta (pure). */
import type { WhoisResult } from '../../types';
import { makeEdge, makeEntity, makeEvidence, makeStep } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import type { Edge, Entity, GraphDelta, NormalizeCtx } from '../types';

const LABEL = 'WHOIS / RDAP';

export function normalizeWhois(data: WhoisResult, ctx: NormalizeCtx): GraphDelta {
  const source = data.source === 'apilayer' ? SRC.apilayer : SRC.rdap;
  const root = makeEntity('domain', data.domain, {
    attrs: {
      registrar: data.registrar?.name ?? null,
      registered: data.dates.registered,
      expires: data.dates.expires,
      ageDays: data.ageDays,
      whoisRegistered: data.registered,
    },
  });
  const step = makeStep({
    id: `${LABEL}|${root?.id ?? ''}`, label: LABEL, source, status: 'complete',
    result: data.registered ? 'registered' : 'not registered', entityId: root?.id ?? null, at: ctx.collectedAt,
  });
  if (!root) return { entities: [], edges: [], steps: [step] };

  const entities = new Map<string, Entity>([[root.id, root]]);
  const edges: Edge[] = [];
  for (const name of data.nameservers) {
    const ns = makeEntity('domain', name);
    if (!ns || ns.id === root.id || entities.has(ns.id)) continue;
    entities.set(ns.id, ns);
    edges.push(makeEdge(root.id, 'nameserver', ns.id, [makeEvidence({ source, basis: 'reported', reliability: reliabilityOf(source), collectedAt: ctx.collectedAt })]));
  }
  return { entities: [...entities.values()], edges, steps: [step] };
}
