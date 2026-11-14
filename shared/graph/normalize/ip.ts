/** IP lookup → graph delta (pure). */
import type { IpLookup } from '../../types';
import { makeEdge, makeEntity, makeEvidence, stepsFromProviders } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import type { Edge, Entity, GraphDelta, NormalizeCtx } from '../types';

const GEO_SOURCE: Record<NonNullable<IpLookup['geoSource']>, string> = { 'ipapi.is': SRC.ipapiis, 'ipwho.is': SRC.ipwhois, 'ipapi.co': SRC.ipapico };

export function normalizeIpLookup(data: IpLookup, ctx: NormalizeCtx): GraphDelta {
  const tags = [...data.flags, ...(data.pulsedive?.threats ?? []).map((t) => `threat:${t.name}`)];
  const root = makeEntity('ip', data.ip, {
    attrs: {
      scope: data.scope,
      country: data.geo?.countryCode ?? null,
      org: data.network?.org ?? null,
      asn: data.network?.asn ?? null,
      prefix: data.network?.prefix ?? null,
    },
    tags: [...new Set(tags)],
  });
  const steps = stepsFromProviders(data.providers, root?.id ?? null, ctx.collectedAt);
  if (!root) return { entities: [], edges: [], steps };
  if (!data.isPublic) return { entities: [root], edges: [], steps };

  const entities = new Map<string, Entity>([[root.id, root]]);
  const put = (e: Entity | null): string | null => {
    if (!e) return null;
    if (!entities.has(e.id)) entities.set(e.id, e);
    return e.id;
  };
  const edges: Edge[] = [];
  const evidence = (source: string, basis: 'observed' | 'reported') => makeEvidence({ source, basis, reliability: reliabilityOf(source), collectedAt: ctx.collectedAt });

  if (data.network?.asn) {
    const asn = put(makeEntity('asn', data.network.asn, { attrs: { org: data.network.org } }));
    const source = data.geoSource ? GEO_SOURCE[data.geoSource] : SRC.ripestat;
    if (asn) edges.push(makeEdge(root.id, 'announced_by', asn, [evidence(source, 'reported')]));
  }
  for (const name of new Set(data.reverseDns)) {
    const host = put(makeEntity('domain', name));
    if (host) edges.push(makeEdge(root.id, 'ptr', host, [evidence(SRC.dns, 'observed')]));
  }
  for (const name of new Set(data.exposure?.hostnames ?? [])) {
    const host = put(makeEntity('domain', name));
    if (host) edges.push(makeEdge(host, 'resolves_to', root.id, [evidence(SRC.shodan, 'reported')]));
  }
  return { entities: [...entities.values()], edges, steps };
}
