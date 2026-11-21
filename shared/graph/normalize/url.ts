/** URL lookup → graph delta (pure). */
import type { UrlLookup } from '../../types';
import { makeEdge, makeEntity, makeEvidence, stepsFromProviders } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import type { Basis, Edge, Entity, GraphDelta, NormalizeCtx, Relation } from '../types';
import { upstreamTags } from './tags';

/** The entity for a URL's own host: an IP for a literal address, otherwise a domain. */
function hostEntity(url: Entity): Entity | null {
  let host: string;
  try {
    host = new URL(url.value).hostname.replace(/^\[|\]$/g, '');
  } catch {
    return null;
  }
  return makeEntity('ip', host) ?? makeEntity('domain', host);
}

export function normalizeUrlLookup(data: UrlLookup, ctx: NormalizeCtx): GraphDelta {
  const urlhaus = data.intel.urlhaus;
  const tags = [...(urlhaus?.threat ? [`threat:${urlhaus.threat}`] : []), ...upstreamTags(urlhaus?.tags)];
  const root = makeEntity('url', data.url, { attrs: { verdict: data.verdict, score: data.score }, tags: [...new Set(tags)] });
  const steps = stepsFromProviders(data.providers, root?.id ?? null, ctx.collectedAt);
  if (!root) return { entities: [], edges: [], steps };

  const entities = new Map<string, Entity>();
  const put = (e: Entity | null): string | null => {
    if (!e) return null;
    if (!entities.has(e.id)) entities.set(e.id, e);
    return e.id;
  };
  const edges: Edge[] = [];
  const link = (from: string | null, relation: Relation, to: string | null, source: string, basis: Basis, detail: string | null = null) => {
    if (!from || !to || from === to) return;
    edges.push(makeEdge(from, relation, to, [makeEvidence({ source, basis, reliability: reliabilityOf(source), collectedAt: ctx.collectedAt, detail })]));
  };
  /** Adds a URL and the structural link to its host; returns the host entity. */
  const hosted = new Map<string, Entity | null>();
  const addUrl = (e: Entity): Entity | null => {
    if (hosted.has(e.id)) return hosted.get(e.id) ?? null;
    put(e);
    const host = hostEntity(e);
    hosted.set(e.id, host);
    link(e.id, 'hosted_on', put(host), SRC.spectrix, 'inferred');
    return host;
  };

  addUrl(root);

  let prev: { id: string; status: number | null } | null = null;
  for (const hop of data.trace?.hops ?? []) {
    const e = makeEntity('url', hop.url);
    if (!e) {
      prev = null; // never join two hops across one that could not be read
      continue;
    }
    const host = addUrl(e);
    if (prev) link(prev.id, 'redirects_to', e.id, SRC.trace, 'observed', prev.status === null ? null : `HTTP ${prev.status}`);
    if (hop.ip && host?.type === 'domain') link(host.id, 'resolves_to', put(makeEntity('ip', hop.ip)), SRC.trace, 'observed');
    prev = { id: e.id, status: hop.status };
  }

  if (data.domain) {
    const dom = makeEntity('domain', data.domain.name);
    for (const addr of new Set(data.domain.addresses)) {
      const ip = makeEntity('ip', addr);
      if (dom && ip) link(put(dom), 'resolves_to', put(ip), SRC.dns, 'observed');
    }
  }
  return { entities: [...entities.values()], edges, steps };
}
