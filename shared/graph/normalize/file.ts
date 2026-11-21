/** File reputation → graph delta (pure). */
import type { FileReputation } from '../../types';
import { makeEdge, makeEntity, makeEvidence, stepsFromProviders } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import type { AttrValue, Edge, Entity, GraphDelta, NormalizeCtx } from '../types';
import { upstreamTags } from './tags';

export function normalizeFileReputation(data: FileReputation, ctx: NormalizeCtx): GraphDelta {
  const vt = data.virustotal;
  const mb = data.malwarebazaar;
  const hybrid = data.hybrid;

  const attrs: Record<string, AttrValue> = {};
  const set = (key: string, value: AttrValue | undefined) => {
    if (value !== null && value !== undefined && value !== '') attrs[key] = value;
  };
  set('md5', vt?.md5?.toLowerCase());
  set('sha1', vt?.sha1?.toLowerCase());
  set(data.algo, data.hash.toLowerCase());
  set('sha256', data.sha256?.toLowerCase());
  set('name', vt?.meaningfulName ?? mb?.fileName);
  set('fileType', mb?.fileType ?? hybrid?.fileType);

  const root = makeEntity('hash', data.sha256 ?? data.hash, { attrs, tags: [...new Set(upstreamTags(mb?.tags))] });
  const steps = stepsFromProviders(data.providers, root?.id ?? null, ctx.collectedAt);
  if (!root) return { entities: [], edges: [], steps };

  const entities = new Map<string, Entity>([[root.id, root]]);
  const edges: Edge[] = [];
  const family = (name: string | null | undefined, source: string, firstSeen: string | null, link: string | null) => {
    if (!name) return;
    const e = makeEntity('malware', name, { label: name.trim() });
    if (!e) return;
    if (!entities.has(e.id)) entities.set(e.id, e);
    edges.push(makeEdge(root.id, 'member_of_family', e.id, [
      makeEvidence({ source, basis: 'reported', reliability: reliabilityOf(source), collectedAt: ctx.collectedAt, firstSeen, link }),
    ]));
  };
  family(mb?.signature, SRC.malwarebazaar, mb?.firstSeen ?? null, mb?.link || null);
  family(hybrid?.family, SRC.hybrid, null, hybrid?.link || null);

  return { entities: [...entities.values()], edges, steps };
}
