/** Phishing parse result → graph delta (pure). Reads indicators only: never body text, links or header values. */
import { md5 } from '../../fileAnalysis';
import type { ParseStageResult } from '../../phishing/parse';
import type { TrustLevel } from '../../phishing/types';
import { makeEdge, makeEntity, makeEvidence, makeStep } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import type { Edge, Entity, GraphDelta, NormalizeCtx, Relation } from '../types';

const LABEL = 'Message parse';

/** Stable id for a submitted message: it identifies the message without storing any of its text. */
export function messageDigest(subject: string | null, date: string | null): string {
  return md5(new TextEncoder().encode(`${subject ?? ''}\n${date ?? ''}`));
}

export function normalizePhishingParse(data: ParseStageResult, ctx: NormalizeCtx): GraphDelta {
  const subject = data.content.subject ?? null;
  const date = data.forensics?.summary.date ?? null;
  const root = makeEntity('message', messageDigest(subject, date), {
    label: subject ? subject.slice(0, 80) : 'Message',
    attrs: { subject: subject === null ? null : subject.slice(0, 200), date },
  });
  const step = makeStep({ id: `${LABEL}|${root?.id ?? ''}`, label: LABEL, source: SRC.message, status: 'complete', entityId: root?.id ?? null, at: ctx.collectedAt });
  if (!root) return { entities: [], edges: [], steps: [step] };

  const entities = new Map<string, Entity>([[root.id, root]]);
  const edges = new Map<string, Edge>();
  const link = (relation: Relation, target: Entity | null, trust: TrustLevel, detail: string | null) => {
    if (!target) return;
    if (!entities.has(target.id)) entities.set(target.id, target);
    const edge = makeEdge(root.id, relation, target.id, [
      makeEvidence({ source: SRC.message, basis: 'observed', reliability: reliabilityOf(SRC.message), exactness: 'exact', trust, detail, collectedAt: ctx.collectedAt }),
    ]);
    if (!edges.has(edge.id)) edges.set(edge.id, edge);
  };

  const ind = data.indicators;
  for (const e of ind.emails) link('sent_from', makeEntity('email', e.address), 'unverified', e.roles.join(', '));
  for (const d of ind.domains) link('sent_from', makeEntity('domain', d.domain), 'unverified', d.roles.join(', '));
  for (const i of ind.ips) link('sent_from', makeEntity('ip', i.ip), i.trust, i.role);
  for (const u of ind.urls) link('contains_link', makeEntity('url', u), 'unverified', null);
  for (const a of ind.attachments) {
    if (a.hash) link('has_attachment', makeEntity('hash', a.hash, { attrs: { name: a.filename, size: a.size } }), 'derived', null);
  }
  return { entities: [...entities.values()], edges: [...edges.values()], steps: [step] };
}
