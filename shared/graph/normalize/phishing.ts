/**
 * Phishing parse result → graph delta (pure). Reads indicators only, minimised for storage (26 Nov review, F-06): never body
 * text, the subject or other header values (the message is identified by a digest), attachment file names (only the
 * extension) or link query strings and fragments (where tokens, one-time codes and recipients' addresses live).
 */
import { md5 } from '../../fileAnalysis';
import type { ParseStageResult } from '../../phishing/parse';
import type { TrustLevel } from '../../phishing/types';
import type { EmailCheck, EmailReputation, FileReputation, IpLookup, UrlLookup } from '../../types';
import { makeEdge, makeEntity, makeEvidence, makeStep } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import type { Edge, Entity, GraphDelta, NormalizeCtx, Relation } from '../types';
import { normalizeEmailAddress } from './email';
import { normalizeFileReputation } from './file';
import { normalizeIpLookup } from './ip';
import { normalizeUrlLookup } from './url';

const LABEL = 'Message parse';

/**
 * Stable id for a submitted message: it identifies the message without storing any of its text. A message with neither a
 * subject nor a date would hash to the same id as every other such message, so the sender address is mixed in for it.
 */
export function messageDigest(subject: string | null, date: string | null, sender: string | null = null): string {
  const extra = subject === null && date === null && sender ? `\n${sender.toLowerCase()}` : '';
  return md5(new TextEncoder().encode(`${subject ?? ''}\n${date ?? ''}${extra}`));
}

/**
 * What tells apart two messages that have neither a subject nor a date: the From address when known, otherwise the first
 * address found, otherwise the message's links, IPs and attachment hashes. Null when there is nothing at all.
 */
function senderOf(data: ParseStageResult): string | null {
  const ind = data.indicators;
  const address = (ind.emails.find((e) => e.roles.includes('from')) ?? ind.emails[0])?.address;
  if (address) return address;
  const rest = [...ind.urls, ...ind.ips.map((i) => i.ip), ...ind.attachments.map((a) => a.hash ?? '')].filter(Boolean).sort();
  return rest.length ? rest.join('\n') : null;
}

export function normalizePhishingParse(data: ParseStageResult, ctx: NormalizeCtx): GraphDelta {
  const subject = data.content.subject ?? null;
  const date = data.forensics?.summary.date ?? null;
  const sender = senderOf(data);
  // Nothing that tells this message apart from another: no message entity, rather than one shared by every such message.
  const root = subject === null && date === null && sender === null ? null : makeEntity('message', messageDigest(subject, date, sender), {
    label: date ? `Message of ${date.slice(0, 60)}` : 'Message',
    attrs: { date },
  });
  const step = makeStep({
    id: `${LABEL}|${root?.id ?? ''}`, label: LABEL, source: SRC.message, status: 'complete', entityId: root?.id ?? null, at: ctx.collectedAt,
    detail: root ? null : 'The message has no subject, date, sender or indicators, so there is nothing to add to the graph.',
  });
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
  for (const u of new Set(ind.urls.map(minimiseUrl))) link('contains_link', makeEntity('url', u), 'unverified', null);
  for (const a of ind.attachments) {
    if (a.hash) link('has_attachment', makeEntity('hash', a.hash, { attrs: { extension: extensionOf(a.filename), size: a.size } }), 'derived', null);
  }
  return { entities: [...entities.values()], edges: [...edges.values()], steps: [step] };
}

/**
 * A link as it is kept in the graph: scheme, host and path only. The query string and fragment are dropped, and so is any
 * path segment that carries an e-mail address, because that is where recipients' addresses, session tokens and one-time
 * codes sit. The host and path are what the graph pivots on.
 */
export function minimiseUrl(u: string): string {
  try {
    const x = new URL(u);
    const path = x.pathname.split('/').map((seg) => (/@|%40/i.test(seg) ? '[redacted]' : seg)).join('/');
    return `${x.protocol}//${x.host}${path}`;
  } catch {
    return u.split(/[?#]/)[0];
  }
}

/** ".pdf" for "Anna - salary review.pdf": the type of file without its name. */
const extensionOf = (name: string | null): string | null => {
  const m = /\.([a-z0-9]{1,10})\s*$/i.exec(name ?? '');
  return m ? `.${m[1].toLowerCase()}` : null;
};

/** Lookup payloads a phishing analysis already holds, by wire type. */
export interface PhishingLookups {
  ip?: IpLookup[];
  url?: UrlLookup[];
  file?: FileReputation[];
  email?: (EmailCheck | EmailReputation)[];
}

/**
 * A finished phishing analysis as graph deltas: the message first, then one delta per lookup payload, each built by the
 * normalizer for its wire type. Merge them in order. Only indicators are read, as in `normalizePhishingParse`.
 */
export function phishingToDeltas(r: ParseStageResult, lookups: PhishingLookups, ctx: NormalizeCtx): GraphDelta[] {
  return [
    normalizePhishingParse(r, ctx),
    ...(lookups.ip ?? []).map((d) => normalizeIpLookup(d, ctx)),
    // the link lookups get the same minimisation as the links in the parse delta, so both point at the same entity
    ...(lookups.url ?? []).map((d) => normalizeUrlLookup({ ...d, url: minimiseUrl(d.url), ...(d.trace ? { trace: { ...d.trace, hops: d.trace.hops.map((h) => ({ ...h, url: minimiseUrl(h.url) })) } } : {}) }, ctx)),
    ...(lookups.file ?? []).map((d) => normalizeFileReputation(d, ctx)),
    ...(lookups.email ?? []).map((d) => normalizeEmailAddress(d, ctx)),
  ];
}
