/**
 * Rendered-page capture → graph delta (pure).
 *
 * What the remote browser directly saw is `observed` evidence from the Sandbox capture source: the redirect chain it
 * followed, the hosts it requested resources from (`loads_from`) and the favicon hash (`has_hash`). What the
 * page merely names (a form action, a frame, a meta-refresh target) is recorded as `references`, also observed (the
 * reference itself was seen) but never as a request, an inferred relationship or attribution. Every value goes through
 * makeEntity, so anything that is not a valid URL, domain, IP or hash is dropped, and each list is capped so a hostile
 * page cannot flood an investigation.
 */
import type { PageCapture, SandboxCaptureResult } from '../../pageCapture';
import { makeEdge, makeEntity, makeEvidence, makeStep, stepsFromProviders } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import { validCombination } from '../../conclusive';
import type { Combination } from '../../types';
import type { AttrValue, Basis, Edge, Entity, GraphDelta, NormalizeCtx, Relation } from '../types';

export const CAPTURE_GRAPH_LIMITS = { contactedHosts: 150, references: 40, redirectHops: 20 } as const;

export interface CaptureGraphInput {
  url: SandboxCaptureResult['url'];
  capture: PageCapture | null;
  signals: SandboxCaptureResult['signals'];
  providers: SandboxCaptureResult['providers'];
  /** Id of the capture record saved on this device (only when the analyst switched capture saving on). */
  captureId?: string | null;
}

const hostEntity = (host: string | null): Entity | null => (host ? makeEntity('ip', host) ?? makeEntity('domain', host) : null);
const hostOfUrl = (u: string): string | null => { try { return new URL(u).hostname.replace(/^\[|\]$/g, ''); } catch { return null; } };

export function normalizeCapture(data: CaptureGraphInput, ctx: NormalizeCtx): GraphDelta {
  const c = data.capture;
  const strong = data.signals.filter((s) => s.severity === 'high' || s.severity === 'critical').length;
  const rootAttrs: Record<string, AttrValue> = { sandboxFindings: data.signals.filter((s) => s.severity !== 'info').length, sandboxHigh: strong };
  if (data.captureId) rootAttrs.captureId = data.captureId.slice(0, 64);
  // The conclusive tier (shared/pageConclusive.ts): validated again here, shown as its own step with every signal.
  const combos = data.signals.map((s) => (s.combination && /^sandbox-(?:conclusive|partial)-/.test(s.id) ? validCombination(s.combination) : null)).filter((x): x is Combination => !!x);
  const conclusive = combos.filter((x) => x.conclusive);
  if (conclusive.length) rootAttrs.sandboxConclusive = conclusive.map((x) => x.name).join(', ').slice(0, 120);
  const root = makeEntity('url', data.url, { attrs: rootAttrs, tags: [...(strong ? ['sandbox:high-risk-page'] : []), ...conclusive.map((x) => `sandbox:conclusive-${x.technique}`)] });
  const steps = stepsFromProviders(data.providers, root?.id ?? null, ctx.collectedAt);
  for (const x of combos) {
    steps.push(makeStep({
      id: `Sandbox conclusive|${x.technique}|${root?.id ?? ''}`, label: x.conclusive ? `Conclusive page evidence: ${x.name}` : `Not conclusive: ${x.name}`,
      source: SRC.sandbox, status: 'complete', entityId: root?.id ?? null, at: ctx.collectedAt,
      result: x.conclusive ? 'malicious from page evidence alone (not a threat feed)' : `not conclusive, missing ${x.missing.join(', ')}`,
      detail: x.signals.map((g) => `${g.key} ${g.matched ? '✓' : '✗'} ${g.matched && g.evidence ? g.evidence.slice(0, 90) : 'missing'}`).join(' · ').slice(0, 400),
    }));
  }
  if (!root || !c) return { entities: root ? [root] : [], edges: [], steps };

  const entities = new Map<string, Entity>([[root.id, root]]);
  const put = (e: Entity | null): string | null => {
    if (!e) return null;
    if (!entities.has(e.id)) entities.set(e.id, e);
    return e.id;
  };
  const edges: Edge[] = [];
  const link = (from: string | null, relation: Relation, to: string | null, basis: Basis, detail: string | null, source: string = SRC.sandbox) => {
    if (!from || !to || from === to) return;
    edges.push(makeEdge(from, relation, to, [makeEvidence({ source, basis, reliability: reliabilityOf(source), collectedAt: ctx.collectedAt, detail: detail?.slice(0, 200) ?? null, exactness: 'exact', trust: 'derived' })]));
  };
  const hosted = new Set<string>();
  const addUrl = (raw: string | null, attrs: Record<string, AttrValue> = {}): string | null => {
    const e = raw ? makeEntity('url', raw, { attrs }) : null;
    const id = put(e);
    if (e && id && !hosted.has(id)) {
      hosted.add(id);
      link(id, 'hosted_on', put(hostEntity(hostOfUrl(e.value))), 'inferred', null, SRC.spectrix);
    }
    return id;
  };

  addUrl(root.value);
  // The redirect chain the browser followed, then the page it ended on.
  let prev = root.id;
  for (const hop of c.documents.slice(0, CAPTURE_GRAPH_LIMITS.redirectHops)) {
    const id = addUrl(hop.url);
    if (id && id !== prev) {
      link(prev, 'redirects_to', id, 'observed', 'followed by the sandbox browser');
      prev = id;
    }
  }
  const finalId = addUrl(c.finalUrl) ?? root.id;
  if (finalId !== prev) link(prev, 'redirects_to', finalId, 'observed', 'in-page redirect (script or meta refresh)');

  // Hosts the browser requested resources from.
  const finalHost = c.finalHost;
  let contacted = 0;
  for (const h of c.hosts) {
    if (h === finalHost) continue;
    if (contacted >= CAPTURE_GRAPH_LIMITS.contactedHosts) break;
    const id = put(hostEntity(h));
    if (!id) continue;
    contacted++;
    const types = [...new Set(c.requests.filter((r) => r.host === h).map((r) => r.type))].slice(0, 5);
    link(finalId, 'loads_from', id, 'observed', types.length ? `requested: ${types.join(', ')}` : 'requested (resource timing)');
  }

  // What the page names: form destinations (with what they ask for), frames, meta-refresh target.
  let refs = 0;
  const reference = (url: string | null, detail: string) => {
    if (!url || refs >= CAPTURE_GRAPH_LIMITS.references) return;
    const id = addUrl(url);
    if (!id || id === finalId) return;
    refs++;
    link(finalId, 'references', id, 'observed', `page references it: ${detail}`);
  };
  for (const f of c.forms) {
    const asks = [f.hasPassword && 'password', f.hasCard && 'card', f.hasOtp && 'one-time code', f.hasEmail && 'username/e-mail'].filter(Boolean).join(', ');
    reference(f.actionUrl, `form action (${f.method.toUpperCase()}${asks ? `, asks for ${asks}` : ''})`);
  }
  for (const fr of c.iframes) reference(fr.src, fr.hidden ? 'hidden frame' : 'frame');
  if (c.metaRefresh?.url) reference(c.metaRefresh.url, `meta refresh after ${c.metaRefresh.seconds}s`);

  // The favicon hash (computed in the remote browser). The rendered-DOM and script hashes are no longer collected.
  if (c.favicon?.sha256) {
    const e = makeEntity('hash', c.favicon.sha256, { attrs: { kind: 'favicon' }, tags: ['sandbox:favicon'] });
    link(finalId, 'has_hash', put(e), 'observed', `favicon${c.favicon.bytes !== null ? ` (${c.favicon.bytes} bytes)` : ''}`);
  }

  const hostsCapped = contacted < c.hosts.filter((h) => h !== finalHost).length;
  if (c.truncated.length || hostsCapped) {
    steps.push(makeStep({ id: `Sandbox capture limits|${root.id}`, label: 'Sandbox capture limits', source: SRC.sandbox, status: 'complete', result: 'truncated', entityId: root.id, at: ctx.collectedAt,
      detail: [...c.truncated, hostsCapped ? `graph keeps ${contacted} contacted hosts` : ''].filter(Boolean).join('; ').slice(0, 400) }));
  }
  return { entities: [...entities.values()], edges, steps };
}
