/** Certificate Transparency result → graph delta (pure). */
import type { CertResult } from '../../types';
import { certValue, makeEdge, makeEntity, makeEvidence, makeStep } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import type { Edge, Entity, GraphDelta, NormalizeCtx } from '../types';

const LABEL = 'Certificate Transparency';
const MAX_CERTS = 30;
const MAX_NAMES = 50;

export function normalizeCerts(data: CertResult, ctx: NormalizeCtx): GraphDelta {
  const source = data.source === 'ctlogs.dev' ? SRC.ctlogs : SRC.crtsh;
  const root = makeEntity('domain', data.domain);

  const entities = new Map<string, Entity>();
  const put = (e: Entity | null): string | null => {
    if (!e) return null;
    if (!entities.has(e.id)) entities.set(e.id, e);
    return e.id;
  };
  const edges = new Map<string, Edge>();
  const link = (edge: Edge) => {
    if (edge.from !== edge.to && !edges.has(edge.id)) edges.set(edge.id, edge);
  };
  put(root);

  let certCount = 0;
  for (const c of data.certificates.slice(0, MAX_CERTS)) {
    const raw = certValue(c.issuer, c.serial);
    const fresh = makeEntity('cert', raw, {
      label: c.commonName || c.serial,
      attrs: { issuer: c.issuer, serial: c.serial, notBefore: c.notBefore, notAfter: c.notAfter },
      firstSeen: c.notBefore || null,
      lastSeen: c.notAfter || null,
    });
    if (!fresh) continue;
    if (!entities.has(fresh.id)) certCount++;
    const cert = put(fresh)!;
    for (const name of c.names.slice(0, MAX_NAMES)) {
      const host = put(makeEntity('domain', name));
      if (!host) continue;
      const evidence = makeEvidence({
        source, basis: 'reported', reliability: reliabilityOf(source), collectedAt: ctx.collectedAt,
        firstSeen: c.notBefore || null, lastSeen: c.notAfter || null,
      });
      link(makeEdge(cert, 'cert_covers', host, [evidence]));
    }
  }

  if (root) {
    for (const name of data.subdomains ?? []) {
      const sub = put(makeEntity('domain', name));
      if (!sub) continue;
      const evidence = makeEvidence({ source: SRC.spectrix, basis: 'inferred', reliability: reliabilityOf(SRC.spectrix), collectedAt: ctx.collectedAt });
      link(makeEdge(sub, 'subdomain_of', root.id, [evidence]));
    }
  }

  const step = makeStep({
    id: `${LABEL}|${root?.id ?? ''}`, label: LABEL, source, status: 'complete',
    result: `${certCount} certificates`, entityId: root?.id ?? null, at: ctx.collectedAt,
  });
  return { entities: [...entities.values()], edges: [...edges.values()], steps: [step] };
}
