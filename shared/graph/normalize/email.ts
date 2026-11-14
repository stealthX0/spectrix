/** E-mail address check (IPQualityScore or UserCheck) → graph delta (pure). */
import type { EmailCheck, EmailReputation } from '../../types';
import { makeEdge, makeEntity, makeEvidence, stepsFromProviders } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import type { AttrValue, GraphDelta, NormalizeCtx } from '../types';

export function normalizeEmailAddress(data: EmailCheck | EmailReputation, ctx: NormalizeCtx): GraphDelta {
  const attrs: Record<string, AttrValue> = 'fraudScore' in data
    ? { valid: data.valid, fraudScore: data.fraudScore, disposable: data.disposable, recentAbuse: data.recentAbuse, leaked: data.leaked, honeypot: data.honeypot, freeProvider: data.freeProvider }
    : { disposable: data.disposable, spam: data.spam, publicDomain: data.publicDomain, roleAccount: data.roleAccount, mx: data.mx, domainAgeDays: data.domainAgeDays };

  const email = makeEntity('email', data.email, { attrs });
  const steps = stepsFromProviders(data.providers, email?.id ?? null, ctx.collectedAt);
  if (!email) return { entities: [], edges: [], steps };

  // The canonical address is "local@domain"; its domain is everything after the last "@".
  const domain = makeEntity('domain', email.value.slice(email.value.lastIndexOf('@') + 1));
  if (!domain) return { entities: [email], edges: [], steps };
  const evidence = makeEvidence({ source: SRC.spectrix, basis: 'inferred', reliability: reliabilityOf(SRC.spectrix), collectedAt: ctx.collectedAt });
  return { entities: [email, domain], edges: [makeEdge(email.id, 'address_at', domain.id, [evidence])], steps };
}
