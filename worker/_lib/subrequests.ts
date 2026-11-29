/**
 * Per-invocation subrequest allowance.
 *
 * Cloudflare counts every fetch(), every followed redirect and every Cache API match / put / delete against one quota per
 * invocation: 50 on the Workers Free plan, 10,000 on Paid (developers.cloudflare.com/workers/platform/limits/, checked
 * 29 Nov 2026). Workers KV has its own 1,000 operations per invocation (KV limits page), so the KV calls of the quota
 * budgets are not counted here. Past the quota, fetch() fails, which used to cost the end of an active URL lookup
 * (the final destination's checks). Measured worst cases: tests/subrequest-budget.test.ts.
 *
 * The allowance is spent up front, in priority order, from known per-source costs: a source that does not fit is a
 * visible skipped step (never a silent gap and never a clean result). The URL lookup also receives a smaller allowance
 * from /api/phishing/urls through an internal header, which can only lower it, never raise it.
 */
import type { Env } from './env';

export const FREE_PLAN_SUBREQUESTS = 50;
/** Kept back for what cannot be counted in advance (a DNS fail-over to the second resolver, an extra RDAP redirect). */
export const SUBREQUEST_MARGIN = 3;
/** Internal header: the allowance a caller hands an in-process lookup. Only ever lowers the deployment's limit. */
export const SUBREQUEST_HEADER = 'x-spectrix-subrequests-left';
export const ALLOWANCE_REASON = 'Skipped: this request’s subrequest allowance is used up (50 per request on the Workers Free plan; set SUBREQUEST_LIMIT on a paid plan)';

/** Requests each URL-lookup source makes (RDAP: rdap.org always redirects to the registry, and redirects count). */
export const SOURCE_COST = { urlhaus: 2, safebrowsing: 1, virustotal: 1, pulsedive: 1, urlscan: 2, cfdns: 4, rdap: 2, tranco: 1, threatfox: 1 } as const;
/** One redirect hop: the request, plus A and AAAA lookups for the private-address check unless already answered. */
export const HOP_COST = 3;

export class SubrequestBudget {
  private spent = 0;
  constructor(readonly limit: number) {}
  get left(): number { return Math.max(0, this.limit - this.spent); }
  get used(): number { return this.spent; }
  /** Takes `n` when it fits; false (nothing taken) when it does not. */
  take(n: number): boolean {
    if (n > this.left) return false;
    this.spent += n;
    return true;
  }
  /** Records requests already made (or reserved) regardless of what is left. */
  spend(n: number): void { this.spent += Math.max(0, n); }
}

/** The deployment's per-request quota: SUBREQUEST_LIMIT (e.g. 10000 on Paid), else the Free plan's 50. */
export function subrequestQuota(env: Env): number {
  const n = Number((env as unknown as Record<string, string | undefined>).SUBREQUEST_LIMIT);
  return Number.isFinite(n) && n >= 10 ? Math.floor(n) : FREE_PLAN_SUBREQUESTS;
}

/** The allowance for this invocation: the quota less the margin, lowered (never raised) by the internal header. */
export function budgetFor(env: Env, request: Request): SubrequestBudget {
  const own = subrequestQuota(env) - SUBREQUEST_MARGIN;
  const handed = Number(request.headers.get(SUBREQUEST_HEADER));
  return new SubrequestBudget(Number.isFinite(handed) && handed >= 0 && request.headers.has(SUBREQUEST_HEADER) ? Math.min(own, Math.floor(handed)) : own);
}

/** DNS answers shared within one invocation, so the trace and the DNS source do not ask the same question twice. */
export type DnsMemo = Map<string, Promise<unknown>>;
