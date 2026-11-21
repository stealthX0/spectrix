/** Runs plan steps against the API and folds the results into the graph. Pure: no React, every effect comes in through deps. */
import { makeStep } from '../../../shared/graph/ids';
import { mergeDelta } from '../../../shared/graph/merge';
import type { PlanStep } from '../../../shared/graph/plan';
import type { Graph, GraphDelta, GraphStep, NormalizeCtx, NormalizerKey } from '../../../shared/graph/types';

export type ApiFn = (path: string, opts?: { params?: Record<string, string>; method?: 'GET' | 'POST'; body?: unknown }) => Promise<{ data: unknown }>;

export interface RunnerDeps {
  api: ApiFn;
  normalize: (key: NormalizerKey, data: unknown, ctx: NormalizeCtx) => GraphDelta;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  /** Applied to each normalized delta before it is merged: actor and campaign attribution. */
  attribute?: (graph: Graph, delta: GraphDelta) => GraphDelta;
  /** Calls in flight at once. Default 3. */
  concurrency?: number;
}

/** Sources that are switched off or out of quota are skipped, not failed, and never retried. */
const SKIP_CODES = new Set(['NOT_CONFIGURED', 'PROVIDER_BUDGET']);
const MAX_RETRY_AFTER_S = 30;

interface ErrorInfo { status: number | null; code: string | null; retryAfter: number | null; message: string }

/** Reads an error by shape, which matches ApiClientError without importing it. */
function errorInfo(e: unknown): ErrorInfo {
  const o = (typeof e === 'object' && e !== null ? e : {}) as Record<string, unknown>;
  return {
    status: typeof o.status === 'number' ? o.status : null,
    code: typeof o.code === 'string' ? o.code : null,
    retryAfter: typeof o.retryAfter === 'number' ? o.retryAfter : null,
    message: typeof o.message === 'string' && o.message ? o.message : 'The lookup failed.',
  };
}

export async function runSteps(graph: Graph, entityId: string | null, steps: PlanStep[], deps: RunnerDeps): Promise<{ graph: Graph; steps: GraphStep[] }> {
  let current = graph;
  const done: GraphStep[] = [];
  const iso = () => new Date(deps.now()).toISOString();

  const call = async (step: PlanStep): Promise<{ ok: true; data: unknown } | { ok: false; error: ErrorInfo }> => {
    const send = () => deps.api(step.path, { params: step.params, method: step.method, body: step.body });
    try {
      return { ok: true, data: (await send()).data };
    } catch (first) {
      const info = errorInfo(first);
      const wait = info.retryAfter;
      const retry = info.status === 429 && !SKIP_CODES.has(info.code ?? '') && wait !== null && wait >= 1 && wait <= MAX_RETRY_AFTER_S;
      if (!retry) return { ok: false, error: info };
      await deps.sleep(wait * 1000);
      try {
        return { ok: true, data: (await send()).data };
      } catch (second) {
        return { ok: false, error: errorInfo(second) };
      }
    }
  };

  const runOne = async (step: PlanStep): Promise<void> => {
    const outcome = await call(step);
    const at = iso();
    let failure: { status: 'failed' | 'skipped'; detail: string } | null = null;

    if (outcome.ok) {
      try {
        const normalized = deps.normalize(step.normalizer, outcome.data, { collectedAt: at });
        const delta = deps.attribute ? deps.attribute(current, normalized) : normalized;
        const merged = mergeDelta(current, delta, deps.now());
        let next = merged.graph;
        // Stamp only a full answer: at least one source complete and none failed. A response in which a provider failed is
        // planned again next time, so the analyst can retry it. Skipped providers (no key, spent budget) do not block the
        // stamp, or an unconfigured provider would keep the entity unstamped forever.
        const answered = delta.steps.length === 0 || (delta.steps.some((s) => s.status === 'complete') && !delta.steps.some((s) => s.status === 'failed'));
        const entity = entityId === null || !answered ? undefined : next.entities[entityId];
        if (entity) next = { ...next, entities: { ...next.entities, [entity.id]: { ...entity, expanded: { ...entity.expanded, [step.sourceId]: at } } } };
        current = next;
        done.push(...merged.steps);
        return;
      } catch (e) {
        failure = { status: 'failed', detail: `The response could not be read: ${errorInfo(e).message}` };
      }
    } else {
      failure = { status: SKIP_CODES.has(outcome.error.code ?? '') ? 'skipped' : 'failed', detail: outcome.error.message };
    }

    done.push(makeStep({ id: step.id, label: step.label, source: step.sourceId, status: failure.status, detail: failure.detail, entityId, at }));
    if (step.fallback) await runOne(step.fallback);
  };

  let next = 0;
  const worker = async () => {
    while (next < steps.length) await runOne(steps[next++]);
  };
  const lanes = Math.max(1, Math.min(deps.concurrency ?? 3, steps.length));
  await Promise.all(Array.from({ length: lanes }, worker));
  return { graph: current, steps: done };
}
