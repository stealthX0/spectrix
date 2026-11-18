import { ok, route } from '../../_lib/respond';
import { badInput } from '../../_lib/errors';
import { bodyParams, param } from '../../_lib/input';
import { cached } from '../../_lib/cache';
import { skipped, track } from '../../_lib/providers';
import { takeProviderBudget } from '../../_lib/ratelimit';
import { threatfoxIocs } from '../../_lib/intel/threatfox';
import { urlhausPivot, urlhausUnsupported } from '../../_lib/intel/urlhausPivot';
import { ripestatAsn } from '../../_lib/intel/ripestat';
import { urlscanHits } from '../../_lib/intel/urlscanPivot';
import { OTX_REQUESTS, otxIndicator } from '../../_lib/intel/otx';
import { vtRelation } from '../../_lib/intel/vtRelations';
import type { Env } from '../../_lib/env';
import type { ProviderStatus } from '../../../shared/types';
import { makeEntity } from '../../../shared/graph/ids';
import { otxDelta, ripestatDelta, threatfoxDelta, urlhausDelta, urlscanDelta, vtFilesDelta, vtResolutionsDelta, type PivotResult, type PivotRoot, type VtFile, type VtResolution } from '../../../shared/graph/normalize/pivot';
import { PIVOT_SOURCES } from '../../../shared/graph/sources';
import { ENTITY_TYPES, type EntityType, type GraphDelta, type NormalizeCtx } from '../../../shared/graph/types';

type KeyName = 'ABUSECH_AUTH_KEY' | 'URLSCAN_API_KEY' | 'OTX_API_KEY' | 'VIRUSTOTAL_API_KEY';

interface Runner {
  /** The key the source cannot run without. */
  key?: KeyName;
  /** Name in `PROVIDER_BUDGETS`; drawn on before the call. */
  budget?: string;
  /** Upstream requests one run makes; the budget is drawn once for each. Default 1. */
  requests?: number;
  /** Why this entity cannot be asked about, or null. Reported as a skipped step. */
  unsupported?: (entity: PivotRoot) => string | null;
  run: (env: Env, entity: PivotRoot, ctx: NormalizeCtx) => Promise<GraphDelta>;
}

/** One entry per `PIVOT_SOURCES` id. */
const RUNNERS: Record<string, Runner> = {
  threatfox: { key: 'ABUSECH_AUTH_KEY', budget: 'threatfox', run: async (env, entity, ctx) => threatfoxDelta(entity, await threatfoxIocs(env, entity), ctx) },
  urlhaus: { key: 'ABUSECH_AUTH_KEY', unsupported: urlhausUnsupported, run: async (env, entity, ctx) => urlhausDelta(entity, await urlhausPivot(env, entity), ctx) },
  ripestat: { run: async (_env, entity, ctx) => ripestatDelta(entity, await ripestatAsn(entity), ctx) },
  otx: { key: 'OTX_API_KEY', budget: 'otx', requests: OTX_REQUESTS, run: async (env, entity, ctx) => otxDelta(entity, await otxIndicator(env, entity), ctx) },
  urlscan: { key: 'URLSCAN_API_KEY', budget: 'urlscan', run: async (env, entity, ctx) => urlscanDelta(entity, await urlscanHits(env, entity), ctx) },
  'vt-resolutions': { key: 'VIRUSTOTAL_API_KEY', budget: 'virustotal', run: async (env, entity, ctx) => vtResolutionsDelta(entity, await vtRelation<VtResolution>(env, entity, 'resolutions'), ctx) },
  'vt-files': { key: 'VIRUSTOTAL_API_KEY', budget: 'virustotal', run: async (env, entity, ctx) => vtFilesDelta(entity, await vtRelation<VtFile>(env, entity, 'communicating_files'), ctx) },
};

const OK_TTL = 6 * 3600;
const DEGRADED_TTL = 120;
const MAX_VALUE = 2100;

/**
 * POST /api/graph/pivot with a JSON body { source, type, value }. The value can be a URL or an e-mail address, so it
 * travels in the body, not the query string.
 * Asks one external source about one entity and returns the graph delta. A source that is not configured, is out of
 * budget or fails is reported in `providers` (and so becomes a visible step), never as an empty clean result.
 */
export const onRequestPost = route(async (ctx) => {
  const url = await bodyParams(ctx.request);
  const env = ctx.env;
  const sourceId = param(url, 'source', 32);
  const source = PIVOT_SOURCES.find((s) => s.id === sourceId);
  const runner = source && Object.hasOwn(RUNNERS, source.id) ? RUNNERS[source.id] : undefined;
  if (!source || !runner) throw badInput(`Unknown pivot source. Use one of: ${PIVOT_SOURCES.map((s) => s.id).join(', ')}.`);
  const type = param(url, 'type', 16) as EntityType;
  if (!ENTITY_TYPES.includes(type)) throw badInput('Unknown entity type.');
  const entity = makeEntity(type, param(url, 'value', MAX_VALUE));
  if (!entity) throw badInput(`The value is not a valid ${type}.`);
  if (!source.types.includes(type)) throw badInput(`${source.label} cannot be asked about a ${type}.`);

  const configured = !runner.key || !!env[runner.key];
  const { value, hit } = await cached(ctx, `pivot:${source.id}:${entity.id}:${configured ? 'k' : 'n'}`, async () => {
    const providers: ProviderStatus[] = [];
    const collect = async (): Promise<GraphDelta | null> => {
      if (!configured) return skipped(providers, source.label, `No ${runner.key} configured`);
      const why = runner.unsupported?.(entity);
      if (why) return skipped(providers, source.label, why);
      for (let i = 0; runner.budget && i < (runner.requests ?? 1); i++) {
        const b = await takeProviderBudget(env, runner.budget);
        if (!b.ok) return skipped(providers, source.label, b.why ?? 'Request budget reached');
      }
      return track(providers, source.label, () => runner.run(env, entity, { collectedAt: new Date().toISOString() }));
    };
    const delta = (await collect()) ?? { entities: [], edges: [], steps: [] };
    const out: PivotResult = { source: source.id, entity: { id: entity.id, type: entity.type, value: entity.value }, delta, providers };
    return { value: out, ttl: providers.every((p) => p.ok) ? OK_TTL : DEGRADED_TTL };
  });
  return ok(value, { cached: hit });
});
