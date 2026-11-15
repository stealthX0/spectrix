import { ok, route } from '../../_lib/respond';
import { ApiError, badInput } from '../../_lib/errors';
import { param } from '../../_lib/input';
import { cached } from '../../_lib/cache';
import { assertPublicTarget, safeFetch, type SafeFetchResult } from '../../_lib/safeFetch';
import { skipped, track } from '../../_lib/providers';
import { takeProviderBudget } from '../../_lib/ratelimit';
import { observatoryScan, type ObservatoryScan } from '../../_lib/observatory';
import { normalizeHostname } from '../../../shared/domain';
import { auditSecurityHeaders, parseSetCookie } from '../../../shared/security';
import type { HttpCheck, ProviderStatus } from '../../../shared/types';
import type { Issue } from '../../../shared/emailAuth';

/**
 * GET /api/domain/http?target=example.com
 * Security headers come from Mozilla HTTP Observatory (scanned from Mozilla's network) when it answers, otherwise
 * from a direct fetch. The direct fetch always runs too (redirect chain, cookies, HTTP->HTTPS upgrade): it follows
 * redirects (max 5, each hop re-validated against the SSRF guard) from Cloudflare's network, so it is an ACTIVE check.
 * A direct fetch that ends in HTTP 4xx/5xx is an error page, not the site: its headers are never audited.
 */
export const onRequestGet = route(async (ctx) => {
  const url = new URL(ctx.request.url);
  const raw = param(url, 'target', 2048);
  if (!raw) throw badInput('Missing "target" parameter.');
  const host = normalizeHostname(raw);
  if (!host) throw badInput('Target must be a hostname or domain (IP addresses and internal names are not accepted here).');

  const { value, hit } = await cached(ctx, `http:v2:${host}`, async () => {
    // SSRF guard first: never hand an internal-resolving name to a third party either.
    await assertPublicTarget(`https://${host}/`);

    const providers: ProviderStatus[] = [];
    const issues: Issue[] = [];

    const observatoryP: Promise<ObservatoryScan | null> = (async () => {
      const budget = await takeProviderBudget(ctx.env, 'observatory');
      if (!budget.ok) return skipped(providers, 'Mozilla Observatory', budget.why ?? 'Request budget reached');
      return track(providers, 'Mozilla Observatory', () => observatoryScan(host));
    })();

    // Primary: HTTPS. Secondary: does plain HTTP upgrade to HTTPS?
    const t0 = Date.now();
    const [https, http] = await Promise.allSettled([
      safeFetch(`https://${host}/`, { maxRedirects: 5, timeoutMs: 9000 }),
      safeFetch(`http://${host}/`, { maxRedirects: 0, timeoutMs: 6000, method: 'HEAD' }),
    ]);

    let main: SafeFetchResult | null = https.status === 'fulfilled' ? https.value : null;
    let httpsReachable = !!main;
    if (!main) {
      const reason = https.status === 'rejected' ? https.reason : null;
      if (reason instanceof ApiError && (reason.code === 'TARGET_NOT_ALLOWED' || reason.code === 'DOES_NOT_RESOLVE')) throw reason;
      // fall back to plain HTTP so we can still report what the server does
      main = await safeFetch(`http://${host}/`, { maxRedirects: 5, timeoutMs: 8000 }).catch((e) => {
        if (e instanceof ApiError && (e.code === 'TARGET_NOT_ALLOWED' || e.code === 'DOES_NOT_RESOLVE')) throw e;
        return null;
      });
      httpsReachable = !!main && main.finalUrl.startsWith('https:');
    }
    const directStatus = main?.response.status ?? null;
    const directOk = directStatus !== null && directStatus < 400;
    providers.push({
      name: 'Direct fetch',
      ok: directOk,
      ms: Date.now() - t0,
      ...(directOk ? {} : { error: directStatus === null ? `Could not connect to ${host} over HTTPS or HTTP.` : `Got HTTP ${directStatus} (an error page, not the site).` }),
    });

    const obs = await observatoryP;
    const obsUsable = !!obs?.headers && (obs.result.statusCode === null || obs.result.statusCode < 400);

    if (!main && !obsUsable) throw new ApiError(502, 'UPSTREAM_ERROR', `Could not connect to ${host} over HTTPS or HTTP, and Mozilla Observatory had no result.`);

    let httpUpgrades: boolean | null = null;
    if (http.status === 'fulfilled') {
      const r = http.value.response;
      httpUpgrades = r.status >= 300 && r.status < 400 && /^https:\/\//i.test(r.headers.get('location') ?? '');
      if (!httpUpgrades && r.status < 400) issues.push({ level: 'warn', message: 'Plain HTTP is served without redirecting to HTTPS.' });
    }

    const res = main?.response ?? null;
    const finalIsHttps = main ? main.finalUrl.startsWith('https:') : true;

    let headersSource: HttpCheck['headersSource'] = null;
    let audit: HttpCheck['audit'] = null;
    if (obsUsable && obs?.headers) {
      const h = obs.headers;
      headersSource = 'observatory';
      audit = auditSecurityHeaders((n) => h.get(n), finalIsHttps);
      if (main && !directOk) {
        issues.push({ level: 'info', message: `The direct fetch from Cloudflare's network got HTTP ${directStatus}, so the headers shown are from Mozilla Observatory's scan. (A Worker cannot fetch a site on its own Cloudflare zone; for other sites this usually means the origin is down or blocks Cloudflare.)` });
      } else if (!main) {
        issues.push({ level: 'info', message: `Could not connect to ${host} from Cloudflare's network; results are from Mozilla Observatory only.` });
      }
    } else if (res && directOk) {
      headersSource = 'direct';
      audit = auditSecurityHeaders((n) => res.headers.get(n), finalIsHttps);
    } else {
      const obsWhy = providers.find((p) => p.name === 'Mozilla Observatory')?.error
        ?? (obs?.result.statusCode != null ? `got HTTP ${obs.result.statusCode}` : 'returned no headers');
      issues.push({ level: 'error', message: `Security headers could not be audited: the direct fetch got HTTP ${directStatus} (an error page, not the site) and Mozilla Observatory ${/^got |^returned /.test(obsWhy) ? obsWhy : `failed (${obsWhy})`}.` });
    }

    const setCookies = directOk && res ? (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie?.() ?? [] : [];
    const cookies = parseSetCookie(setCookies);
    for (const c of cookies) {
      if (finalIsHttps && !c.secure) issues.push({ level: 'warn', message: `Cookie "${c.name}" lacks the Secure flag.` });
      if (!c.httpOnly) issues.push({ level: 'info', message: `Cookie "${c.name}" lacks HttpOnly (fine if JavaScript needs it).` });
    }
    if (main && main.hops.length > 3) issues.push({ level: 'info', message: `Redirect chain has ${main.hops.length} hops.` });
    if (audit) issues.push(...audit.issues);

    const out: HttpCheck = {
      target: host,
      finalUrl: main?.finalUrl ?? `https://${host}/`,
      status: directStatus ?? obs?.result.statusCode ?? 0,
      httpsReachable: main ? httpsReachable : obsUsable,
      httpUpgradesToHttps: httpUpgrades,
      chain: (main?.hops ?? []).map((h) => ({ url: h.url, status: h.status, location: h.location, ttfbMs: h.ttfbMs, ip: h.ip })),
      totalMs: main?.totalMs ?? 0,
      server: audit?.disclosure ?? [],
      contentType: (headersSource === 'observatory' ? obs?.headers?.get('content-type') : res?.headers.get('content-type')) ?? null,
      audit,
      headersSource,
      observatory: obs?.result ?? null,
      cookies,
      addresses: main?.addresses ?? [],
      issues,
      providers,
    };
    return { value: out, ttl: !audit ? 60 : headersSource === 'observatory' ? 600 : 120 };
  });
  return ok(value, { cached: hit });
});
