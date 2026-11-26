/**
 * The rendered-page stage of the phishing investigation: once the link stage has settled, at most RENDER_MAX pages (the
 * top attachment link, the sender domain, the top body link; see shared/phishing/renderedPage.ts) are loaded by a remote
 * browser through the existing capture endpoint, RENDER_CONCURRENCY at a time (Browserless's free plan runs 2 sessions;
 * the third starts as soon as one has ended). The Worker closes each browser as soon as the page data is back.
 *
 * Opt-in: pages are rendered only when the analyst ticked "Visit the links (active scan)" for this investigation. Without
 * the tick each chosen page is a visible skipped step and no browser is started.
 *
 * A page is rendered only after its URL lookup finished and was not kept from external services (internal or out-of-scope
 * targets), and never automatically when the link looks made for one recipient (a token or e-mail address in it): visiting
 * it would tell the sender and can use up a one-time link. Each of those is a visible skipped step, never a silent one.
 */
import { useEffect, useMemo, useState } from 'react';
import type { SandboxCaptureResult } from '../../../shared/pageCapture';
import type { UrlLookup } from '../../../shared/types';
import { looksRecipientSpecific } from '../../../shared/fileContent/urls';
import { RENDER_CONCURRENCY, pickRenderTargets, renderResult, type RenderOutcome, type RenderTarget } from '../../../shared/phishing/renderedPage';
import type { CheckResult, Finding } from '../../../shared/phishing/types';
import { captureBlocked, requestFailure } from '../../components/sandbox/captureTrigger';
import { startCapture } from '../../components/sandbox/sandboxApi';
import type { LinkStage } from './hooks';

export type RenderRow = { target: RenderTarget } & ({ status: 'queued' | 'running' } | { status: 'final'; outcome: RenderOutcome });

/** Why a page is not rendered automatically, or null when it may be. */
export function renderRefusal(t: RenderTarget, lookup: UrlLookup | undefined, lookupError: string | undefined): string | null {
  if (looksRecipientSpecific(t.url)) return 'Not rendered automatically: the link looks made for one recipient (a token or e-mail address in it), and visiting it would tell the sender or use up a one-time link. Open it in the URL Sandbox if you need to.';
  if (!lookup) return lookupError ? `Not rendered: its URL lookup failed (${lookupError}), and a page is only rendered after its lookup.` : 'Not rendered: its URL lookup did not finish, and a page is only rendered after its lookup.';
  const blocked = captureBlocked(lookup);
  return blocked ? `Not rendered: ${blocked}` : null;
}

/** Why nothing is rendered when the analyst did not opt in to visiting the links. */
export const NOT_OPTED_IN = 'Not rendered: "Visit the links (active scan)" was not ticked for this investigation, so no page was opened. Tick it before Analyse to render the top attachment link, the sender domain and the top message link.';

/**
 * The rows a render stage starts with: queued when the analyst opted in (then `run` is true), otherwise every chosen page
 * already final as skipped with NOT_OPTED_IN, and nothing is requested.
 */
export function startRows(targets: RenderTarget[], active: boolean): { rows: RenderRow[]; run: boolean } {
  if (!active) return { rows: targets.map((target) => ({ target, status: 'final', outcome: { status: 'skipped', reason: NOT_OPTED_IN } })), run: false };
  return { rows: targets.map((target) => ({ target, status: 'queued' })), run: targets.length > 0 };
}

export interface RenderDeps {
  capture(url: string, signal: AbortSignal): Promise<SandboxCaptureResult>;
  sleep(ms: number, signal: AbortSignal): Promise<void>;
}

/** Wait before the one retry of a capture Browserless refused as busy (its two browser slots were in use). */
export const BUSY_RETRY_MS = 8_000;

/**
 * Renders the targets with at most RENDER_CONCURRENCY browsers at once. A capture the per-client allowance or the unit
 * budget refused stops the remaining ones (they are skipped with that reason); a busy one is retried once.
 */
export async function runRenders(targets: RenderTarget[], refusal: (t: RenderTarget) => string | null, deps: RenderDeps, signal: AbortSignal, update: (i: number, row: RenderRow) => void): Promise<void> {
  let stop: string | null = null;
  const queue = targets.map((t, i) => ({ t, i }));
  const one = async ({ t, i }: { t: RenderTarget; i: number }) => {
    const final = (outcome: RenderOutcome) => update(i, { target: t, status: 'final', outcome });
    const why = refusal(t);
    if (why) { final({ status: 'skipped', reason: why }); return; }
    if (stop) { final({ status: 'skipped', reason: `Not attempted: ${stop}` }); return; }
    update(i, { target: t, status: 'running' });
    for (let attempt = 0; ; attempt++) {
      try {
        const res = await deps.capture(t.url, signal);
        if (res.status === 'busy' && attempt === 0) { await deps.sleep(BUSY_RETRY_MS, signal); continue; }
        if (res.status === 'skipped') stop = res.reason ?? 'the capture service declined';
        final({ status: 'done', result: res });
      } catch (e) {
        if (signal.aborted) return;
        const f = requestFailure(e);
        if (f.status === 'skipped') stop = f.reason;
        final(f);
      }
      return;
    }
  };
  await Promise.all(Array.from({ length: Math.min(RENDER_CONCURRENCY, queue.length) }, async () => {
    for (let job = queue.shift(); job && !signal.aborted; job = queue.shift()) await one(job);
  }));
}

const browserDeps: RenderDeps = {
  capture: (url, signal) => startCapture(url, { raw: false }, signal),
  sleep: (ms, signal) => new Promise<void>((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    signal.addEventListener('abort', () => { clearTimeout(t); reject(new DOMException('Aborted', 'AbortError')); }, { once: true });
  }),
};

export interface RenderStage { rows: RenderRow[]; findings: Finding[]; checks: CheckResult[]; settled: boolean }

export function useRenderStage(links: LinkStage, deps: RenderDeps = browserDeps): RenderStage {
  const [rows, setRows] = useState<RenderRow[]>([]);
  const [settled, setSettled] = useState(false);
  useEffect(() => {
    if (!links.settled) return;
    const st = links.stage;
    const targets = st ? pickRenderTargets(st.ranked, links.attachmentTop ?? null) : [];
    // Opt-in: without "Visit the links" no browser is started; each chosen page is shown as skipped, never left out.
    const start = startRows(targets, links.active);
    setRows(start.rows);
    if (!start.run) { setSettled(true); return; }
    const ac = new AbortController();
    // Started on the next tick: React's development double-mount cancels the first start before any browser is requested.
    const timer = setTimeout(() => {
      void runRenders(targets, (t) => renderRefusal(t, st?.lookupData?.[t.url], st?.lookupErrors[t.url]), deps, ac.signal,
        (i, row) => { if (!ac.signal.aborted) setRows((cur) => cur.map((r, j) => (j === i ? row : r))); })
        .finally(() => { if (!ac.signal.aborted) setSettled(true); });
    }, 0);
    return () => { clearTimeout(timer); ac.abort(); };
  }, [links.settled]); // eslint-disable-line react-hooks/exhaustive-deps

  // each page with its own link's lookup findings (a young domain can complete a conclusive credential-harvest page)
  const lookups = links.stage?.lookupData;
  const results = useMemo(() => rows.flatMap((r) => (r.status === 'final' ? [renderResult(r.target, r.outcome, lookups?.[r.target.url]?.signals ?? [])] : [])), [rows, lookups]);
  const findings = useMemo(() => results.flatMap((x) => x.findings), [results]);
  const checks = useMemo(() => results.map((x) => x.check), [results]);
  return { rows, findings, checks, settled };
}
