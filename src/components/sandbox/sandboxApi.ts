/**
 * Browser-side calls to the sandbox endpoints. Every call goes to the Spectrix API (never to Browserless directly) and
 * carries the page token; the Browserless key never reaches the browser. Live URLs and handles are kept in component
 * memory only: never in storage, the address bar, logs or exports.
 */
import { api } from '../../lib/api';
import { cachedSessionToken, SESSION_HEADER } from '../../lib/session';
import { liveSessionUrl, type SandboxCaptureResult, type SandboxEndResult, type SandboxLiveResult, type SandboxScreenshot, type SandboxSnapshotResult } from '../../../shared/pageCapture';
import type { GraphStep, Investigation } from '../../../shared/graph/types';
import { entityId, makeStep } from '../../../shared/graph/ids';
import { defang } from '../../../shared/domain';
import type { UrlLookup } from '../../../shared/types';
import { mergeDelta, trimSteps } from '../../../shared/graph/merge';
import { normalizeUrlLookup } from '../../../shared/graph/normalize/url';
import { normalizeCapture } from '../../../shared/graph/normalize/capture';
import { emptyGraph } from '../../../shared/graph/types';

/** `receivedAt`: the analyst's clock when the answer arrived, the anchor for the Worker's relative times (…InMs). */
export type Received<T> = T & { receivedAt: number };

/** The automatic capture (URL Intelligence): one short browser, closed by the Worker as soon as the data is back. */
export const startCapture = (q: string, opts: { raw: boolean }, signal?: AbortSignal): Promise<Received<SandboxCaptureResult>> =>
  api<SandboxCaptureResult>('/api/url/sandbox/capture', { method: 'POST', body: { q, ...(opts.raw ? { raw: '1' } : {}) }, signal }).then((r) => ({ ...r.data, receivedAt: Date.now() }));

/** One URL Sandbox session: the first-load analysis and the Live URL, from one browser. */
export const startLive = (q: string, opts: { raw: boolean }, signal?: AbortSignal): Promise<Received<SandboxLiveResult>> =>
  api<SandboxLiveResult>('/api/url/sandbox/live', { method: 'POST', body: { q, ...(opts.raw ? { raw: '1' } : {}) }, signal }).then((r) => ({ ...r.data, receivedAt: Date.now() }));

/** The live view's deadlines on the analyst's clock: from the relative times when present, else the server's epoch. */
export function liveDeadlines(r: Received<SandboxLiveResult>): { expiresAt: number | null; linkExpiresAt: number | null } {
  return {
    expiresAt: r.expiresInMs !== null && r.expiresInMs !== undefined ? r.receivedAt + r.expiresInMs : r.expiresAt,
    linkExpiresAt: r.linkExpiresInMs !== null && r.linkExpiresInMs !== undefined ? r.receivedAt + r.linkExpiresInMs : r.linkExpiresAt,
  };
}

/** A screenshot of the running browser; with `analyse`, also a re-analysis of the page as it is now (same browser). */
export const takeSnapshot = (handle: string, opts: { analyse?: boolean } = {}) =>
  api<SandboxSnapshotResult>('/api/url/sandbox/snapshot', { method: 'POST', body: { handle, ...(opts.analyse ? { analyse: '1' } : {}) } }).then((r) => r.data);

export const endSession = (handle: string) =>
  api<SandboxEndResult>('/api/url/sandbox/end', { method: 'POST', body: { handle } }).then((r) => r.data).catch(() => ({ closed: false, reason: 'Could not reach the API.' }));

/** Closing on tab close or navigation: a keepalive request that outlives the page (sendBeacon cannot carry the token). */
export function endOnUnload(handle: string): void {
  const token = cachedSessionToken();
  try {
    void fetch('/api/url/sandbox/end', {
      method: 'POST', keepalive: true,
      headers: { 'content-type': 'application/json', ...(token ? { [SESSION_HEADER]: token } : {}) },
      body: JSON.stringify({ handle }),
    }).catch(() => {});
  } catch { /* the browser refused; Browserless ends the browser at its time limit */ }
}

/**
 * An investigation seeded with the URL: the lookup's delta (when there is one: the URL Sandbox has no lookup) and the
 * capture's, merged.
 */
export function captureInvestigation(lookup: UrlLookup | null, result: SandboxCaptureResult, now: number, id: string, captureId: string | null): Investigation {
  const at = new Date(now).toISOString();
  const seed = lookup?.url ?? result.url;
  let graph = emptyGraph();
  const steps = [];
  const deltas = [...(lookup ? [normalizeUrlLookup(lookup, { collectedAt: at })] : []), normalizeCapture({ ...result, captureId }, { collectedAt: at })];
  for (const delta of deltas) {
    const merged = mergeDelta(graph, delta, now);
    graph = merged.graph;
    steps.push(...merged.steps);
  }
  return { schemaVersion: 1, id, title: seed.slice(0, 200), seed: { kind: 'url', value: seed }, createdAt: at, updatedAt: at, graph, steps: trimSteps(steps), notes: '' };
}

/** One event of the interactive session, as the activity log and the investigation steps keep it. */
export interface LiveActivity { at: string; kind: 'started' | 'snapshot' | 'analysed' | 'ended' | 'expired' | 'error'; pageUrl: string | null; note: string | null; screenshot: SandboxScreenshot | null }

/**
 * An activity entry with every live-session URL reduced to scheme + host + path (the Worker already does this; repeated
 * here so nothing the analyst typed into a form can reach the log, the graph or storage whatever the server sent).
 */
export function cleanActivity(a: LiveActivity): LiveActivity {
  return { ...a, pageUrl: liveSessionUrl(a.pageUrl), screenshot: cleanShot(a.screenshot) };
}
export const cleanShot = (s: SandboxScreenshot | null): SandboxScreenshot | null => (s ? { ...s, pageUrl: liveSessionUrl(s.pageUrl) } : null);

/** The live session as investigation steps: one per event, the visited address reduced and defanged. */
export function liveActivitySteps(activity: LiveActivity[], seedUrl: string, at: string): GraphStep[] {
  return activity.map(cleanActivity).map((a, i) => makeStep({
    id: `live|${i}|${a.at}`, label: `Live sandbox: ${a.kind}`, source: 'Sandbox capture', status: a.kind === 'error' ? 'failed' : 'complete',
    result: a.pageUrl ? defang(a.pageUrl).slice(0, 300) : null,
    detail: [a.at, a.note, a.screenshot ? 'screenshot taken' : null].filter(Boolean).join(' · ').slice(0, 400),
    entityId: entityId('url', seedUrl), at,
  }));
}

/** When and on which page a result was taken, as shown above it: the page URL reduced to scheme + host + path. */
export function resultState(r: { capturedAt: string; capture: { finalUrl: string | null } | null }, label: string): { label: string; at: string; pageUrl: string | null } {
  return { label, at: r.capturedAt, pageUrl: liveSessionUrl(r.capture?.finalUrl ?? null) };
}
