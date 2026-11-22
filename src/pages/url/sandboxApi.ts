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
import type { KeptStatus } from '../../../shared/sandbox';

/** `receivedAt`: the analyst's clock when the answer arrived, the anchor for the Worker's relative times (…InMs). */
export type Received<T> = T & { receivedAt: number };

export const startCapture = (q: string, opts: { keep: boolean; raw: boolean }, signal?: AbortSignal): Promise<Received<SandboxCaptureResult>> =>
  api<SandboxCaptureResult>('/api/url/sandbox/capture', { method: 'POST', body: { q, ...(opts.keep ? { keep: '1' } : {}), ...(opts.raw ? { raw: '1' } : {}) }, signal }).then((r) => ({ ...r.data, receivedAt: Date.now() }));

export const startLive = (from: { handle: string } | { q: string }, signal?: AbortSignal): Promise<Received<SandboxLiveResult>> =>
  api<SandboxLiveResult>('/api/url/sandbox/live', { method: 'POST', body: from, signal }).then((r) => ({ ...r.data, receivedAt: Date.now() }));

/** The live view's deadlines on the analyst's clock: from the relative times when present, else the server's epoch. */
export function liveDeadlines(r: Received<SandboxLiveResult>): { expiresAt: number | null; linkExpiresAt: number | null } {
  return {
    expiresAt: r.expiresInMs !== null && r.expiresInMs !== undefined ? r.receivedAt + r.expiresInMs : r.expiresAt,
    linkExpiresAt: r.linkExpiresInMs !== null && r.linkExpiresInMs !== undefined ? r.receivedAt + r.linkExpiresInMs : r.linkExpiresAt,
  };
}

const clock = (ms: number) => {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
};

/**
 * What the "Open the live sandbox" control says. With a usable kept browser: the same browser, how long is left to
 * click, how much of the 2-minute session the live view would get, and what the capture used. Otherwise a new browser,
 * which visits the link again, and why the kept one is gone.
 */
export function liveButtonText(kept: { status: KeptStatus; elapsedMs: number } | null): { label: string; detail: string; same: boolean } {
  if (kept?.status.usable) {
    return {
      label: `Open the live sandbox (same browser · ${clock(kept.status.windowLeftMs)} to open)`,
      detail: `The capture used ${clock(kept.elapsedMs)} of the browser’s 2-minute session; the live view would start with ${clock(kept.status.browserLeftMs)} left. No second visit to the link.`,
      same: true,
    };
  }
  const why = !kept ? '' : kept.status.why === 'session' ? 'Too little of the kept browser’s 2-minute session was left, so it was closed. ' : 'The kept browser closed (its 45-second window passed). ';
  return { label: 'Open the live sandbox (new browser)', detail: `${why}This starts a new browser with a full 2-minute session and visits the link again (about 4 units).`, same: false };
}

export const takeSnapshot = (handle: string) =>
  api<SandboxSnapshotResult>('/api/url/sandbox/snapshot', { method: 'POST', body: { handle } }).then((r) => r.data);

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

/** An investigation seeded with the URL: the lookup's delta and the capture's, merged. */
export function captureInvestigation(lookup: UrlLookup, result: SandboxCaptureResult, now: number, id: string, captureId: string | null): Investigation {
  const at = new Date(now).toISOString();
  let graph = emptyGraph();
  const steps = [];
  for (const delta of [normalizeUrlLookup(lookup, { collectedAt: at }), normalizeCapture({ ...result, captureId }, { collectedAt: at })]) {
    const merged = mergeDelta(graph, delta, now);
    graph = merged.graph;
    steps.push(...merged.steps);
  }
  return { schemaVersion: 1, id, title: lookup.url.slice(0, 200), seed: { kind: 'url', value: lookup.url }, createdAt: at, updatedAt: at, graph, steps: trimSteps(steps), notes: '' };
}

/** One event of the interactive session, as the activity log and the investigation steps keep it. */
export interface LiveActivity { at: string; kind: 'started' | 'snapshot' | 'ended' | 'expired' | 'error'; pageUrl: string | null; note: string | null; screenshot: SandboxScreenshot | null }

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
