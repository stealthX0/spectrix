/**
 * Browser-side calls to the sandbox endpoints. Every call goes to the Spectrix API (never to Browserless directly) and
 * carries the page token; the Browserless key never reaches the browser. Live URLs and handles are kept in component
 * memory only: never in storage, the address bar, logs or exports.
 */
import { api } from '../../lib/api';
import { cachedSessionToken, SESSION_HEADER } from '../../lib/session';
import type { SandboxCaptureResult, SandboxEndResult, SandboxLiveResult, SandboxSnapshotResult } from '../../../shared/pageCapture';
import type { Investigation } from '../../../shared/graph/types';
import type { UrlLookup } from '../../../shared/types';
import { mergeDelta, trimSteps } from '../../../shared/graph/merge';
import { normalizeUrlLookup } from '../../../shared/graph/normalize/url';
import { normalizeCapture } from '../../../shared/graph/normalize/capture';
import { emptyGraph } from '../../../shared/graph/types';

export const startCapture = (q: string, opts: { keep: boolean; raw: boolean }, signal?: AbortSignal) =>
  api<SandboxCaptureResult>('/api/url/sandbox/capture', { method: 'POST', body: { q, ...(opts.keep ? { keep: '1' } : {}), ...(opts.raw ? { raw: '1' } : {}) }, signal }).then((r) => r.data);

export const startLive = (from: { handle: string } | { q: string }, signal?: AbortSignal) =>
  api<SandboxLiveResult>('/api/url/sandbox/live', { method: 'POST', body: from, signal }).then((r) => r.data);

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
