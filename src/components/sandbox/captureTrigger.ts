/**
 * Runs the automatic capture exactly once per lookup (pure: no React, no DOM, so it is unit-tested).
 *
 * - `want(key)` starts the capture for a lookup, unless that same lookup already has one (running or finished). Re-renders
 *   and React StrictMode's mount → unmount → mount call it again with the same key: no second browser.
 * - `release(key)` (an effect cleanup) aborts the run only if no `want(key)` follows before the scheduled check runs, so a
 *   StrictMode remount keeps the run, while leaving the page or a new lookup aborts it.
 * - A newer key aborts the older run, and a result is delivered only while its run is still the current one: a stale
 *   result is never shown for another URL.
 * - `rerun()` starts the current lookup's capture again (the "Re-run capture" control after a failure).
 */
export type TriggerStatus = 'idle' | 'loading' | 'done' | 'error';
export interface TriggerState<K, R> { key: K | null; status: TriggerStatus; result: R | null; error: unknown }

export function createCaptureTrigger<K, R>(
  start: (key: K, signal: AbortSignal) => Promise<R>,
  onChange: (s: TriggerState<K, R>) => void,
  schedule: (fn: () => void) => void = (fn) => { setTimeout(fn, 0); },
) {
  let run: { key: K; ctrl: AbortController } | null = null;
  let releaseToken = 0;
  let starts = 0;

  const begin = (key: K) => {
    run?.ctrl.abort();
    const ctrl = new AbortController();
    const mine = { key, ctrl };
    run = mine;
    starts++;
    onChange({ key, status: 'loading', result: null, error: null });
    start(key, ctrl.signal).then(
      (result) => { if (run === mine && !ctrl.signal.aborted) onChange({ key, status: 'done', result, error: null }); },
      (error) => { if (run === mine && !ctrl.signal.aborted) onChange({ key, status: 'error', result: null, error }); },
    );
  };

  return {
    /** Starts the capture for `key` if it has none yet; true when a capture was started. */
    want(key: K): boolean {
      releaseToken++;
      if (run && run.key === key) return false;
      begin(key);
      return true;
    },
    /** Drops the run for `key` (abort, nothing delivered) unless `want(key)` is called again first. */
    release(key: K): void {
      const token = ++releaseToken;
      schedule(() => {
        if (token !== releaseToken || !run || run.key !== key) return;
        run.ctrl.abort();
        run = null;
        onChange({ key: null, status: 'idle', result: null, error: null });
      });
    },
    /** Starts the current lookup's capture again. */
    rerun(): boolean {
      if (!run) return false;
      begin(run.key);
      return true;
    },
    /** How many captures were started (for tests). */
    get starts() { return starts; },
  };
}

/**
 * True when the automatic capture for the current lookup has ended (a result, a request error, or never started because
 * the target is out of scope). URL Intelligence holds its whole report back until then.
 */
export function captureEnded(blocked: string | null, current: Pick<TriggerState<unknown, unknown>, 'status'> | null): boolean {
  return !!blocked || current?.status === 'done' || current?.status === 'error';
}

/**
 * Why a lookup gets no automatic capture, or null when it may: the lookup kept the URL from external services because
 * its target is internal or otherwise out of scope (the capture endpoint would refuse it too, with an error).
 */
export function captureBlocked(lookup: { signals: { source: string }[] }): string | null {
  return lookup.signals.some((s) => s.source === 'scope') ? 'the target is not sent to external services (internal or out-of-scope address), so it is not rendered either.' : null;
}

/**
 * A capture request that did not return a result, as a visible step: Spectrix's request limiter (429) or a refused
 * target (403/400) is "skipped" with its reason, anything else "failed" (offered "Re-run capture"). The lookup's own
 * results are unaffected either way.
 */
export function requestFailure(e: unknown): { status: 'skipped' | 'failed'; reason: string } {
  const err = e instanceof Error ? (e as Error & { status?: unknown }) : null;
  const status = typeof err?.status === 'number' ? err.status : 0;
  if (status === 429 || status === 403 || status === 400) return { status: 'skipped', reason: err!.message };
  return { status: 'failed', reason: err?.message || 'The capture request failed.' };
}
