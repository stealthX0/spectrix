/**
 * URL Intelligence's automatic capture: once the lookup has succeeded, the page is rendered in one short Browserless
 * browser, analysed and closed (worker/api/url/sandbox/capture.ts), with no click and no live view. It runs exactly
 * once per lookup (captureTrigger), is aborted when another lookup starts or the page is left, and is never started for
 * a lookup that refused its target. Nothing is stored unless the analyst switched storage on (CaptureSettings).
 */
import { useEffect, useRef, useState } from 'react';
import { Card } from '../../components/ui';
import { Icon } from '../../components/icons';
import type { SandboxQuota } from '../../../shared/pageCapture';
import type { UrlLookup } from '../../../shared/types';
import { CaptureSettings, useCaptureFlags } from '../../components/sandbox/CaptureSettings';
import { CaptureNotDone, CaptureView, Quota } from '../../components/sandbox/CaptureView';
import { Link } from '../../lib/router';
import { createCaptureTrigger, captureBlocked, captureEnded, requestFailure, type TriggerState } from '../../components/sandbox/captureTrigger';
import { resultState, startCapture, type Received } from '../../components/sandbox/sandboxApi';
import type { SandboxCaptureResult } from '../../../shared/pageCapture';

type State = TriggerState<UrlLookup, Received<SandboxCaptureResult>>;

/**
 * `onSettled` is called once the capture for `lookup` has ended (captured, skipped, busy, failed, or never started because
 * the target is out of scope), with the result when there is one: URL Intelligence shows its report only after this.
 */
export function AutoCapture({ lookup, onSettled }: { lookup: UrlLookup; onSettled?: (lookup: UrlLookup, result: SandboxCaptureResult | null) => void }) {
  const { flags, refresh } = useCaptureFlags();
  const [storeKey, setStoreKey] = useState(0);
  const [state, setState] = useState<State>({ key: null, status: 'idle', result: null, error: null });
  const [quota, setQuota] = useState<SandboxQuota | null>(null);
  // Read when a capture starts, so the raw-HTML switch at that moment is honoured.
  const rawRef = useRef(flags.raw);
  rawRef.current = flags.raw;
  // One trigger for the component's lifetime (refs survive React StrictMode's simulated remount).
  const trigger = useRef<ReturnType<typeof createCaptureTrigger<UrlLookup, Received<SandboxCaptureResult>>> | null>(null);
  trigger.current ??= createCaptureTrigger((l: UrlLookup, signal) => startCapture(l.lookupUrl, { raw: rawRef.current }, signal), setState);
  const blocked = captureBlocked(lookup);

  // The lookup object is the key: a new lookup (another URL or the same one checked again) is a new capture; re-renders
  // and tab switches pass the same object and start nothing.
  useEffect(() => {
    if (blocked) return;
    const t = trigger.current!;
    t.want(lookup);
    return () => t.release(lookup);
  }, [lookup, blocked]);

  const current = state.key === lookup ? state : null;
  const result = current?.status === 'done' ? current.result : null;
  useEffect(() => { if (result?.quota) setQuota(result.quota); }, [result]);
  const ended = captureEnded(blocked, current);
  useEffect(() => { if (ended) onSettled?.(lookup, result); }, [ended, lookup, result]); // eslint-disable-line react-hooks/exhaustive-deps
  const retry = () => trigger.current!.rerun();

  return (
    <Card title="Rendered page (remote browser)" action={<Quota q={quota} />}>
      <div className="space-y-4">
        <p className="flex items-start gap-2 text-xs text-faint"><Icon name="info" size={13} /> The link is visited automatically from a Browserless remote browser, never from your machine; the browser is closed as soon as the screenshot and the analysis are done. To browse the page interactively, use the <Link to="/sandbox" className="text-teal hover:underline">URL Sandbox</Link>.</p>
        {blocked && <CaptureNotDone result={{ status: 'skipped', reason: blocked }} what="Capture" />}
        {!blocked && (!current || current.status === 'loading') && <p role="status" className="flex items-center gap-2 text-sm text-muted"><span className="size-3 animate-pulse rounded-full bg-teal" /> Rendering the page in a remote browser… (up to about 40 seconds)</p>}
        {current?.status === 'error' && <CaptureNotDone result={requestFailure(current.error)} what="Capture" onRetry={requestFailure(current.error).status === 'failed' ? retry : undefined} />}
        {result && result.status !== 'captured' && <CaptureNotDone result={result} what="Capture" onRetry={result.status === 'failed' || result.status === 'busy' ? retry : undefined} />}
        {result?.status === 'captured' && <CaptureView result={result} lookup={lookup} saveFlags={flags} onStored={() => setStoreKey((k) => k + 1)} state={resultState(result, 'Page as first loaded')} />}
        <CaptureSettings flags={flags} onChange={refresh} refreshKey={storeKey} />
      </div>
    </Card>
  );
}

