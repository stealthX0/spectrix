/**
 * URL Sandbox: one Browserless session of at most 2 minutes per submitted URL. The Worker validates the URL (SSRF
 * checks, every redirect hop), starts ONE browser, analyses the first load and mints the interactive live view on that
 * same browser (worker/api/url/sandbox/live.ts); near the end the page is re-analysed on the same browser as the
 * analyst left it, then the browser is closed. No second browser and no second visit for the analysis.
 * The session ends at its deadline, on "End session", when another URL is submitted and when the page is left.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import { PageHeader, Card, Badge, ErrorBox, Empty } from '../components/ui';
import { Icon } from '../components/icons';
import { ApiClientError } from '../lib/api';
import { Link } from '../lib/router';
import { parseTargetUrl } from '../../shared/url';
import { isBrowserlessLiveUrl } from '../../shared/sandbox';
import { defang } from '../../shared/domain';
import type { SandboxCaptureResult, SandboxLiveResult, SandboxQuota } from '../../shared/pageCapture';
import { CaptureSettings, useCaptureFlags } from '../components/sandbox/CaptureSettings';
import { CaptureNotDone, CaptureView, Quota } from '../components/sandbox/CaptureView';
import { LiveView, type LiveActivity, type StartedLive } from '../components/sandbox/LiveView';
import { btnPrimary } from '../components/sandbox/common';
import { endSession, liveDeadlines, resultState, startLive, type Received } from '../components/sandbox/sandboxApi';

type Run =
  | { kind: 'idle' }
  | { kind: 'starting'; id: number; url: string }
  | { kind: 'error'; id: number; url: string; error: ApiClientError }
  | { kind: 'done'; id: number; url: string; result: Received<SandboxLiveResult>; live: StartedLive | null };

export default function SandboxPage() {
  const [input, setInput] = useState('');
  const [inputError, setInputError] = useState('');
  const [run, setRun] = useState<Run>({ kind: 'idle' });
  const [activity, setActivity] = useState<LiveActivity[]>([]);
  const [finalAnalysis, setFinalAnalysis] = useState<{ status: 'pending' | 'done'; result: SandboxCaptureResult | null }>({ status: 'pending', result: null });
  const [ended, setEnded] = useState(false);
  const [quota, setQuota] = useState<SandboxQuota | null>(null);
  const [storeKey, setStoreKey] = useState(0);
  const { flags, refresh } = useCaptureFlags();
  const seq = useRef(0);
  const mounted = useRef(true);
  // Set by the running LiveView: closes its browser now (used before a new session starts).
  const closeLive = useRef<(() => Promise<void>) | null>(null);

  // A start still running when the page is left is not aborted: its answer is awaited and, being stale, its browser is
  // closed at once (an aborted request would leave a started browser running until its time limit).
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  const submit = async (raw: string) => {
    const parsed = parseTargetUrl(raw.trim());
    if (!parsed.ok) { setInputError(parsed.error); return; }
    setInputError('');
    const id = ++seq.current;
    const url = parsed.value.lookupUrl;
    setActivity([]);
    setFinalAnalysis({ status: 'pending', result: null });
    setEnded(false);
    setRun({ kind: 'starting', id, url });
    // A new URL ends the running session first, so this client's one-live-browser slot is free for the new one.
    if (closeLive.current) await closeLive.current();
    startLive(url, { raw: flags.raw }).then((result) => {
      if (!mounted.current || seq.current !== id) {
        // Stale (a newer URL was submitted, or the page was left): never shown, and its browser is closed now.
        if (result.handle) void endSession(result.handle);
        return;
      }
      if (result.quota) setQuota(result.quota);
      const d = liveDeadlines(result);
      const live = result.status === 'captured' && result.handle && isBrowserlessLiveUrl(result.liveUrl)
        ? { liveUrl: result.liveUrl, handle: result.handle, expiresAt: d.expiresAt, linkExpiresAt: d.linkExpiresAt, startedAt: result.receivedAt }
        : null;
      if (!live) setEnded(true);
      setRun({ kind: 'done', id, url, result, live });
    }, (e) => {
      if (!mounted.current || seq.current !== id) return;
      setRun({ kind: 'error', id, url, error: e instanceof ApiClientError ? e : new ApiClientError('The sandbox could not be started.', 'UNKNOWN', 0) });
    });
  };

  const onActivity = useCallback((a: LiveActivity) => setActivity((list) => [...list, a].slice(-100)), []);
  const onFinal = useCallback((r: SandboxCaptureResult | null) => setFinalAnalysis({ status: 'done', result: r }), []);
  const onEnded = useCallback(() => setEnded(true), []);

  const result = run.kind === 'done' ? run.result : null;
  const first = result?.analysis ?? null;

  return (
    <div className="max-w-5xl">
      <PageHeader icon="lock" title="URL Sandbox" blurb="Open a link in an isolated remote browser for up to 2 minutes, browse it live, and get Spectrix's page analysis from the same session." badge={<Badge tone="warn">active visit</Badge>} />

      <form className="mb-4 flex flex-wrap items-start gap-2" onSubmit={(e) => { e.preventDefault(); void submit(input); }}>
        <label className="min-w-0 flex-1">
          <span className="sr-only">URL</span>
          <input value={input} onChange={(e) => setInput(e.target.value)} placeholder="https://example.com/login  or  hxxps://evil[.]example[.]com/x" autoComplete="off" spellCheck={false}
            className="h-10 w-full rounded-lg border border-line2 bg-bg2 px-3 font-mono text-sm text-fg placeholder:text-faint focus:border-teal/60 focus:outline-none" />
          {inputError && <span role="alert" className="mt-1 block text-xs text-rose">{inputError}</span>}
        </label>
        <button type="submit" className={`${btnPrimary} h-10`} disabled={run.kind === 'starting' || !input.trim()}><Icon name="eye" size={14} /> Open in sandbox</button>
        <Quota q={quota} />
      </form>

      <div className="mb-4 rounded-lg border border-amber/40 bg-amber/10 p-3 text-sm text-amber">
        <p className="font-medium">This actively visits the link, from a Browserless remote browser (never from your machine).</p>
        <ul className="mt-1 list-disc space-y-0.5 pl-5 text-[13px]">
          <li>Never enter real credentials or personal data in the sandbox.</li>
          <li>What Spectrix enforces: the starting URL and its server redirects are checked (public addresses only) before the browser opens it. What it cannot: once you click or type an address inside the live view, Browserless&rsquo;s browser goes wherever you send it. It runs in Browserless&rsquo;s network, not yours.</li>
          <li>One session lasts at most 2 minutes (about 4 Browserless units). Browserless keeps request logs for 8 hours on its Free plan.</li>
        </ul>
      </div>

      {run.kind === 'idle' && <Empty>Paste a link to open it in the sandbox. Defanged forms are accepted. For threat-feed verdicts without visiting the page, use <Link to="/url" className="text-teal hover:underline">URL Intelligence</Link>.</Empty>}
      {run.kind === 'starting' && <Card><p role="status" className="flex items-center gap-2 text-sm text-muted"><span className="size-3 animate-pulse rounded-full bg-teal" /> Starting the remote browser, loading and analysing the page… (up to about 40 seconds)</p></Card>}
      {run.kind === 'error' && <ErrorBox error={run.error} onRetry={() => void submit(run.url)} />}

      {run.kind === 'done' && result && (
        <div className="space-y-4">
          <p className="text-xs text-muted">Session for <span className="font-mono">{defang(run.url)}</span></p>
          {result.status !== 'captured' && <CaptureNotDone result={result} what="Sandbox session" />}
          {result.status === 'captured' && !run.live && result.reason && <CaptureNotDone result={{ status: 'failed', reason: result.reason }} what="Live view" />}
          {run.live && (
            <Card title="Live view">
              <LiveView key={run.id} live={run.live} onActivity={onActivity} onFinal={onFinal} onEnded={onEnded} closeRef={closeLive} />
            </Card>
          )}

          {first?.status === 'captured' && (
            <Card title="Analysis: page as first loaded">
              <CaptureView result={first} lookup={null} saveFlags={flags} onStored={() => setStoreKey((k) => k + 1)} activity={activity} state={resultState(first, 'First load')} />
            </Card>
          )}

          {run.live && (
            <Card title="Analysis: page at the end of the session">
              {finalAnalysis.status === 'pending' && <p className="text-sm text-muted">Taken on the same browser shortly before the session ends (or when you end it), as the page is then, after your clicks and navigation. Addresses are reduced to scheme, host and path.</p>}
              {finalAnalysis.status === 'done' && !finalAnalysis.result && <CaptureNotDone result={{ status: 'failed', reason: 'The browser did not return the page at the end of the session (it may have ended already).' }} what="Final re-analysis" />}
              {finalAnalysis.result && <CaptureView result={finalAnalysis.result} lookup={null} saveFlags={null} actions={false} state={resultState(finalAnalysis.result, 'End of session')} />}
            </Card>
          )}

          {activity.length > 0 && (
            <details className="text-sm" open>
              <summary className="cursor-pointer text-xs uppercase tracking-wider text-muted">Live session activity ({activity.length})</summary>
              <ol className="mt-2 space-y-1 text-xs">
                {activity.map((a, i) => <li key={i} className="font-mono text-muted">{a.at.slice(11, 19)} · {a.kind}{a.pageUrl ? ` · ${defang(a.pageUrl)}` : ''}{a.note ? ` · ${a.note}` : ''}{a.screenshot ? ' · screenshot' : ''}</li>)}
              </ol>
              <p className="mt-1 text-xs text-faint">Kept in this page only. It is added to the investigation if you open the graph.</p>
            </details>
          )}
          {ended && <button type="button" className={btnPrimary} onClick={() => void submit(run.url)}><Icon name="refresh" size={14} /> Start a new session for this URL</button>}
        </div>
      )}

      <div className="mt-4"><CaptureSettings flags={flags} onChange={refresh} refreshKey={storeKey} /></div>
    </div>
  );
}
