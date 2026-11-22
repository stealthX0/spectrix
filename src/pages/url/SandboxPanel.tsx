/**
 * URL sandbox: an opt-in second step on the URL Intelligence page. First an automated capture (a short Browserless
 * session, analysed in memory), then, if the analyst wants it, the interactive live view on the same browser.
 * Nothing here is stored unless the analyst switched storage on (CaptureSettings).
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Badge, Card, ErrorBox } from '../../components/ui';
import { Icon } from '../../components/icons';
import { navigate } from '../../lib/router';
import { useAction } from '../../lib/hooks';
import { browserGraphStore, handOffInvestigation, newInvestigationId, saveInvestigation } from '../../lib/graphStore';
import { SAVE_MESSAGES, browserCaptureStore, saveCapture, saveRawHtml, saveScreenshot } from '../../lib/captureStore';
import { combinedAssessment } from '../../../shared/pageAnalysis';
import { captureMarkdown, newCaptureId, toCaptureRecord } from '../../../shared/captureRecord';
import { defang } from '../../../shared/domain';
import type { SandboxCaptureResult, SandboxQuota } from '../../../shared/pageCapture';
import type { UrlLookup } from '../../../shared/types';
import { CaptureResults } from './CaptureResults';
import { CaptureSettings, markSaved, useCaptureFlags } from './CaptureSettings';
import { LiveView, type LiveActivity } from './LiveView';
import { btn, btnPrimary, small } from './common';
import { captureInvestigation, endOnUnload, endSession, liveActivitySteps, liveButtonText, startCapture, type Received } from './sandboxApi';
import { keptClock, keptStatus } from '../../../shared/sandbox';

const VERDICT_TONE = { malicious: 'bad', suspicious: 'warn', no_detections: 'neutral', unknown: 'info' } as const;
const VERDICT_LABEL = { malicious: 'Malicious', suspicious: 'Suspicious', no_detections: 'No detections', unknown: 'Not assessed' } as const;

function Quota({ q }: { q: SandboxQuota | null }) {
  if (!q || q.remaining === null || q.limit === null) return null;
  return <Badge tone={q.remaining <= 4 ? 'warn' : 'neutral'} title="Estimated Browserless units left today in Spectrix's own budget (the Free plan has 1,000 a month)">{q.remaining} of {q.limit} sandbox units left today</Badge>;
}

export function SandboxPanel({ lookup }: { lookup: UrlLookup }) {
  const [consent, setConsent] = useState(false);
  const [keep, setKeep] = useState(true);
  const { flags, refresh } = useCaptureFlags();
  const cap = useAction((q: string, signal: AbortSignal) => startCapture(q, { keep, raw: flags.raw }, signal));
  const [live, setLive] = useState<{ key: number; from: { handle: string } | { q: string } } | null>(null);
  const [activity, setActivity] = useState<LiveActivity[]>([]);
  const [quota, setQuota] = useState<SandboxQuota | null>(null);
  const [saved, setSaved] = useState<{ id: string | null; note: string }>({ id: null, note: '' });
  const [storeKey, setStoreKey] = useState(0);
  const [graphNote, setGraphNote] = useState('');
  const kept = useRef<string | null>(null);
  const result: Received<SandboxCaptureResult> | null = cap.data;
  // The kept browser's countdown on this device's clock, anchored to when the capture answer arrived.
  const clock = useMemo(() => (result?.kept ? keptClock(result.kept, result.receivedAt) : null), [result]);
  const [now, setNow] = useState(() => Date.now());
  const status = clock ? keptStatus(clock, now) : null;
  // Ticks only while the kept browser is on offer; once it closes the button text no longer changes.
  const ticking = !!clock && !live && !!status && now <= status.closeAt + 500;
  useEffect(() => {
    if (!ticking) return;
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [ticking]);

  // A new URL starts from nothing: results, live view and activity of the previous one are dropped.
  useEffect(() => {
    cap.reset();
    setLive(null);
    setActivity([]);
    setSaved({ id: null, note: '' });
    setGraphNote('');
  }, [lookup.lookupUrl]); // eslint-disable-line react-hooks/exhaustive-deps

  // A browser kept for the live view but not used is closed when its window passes or the panel goes away.
  // Also closed when the result is replaced (another URL, "Back", a new capture) and, with a keepalive request, when the
  // tab is closed; once handed to the live view, kept.current is null and LiveView owns closing it.
  useEffect(() => {
    const handle = result?.kept?.handle ?? null;
    kept.current = handle;
    if (result?.quota) setQuota(result.quota);
    if (!handle || !result?.kept) return;
    const release = () => { if (kept.current === handle) { void endSession(handle); kept.current = null; } };
    // Closed at the same moment the button stops offering it (keptStatus.closeAt), on this device's clock.
    const closeAt = keptStatus(keptClock(result.kept, result.receivedAt), Date.now()).closeAt;
    const t = setTimeout(release, Math.max(0, closeAt - Date.now()));
    const onHide = () => { if (kept.current === handle) endOnUnload(handle); };
    window.addEventListener('pagehide', onHide);
    return () => {
      clearTimeout(t);
      window.removeEventListener('pagehide', onHide);
      release();
    };
  }, [result]);

  // Saving follows the switch: off by default, derived data only (and raw HTML only with its own switch).
  useEffect(() => {
    if (!result || result.status !== 'captured' || !flags.save) return;
    const id = newCaptureId(Date.now());
    void saveCapture(result, { store: browserCaptureStore, id, now: Date.now() }).then(async (r) => {
      if (!r.ok) { setSaved({ id: null, note: SAVE_MESSAGES[r.reason] }); return; }
      markSaved(true);
      let note = 'Capture details saved on this device.';
      if (flags.raw && result.rawHtml !== null) {
        const h = await saveRawHtml(id, result.rawHtml, { store: browserCaptureStore });
        note += h.ok ? ' Raw HTML saved.' : ` Raw HTML: ${SAVE_MESSAGES[h.reason]}`;
      }
      setSaved({ id, note });
      setStoreKey((k) => k + 1);
    });
  }, [result]); // eslint-disable-line react-hooks/exhaustive-deps

  const combined = useMemo(() => (result?.status === 'captured' ? combinedAssessment(lookup, result.signals, result.capture) : null), [lookup, result]);

  const openLive = () => {
    // Only hand over a kept browser that is still usable; one past its window is closed and a new browser started.
    const usable = !!clock && keptStatus(clock, Date.now()).usable;
    const handle = usable ? kept.current : null;
    if (!handle && kept.current) void endSession(kept.current);
    kept.current = null; // handed to the live view, which now owns closing it
    setLive({ key: Date.now(), from: handle ? { handle } : { q: lookup.lookupUrl } });
  };
  const liveText = liveButtonText(status && result?.kept ? { status, elapsedMs: result.kept.elapsedMs } : null);
  const onActivity = useCallback((a: LiveActivity) => setActivity((list) => [...list, a].slice(-100)), []);

  const openGraph = async () => {
    if (!result) return;
    const now = Date.now();
    const inv = captureInvestigation(lookup, result, now, newInvestigationId(now), saved.id);
    const at = new Date(now).toISOString();
    // The live session is evidence too: one step per event, the visited address reduced to host + path and defanged.
    inv.steps.push(...liveActivitySteps(activity, lookup.url, at));
    handOffInvestigation(inv);
    const stored = await saveInvestigation(inv, { store: browserGraphStore });
    setGraphNote(stored ? '' : 'Opened in memory only (saving investigations is off or unavailable).');
    navigate(`/investigate/${encodeURIComponent(inv.id)}`);
  };

  const copyMarkdown = async () => {
    if (!result) return;
    const rec = toCaptureRecord(result, saved.id ?? newCaptureId(Date.now()), new Date().toISOString());
    if (!rec) return;
    try { await navigator.clipboard.writeText(captureMarkdown(rec)); setGraphNote('Markdown summary copied (derived findings and hashes, defanged).'); } catch { setGraphNote('The clipboard is not available.'); }
  };

  const saveShot = async () => {
    if (!result?.screenshot || !saved.id) return;
    const r = await saveScreenshot(saved.id, result.screenshot, { store: browserCaptureStore });
    setSaved((s) => ({ ...s, note: r.ok ? 'Screenshot saved on this device.' : SAVE_MESSAGES[r.reason] }));
    setStoreKey((k) => k + 1);
  };

  return (
    <Card title="Sandbox: render and browse in an isolated remote browser" action={<Quota q={quota} />}>
      <div className="space-y-4">
        {!result && cap.status !== 'loading' && (
          <div className="space-y-3">
            <div className="rounded-lg border border-amber/40 bg-amber/10 p-3 text-sm text-amber">
              <p className="font-medium">This actively visits the link.</p>
              <ul className="mt-1 list-disc space-y-0.5 pl-5 text-[13px]">
                <li>It can trigger one-time or recipient-specific links, and the site owner may see a visit from a Browserless datacenter. The Spectrix server also requests the link once to check its redirects.</li>
                <li>Browserless keeps request logs for its own service (searchable for 8 hours on the Free plan, per its docs). The page content is not stored by Spectrix unless you switch storage on.</li>
                <li>Never enter real credentials or personal data in the sandbox.</li>
              </ul>
            </div>
            <label className="flex cursor-pointer items-start gap-2 text-sm">
              <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} className="mt-1 accent-teal" />
              <span>I understand that this visits the link from a remote browser.</span>
            </label>
            <label className="flex cursor-pointer items-start gap-2 text-sm">
              <input type="checkbox" checked={keep} onChange={(e) => setKeep(e.target.checked)} className="mt-1 accent-teal" />
              <span>Keep the browser open briefly so the live view can take over without visiting the link again
                <span className="block text-xs text-faint">Uses about 1 extra unit; the browser closes by itself after 45 seconds if you do not open the live view.</span>
              </span>
            </label>
            <button type="button" className={btnPrimary} disabled={!consent} onClick={() => void cap.run(lookup.lookupUrl)}><Icon name="eye" size={14} /> Capture and analyse the page</button>
          </div>
        )}

        {cap.status === 'loading' && <p className="flex items-center gap-2 text-sm text-muted"><span className="size-3 animate-pulse rounded-full bg-teal" /> Rendering the page in the remote browser (up to about 40 seconds)…</p>}
        {cap.status === 'error' && cap.error && <ErrorBox error={cap.error} onRetry={() => void cap.run(lookup.lookupUrl)} />}

        {result && result.status !== 'captured' && (
          <div className={`rounded-lg border p-3 text-sm ${result.status === 'busy' ? 'border-amber/40 bg-amber/10 text-amber' : result.status === 'failed' ? 'border-rose/40 bg-rose/10 text-rose' : 'border-line bg-bg2 text-muted'}`}>
            <p className="font-medium">{result.status === 'busy' ? 'Sandbox busy' : result.status === 'failed' ? 'Capture failed' : 'Sandbox not available'}</p>
            <p>{result.reason}</p>
            <button type="button" className={`${small} mt-2`} onClick={() => cap.reset()}>Back</button>
          </div>
        )}

        {result?.status === 'captured' && combined && (
          <>
            <div className="flex flex-wrap items-center gap-3 rounded-lg border border-line bg-bg2/60 p-3">
              <span className="text-xs uppercase tracking-wider text-faint">Verdict with the capture</span>
              <Badge tone={VERDICT_TONE[combined.verdict]}>{VERDICT_LABEL[combined.verdict]}</Badge>
              <span className="text-xs text-muted">risk score {combined.score}/100 (lookup alone: {lookup.score})</span>
              <p className="w-full text-sm">{combined.summary}</p>
              <p className="w-full text-xs text-faint">Page findings are Spectrix&rsquo;s own analysis: they can make a URL suspicious, never malicious on their own, and nothing on the page (logos, &ldquo;verified&rdquo; badges, &ldquo;this site is safe&rdquo;) can lower the score.</p>
            </div>
            <CaptureResults result={result} />
            <div className="flex flex-wrap items-center gap-2">
              <button type="button" className={btnPrimary} onClick={openLive} disabled={!!live} aria-describedby="live-open-detail"><Icon name="arrow" size={14} /> <span className="tabular-nums">{liveText.label}</span></button>
              <button type="button" className={btn} onClick={() => void openGraph()}><Icon name="network" size={14} /> Open in investigation graph</button>
              <button type="button" className={btn} onClick={() => void copyMarkdown()}><Icon name="copy" size={14} /> Copy Markdown summary</button>
              {saved.id && result.screenshot && <button type="button" className={btn} onClick={() => void saveShot()}><Icon name="file" size={14} /> Save screenshot</button>}
              <button type="button" className={small} onClick={() => { if (kept.current) { void endSession(kept.current); kept.current = null; } cap.reset(); setLive(null); }}>New capture</button>
            </div>
            {!live && <p id="live-open-detail" className={`text-xs ${liveText.same ? 'text-muted' : 'text-amber'}`}>{liveText.detail}</p>}
            {(saved.note || graphNote) && <p role="status" aria-live="polite" className="text-xs text-muted">{[saved.note, graphNote].filter(Boolean).join(' ')}</p>}
          </>
        )}

        {live && (
          <div className="space-y-3 border-t border-line pt-4">
            <LiveView key={live.key} from={live.from} onActivity={onActivity} onQuota={setQuota} onRestart={() => setLive({ key: Date.now(), from: { q: lookup.lookupUrl } })} />
            <p className="text-xs text-faint">What Spectrix enforces: the starting URL and its server redirects are checked (public addresses only) before the browser opens it. What it cannot: once you click or type an address inside the live view, Browserless&rsquo;s browser goes wherever you send it. It runs in Browserless&rsquo;s network, not yours, so it cannot reach your machine or your organisation&rsquo;s internal hosts.</p>
          </div>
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

        <CaptureSettings flags={flags} onChange={refresh} refreshKey={storeKey} />
      </div>
    </Card>
  );
}
