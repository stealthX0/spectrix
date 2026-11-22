/**
 * The interactive sandbox: a Browserless Live URL in an iframe. The page under investigation runs in Browserless's
 * browser; this frame only shows a video-like stream of it and forwards the analyst's clicks and keys.
 *
 * Isolation (docs.browserless.io/baas/monitor-sessions/embedding-live-url): the frame is cross-origin (a Browserless
 * host allowed only by frame-src in public/_headers), sandboxed to `allow-same-origin allow-scripts` as the viewer needs
 * and nothing more (no top navigation, popups, forms or downloads), and shares no cookies or storage with Spectrix.
 * The Live URL is a bearer link: it lives in this component's memory only.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import { Badge } from '../../components/ui';
import { Icon } from '../../components/icons';
import { dmyTimeLocal } from '../../../shared/dates';
import { LIVE_FINISH_EARLY_MS, LIVE_WARN_MS, isBrowserlessLiveUrl } from '../../../shared/sandbox';
import type { SandboxQuota, SandboxScreenshot } from '../../../shared/pageCapture';
import { btn, btnPrimary, Indicator } from './common';
import { cleanActivity, cleanShot, endOnUnload, endSession, liveDeadlines, startLive, takeSnapshot, type LiveActivity } from './sandboxApi';

export type { LiveActivity };

type Phase = { kind: 'starting' } | { kind: 'live' } | { kind: 'ended'; why: string } | { kind: 'error'; why: string } | { kind: 'wait'; until: number; why: string };

const mmss = (ms: number) => {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
};

export function LiveView({ from, onActivity, onQuota, onRestart }: {
  from: { handle: string } | { q: string };
  onActivity: (a: LiveActivity) => void;
  onQuota: (q: SandboxQuota) => void;
  onRestart: () => void;
}) {
  const [phase, setPhase] = useState<Phase>({ kind: 'starting' });
  const [liveUrl, setLiveUrl] = useState<string | null>(null);
  const [expiresAt, setExpiresAt] = useState<number | null>(null);
  const [linkExpiresAt, setLinkExpiresAt] = useState<number | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [lastShot, setLastShot] = useState<SandboxScreenshot | null>(null);
  const handle = useRef<string | null>(null);
  const startedAt = useRef<number>(Date.now());
  const frame = useRef<HTMLIFrameElement>(null);
  const finishing = useRef(false);

  const log = useCallback((kind: LiveActivity['kind'], pageUrl: string | null, note: string | null, screenshot: SandboxScreenshot | null = null) => {
    onActivity(cleanActivity({ at: new Date().toISOString(), kind, pageUrl, note, screenshot }));
  }, [onActivity]);

  // Start once. (Under React strict mode in development the first request is aborted; a browser it already started ends
  // at its keep-alive timeout.)
  useEffect(() => {
    const ctrl = new AbortController();
    startLive(from, ctrl.signal).then((r) => {
      if (r.quota) onQuota(r.quota);
      if (r.status === 'skipped' && r.retryAfter) {
        // This client's previous live browser is still running: a wait, not an error.
        setNow(Date.now());
        setPhase({ kind: 'wait', until: r.receivedAt + r.retryAfter * 1000, why: r.reason ?? 'A live sandbox from this client is still running.' });
        return;
      }
      if (r.status !== 'captured' || !isBrowserlessLiveUrl(r.liveUrl) || !r.handle) {
        setPhase({ kind: 'error', why: r.reason ?? 'The live view could not be started.' });
        log('error', null, r.reason ?? 'not started');
        return;
      }
      handle.current = r.handle;
      startedAt.current = r.receivedAt;
      // Deadlines on this device's clock, anchored to when the answer arrived (no server/device clock skew).
      const d = liveDeadlines(r);
      setLiveUrl(r.liveUrl);
      setExpiresAt(d.expiresAt);
      setLinkExpiresAt(d.linkExpiresAt);
      setNow(Date.now());
      setPhase({ kind: 'live' });
      log('started', null, `browser ends ${d.expiresAt ? dmyTimeLocal(new Date(d.expiresAt).toISOString()) : 'within 2 minutes'}`);
    }, (e) => {
      if (e instanceof DOMException && e.name === 'AbortError') return;
      setPhase({ kind: 'error', why: e instanceof Error ? e.message : 'The live view could not be started.' });
    });
    return () => ctrl.abort();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Close the remote browser when the tab closes or the component goes away.
  useEffect(() => {
    const onHide = () => { if (handle.current) endOnUnload(handle.current); };
    window.addEventListener('pagehide', onHide);
    return () => {
      window.removeEventListener('pagehide', onHide);
      if (handle.current) { void endSession(handle.current); handle.current = null; }
    };
  }, []);

  const snapshot = useCallback(async (final = false) => {
    if (!handle.current) return;
    setBusy(true);
    try {
      const r = await takeSnapshot(handle.current);
      if (r.handle) handle.current = r.handle;
      if (r.screenshot) setLastShot(cleanShot(r.screenshot));
      log('snapshot', r.pageUrl, final ? 'final screenshot before the session ended' : r.reason, r.screenshot);
    } catch (e) {
      log('error', null, e instanceof Error ? e.message : 'screenshot failed');
    } finally {
      setBusy(false);
    }
  }, [log]);

  const finish = useCallback(async (why: string, kind: 'ended' | 'expired') => {
    if (finishing.current) return;
    finishing.current = true;
    await snapshot(true);
    const h = handle.current;
    handle.current = null;
    const r = h ? await endSession(h) : { closed: false, reason: null };
    log(kind, null, `${why} · session lasted ${mmss(Date.now() - startedAt.current)}${r.closed ? '' : ` · ${r.reason ?? 'browser ends at its time limit'}`}`);
    setLiveUrl(null);
    setPhase({ kind: 'ended', why });
  }, [log, snapshot]);

  // Countdown, warning and automatic final capture shortly before the browser's hard limit.
  useEffect(() => {
    if (phase.kind !== 'live' && phase.kind !== 'wait') return;
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [phase.kind]);
  useEffect(() => {
    if (phase.kind === 'live' && expiresAt && expiresAt - now <= LIVE_FINISH_EARLY_MS) void finish('Time limit reached (Browserless Free sessions last 2 minutes)', 'expired');
  }, [now, expiresAt, phase.kind, finish]);

  // An iframe reports no errors from a cross-origin page; if it has not loaded after 15 s, say so.
  useEffect(() => {
    if (phase.kind !== 'live' || loaded) return;
    const t = setTimeout(() => { if (!loaded) setPhase((p) => (p.kind === 'live' ? { kind: 'error', why: 'The live view did not load. A network filter may block Browserless (HTTPS and WebSocket to the region host), or the link expired.' } : p)); }, 15_000);
    return () => clearTimeout(t);
  }, [phase.kind, loaded]);

  const left = expiresAt ? expiresAt - now : null;
  const linkLeft = linkExpiresAt ? linkExpiresAt - now : null;
  const warn = left !== null && left <= LIVE_WARN_MS;
  const waitLeft = phase.kind === 'wait' ? phase.until - now : null;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge tone="accent"><Icon name="lock" size={12} /> Isolated remote browser (Browserless)</Badge>
        {phase.kind === 'starting' && <Badge tone="info">starting…</Badge>}
        {phase.kind === 'live' && left !== null && <Badge tone={warn ? 'bad' : 'neutral'} title="When the remote browser is shut down"><Icon name="clock" size={12} /> {mmss(left)} left</Badge>}
        {phase.kind === 'live' && linkLeft !== null && linkLeft < (left ?? Infinity) && <span className="text-xs text-faint">view link valid {mmss(linkLeft)}</span>}
        {phase.kind === 'ended' && <Badge>ended</Badge>}
        {phase.kind === 'wait' && waitLeft !== null && <Badge tone="info" title="Your previous live browser is still running"><Icon name="clock" size={12} /> wait {waitLeft > 0 ? `${Math.ceil(waitLeft / 1000)} s` : 'over'}</Badge>}
        <span className="ml-auto flex flex-wrap gap-2">
          {phase.kind === 'live' && <button type="button" className={btn} disabled={busy} onClick={() => void snapshot()}><Icon name="eye" size={14} /> Screenshot</button>}
          {phase.kind === 'live' && <button type="button" className={btn} onClick={() => void finish('Ended by the analyst', 'ended')}><Icon name="x" size={14} /> End session</button>}
          {phase.kind === 'wait' && <button type="button" className={btnPrimary} disabled={(waitLeft ?? 0) > 0} onClick={onRestart}><Icon name="refresh" size={14} /> {(waitLeft ?? 0) > 0 ? `Try again in ${mmss(waitLeft!)}` : 'Try again'}</button>}
          {(phase.kind === 'ended' || phase.kind === 'error') && <button type="button" className={btnPrimary} onClick={onRestart}><Icon name="refresh" size={14} /> Start new session</button>}
        </span>
      </div>

      {warn && phase.kind === 'live' && <p role="alert" className="rounded-lg border border-amber/40 bg-amber/10 p-2 text-sm text-amber">The remote browser shuts down in {mmss(left!)}. A final screenshot is taken automatically.</p>}
      {phase.kind === 'wait' && <p role="status" className="rounded-lg border border-line bg-panel p-3 text-sm text-muted">{phase.why}. Only one live sandbox per client runs at a time; it ends on its own within 2 minutes, or when you end it.</p>}
      {phase.kind === 'error' && <p role="alert" className="rounded-lg border border-rose/40 bg-rose/10 p-3 text-sm text-rose">{phase.why}</p>}
      {phase.kind === 'ended' && <p className="text-sm text-muted">{phase.why}. The remote browser was closed.</p>}

      {phase.kind === 'live' && liveUrl && (
        <div className="space-y-2">
          <button type="button" className="text-xs text-teal hover:underline" onClick={() => frame.current?.focus()}>Give the remote browser keyboard focus</button>
          <div className="h-[560px] overflow-hidden rounded-xl border-2 border-amber/40 bg-black">
            <iframe
              ref={frame}
              src={liveUrl}
              title="Isolated remote browser (Browserless live view)"
              sandbox="allow-same-origin allow-scripts"
              allow="clipboard-read; clipboard-write"
              referrerPolicy="no-referrer"
              className="h-full w-full border-0"
              onLoad={() => setLoaded(true)}
            />
          </div>
          <p className="text-xs text-faint">You are controlling a browser on Browserless&rsquo;s servers, not your own. Do not type real credentials or personal data. Downloads stay on the remote browser; file uploads from your computer are switched off.</p>
        </div>
      )}

      {lastShot && (
        <figure className="space-y-1">
          <img src={lastShot.dataUri} alt="Latest screenshot of the remote browser" className="max-h-72 rounded-lg border border-line" />
          {lastShot.pageUrl && <figcaption className="text-xs text-faint"><Indicator value={lastShot.pageUrl} /></figcaption>}
        </figure>
      )}
    </div>
  );
}
