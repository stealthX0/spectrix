/**
 * The interactive sandbox: a Browserless Live URL in an iframe. The page under investigation runs in Browserless's
 * browser; this frame only shows a video-like stream of it and forwards the analyst's clicks and keys.
 *
 * Isolation (docs.browserless.io/baas/monitor-sessions/embedding-live-url): the frame is cross-origin (a Browserless
 * host allowed only by frame-src in public/_headers), sandboxed to `allow-same-origin allow-scripts` as the viewer needs
 * and nothing more (no top navigation, popups, forms or downloads), and shares no cookies or storage with Spectrix.
 * The Live URL is a bearer link: it lives in this component's memory only.
 */
import { useCallback, useEffect, useRef, useState, type MutableRefObject } from 'react';
import { Badge } from '../ui';
import { Icon } from '../icons';
import { dmyTimeLocal } from '../../../shared/dates';
import { LIVE_FINISH_EARLY_MS, LIVE_WARN_MS, isBrowserlessLiveUrl } from '../../../shared/sandbox';
import type { SandboxCaptureResult, SandboxScreenshot } from '../../../shared/pageCapture';
import { btn, Indicator } from './common';
import { cleanActivity, cleanShot, endOnUnload, endSession, takeSnapshot, type LiveActivity } from './sandboxApi';

export type { LiveActivity };

/** A session the URL Sandbox has started: the Live URL, the sealed handle and the deadlines on this device's clock. */
export interface StartedLive { liveUrl: string; handle: string; expiresAt: number | null; linkExpiresAt: number | null; startedAt: number }

type Phase = { kind: 'live' } | { kind: 'ended'; why: string } | { kind: 'error'; why: string };

const mmss = (ms: number) => {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
};

/**
 * The interactive view of one running sandbox browser. It never starts a browser itself: the URL Sandbox page starts
 * the session (analysis + Live URL from one browser) and hands it here. At the end (deadline, "End session") it takes a
 * final screenshot and re-analysis of the page on the same browser, then closes it; unmounting (a new URL, leaving the
 * page) and closing the tab close it too.
 */
export function LiveView({ live, onActivity, onFinal, onEnded, closeRef }: {
  live: StartedLive;
  /** Set to a function that closes this browser now (the page calls it before starting another session). */
  closeRef?: MutableRefObject<(() => Promise<void>) | null>;
  onActivity: (a: LiveActivity) => void;
  /** The final re-analysis of the page as it is at the end (null when it could not be taken). */
  onFinal: (analysis: SandboxCaptureResult | null) => void;
  onEnded: () => void;
}) {
  const [phase, setPhase] = useState<Phase>(() => (isBrowserlessLiveUrl(live.liveUrl) ? { kind: 'live' } : { kind: 'error', why: 'The live view link was not usable.' }));
  const [now, setNow] = useState(() => Date.now());
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [lastShot, setLastShot] = useState<SandboxScreenshot | null>(null);
  const handle = useRef<string | null>(live.handle);
  const frame = useRef<HTMLIFrameElement>(null);
  const finishing = useRef(false);
  const { expiresAt, linkExpiresAt } = live;

  const log = useCallback((kind: LiveActivity['kind'], pageUrl: string | null, note: string | null, screenshot: SandboxScreenshot | null = null) => {
    onActivity(cleanActivity({ at: new Date().toISOString(), kind, pageUrl, note, screenshot }));
  }, [onActivity]);

  const logged = useRef(false);
  useEffect(() => {
    if (logged.current) return;
    logged.current = true;
    log('started', null, `browser ends ${expiresAt ? dmyTimeLocal(new Date(expiresAt).toISOString()) : 'within 2 minutes'}`);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Close the remote browser when the tab closes or the component goes away (new URL, leaving the page). The unmount
  // close is deferred one tick and cancelled by a remount, so React StrictMode's simulated unmount does not end it.
  const pendingClose = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (pendingClose.current) { clearTimeout(pendingClose.current); pendingClose.current = null; }
    const onHide = () => { if (handle.current) endOnUnload(handle.current); };
    window.addEventListener('pagehide', onHide);
    const closeNow = async () => {
      const h = handle.current;
      handle.current = null;
      if (h) await endSession(h);
    };
    if (closeRef) closeRef.current = closeNow;
    return () => {
      window.removeEventListener('pagehide', onHide);
      if (closeRef?.current === closeNow) closeRef.current = null;
      pendingClose.current = setTimeout(() => { pendingClose.current = null; void closeNow(); }, 0);
    };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const snapshot = useCallback(async (final = false) => {
    if (!handle.current) return;
    setBusy(true);
    try {
      const r = await takeSnapshot(handle.current, { analyse: final });
      if (r.handle) handle.current = r.handle;
      if (r.screenshot) setLastShot(cleanShot(r.screenshot));
      log('snapshot', r.pageUrl, final ? 'final screenshot before the session ended' : r.reason, r.screenshot);
      if (final) {
        onFinal(r.analysis ?? null);
        log(r.analysis ? 'analysed' : 'error', r.pageUrl, r.analysis ? 'page re-analysed as it was at the end' : `final re-analysis not available${r.reason ? `: ${r.reason}` : ''}`);
      }
    } catch (e) {
      log('error', null, e instanceof Error ? e.message : 'screenshot failed');
      if (final) onFinal(null);
    } finally {
      setBusy(false);
    }
  }, [log, onFinal]);

  const finish = useCallback(async (why: string, kind: 'ended' | 'expired') => {
    if (finishing.current) return;
    finishing.current = true;
    await snapshot(true);
    const h = handle.current;
    handle.current = null;
    const r = h ? await endSession(h) : { closed: false, reason: null };
    log(kind, null, `${why} · session lasted ${mmss(Date.now() - live.startedAt)}${r.closed ? ' · browser closed' : ` · ${r.reason ?? 'browser ends at its time limit'}`}`);
    setPhase({ kind: 'ended', why });
    onEnded();
  }, [log, snapshot, live.startedAt, onEnded]);

  // Countdown, warning and the automatic final screenshot and re-analysis shortly before the browser's hard limit.
  useEffect(() => {
    if (phase.kind !== 'live') return;
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [phase.kind]);
  useEffect(() => {
    if (phase.kind === 'live' && expiresAt && expiresAt - now <= LIVE_FINISH_EARLY_MS) void finish('Time limit reached (Browserless Free sessions last 2 minutes)', 'expired');
  }, [now, expiresAt, phase.kind, finish]);

  // An iframe reports no errors from a cross-origin page; if it has not loaded after 15 s, say so (the session still
  // runs to its end, where it is re-analysed and closed).
  useEffect(() => {
    if (phase.kind !== 'live' || loaded) return;
    const t = setTimeout(() => { if (!loaded) setPhase((p) => (p.kind === 'live' ? { kind: 'error', why: 'The live view did not load. A network filter may block Browserless (HTTPS and WebSocket to the region host), or the link expired. The browser is still closed at the end of the session.' } : p)); }, 15_000);
    return () => clearTimeout(t);
  }, [phase.kind, loaded]);
  // A live view that failed to load still ends on time: the final re-analysis and the close run at the deadline.
  useEffect(() => {
    if (phase.kind !== 'error' || !expiresAt) return;
    const t = setTimeout(() => void finish('Time limit reached', 'expired'), Math.max(0, expiresAt - LIVE_FINISH_EARLY_MS - Date.now()));
    return () => clearTimeout(t);
  }, [phase.kind, expiresAt, finish]);

  const left = expiresAt ? expiresAt - now : null;
  const linkLeft = linkExpiresAt ? linkExpiresAt - now : null;
  const warn = left !== null && left <= LIVE_WARN_MS;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge tone="accent"><Icon name="lock" size={12} /> Isolated remote browser (Browserless)</Badge>
        {phase.kind === 'live' && left !== null && <Badge tone={warn ? 'bad' : 'neutral'} title="When the remote browser is shut down"><Icon name="clock" size={12} /> {mmss(left)} left</Badge>}
        {phase.kind === 'live' && linkLeft !== null && linkLeft < (left ?? Infinity) && <span className="text-xs text-faint">view link valid {mmss(linkLeft)}</span>}
        {phase.kind === 'ended' && <Badge>ended</Badge>}
        <span className="ml-auto flex flex-wrap gap-2">
          {phase.kind === 'live' && <button type="button" className={btn} disabled={busy} onClick={() => void snapshot()}><Icon name="eye" size={14} /> Screenshot</button>}
          {(phase.kind === 'live' || phase.kind === 'error') && <button type="button" className={btn} disabled={finishing.current} onClick={() => void finish('Ended by the analyst', 'ended')}><Icon name="x" size={14} /> End session</button>}
        </span>
      </div>

      {warn && phase.kind === 'live' && <p role="alert" className="rounded-lg border border-amber/40 bg-amber/10 p-2 text-sm text-amber">The remote browser shuts down in {mmss(left!)}. A final screenshot and re-analysis of the page are taken automatically.</p>}
      {phase.kind === 'error' && <p role="alert" className="rounded-lg border border-rose/40 bg-rose/10 p-3 text-sm text-rose">{phase.why}</p>}
      {phase.kind === 'ended' && <p className="text-sm text-muted">{phase.why}. The remote browser was closed.</p>}

      {phase.kind === 'live' && (
        <div className="space-y-2">
          <button type="button" className="text-xs text-teal hover:underline" onClick={() => frame.current?.focus()}>Give the remote browser keyboard focus</button>
          <div className="h-[560px] overflow-hidden rounded-xl border-2 border-amber/40 bg-black">
            <iframe
              ref={frame}
              src={live.liveUrl}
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
