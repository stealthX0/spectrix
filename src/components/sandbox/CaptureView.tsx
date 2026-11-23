/**
 * One sandbox result as both pages show it: the state it is from, the verdict with the page findings, CaptureResults,
 * and the actions (investigation graph, Markdown summary, save screenshot). Used by URL Intelligence (automatic capture)
 * and by the URL Sandbox (first load and final re-analysis). Captured content is only ever rendered as text.
 */
import { useEffect, useMemo, useState } from 'react';
import { Badge } from '../ui';
import { Icon } from '../icons';
import { navigate } from '../../lib/router';
import { dmyTimeLocal } from '../../../shared/dates';
import { browserGraphStore, handOffInvestigation, newInvestigationId, saveInvestigation } from '../../lib/graphStore';
import { SAVE_MESSAGES, browserCaptureStore, saveCapture, saveRawHtml, saveScreenshot } from '../../lib/captureStore';
import { combinedAssessment } from '../../../shared/pageAnalysis';
import { conclusiveOf } from '../../../shared/conclusive';
import { captureMarkdown, newCaptureId, toCaptureRecord } from '../../../shared/captureRecord';
import type { SandboxCaptureResult, SandboxQuota } from '../../../shared/pageCapture';
import type { UrlLookup } from '../../../shared/types';
import { CaptureResults } from './CaptureResults';
import { markSaved } from './CaptureSettings';
import { btn, btnPrimary, Indicator, small } from './common';
import { captureInvestigation, liveActivitySteps, type LiveActivity } from './sandboxApi';

const VERDICT_TONE = { malicious: 'bad', suspicious: 'warn', no_detections: 'neutral', unknown: 'info' } as const;
const VERDICT_LABEL = { malicious: 'Malicious', suspicious: 'Suspicious', no_detections: 'No detections', unknown: 'Not assessed' } as const;

export function Quota({ q }: { q: SandboxQuota | null }) {
  if (!q || q.remaining === null || q.limit === null) return null;
  return <Badge tone={q.remaining <= 4 ? 'warn' : 'neutral'} title="Estimated Browserless units left today in Spectrix's own budget (the Free plan has 1,000 a month)">{q.remaining} of {q.limit} sandbox units left today</Badge>;
}

/** A result that is not a capture: skipped (limit, budget, not configured), busy or failed. Never shown as clean. */
export function CaptureNotDone({ result, what, onRetry }: { result: SandboxCaptureResult | { status: SandboxCaptureResult['status']; reason: string | null }; what: string; onRetry?: () => void }) {
  const tone = result.status === 'busy' ? 'border-amber/40 bg-amber/10 text-amber' : result.status === 'failed' ? 'border-rose/40 bg-rose/10 text-rose' : 'border-line bg-bg2 text-muted';
  const title = result.status === 'busy' ? 'Sandbox busy' : result.status === 'failed' ? `${what} failed` : `${what} skipped`;
  return (
    <div role="status" className={`rounded-lg border p-3 text-sm ${tone}`}>
      <p><span className="font-medium">{title}</span>{result.reason ? `: ${result.reason}` : ''}</p>
      {onRetry && <button type="button" className={`${small} mt-2`} onClick={onRetry}><Icon name="refresh" size={12} /> Re-run capture</button>}
    </div>
  );
}

/** Which page state a result describes: when, and the page address reduced to scheme + host + path. */
export function StateLine({ label, at, pageUrl }: { label: string; at: string; pageUrl: string | null }) {
  return (
    <p className="flex flex-wrap items-center gap-2 text-xs text-muted">
      <Badge tone="info">{label}</Badge>
      <span className="font-mono">{dmyTimeLocal(at)}</span>
      {pageUrl && <Indicator value={pageUrl} max={80} />}
    </p>
  );
}

export function CaptureView({ result, lookup, saveFlags, onStored, activity = [], actions = true, state }: {
  result: SandboxCaptureResult;
  /** The URL lookup this capture belongs to (URL Intelligence); null in the URL Sandbox, which has no lookup. */
  lookup: UrlLookup | null;
  /** The storage switches; null for results that are never stored (the final re-analysis). */
  saveFlags: { save: boolean; raw: boolean } | null;
  onStored?: () => void;
  /** Live-session events, added to the investigation as steps. */
  activity?: LiveActivity[];
  actions?: boolean;
  state?: { label: string; at: string; pageUrl: string | null };
}) {
  const [saved, setSaved] = useState<{ id: string | null; note: string }>({ id: null, note: '' });
  const [note, setNote] = useState('');

  // Saving follows the switch: off by default, derived data only (and raw HTML only with its own switch). Once per result.
  useEffect(() => {
    setSaved({ id: null, note: '' });
    setNote('');
    if (!saveFlags?.save || result.status !== 'captured') return;
    let live = true;
    const id = newCaptureId(Date.now());
    void saveCapture(result, { store: browserCaptureStore, id, now: Date.now() }).then(async (r) => {
      if (!live) return;
      if (!r.ok) { setSaved({ id: null, note: SAVE_MESSAGES[r.reason] }); return; }
      markSaved(true);
      let text = 'Capture details saved on this device.';
      if (saveFlags.raw && result.rawHtml !== null) {
        const h = await saveRawHtml(id, result.rawHtml, { store: browserCaptureStore });
        text += h.ok ? ' Raw HTML saved.' : ` Raw HTML: ${SAVE_MESSAGES[h.reason]}`;
      }
      if (live) setSaved({ id, note: text });
      onStored?.();
    });
    return () => { live = false; };
  }, [result]); // eslint-disable-line react-hooks/exhaustive-deps

  const assessed = useMemo(() => combinedAssessment(lookup ?? { signals: [], checked: 0, attempted: 0 }, result.signals, result.capture), [lookup, result]);
  const conclusive = useMemo(() => conclusiveOf(result.signals), [result]);

  const openGraph = async () => {
    const now = Date.now();
    const inv = captureInvestigation(lookup, result, now, newInvestigationId(now), saved.id);
    // The live session is evidence too: one step per event, the visited address reduced to host + path and defanged.
    inv.steps.push(...liveActivitySteps(activity, inv.seed.value, new Date(now).toISOString()));
    handOffInvestigation(inv);
    const stored = await saveInvestigation(inv, { store: browserGraphStore });
    setNote(stored ? '' : 'Opened in memory only (saving investigations is off or unavailable).');
    navigate(`/investigate/${encodeURIComponent(inv.id)}`);
  };

  const copyMarkdown = async () => {
    const rec = toCaptureRecord(result, saved.id ?? newCaptureId(Date.now()), new Date().toISOString());
    if (!rec) return;
    try { await navigator.clipboard.writeText(captureMarkdown(rec)); setNote('Markdown summary copied (derived findings, defanged).'); } catch { setNote('The clipboard is not available.'); }
  };

  const saveShot = async () => {
    if (!result.screenshot || !saved.id) return;
    const r = await saveScreenshot(saved.id, result.screenshot, { store: browserCaptureStore });
    setSaved((s) => ({ ...s, note: r.ok ? 'Screenshot saved on this device.' : SAVE_MESSAGES[r.reason] }));
    onStored?.();
  };

  if (result.status !== 'captured' || !result.capture) return null;
  return (
    <div className="space-y-4">
      {state && <StateLine {...state} />}
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-line bg-bg2/60 p-3">
        <span className="text-xs uppercase tracking-wider text-faint">{lookup ? 'Verdict with the capture' : 'Verdict from the page analysis'}</span>
        <Badge tone={VERDICT_TONE[assessed.verdict]}>{VERDICT_LABEL[assessed.verdict]}</Badge>
        <span className="text-xs text-muted">risk score {assessed.score}/100{lookup ? ` (lookup alone: ${lookup.score})` : ''}</span>
        <p className="w-full text-sm">{assessed.summary}</p>
        {conclusive.length > 0 && (
          <div className="w-full text-sm">
            {conclusive.map((c) => (
              <p key={c.technique} className="font-medium text-rose">Conclusive: {c.name}. Signals {c.signals.map((x) => x.key).join(', ')} all matched on the page; this verdict comes from page evidence, not from a threat feed.</p>
            ))}
          </div>
        )}
        <p className="w-full text-xs text-faint">Page findings are Spectrix&rsquo;s own analysis: they can make a URL suspicious, never malicious on their own, except for a conclusive combination (a short, fixed list of techniques where every required signal matched on the same page). Nothing on the page (logos, &ldquo;verified&rdquo; badges, &ldquo;this site is safe&rdquo;) can lower the score.{lookup ? '' : ' No threat-feed lookup is part of this verdict: check the URL in URL Intelligence for that.'}</p>
      </div>
      <CaptureResults result={result} />
      {actions && (
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" className={btnPrimary} onClick={() => void openGraph()}><Icon name="network" size={14} /> Open in investigation graph</button>
          <button type="button" className={btn} onClick={() => void copyMarkdown()}><Icon name="copy" size={14} /> Copy Markdown summary</button>
          {saved.id && result.screenshot && <button type="button" className={btn} onClick={() => void saveShot()}><Icon name="file" size={14} /> Save screenshot</button>}
        </div>
      )}
      {(saved.note || note) && <p role="status" aria-live="polite" className="text-xs text-muted">{[saved.note, note].filter(Boolean).join(' ')}</p>}
    </div>
  );
}
