/**
 * The on-device storage switches for sandbox captures and the list of what is saved. Everything is off by default;
 * switching a store off stops new writes and offers to delete what it already holds.
 */
import { useCallback, useEffect, useState } from 'react';
import { Badge, Empty, fmtDate } from '../../components/ui';
import { readJSON, writeJSON } from '../../lib/storage';
import { defang } from '../../../shared/domain';
import { captureMarkdown } from '../../../shared/captureRecord';
import type { CaptureSummary } from '../../../shared/captureRecord';
import {
  CAPTURE_RAW_HTML_ENABLED_DEFAULT, CAPTURE_RAW_HTML_ENABLED_KEY, CAPTURE_SAVE_ENABLED_DEFAULT, CAPTURE_SAVE_ENABLED_KEY, browserCaptureStore, clearCaptures,
  clearRawHtml, deleteCapture, listCaptures, loadCapture, loadRawHtml, loadScreenshot, setCaptureSaveEnabled, setRawHtmlEnabled,
} from '../../lib/captureStore';
import { small } from './common';

/**
 * Set once something was saved, so the list can be shown (and cleared) after saving is switched off, without opening
 * IndexedDB, which would create an empty database, for an analyst who never switched saving on.
 */
export const CAPTURE_HAS_SAVED_KEY = 'spectrix.capture.has-saved';
export const markSaved = (on: boolean) => writeJSON(CAPTURE_HAS_SAVED_KEY, on);

export function useCaptureFlags() {
  const read = () => ({
    save: readJSON<boolean>(CAPTURE_SAVE_ENABLED_KEY, CAPTURE_SAVE_ENABLED_DEFAULT) === true,
    raw: readJSON<boolean>(CAPTURE_SAVE_ENABLED_KEY, CAPTURE_SAVE_ENABLED_DEFAULT) === true && readJSON<boolean>(CAPTURE_RAW_HTML_ENABLED_KEY, CAPTURE_RAW_HTML_ENABLED_DEFAULT) === true,
  });
  const [flags, setFlags] = useState(read);
  return { flags, refresh: () => setFlags(read()) };
}

/** Raw HTML as a .txt download (never text/html), with a warning header, through an explicit click only. */
function downloadRawHtml(id: string, html: string) {
  const header = '# SPECTRIX RAW PAGE HTML: HOSTILE CONTENT\n# Captured from a page under investigation. Do not open it in a browser, rename it to .html or paste it into tools that render HTML.\n\n';
  const blob = new Blob([header, html], { type: 'text/plain;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `spectrix-raw-html-${id}.txt`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

export function CaptureSettings({ flags, onChange, refreshKey }: { flags: { save: boolean; raw: boolean }; onChange: () => void; refreshKey: number }) {
  const [rows, setRows] = useState<CaptureSummary[]>([]);
  const [note, setNote] = useState('');
  const [askDelete, setAskDelete] = useState<null | 'all' | 'raw'>(null);
  const [view, setView] = useState<{ id: string; kind: 'html' | 'shot' | 'md'; text: string } | null>(null);
  const reload = useCallback(() => {
    if (!flags.save && readJSON<boolean>(CAPTURE_HAS_SAVED_KEY, false) !== true) { setRows([]); return; }
    void listCaptures(browserCaptureStore).then(setRows);
  }, [flags.save]);
  useEffect(() => { reload(); }, [reload, refreshKey]);

  const toggleSave = (on: boolean) => {
    setCaptureSaveEnabled(on);
    onChange();
    if (!on && rows.length) setAskDelete('all');
  };
  const toggleRaw = (on: boolean) => {
    setRawHtmlEnabled(on);
    onChange();
    if (!on && rows.some((r) => r.hasRawHtml)) setAskDelete('raw');
  };
  const doDelete = async () => {
    const ok = askDelete === 'raw' ? await clearRawHtml(browserCaptureStore) : await clearCaptures(browserCaptureStore);
    if (ok && askDelete === 'all') markSaved(false);
    setNote(ok ? (askDelete === 'raw' ? 'Saved raw HTML deleted.' : 'All saved captures deleted.') : 'This browser’s storage could not be changed.');
    setAskDelete(null);
    setView(null);
    reload();
  };
  const open = async (id: string, kind: 'html' | 'shot' | 'md') => {
    if (kind === 'html') {
      const t = await loadRawHtml(id, browserCaptureStore);
      setView(t === null ? null : { id, kind, text: t });
      if (t === null) setNote('The saved raw HTML could not be read (missing, damaged or over the size limit).');
    } else if (kind === 'shot') {
      const uri = await loadScreenshot(id, browserCaptureStore);
      setView(uri ? { id, kind, text: uri } : null);
      if (!uri) setNote('The saved screenshot could not be read.');
    } else {
      const rec = await loadCapture(id, browserCaptureStore);
      setView(rec ? { id, kind, text: captureMarkdown(rec) } : null);
    }
  };

  return (
    <details className="rounded-xl border border-line bg-panel/60">
      <summary className="cursor-pointer list-none px-4 py-2.5 text-sm font-medium focus-visible:outline focus-visible:outline-2 focus-visible:outline-teal">
        Capture storage <span className="text-xs font-normal text-muted">({flags.save ? `saving on, ${rows.length} on this device` : 'nothing is saved'})</span>
      </summary>
      <div className="space-y-3 border-t border-line p-4 text-sm">
        <p className="text-xs text-faint">By default nothing from a capture or a live session is stored anywhere: not on the Spectrix server and not in this browser. Results disappear when you reload. Browser storage is not encrypted: leave these off on a shared or unmanaged computer. Opening a capture in the investigation graph follows the separate &ldquo;Save investigations on this device&rdquo; setting.</p>
        <label className="flex cursor-pointer items-start gap-2">
          <input type="checkbox" checked={flags.save} onChange={(e) => toggleSave(e.target.checked)} className="mt-1 accent-teal" />
          <span>Save capture details on this device
            <span className="block text-xs text-faint">Derived data only: findings with short evidence snippets, hashes, form structure (action host and path, method, input types and names, hidden-field names; never values), contacted hosts, redirect chain, security-header and cookie-flag summary, script inventory (host, size, hash, flags; never source). Never the page HTML, full text, script source or anything typed in the live view. Screenshots only with the &ldquo;Save screenshot&rdquo; button.</span>
          </span>
        </label>
        <label className={`flex items-start gap-2 ${flags.save ? 'cursor-pointer' : 'opacity-50'}`}>
          <input type="checkbox" disabled={!flags.save} checked={flags.raw} onChange={(e) => toggleRaw(e.target.checked)} className="mt-1 accent-teal" />
          <span>Also keep raw page HTML on this device
            <span className="block text-xs text-amber">Warning: raw HTML is hostile content from the page under investigation. It is compressed, size-capped, shown only as escaped text, left out of every export, and downloadable only as .txt.</span>
          </span>
        </label>

        {askDelete && (
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-amber/40 bg-amber/10 p-2 text-xs text-amber">
            <span>{askDelete === 'raw' ? 'Saving raw HTML is off. Delete the raw HTML already saved?' : `Saving is off. Delete the ${rows.length} capture${rows.length === 1 ? '' : 's'} already saved?`}</span>
            <button type="button" className={small} onClick={() => void doDelete()}>Delete</button>
            <button type="button" className={small} onClick={() => setAskDelete(null)}>Keep</button>
          </div>
        )}

        {rows.length === 0 ? <Empty>No saved captures.</Empty> : (
          <ul className="space-y-2">
            {rows.map((r) => (
              <li key={r.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-bg2/60 p-2">
                {r.high > 0 ? <Badge tone="bad">{r.high} high</Badge> : <Badge>{r.findings} findings</Badge>}
                <span className="min-w-0 flex-1 truncate font-mono text-xs" title={defang(r.url)}>{defang(r.url)}</span>
                <span className="font-mono text-xs text-muted">{fmtDate(r.savedAt)}</span>
                <button type="button" className={small} onClick={() => void open(r.id, 'md')}>Summary</button>
                {r.hasScreenshot && <button type="button" className={small} onClick={() => void open(r.id, 'shot')}>Screenshot</button>}
                {r.hasRawHtml && <button type="button" className={small} onClick={() => void open(r.id, 'html')}>Raw HTML</button>}
                <button type="button" className={small} onClick={() => void deleteCapture(r.id, browserCaptureStore).then(reload)}>Delete</button>
              </li>
            ))}
          </ul>
        )}
        {rows.length > 0 && <button type="button" className={small} onClick={() => setAskDelete('all')}>Clear all</button>}
        <span role="status" aria-live="polite" className="block text-xs text-muted">{note}</span>

        {view?.kind === 'shot' && <img src={view.text} alt="Saved screenshot" className="max-h-96 rounded-lg border border-line" />}
        {view && view.kind !== 'shot' && (
          <div className="space-y-2">
            {view.kind === 'html' && <p className="text-xs text-amber">Hostile content, shown as escaped text. Nothing here is rendered or run.</p>}
            <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-bg2 p-3 font-mono text-[11px] text-muted">{view.text}</pre>
            {view.kind === 'html' && <button type="button" className={small} onClick={() => downloadRawHtml(view.id, view.text)}>Download as .txt</button>}
          </div>
        )}
      </div>
    </details>
  );
}
