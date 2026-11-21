import { useRef, useState } from 'react';
import { Icon } from '../../components/icons';
import { browserGraphStore, loadInvestigation, newInvestigationId, saveInvestigation } from '../../lib/graphStore';
import { edgesCsv, entitiesCsv, parseStoredGraph, toJson, toMarkdown } from '../../../shared/graph/export';
import type { Investigation } from '../../../shared/graph/types';

const BTN = 'inline-flex h-7 items-center gap-1.5 rounded-md border border-line2 px-2 text-xs text-muted transition hover:border-teal/50 hover:text-teal disabled:opacity-50';
const MAX_IMPORT_BYTES = 25 * 1024 * 1024;

/** Blob URLs only: nothing is uploaded. */
function download(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
const text = (body: string, mime: string): Blob => new Blob([body], { type: `${mime};charset=utf-8` });
/** File names carry the investigation id, never an indicator. */
const fileName = (inv: Investigation, suffix: string): string => `spectrix-investigation-${inv.id.replace(/[^a-z0-9-]/gi, '').slice(0, 40) || 'export'}${suffix}`;

/**
 * Downloads of the investigation on screen (JSON, two CSVs, Markdown, PNG of the canvas) and import of a JSON export.
 * `current` builds the investigation at click time; `png` renders the graph canvas.
 */
export function ExportMenu({ current, png, onImported }: {
  current: () => Investigation | null;
  png: () => Promise<Blob | null>;
  onImported: (inv: Investigation, saved: boolean) => void;
}) {
  const fileRef = useRef<HTMLInputElement>(null);
  const [note, setNote] = useState<string | null>(null);
  const available = current() !== null;

  const save = (suffix: string, mime: string, render: (inv: Investigation) => string) => {
    const inv = current();
    if (!inv) return setNote('There is nothing to export yet.');
    download(fileName(inv, suffix), text(render(inv), mime));
    setNote(null);
  };
  const savePng = async () => {
    const inv = current();
    const blob = await png();
    if (!inv || !blob) return setNote('The graph image could not be created.');
    download(fileName(inv, '.png'), blob);
    setNote('The image shows the whole graph as drawn, with live (not defanged) labels.');
  };

  const importFile = async (file: File | undefined) => {
    if (fileRef.current) fileRef.current.value = '';
    if (!file) return;
    if (file.size > MAX_IMPORT_BYTES) return setNote('That file is too large to be a Spectrix investigation.');
    let raw: unknown;
    try {
      raw = JSON.parse(await file.text());
    } catch {
      return setNote('That file is not valid JSON.');
    }
    const parsed = parseStoredGraph(raw, Date.now());
    if (!parsed) return setNote('That file is not a Spectrix investigation export, or it is larger than an investigation can be.');
    // Never overwrite a saved investigation: an import with the same id is kept as a copy under a new one.
    const clash = (await loadInvestigation(parsed.id, browserGraphStore)) !== null;
    const inv = clash ? { ...parsed, id: newInvestigationId(Date.now()) } : parsed;
    const copy = clash ? ' as a copy (an investigation with the same id is already saved)' : '';
    const saved = await saveInvestigation(inv, { store: browserGraphStore });
    setNote(saved ? `Imported "${inv.title || inv.id}"${copy} and saved it on this device.` : `Imported "${inv.title || inv.id}"${copy}. It was not saved on this device (saving is off or storage is unavailable).`);
    onImported(inv, saved);
  };

  return (
    <div data-export-menu className="mb-5 flex flex-wrap items-center gap-1.5 rounded-xl border border-line bg-panel/60 px-3 py-2">
      <span className="mr-1 text-[11px] font-medium uppercase tracking-wider text-muted">Export</span>
      <button type="button" className={BTN} disabled={!available} title="Complete investigation with live indicators; can be imported again" onClick={() => save('.json', 'application/json', toJson)}><Icon name="file" size={12} /> JSON</button>
      <button type="button" className={BTN} disabled={!available} title="One row per entity, defanged" onClick={() => save('-entities.csv', 'text/csv', entitiesCsv)}>Entities CSV</button>
      <button type="button" className={BTN} disabled={!available} title="One row per piece of evidence, defanged" onClick={() => save('-connections.csv', 'text/csv', edgesCsv)}>Connections CSV</button>
      <button type="button" className={BTN} disabled={!available} title="Readable report, defanged" onClick={() => save('.md', 'text/markdown', toMarkdown)}>Markdown</button>
      <button type="button" className={BTN} disabled={!available} title="Picture of the graph as drawn" onClick={() => void savePng()}>PNG</button>
      <span className="mx-1 h-4 w-px bg-line2" aria-hidden="true" />
      <button type="button" className={BTN} title="Open a JSON file exported from Spectrix" onClick={() => fileRef.current?.click()}>Import JSON</button>
      <input ref={fileRef} type="file" accept="application/json,.json" className="hidden" aria-label="Investigation JSON to import" onChange={(e) => void importFile(e.target.files?.[0])} />
      <span role="status" aria-live="polite" className="min-w-0 text-xs text-muted">{note}</span>
    </div>
  );
}
