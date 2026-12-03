/** Exhibit tabs (ARIA tablist with roving tabindex) and a monospace line viewer. All content renders as text nodes. */
import { memo, useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import type { Artifact } from '../../../shared/pbq/types';
import { copyText } from '../phishing/exportActions';
import { Btn, FONT_CLASSES } from './ui';

export interface Highlight { lines: Set<number>; label: string }

interface Props {
  artifacts: Artifact[];
  active: number;
  onActive: (i: number) => void;
  marks: Record<string, number[]>;
  onMark?: (artifactId: string, line: number) => void;
  fontStep: number;
  onFont: (step: number) => void;
  wrap: boolean;
  onWrap: (w: boolean) => void;
  lineNumbers: boolean;
  allowFilter: boolean;
  /** artifactId -> highlighted lines (debrief only). */
  highlight?: Record<string, Highlight>;
  attribution?: string;
}

function ExhibitViewerImpl(p: Props) {
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);
  const a = p.artifacts[p.active] ?? p.artifacts[0];
  const onKey = (e: KeyboardEvent) => {
    const n = p.artifacts.length;
    let next = -1;
    if (e.key === 'ArrowRight') next = (p.active + 1) % n;
    else if (e.key === 'ArrowLeft') next = (p.active - 1 + n) % n;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = n - 1;
    if (next < 0) return;
    e.preventDefault();
    p.onActive(next);
    tabs.current[next]?.focus();
  };
  if (!a) return null;
  return (
    <div className="flex min-h-0 flex-col">
      <div role="tablist" aria-label="Exhibits" className="no-scrollbar flex gap-1 overflow-x-auto border-b border-line" onKeyDown={onKey}>
        {p.artifacts.map((x, i) => (
          <button
            key={x.id}
            ref={(el) => { tabs.current[i] = el; }}
            role="tab"
            type="button"
            id={`pbq-tab-${x.id}`}
            aria-selected={i === p.active}
            aria-controls={`pbq-panel-${x.id}`}
            tabIndex={i === p.active ? 0 : -1}
            onClick={() => p.onActive(i)}
            className={`min-h-11 shrink-0 touch-manipulation rounded-t-lg border-b-2 px-3 text-sm ${i === p.active ? 'border-teal font-semibold text-teal' : 'border-transparent text-muted hover:text-fg'}`}
          >
            Exhibit {x.id}
            {p.highlight?.[x.id]?.lines.size ? <span className="ml-1 text-amber" aria-label=", has evidence">●</span> : null}
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`pbq-panel-${a.id}`} aria-labelledby={`pbq-tab-${a.id}`} className="min-h-0 pt-2">
        <LinePane key={a.id} artifact={a} {...p} />
      </div>
    </div>
  );
}

function LinePane({ artifact: a, marks, onMark, fontStep, onFont, wrap, onWrap, lineNumbers, allowFilter, highlight, attribution }: Props & { artifact: Artifact }) {
  const [filter, setFilter] = useState('');
  const [copied, setCopied] = useState<string | null>(null);
  const pre = useRef<HTMLDivElement>(null);
  const marked = useMemo(() => new Set(marks[a.id] ?? []), [marks, a.id]);
  const hl = highlight?.[a.id];
  const q = allowFilter ? filter.trim().toLowerCase() : '';
  const rows = a.lines.map((text, i) => ({ n: i + 1, text, match: q ? text.toLowerCase().includes(q) : false }));
  const shown = q ? rows.filter((r) => r.match) : rows;
  // Debrief evidence: bring the first highlighted line into view.
  useEffect(() => {
    if (!hl?.lines.size) return;
    const first = Math.min(...hl.lines);
    pre.current?.querySelector(`[data-line="${first}"]`)?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }, [hl]);
  useEffect(() => { if (!copied) return; const h = window.setTimeout(() => setCopied(null), 3000); return () => window.clearTimeout(h); }, [copied]);
  const copy = async () => {
    const ok = await copyText(a.lines.join('\n'));
    if (ok) { setCopied('Copied'); return; }
    // Fallback: select the text so the user can copy it by hand.
    const sel = window.getSelection();
    if (sel && pre.current) { const range = document.createRange(); range.selectNodeContents(pre.current); sel.removeAllRanges(); sel.addRange(range); }
    setCopied('Selected: press Ctrl+C / Cmd+C');
  };
  return (
    <section aria-label={`Exhibit ${a.id}: ${a.title}`} className="flex min-h-0 flex-col">
      <h3 className="text-sm font-semibold">Exhibit {a.id}: {a.title}</h3>
      {a.source && <p className="text-xs text-muted">Source: {a.source}</p>}
      {attribution && <p className="mt-1 text-[11px] text-faint">{attribution}</p>}
      <div className="my-2 flex flex-wrap items-center gap-1.5">
        <Btn kind="ghost" aria-pressed={wrap} onClick={() => onWrap(!wrap)}>{wrap ? 'Wrap: on' : 'Wrap: off'}</Btn>
        <Btn kind="ghost" onClick={copy}>Copy</Btn>
        <Btn kind="ghost" aria-label="A− smaller text" disabled={fontStep <= 0} onClick={() => onFont(fontStep - 1)}>A−</Btn>
        <Btn kind="ghost" aria-label="A+ larger text" disabled={fontStep >= FONT_CLASSES.length - 1} onClick={() => onFont(fontStep + 1)}>A+</Btn>
        <span role="status" aria-live="polite" className="text-xs text-muted">{copied}</span>
      </div>
      {allowFilter && (
        <label className="mb-2 block">
          <span className="sr-only">Filter lines in Exhibit {a.id}</span>
          <input
            type="search"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter lines (keeps line numbers)"
            className="min-h-11 w-full rounded-lg border border-line2 bg-bg2 px-3 text-base text-fg placeholder:text-faint"
          />
        </label>
      )}
      {q && <p className="mb-1 text-xs text-muted" aria-live="polite">{shown.length} of {rows.length} lines match. ▸ marks a match.</p>}
      {/* Focusable so keyboard users can scroll long lines sideways (in the debrief nothing inside is focusable). */}
      <div ref={pre} tabIndex={0} role="region" aria-label={`Exhibit ${a.id} lines`} className={`overflow-x-auto rounded-lg border border-line bg-bg2 py-1 font-mono ${FONT_CLASSES[fontStep] ?? 'text-[13px]'}`}>
        {shown.map((r) => {
          const isMark = marked.has(r.n);
          const isEv = hl?.lines.has(r.n) ?? false;
          return (
            <div key={r.n} data-line={r.n} className={`flex items-start ${isEv ? 'bg-amber/10' : ''}`}>
              {lineNumbers || onMark ? (
                <button
                  type="button"
                  onClick={onMark ? () => onMark(a.id, r.n) : undefined}
                  disabled={!onMark}
                  aria-pressed={onMark ? isMark : undefined}
                  aria-label={`Line ${r.n}${isMark ? ', marked' : ''}. ${onMark ? 'Toggle mark' : ''}`}
                  className="sticky left-0 flex min-h-6 w-14 shrink-0 select-none items-start justify-end gap-1 bg-bg2 pr-2 text-right text-muted touch-manipulation"
                >
                  <span aria-hidden="true" className="w-3 text-amber">{isMark ? '◆' : ''}</span>
                  <span aria-hidden="true">{lineNumbers ? r.n : ''}</span>
                </button>
              ) : null}
              <span className={`min-w-0 flex-1 pr-3 ${wrap ? 'whitespace-pre-wrap break-all' : 'whitespace-pre'} ${isEv ? 'underline decoration-amber decoration-2 underline-offset-2' : ''}`}>
                {r.match ? <span aria-hidden="true" className="text-teal">▸ </span> : null}
                {r.text}
                {isEv ? <span className="ml-2 rounded bg-amber px-1 text-[10px] font-sans font-semibold uppercase text-on-accent">{hl!.label}</span> : null}
              </span>
            </div>
          );
        })}
        {!shown.length && <p className="px-3 py-2 font-sans text-sm text-muted">No lines match the filter.</p>}
      </div>
    </section>
  );
}

export const ExhibitViewer = memo(ExhibitViewerImpl);
