import { useEffect, useRef, type ReactNode, type RefObject } from 'react';

/** The latest value of a callback, so effects can run once without re-subscribing on every parent render. */
function useLatest<T>(v: T) {
  const r = useRef(v);
  r.current = v;
  return r;
}

/** Open modals; the page scroll lock is released only when the last one closes (a grid can close as a dialog opens). */
let openModals = 0;

/** Modal behaviour: Tab cycles inside the panel and the page behind does not scroll while it is open. */
function useModal(panel: RefObject<HTMLElement | null>) {
  useEffect(() => {
    if (openModals++ === 0) document.body.style.overflow = 'hidden';
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Tab' || !panel.current) return;
      const items = [...panel.current.querySelectorAll<HTMLElement>('button:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])')];
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      const inside = panel.current.contains(document.activeElement);
      if (e.shiftKey && (document.activeElement === first || !inside)) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (document.activeElement === last || !inside)) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      if (--openModals === 0) document.body.style.overflow = '';
      window.removeEventListener('keydown', onKey);
    };
  }, [panel]);
}
import { Icon } from '../../components/icons';
import type { Counts, QState } from '../../lib/cysa/quiz';

/** Modal confirmation. Escape or the backdrop cancels; focus starts on the safe (cancel) button. */
export function ConfirmDialog({ title, children, confirmLabel, cancelLabel = 'Cancel', danger = false, onConfirm, onCancel }: {
  title: string; children: ReactNode; confirmLabel: string; cancelLabel?: string; danger?: boolean; onConfirm: () => void; onCancel: () => void;
}) {
  const cancel = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  useModal(panel);
  const onCancelRef = useLatest(onCancel);
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    cancel.current?.focus();
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.preventDefault(); onCancelRef.current(); } };
    window.addEventListener('keydown', onKey);
    return () => { window.removeEventListener('keydown', onKey); prev?.focus?.({ preventScroll: true }); };
  }, [onCancelRef]);
  return (
    <div className="fixed inset-0 z-[60] grid place-items-center p-4" role="dialog" aria-modal="true" aria-labelledby="cysa-dialog-title">
      <button type="button" aria-label="Cancel" className="absolute inset-0 bg-black/60" onClick={onCancel} />
      <div ref={panel} className="relative w-full max-w-sm rounded-2xl border border-line2 bg-panel p-5 shadow-2xl">
        <h2 id="cysa-dialog-title" className="mb-2 text-lg font-semibold">{title}</h2>
        <div className="mb-5 text-base text-muted">{children}</div>
        <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <button ref={cancel} type="button" onClick={onCancel} className="min-h-12 touch-manipulation rounded-xl border border-line2 px-4 text-fg hover:bg-overlay/[.04]">{cancelLabel}</button>
          <button type="button" onClick={onConfirm} className={`min-h-12 touch-manipulation rounded-xl px-4 font-semibold ${danger ? 'bg-rose text-on-accent' : 'bg-teal text-on-accent'}`}>{confirmLabel}</button>
        </div>
      </div>
    </div>
  );
}

export const STATE_STYLE: Record<QState, { tile: string; label: string; mark: string }> = {
  unvisited: { tile: 'border-line2 bg-transparent text-muted', label: 'Not seen', mark: '' },
  skipped: { tile: 'border-amber/60 bg-amber/10 text-amber', label: 'Skipped', mark: '–' },
  correct: { tile: 'border-green/60 bg-green/15 text-green', label: 'Correct', mark: '✓' },
  incorrect: { tile: 'border-rose/60 bg-rose/15 text-rose', label: 'Incorrect', mark: '✗' },
};

/** Question grid: bottom sheet on phones, side panel on large screens. Handles 200+ tiles by scrolling inside. */
export function GridSheet({ states, current, counts, onJump, onClose, onFinish, finishLabel = 'Finish quiz' }: {
  states: QState[]; current: number; counts: Counts; onJump: (i: number) => void; onClose: () => void; onFinish?: () => void; finishLabel?: string;
}) {
  const close = useRef<HTMLButtonElement>(null);
  const cur = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  useModal(panel);
  const onCloseRef = useLatest(onClose);
  useEffect(() => {
    close.current?.focus();
    cur.current?.scrollIntoView({ block: 'center' });
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.preventDefault(); onCloseRef.current(); } };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onCloseRef]);
  const legend: [QState, number][] = [['correct', counts.correct], ['incorrect', counts.incorrect], ['skipped', counts.skipped], ['unvisited', counts.unvisited]];
  return (
    <div className="fixed inset-0 z-50" role="dialog" aria-modal="true" aria-labelledby="cysa-grid-title">
      <button type="button" aria-label="Close question grid" className="absolute inset-0 bg-black/60" onClick={onClose} />
      <div ref={panel} className="absolute inset-x-0 bottom-0 flex max-h-[85dvh] flex-col rounded-t-2xl border border-line2 bg-panel pb-[env(safe-area-inset-bottom)] shadow-2xl lg:inset-y-0 lg:left-auto lg:right-0 lg:max-h-none lg:w-[26rem] lg:rounded-none lg:rounded-l-2xl">
        <div className="flex items-center justify-between border-b border-line px-4 py-3">
          <h2 id="cysa-grid-title" className="text-base font-semibold">Questions</h2>
          <button ref={close} type="button" onClick={onClose} aria-label="Close" className="grid size-12 touch-manipulation place-items-center rounded-xl text-muted hover:text-fg"><Icon name="x" size={20} /></button>
        </div>
        <ul aria-label="Legend" className="flex flex-wrap gap-x-4 gap-y-1 border-b border-line px-4 py-2 text-sm">
          {legend.map(([s, n]) => (
            <li key={s} className="flex items-center gap-1.5"><span className={`grid size-5 place-items-center rounded border text-[11px] ${STATE_STYLE[s].tile}`}>{STATE_STYLE[s].mark}</span>{STATE_STYLE[s].label} <b className="font-mono">{n}</b></li>
          ))}
          <li className="flex items-center gap-1.5"><span className="size-5 rounded border-2 border-teal" />Current</li>
        </ul>
        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-4">
          <ol className="grid grid-cols-6 gap-2 sm:grid-cols-8 lg:grid-cols-6">
            {states.map((s, i) => (
              <li key={i}>
                <button
                  ref={i === current ? cur : undefined}
                  type="button"
                  onClick={() => onJump(i)}
                  aria-label={`Question ${i + 1}: ${STATE_STYLE[s].label}${i === current ? ', current' : ''}`}
                  aria-current={i === current ? 'step' : undefined}
                  className={`relative grid h-12 w-full touch-manipulation place-items-center rounded-lg border font-mono text-sm ${STATE_STYLE[s].tile} ${i === current ? 'ring-2 ring-teal ring-offset-2 ring-offset-panel' : ''}`}
                >
                  {i + 1}
                  {STATE_STYLE[s].mark && <span aria-hidden="true" className="absolute right-1 top-0.5 text-[10px]">{STATE_STYLE[s].mark}</span>}
                </button>
              </li>
            ))}
          </ol>
        </div>
        {onFinish && (
          <div className="border-t border-line p-3">
            <button type="button" onClick={onFinish} className="min-h-12 w-full touch-manipulation rounded-xl bg-teal font-semibold text-on-accent">{finishLabel}</button>
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * Bottom action bar, inside thumb reach and clear of the device's safe-area inset. Fixed full width below `lg`; from
 * `lg` (where the sidebar is shown) it sticks to the bottom of the content column instead of covering the sidebar.
 */
export function BottomBar({ children }: { children: ReactNode }) {
  return (
    <div className="fixed inset-x-0 bottom-0 z-30 border-t border-line bg-panel/95 pb-[env(safe-area-inset-bottom)] backdrop-blur lg:sticky lg:mt-6 lg:rounded-xl lg:border lg:pb-0 lg:shadow-2xl">
      <div className="mx-auto flex max-w-3xl items-center gap-2 px-3 py-2">{children}</div>
    </div>
  );
}

export function BarButton({ children, onClick, disabled, primary, label }: { children: ReactNode; onClick: () => void; disabled?: boolean; primary?: boolean; label?: string }) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      aria-label={label}
      className={`flex min-h-12 touch-manipulation items-center justify-center gap-1.5 rounded-xl px-4 text-base font-medium [-webkit-tap-highlight-color:transparent] active:brightness-90 disabled:opacity-35 ${primary ? 'flex-1 bg-teal font-semibold text-on-accent' : 'border border-line2 text-fg hover:bg-overlay/[.04]'}`}
    >
      {children}
    </button>
  );
}
