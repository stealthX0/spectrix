/** Small UI primitives for the PBQ lab. Static Tailwind class maps only (no dynamically built class names). */
import { useEffect, useRef, type ButtonHTMLAttributes, type ReactNode } from 'react';

const BTN = {
  primary: 'bg-teal text-on-accent font-semibold hover:bg-teal/90',
  secondary: 'border border-line2 text-fg hover:bg-overlay/[.04]',
  ghost: 'text-muted hover:text-fg hover:bg-overlay/[.04]',
  danger: 'border border-rose/50 text-rose hover:bg-rose/10',
} as const;

export function Btn({ kind = 'secondary', className = '', children, ...rest }: { kind?: keyof typeof BTN } & ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button type="button" {...rest} className={`inline-flex min-h-11 min-w-11 touch-manipulation items-center justify-center gap-1.5 rounded-xl px-3.5 text-sm disabled:cursor-not-allowed disabled:opacity-50 ${BTN[kind]} ${className}`}>
      {children}
    </button>
  );
}

const TAG = {
  teal: 'border-teal/40 text-teal',
  amber: 'border-amber/40 text-amber',
  rose: 'border-rose/40 text-rose',
  sky: 'border-sky/40 text-sky',
  muted: 'border-line2 text-muted',
  green: 'border-green/40 text-green',
} as const;
export type TagTone = keyof typeof TAG;
export const Tag = ({ tone = 'muted', children }: { tone?: TagTone; children: ReactNode }) => (
  <span className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[11px] font-medium uppercase tracking-wide ${TAG[tone]}`}>{children}</span>
);

export const Skeleton = ({ lines = 6 }: { lines?: number }) => (
  <div aria-hidden="true" className="space-y-2">
    {Array.from({ length: lines }, (_, i) => <div key={i} className={`h-4 rounded bg-overlay/[.06] motion-safe:animate-pulse ${i % 3 === 2 ? 'w-2/3' : 'w-full'}`} />)}
  </div>
);

/** Modal with focus trap, Escape to close and focus restore. */
export function Modal({ title, onClose, children, wide = false }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const panel = useRef<HTMLDivElement>(null);
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    // First form field if there is one (e.g. a filter), otherwise the first button; keep the page behind from scrolling.
    (panel.current?.querySelector<HTMLElement>('input, select, textarea') ?? panel.current?.querySelector<HTMLElement>('button, [href]'))?.focus();
    const overflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { e.preventDefault(); close.current(); return; }
      if (e.key !== 'Tab' || !panel.current) return;
      const items = [...panel.current.querySelectorAll<HTMLElement>('button:not([disabled]), [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')];
      if (!items.length) return;
      const first = items[0]; const last = items[items.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener('keydown', onKey);
    return () => { window.removeEventListener('keydown', onKey); document.body.style.overflow = overflow; prev?.focus?.({ preventScroll: true }); };
  }, []);
  return (
    <div className="fixed inset-0 z-[60] grid place-items-center p-3" role="dialog" aria-modal="true" aria-labelledby="pbq-modal-title">
      <button type="button" aria-label="Close" tabIndex={-1} className="absolute inset-0 bg-black/60" onClick={onClose} />
      <div ref={panel} className={`relative max-h-[90dvh] w-full overflow-y-auto rounded-2xl border border-line2 bg-panel p-4 shadow-2xl sm:p-5 ${wide ? 'max-w-2xl' : 'max-w-md'}`}>
        <div className="mb-3 flex items-start justify-between gap-3">
          <h2 id="pbq-modal-title" className="text-lg font-semibold">{title}</h2>
          <Btn kind="ghost" onClick={onClose} aria-label="Close dialog">✕</Btn>
        </div>
        {children}
      </div>
    </div>
  );
}

export const FONT_CLASSES = ['text-[11px]', 'text-xs', 'text-[13px]', 'text-sm', 'text-base'] as const;
export const MODE_LABEL = { practice: 'Practice', exam: 'Exam', mock: 'Mock exam' } as const;
export const MODE_TONE = { practice: 'teal', exam: 'amber', mock: 'rose' } as const;
export const LEVEL_TONE = { 1: 'green', 2: 'sky', 3: 'amber' } as const;
export const TYPE_LABEL = { single: 'Single choice', multi: 'Multiple choice', dropdown: 'Dropdown per row', order: 'Put in order', match: 'Match items', hotspot: 'Select on diagram', terminal: 'Terminal: type the answer' } as const;
