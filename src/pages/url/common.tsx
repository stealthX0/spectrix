/** Small display pieces for the sandbox panel. Captured values are hostile: they are only ever rendered as text. */
import type { ReactNode } from 'react';
import { Badge, CopyButton, type Tone } from '../../components/ui';
import { defang } from '../../../shared/domain';
import type { UrlSeverity, UrlSignal } from '../../../shared/types';

export const btn = 'inline-flex h-9 items-center gap-2 rounded-lg border border-line2 px-3 text-sm text-fg hover:border-teal/50 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal';
export const btnPrimary = 'inline-flex h-9 items-center gap-2 rounded-lg border border-teal/50 bg-teal/15 px-3 text-sm font-medium text-teal hover:bg-teal/25 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal';
export const small = 'rounded-md border border-line2 px-2 py-1 text-xs text-muted hover:text-fg disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-teal';

export const SEV_TONE: Record<UrlSeverity, Tone> = { critical: 'bad', high: 'bad', medium: 'warn', low: 'info', info: 'neutral' };

/** A captured URL, host or address: shown defanged, copyable defanged or as is, never a link. */
export function Indicator({ value, max = 120 }: { value: string; max?: number }) {
  const shown = defang(value);
  return (
    <span className="inline-flex max-w-full flex-wrap items-center gap-1.5">
      <span className="break-all font-mono text-xs" title={shown}>{shown.length > max ? `${shown.slice(0, max - 1)}…` : shown}</span>
      <CopyButton text={shown} label="Copy" />
      <CopyButton text={value} label="Raw" />
    </span>
  );
}

/** One page finding with its evidence, all as plain text. */
export function PageFinding({ s }: { s: UrlSignal }) {
  return (
    <li className="flex items-start gap-3 rounded-lg border border-line/70 bg-bg2/50 p-3">
      <Badge tone={SEV_TONE[s.severity]}>{s.severity}</Badge>
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium">{s.title}</p>
        {s.detail && <p className="mt-0.5 break-words text-[13px] text-muted">{s.detail}</p>}
        {!!s.evidence?.length && (
          <ul className="mt-1.5 space-y-0.5">
            {s.evidence.map((e, i) => <li key={i} className="break-all font-mono text-[11px] text-faint">{defang(e)}</li>)}
          </ul>
        )}
        {s.confidence && <p className="mt-1 text-[11px] text-faint">Sandbox capture · {s.confidence} confidence</p>}
      </div>
    </li>
  );
}

export function Section({ title, children, note }: { title: string; children: ReactNode; note?: ReactNode }) {
  return (
    <div className="space-y-2">
      <h3 className="text-[11px] font-semibold uppercase tracking-[.12em] text-muted">{title}</h3>
      {children}
      {note && <p className="text-xs text-faint">{note}</p>}
    </div>
  );
}

export const CLEAN_IS_NOT_SAFE = 'A capture with no findings does not mean the site is safe. Pages can detect automated or datacenter browsers, such as this sandbox, and show them different content than a real visitor gets.';
