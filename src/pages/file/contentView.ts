/** Pure display helpers for the content-analysis section (unit-tested; nothing here produces markup). */
import { defang } from '../../../shared/domain';
import { providerSummary, type Step } from '../../../shared/fileContent/enrich';
import type { UrlKind, UrlSource } from '../../../shared/fileContent/types';
import type { SandboxCaptureResult } from '../../../shared/pageCapture';
import type { UrlLookup } from '../../../shared/types';

export const SOURCE_LABEL: Record<UrlKind, string> = {
  text: 'text', hyperlink: 'hyperlink', relationship: 'relationship', template: 'remote template', 'form-action': 'form action',
  'pdf-action': 'PDF action', macro: 'macro', script: 'script', attribute: 'markup attribute',
};
export const DECODED_LABEL = { defanged: 'defanged form', 'url-encoded': 'URL-encoded', base64: 'base64', 'char-codes': 'character codes', hex: 'hex', joined: 'joined string pieces' } as const;

export const sourceText = (s: UrlSource): string => `${SOURCE_LABEL[s.kind]}${s.decoded ? ` (${DECODED_LABEL[s.decoded]})` : ''}`;
/** What the analyst sees for a URL: defanged, never a link. */
export const shownUrl = (url: string, max = 120): string => { const d = defang(url); return d.length > max ? `${d.slice(0, max - 1)}…` : d; };

export interface StepView { tone: 'neutral' | 'good' | 'warn' | 'bad' | 'info'; label: string; detail?: string }
const VERDICT: Record<UrlLookup['verdict'], StepView> = {
  malicious: { tone: 'bad', label: 'Malicious' }, suspicious: { tone: 'warn', label: 'Suspicious' },
  no_detections: { tone: 'neutral', label: 'No detections (not proof of safety)' }, unknown: { tone: 'info', label: 'Not assessed' },
};

export function lookupView(s: Step<UrlLookup>): StepView {
  switch (s.status) {
    case 'idle': return { tone: 'neutral', label: 'Not looked up' };
    case 'queued': return { tone: 'neutral', label: 'Queued' };
    case 'running': return { tone: 'info', label: 'Looking up…' };
    case 'skipped': return { tone: 'warn', label: 'Skipped', detail: s.reason };
    case 'failed': return { tone: 'bad', label: 'Failed', detail: s.reason };
    case 'done': {
      const p = providerSummary(s.result);
      const miss = p.notAnswered.map((n) => `${n.name}: ${n.why}`).join('; ');
      return { ...VERDICT[s.result.verdict], detail: `${p.answered} of ${p.total} sources answered${miss ? `. Not answered: ${miss}` : ''}` };
    }
  }
}

export function captureView(s: Step<SandboxCaptureResult>): StepView {
  switch (s.status) {
    case 'idle': return { tone: 'neutral', label: 'Not captured' };
    case 'queued': return { tone: 'neutral', label: 'Capture queued' };
    case 'running': return { tone: 'info', label: 'Rendering in the remote browser…' };
    case 'skipped': return { tone: 'warn', label: 'Capture skipped', detail: s.reason };
    case 'failed': return { tone: 'bad', label: 'Capture failed', detail: s.reason };
    case 'done': return s.result.status === 'captured' ? { tone: 'good', label: 'Rendered' } : { tone: s.result.status === 'failed' ? 'bad' : 'warn', label: `Capture ${s.result.status}`, detail: s.result.reason ?? undefined };
  }
}

/** The buttons a row offers: a lookup or capture that did not (successfully) run can be started by hand. */
export const canLookup = (s: Step<unknown>): boolean => s.status === 'idle' || s.status === 'skipped' || s.status === 'failed';
export const canCapture = (s: Step<unknown>): boolean => s.status === 'idle' || s.status === 'skipped' || s.status === 'failed';
