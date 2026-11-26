/**
 * The conclusive tier (pure, no dependencies besides types): the ONLY way page evidence alone can make a URL malicious.
 *
 * Page findings are local evidence: they can make a URL suspicious, never malicious, and add at most 60 points. The one
 * exception is a technique listed here, and only when every one of its independent signals matched on the same page
 * (shared/pageConclusive.ts evaluates them). The list is hard-coded and tiny on purpose: adding a technique needs a
 * code change here, an evaluator, a docs entry (docs/url-sandbox.md) and tests. There is no configuration switch.
 *
 * Everything that reaches assessUrl is re-validated by `validCombination`: the technique must be listed, every
 * required signal must be present, matched and carry evidence, and `conclusive` is recomputed, never trusted. A saved
 * or hand-edited record therefore cannot claim a conclusive result its signals do not support.
 */
import type { Combination, CombinationSignal, UrlSignal } from './types';

export interface ConclusiveTechnique { name: string; required: readonly { key: string; label: string }[] }

/** Techniques that may reach "malicious" from page evidence alone. Keep this list tiny. */
export const CONCLUSIVE_TECHNIQUES: Readonly<Record<string, ConclusiveTechnique>> = {
  'device-code': {
    name: 'Device code phishing',
    required: [
      { key: 'A', label: 'Page host (reported by the browser) is not a Microsoft host' },
      { key: 'B', label: 'Page shows a device user code in the real format' },
      { key: 'C', label: 'Pretext or pressure next to the code (copy button, live countdown, auto-opened sign-in, access-gating wording)' },
    ],
  },
  'credential-harvest': {
    name: 'Credential harvesting page',
    required: [
      { key: 'A', label: 'Page presents itself as a brand on a domain that brand does not operate, or the domain imitates a brand' },
      { key: 'B', label: 'Page asks for a password or one-time code' },
      { key: 'C', label: 'The credential form sends what is typed somewhere suspicious (another non-provider site, a raw IP, plain HTTP, a script-only destination, a look-alike host), or the domain is under 30 days old' },
    ],
  },
};

export const conclusiveId = (technique: string): string => `sandbox-conclusive-${technique}`;
export const partialId = (technique: string): string => `sandbox-partial-${technique}`;

const EVIDENCE_MAX = 300;
const str = (v: unknown, n: number): string | null => (typeof v === 'string' && v.trim() ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, n) : null);

/**
 * Rebuilds a combination from untrusted data against the hard-coded technique: unknown techniques give null, only the
 * technique's own signals are kept (in its order, with its labels), evidence is capped, a signal without evidence is
 * not matched, and `conclusive` / `missing` are recomputed.
 */
export function validCombination(raw: unknown): Combination | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const technique = typeof r.technique === 'string' ? r.technique : '';
  const def = Object.prototype.hasOwnProperty.call(CONCLUSIVE_TECHNIQUES, technique) ? CONCLUSIVE_TECHNIQUES[technique] : null;
  if (!def) return null;
  const given = Array.isArray(r.signals) ? r.signals.slice(0, 10) : [];
  const signals: CombinationSignal[] = def.required.map(({ key, label }) => {
    const g = given.find((x): x is Record<string, unknown> => !!x && typeof x === 'object' && (x as Record<string, unknown>).key === key);
    const evidence = g ? str(g.evidence, EVIDENCE_MAX) : null;
    return { key, label, matched: !!g && g.matched === true && evidence !== null, evidence };
  });
  const missing = signals.filter((s) => !s.matched).map((s) => s.key);
  return { technique, name: def.name, conclusive: missing.length === 0, signals, missing };
}

/** True only for a sandbox finding that carries a valid, complete combination of a listed technique. */
export function isConclusiveSignal(s: UrlSignal): boolean {
  if (s.source !== 'sandbox' || !s.combination) return false;
  const c = validCombination(s.combination);
  return !!c && c.conclusive && s.id === conclusiveId(c.technique);
}

/** The listed techniques among `signals` that are conclusive, validated (for verdict summaries and the UI). */
export function conclusiveOf(signals: readonly UrlSignal[]): Combination[] {
  return signals.filter(isConclusiveSignal).map((s) => validCombination(s.combination)!);
}

/** One line per signal, for evidence, Markdown and graph steps: "A ✓ label: evidence" / "B ✗ label (missing)". */
export function combinationLines(c: Combination): string[] {
  return c.signals.map((s) => `${s.key} ${s.matched ? '✓' : '✗'} ${s.label}${s.matched && s.evidence ? `: ${s.evidence}` : ' (missing)'}`);
}
