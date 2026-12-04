/**
 * Alert triage rules (review 3, phase 3): closing a benign alert, tuning a detection, and reasoning with messy evidence
 * (a collection gap, two explanations, a confidence level). Keys of judgment tasks come from these rules; every
 * distractor violates one of them, and its explanation cites the rule id. Documented in docs/pbq-guide.md.
 */
import type { Rule } from './ir';

export const TRIAGE_RULES: readonly Rule[] = [
  { id: 'BN-1', text: 'Close an alert as benign (a false positive for this detection) only when every flagged event is explained by documented, approved activity, and record the reason and the supporting evidence in the ticket.' },
  { id: 'BN-2', text: 'Tune a noisy detection narrowly: scope it, exclude only the approved source (account, host or scanner) for its documented purpose, or adjust the threshold. Do not disable the rule or suppress every alert for the host.' },
  { id: 'BN-3', text: 'Evidence that justifies closing: the source matches an approved entry in the reference exhibit, the activity stays inside that entry’s documented scope (window, target, tool), and nothing after it indicates compromise (no unexpected success, process or data movement).' },
  { id: 'BN-4', text: 'Do not contain documented, approved activity: disabling the account, isolating the host or blocking the source of a benign alert disrupts the business and fixes nothing.' },
  { id: 'BN-5', text: 'An approval covers only its stated scope: activity outside the window, from another host, by another account or with another tool is not covered and stays suspicious.' },
  { id: 'AN-1', text: 'A collection gap is reported as a gap: no events while a sensor was offline is not evidence that nothing happened. State what cannot be concluded for that period.' },
  { id: 'AN-2', text: 'Fill a collection gap from an independent source that recorded the same period and the same activity (for example the firewall or proxy when the endpoint agent was offline).' },
  { id: 'AN-3', text: 'When two explanations fit the evidence, decide by the governing assumption the scenario states, or by the evidence that tells them apart; never by which explanation is more alarming.' },
  { id: 'AN-4', text: 'Confidence: high when independent sources agree on the finding; moderate when one source shows it and a source that should corroborate it is missing; low when only circumstantial evidence supports it.' },
];

export type TriageId = 'close-fp' | 'tune' | 'escalate-contain' | 'disable-rule' | 'suppress-host' | 'close-no-note' | 'keep-open';

/** Triage responses to an alert, read from an option's wording (the first words decide, as classifyAction does). */
const TRIAGE_WORDING: readonly [RegExp, TriageId][] = [
  [/^close (it |the alert )?as (a )?(false positive|benign)(,| and| with| documenting| record)/i, 'close-fp'],
  [/^close (it |the alert )?(as resolved )?without (a note|recording|documenting)/i, 'close-no-note'],
  [/^(tune|scope|narrow|exclude only)\b/i, 'tune'],
  [/^(escalate|declare an incident|open an incident)\b/i, 'escalate-contain'],
  [/^(disable the (detection|correlation|alert) rule|turn off the rule|delete the rule)/i, 'disable-rule'],
  [/^(suppress all|suppress every|mute all|mute every)/i, 'suppress-host'],
  [/^(keep the alert open|leave the alert open|wait for)/i, 'keep-open'],
];

export function classifyTriage(text: string): TriageId | null {
  for (const [re, id] of TRIAGE_WORDING) if (re.test(text.trim())) return id;
  return null;
}

/**
 * The correct disposition of an alert. Benign (every flagged event matches an approved entry, inside its scope, with no
 * follow-on activity): close as a false positive with the reason recorded (BN-1). Not benign: escalate and contain.
 * Returns the single acceptable response among the candidates and the rule each other candidate violates.
 */
export function bestDisposition(candidates: readonly TriageId[], ctx: { benign: boolean }): { best: TriageId | null; violations: Record<string, string> } {
  const violations: Record<string, string> = {};
  for (const c of candidates) {
    if (ctx.benign) {
      if (c === 'escalate-contain') violations[c] = 'BN-4';
      else if (c === 'disable-rule' || c === 'suppress-host') violations[c] = 'BN-2';
      else if (c === 'close-no-note' || c === 'keep-open' || c === 'tune') violations[c] = 'BN-1';
    } else if (c !== 'escalate-contain') violations[c] = c === 'tune' || c === 'disable-rule' || c === 'suppress-host' ? 'BN-5' : 'BN-3';
  }
  const ok = candidates.filter((c) => !violations[c]);
  return { best: ok.length === 1 ? ok[0] : null, violations };
}

/**
 * The correct tuning change for a detection that fired on approved activity (BN-2): exclude only the approved source,
 * for its documented purpose. Wording classes used by tuning tasks.
 */
export type TuneId = 'exclude-approved' | 'exclude-broad' | 'disable' | 'raise-all' | 'exclude-wrong';

/** Confidence levels (AN-4) in the order the explanations name them. */
export type Confidence = 'high' | 'moderate' | 'low';
export function confidenceOf(ctx: { independentAgree: boolean; corroborationMissing: boolean }): Confidence {
  if (ctx.independentAgree) return 'high';
  return ctx.corroborationMissing ? 'moderate' : 'low';
}

/** Messy L3 scenario kinds (review 3, phase 3); recorded in SegmentMeta.messy and counted by the difficulty report. */
export type MessyKind = 'ambiguous' | 'gap' | 'two-explanations' | 'benign';
