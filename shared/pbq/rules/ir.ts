/**
 * IR judgment rules. Keys of judgment tasks are produced by these rules; every distractor violates one of them, and the
 * explanation cites the rule id. Documented in docs/pbq-guide.md.
 */
export interface Rule { id: string; text: string }

export const IR_RULES: readonly Rule[] = [
  { id: 'IR-1', text: 'Contain before you eradicate: stop the spread before removing the cause.' },
  { id: 'IR-2', text: 'Eradicate before you recover: restoring a system that still has persistence reinfects it.' },
  { id: 'IR-3', text: 'Preserve volatile evidence (memory, network state) before any action that destroys it (power off, reimage, purge). Non-destructive containment such as EDR isolation keeps it, so it can come first.' },
  { id: 'IR-4', text: 'An active threat (ongoing C2 or spread) requires containment now; monitoring alone is not enough.' },
  { id: 'IR-5', text: 'Prefer the least disruptive containment that fully stops the threat (isolate one host before segmenting a whole site).' },
  { id: 'IR-6', text: 'Lessons learned and report writing belong to post-incident activity, after recovery.' },
  { id: 'IR-7', text: 'Collect evidence in order of volatility: most volatile first.' },
  { id: 'IR-8', text: 'Every evidence transfer is logged with who, when and a matching hash (chain of custody).' },
];

export type ActionId = 'isolate' | 'poweroff' | 'reimage' | 'monitor' | 'segment-site' | 'disable-account' | 'block-ip' | 'memory' | 'remove-persist' | 'restore' | 'lessons' | 'patch';

export interface IrAction { id: ActionId; text: string; phase: 'contain' | 'eradicate' | 'recover' | 'post' | 'evidence' | 'none'; destroysVolatile?: boolean; disruptive?: boolean }

export const IR_ACTIONS: Record<ActionId, IrAction> = {
  memory: { id: 'memory', text: 'Capture a memory image of the host', phase: 'evidence' },
  isolate: { id: 'isolate', text: 'Isolate the host from the network with the EDR agent', phase: 'contain' },
  'disable-account': { id: 'disable-account', text: 'Disable the affected user account', phase: 'contain' },
  'block-ip': { id: 'block-ip', text: 'Block the external IP at the perimeter firewall', phase: 'contain' },
  'remove-persist': { id: 'remove-persist', text: 'Remove the persistence mechanism and the dropped files', phase: 'eradicate' },
  patch: { id: 'patch', text: 'Patch the exploited vulnerability', phase: 'eradicate' },
  restore: { id: 'restore', text: 'Restore the host to service and monitor it closely', phase: 'recover' },
  lessons: { id: 'lessons', text: 'Hold a lessons-learned review and update the playbook', phase: 'post' },
  poweroff: { id: 'poweroff', text: 'Power off the host immediately', phase: 'contain', destroysVolatile: true },
  reimage: { id: 'reimage', text: 'Reimage the host from the gold image right away', phase: 'recover', destroysVolatile: true },
  monitor: { id: 'monitor', text: 'Keep monitoring the host and wait for more activity', phase: 'none' },
  'segment-site': { id: 'segment-site', text: 'Disconnect the whole site network from the WAN', phase: 'contain', disruptive: true },
};

/** The correct first containment action when a host shows active C2 and evidence has not been collected. */
export function bestContainment(candidates: readonly ActionId[], ctx: { activeThreat: boolean }): { best: ActionId | null; violations: Record<string, string> } {
  const violations: Record<string, string> = {};
  for (const c of candidates) {
    const a = IR_ACTIONS[c];
    if (a.destroysVolatile) violations[c] = 'IR-3';
    else if (a.phase === 'recover' || a.phase === 'eradicate') violations[c] = 'IR-1';
    else if (a.phase === 'none' && ctx.activeThreat) violations[c] = 'IR-4';
    else if (a.disruptive) violations[c] = 'IR-5';
    else if (a.phase === 'post') violations[c] = 'IR-6';
  }
  const ok = candidates.filter((c) => !violations[c] && IR_ACTIONS[c].phase === 'contain');
  return { best: ok.length === 1 ? ok[0] : null, violations };
}

const PHASE_RANK: Record<IrAction['phase'], number> = { contain: 0, evidence: 1, eradicate: 2, recover: 3, post: 4, none: 9 };
/**
 * Lifecycle order of non-destructive actions: contain -> evidence -> eradicate -> recover -> post. Non-destructive
 * containment (EDR isolation, disabling an account, revoking sessions) leaves memory and logs intact, so with an active
 * threat it comes first (IR-4) and the evidence is collected from the contained system (CISA #StopRansomware guide:
 * isolate first). Only when the containment step itself would destroy the evidence (purging a phishing message) does
 * evidence come first (IR-3): pass `evidenceFirst`.
 */
export function lifecycleOrder(ids: readonly ActionId[], opts: { evidenceFirst?: boolean } = {}): ActionId[] {
  const rank = (x: ActionId) => (opts.evidenceFirst && IR_ACTIONS[x].phase === 'evidence' ? -1 : PHASE_RANK[IR_ACTIONS[x].phase]);
  return [...ids].sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : a > b ? 1 : 0));
}

/**
 * Order of volatility, most volatile first, one entry per tier of RFC 3227 section 2.1 (memory, the process table and
 * network state share a tier there, so they are one item here and never ordered against each other).
 */
export const VOLATILITY = ['CPU registers and cache', 'RAM, process table and network state', 'Temporary file systems', 'Local disk image', 'Remote logs and monitoring data', 'Archived backup media'] as const;

/**
 * Reads an option's wording as an action of the rule table, the way an analyst would, so independent solvers evaluate
 * the rendered text against IR-1..IR-6 instead of trusting an option id. Patterns are tried in order (the first verb
 * decides: "Restore ... and monitor" is a restore, "Isolate ... and disable" an isolation). A test checks that every
 * judgment option the templates generate reads as the action they intended; unknown wording returns null.
 */
const ACTION_WORDING: readonly [RegExp, ActionId][] = [
  [/^(capture memory|preserve the original|export .*(sign-in|audit) logs)/i, 'memory'],
  [/^(isolate|investigate and isolate)\b/i, 'isolate'],
  [/^(unplug|pull the power|power off|shut down \S+( and \S+)? immediately)/i, 'poweroff'],
  [/^(reimage|rebuild)\b/i, 'reimage'],
  [/^(disconnect the whole|cut the entire)/i, 'segment-site'],
  [/^(disable \S+ and block|disable the compromised account(,| and) block|revoke all sessions)/i, 'disable-account'],
  [/^block \S+ (at the proxy )?and purge/i, 'block-ip'],
  [/^(remove|stop and delete|delete|reset passwords)\b/i, 'remove-persist'],
  [/^(restore|return \S+ to service|re-enable)\b/i, 'restore'],
  [/^(hold a lessons-learned|review how|review push|run targeted awareness)/i, 'lessons'],
  [/^(leave|keep watching|keep monitoring|watch \S+ for|watch the [\w -]{1,30}? for|monitor)\b/i, 'monitor'],
];

export function classifyAction(text: string): ActionId | null {
  for (const [re, id] of ACTION_WORDING) if (re.test(text.trim())) return id;
  return null;
}
