/**
 * Vulnerability 4: control types and risk responses (objective 2.5). After an incident review, classify the listed
 * controls by function (preventative / detective / corrective / compensating) and by type (managerial / operational /
 * technical), classify risk-register decisions as accept / transfer / avoid / mitigate (or no valid response), pick the
 * interim action for a finding that cannot be patched, and pick the control that closes a detection gap. Keys come from
 * the rule table in rules/controls.ts (CT-1..3, RR-1..2) and rules/vuln.ts (VM-6..8).
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import type { Streams } from '../../rng';
import { CONTROL_RULES, CONTROLS, DECISIONS, GAP_DETECTORS, RISK_LABEL, controlByText, decisionByText, type ControlDef, type ControlFunction, type ControlType, type RiskResponse } from '../../rules/controls';
import { classifyInterim } from '../../rules/vuln';
import { choiceByLabel } from '../../solverView';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView } from '../../types';
import { ev, multi, rowsTask, single } from '../helpers';

const ORGS = ['Pinecrest University', 'Calder Freight', 'Meridian Retail Group', 'Larkspur County Services', 'Northwind Health', 'Harbor Credit Union'];
const INCIDENTS = [
  // Each incident's wording fixes which detectors would have seen it (GAP_DETECTORS): hundreds of failures an hour trip
  // a ten-in-five-minutes alert and show in a morning log review; a known plugin exploit matches IDS signatures and the
  // changed files trip FIM; ransomware run with the user's own rights over normal shares involves no exploit, so only
  // the mass-encryption alert sees it.
  { kind: 'vpn', text: 'password guessing against the VPN (hundreds of failed sign-ins an hour) went unnoticed for two days before an account was taken over', gap: 'the password guessing against the VPN' },
  { kind: 'web', text: 'an attacker exploited a known flaw in an outdated plugin on the public web server and changed site files', gap: 'the exploit and the changed site files' },
  { kind: 'ransom', text: 'a user ran a malicious attachment and the ransomware, using that user’s own access over normal file shares, encrypted two file servers', gap: 'the encryption on the file servers' },
] as const;
/** Controls left out of the gap task's options per incident: they arguably surface the activity indirectly (lockouts
 * reach the help desk; trained users report attachments), so they would make a second answer set defensible. */
const GAP_EXCLUDE: Record<keyof typeof GAP_DETECTORS, readonly string[]> = { vpn: ['lockout'], web: [], ransom: ['training'] };
/** Solver side: incident kind from the scenario wording. */
const incidentKind = (intro: string): keyof typeof GAP_DETECTORS | undefined =>
  /password guessing against the VPN/.test(intro) ? 'vpn' : /outdated plugin on the public web server/.test(intro) ? 'web' : /encrypted two file servers/.test(intro) ? 'ransom' : undefined;
const FN: ControlFunction[] = ['preventative', 'detective', 'corrective', 'compensating'];
const TY: ControlType[] = ['managerial', 'operational', 'technical'];
const cap = (s: string) => s[0].toUpperCase() + s.slice(1);
const FN_CHOICES = FN.map((f) => ({ id: `f-${f}`, text: cap(f) }));
const TY_CHOICES = TY.map((t) => ({ id: `y-${t}`, text: cap(t) }));
const RR: RiskResponse[] = ['accept', 'transfer', 'avoid', 'mitigate', 'none'];
const RR_CHOICES = RR.map((r) => ({ id: `k-${r}`, text: RISK_LABEL[r] }));
const FN_WHY: Record<ControlFunction, string> = {
  preventative: 'it stops the event before it happens (CT-2)',
  detective: 'it identifies or alerts on the event; it does not stop it (CT-2)',
  corrective: 'it repairs or restores after the event (CT-2)',
  compensating: 'it stands in for a control that cannot be applied yet (CT-1), even though it also blocks',
};
const TY_WHY: Record<ControlType, string> = {
  managerial: 'it is a policy, plan or risk decision (CT-3)',
  operational: 'people carry it out as routine work (CT-3)',
  technical: 'a system enforces it (CT-3)',
};
const RR_WHY: Record<RiskResponse, string> = {
  accept: 'the risk owner documented a decision to live with the risk (RR-1)',
  transfer: 'another party now bears the loss (RR-1)',
  avoid: 'the activity that created the risk was stopped (RR-1)',
  mitigate: 'a control was added or the flaw fixed to reduce the risk (RR-1)',
  none: 'nothing was decided or documented, so it is not acceptance or any other response (RR-2)',
};

interface Facts { org: string; inc: (typeof INCIDENTS)[number]; incId: string; controls: ControlDef[]; decisions: (typeof DECISIONS)[number][]; fpCount: number; legacy: string; findingId: string; level: Level }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const fpCount = f.int(k.falsePositives[0], k.falsePositives[1]);
  const inc = f.pick(INCIDENTS);
  // Controls: a detective control that would have noticed this incident (for the gap task), then at least one of each
  // function and each type, so both dropdowns can cover every choice.
  const need = [CONTROLS.filter((c) => GAP_DETECTORS[inc.kind].includes(c.key)), ...FN.map((x) => CONTROLS.filter((c) => c.fn === x)), ...TY.map((x) => CONTROLS.filter((c) => c.type === x))];
  const chosen = new Set<ControlDef>();
  for (const pool of need) if (!pool.some((c) => chosen.has(c))) chosen.add(f.pick(pool));
  const n = level === 1 ? 8 : level === 2 ? 9 : 11;
  for (const c of f.shuffle(CONTROLS.filter((x) => !chosen.has(x)))) if (chosen.size < n) chosen.add(c);
  const controls = f.shuffle([...chosen]);
  // Decisions: one of each valid response, plus fpCount "no decision" entries (the planted false acceptances).
  const valid = (['accept', 'transfer', 'avoid', 'mitigate'] as const).map((x) => f.pick(DECISIONS.filter((d) => d.resp === x)));
  const none = f.sample(DECISIONS.filter((d) => d.resp === 'none'), fpCount);
  const decisions = f.shuffle([...valid, ...none]);
  return {
    org: core?.org ?? f.pick(ORGS), inc, incId: `INC-${f.int(2000, 8999)}`, controls, decisions, fpCount,
    legacy: f.pick(['SRV-HR-04', 'SRV-LAB-11', 'SRV-PAY-02', 'SRV-OPS-17']), findingId: `F-${f.int(10, 99)}`, level,
  };
}

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const status = (c: ControlDef) => (c.key === 'waf' || c.key === 'vlan' ? 'Interim' : n.pick(['In place', 'In place', 'Added after review']));
  const ids = fa.controls.map((_, i) => `C-${i + 1}`);
  // L3 mixes formats: half the controls in a table, the rest as plan excerpt lines (CT ids stay the same).
  const split = level === 3 ? Math.ceil(fa.controls.length / 2) : fa.controls.length;
  const tableRows = fa.controls.slice(0, split).map((c, i) => [ids[i], c.text, status(c)]);
  const excerpt = fa.controls.slice(split).map((c, i) => `${ids[split + i]}: ${c.text} (${status(c).toLowerCase()})`);
  const A = { id: 'A', kind: 'table' as const, title: level === 3 ? `Controls listed in this year’s incident reviews, ${fa.incId} included (table and security plan excerpt)` : `Controls listed in this year’s incident reviews, ${fa.incId} included`, source: 'Post-incident review', ordered: false,
    lines: [...table(['ID', 'Control', 'Status'], tableRows), ...(excerpt.length ? ['', 'Security plan excerpt:', ...excerpt] : [])] };
  const aLine = (c: ControlDef) => { const i = fa.controls.indexOf(c); return i < split ? i + 3 : split + 2 + 3 + (i - split); };
  const decIds = fa.decisions.map((_, i) => `R-${i + 1}`);
  const B = { id: 'B', kind: 'table' as const, title: 'Risk register: decisions recorded this quarter', source: 'Risk register', ordered: false,
    lines: table(['ID', 'Risk and decision'], fa.decisions.map((d, i) => [decIds[i], d.text])) };
  const C = { id: 'C', kind: 'report' as const, title: `Open finding ${fa.findingId}`, source: 'Vulnerability management ticket', lines: [
    `${fa.findingId}: remote code execution in the HR application on ${fa.legacy}.`,
    'The vendor ends support next quarter; no patch will be released for this version.',
    'Replacement is planned but cannot go live for four months.',
    'The application is used by HR staff on the internal network only.',
  ] };
  const tag = { topic: 'vuln' as const };
  const tasks = [];

  const fnRows = fa.controls.filter((c) => c.fn).slice(0, level === 1 ? 4 : 5);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'function', exhibitRefs: ['A'], concept: 'control-types', rules: ['CT-1', 'CT-2'],
    prompt: 'Classify each control in Exhibit A by function. Where a control stands in for one that cannot be applied yet, choose Compensating.',
    choices: FN_CHOICES,
    rows: fnRows.map((c) => ({ id: `fr-${c.key}`, label: `${ids[fa.controls.indexOf(c)]}: ${c.text}`, correct: `f-${c.fn}`, why: `${ids[fa.controls.indexOf(c)]} is ${c.fn}: ${FN_WHY[c.fn!]}.` })),
    reason: 'Function asks what the control does relative to the event: stop it, notice it, or repair after it. A control that temporarily replaces a required fix is compensating under the stated rule, even though it also blocks.',
    takeaway: 'Preventative stops, detective notices, corrective repairs; a stand-in is compensating.',
    hints: ['For each control, ask: does it stop, notice or repair?', 'Look at the Status column for temporary measures.'],
    evidence: [ev('A', fnRows.map(aLine))], plausible: ['f-preventative'] }, o));

  const tyRows = fa.controls.filter((c) => c.type).slice(0, level === 1 ? 4 : 5);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'type', exhibitRefs: ['A'], concept: 'control-types', rules: ['CT-3'],
    prompt: 'Classify each control in Exhibit A as managerial, operational or technical.',
    choices: TY_CHOICES,
    rows: tyRows.map((c) => ({ id: `tr-${c.key}`, label: `${ids[fa.controls.indexOf(c)]}: ${c.text}`, correct: `y-${c.type}`, why: `${ids[fa.controls.indexOf(c)]} is ${c.type}: ${TY_WHY[c.type!]}.` })),
    reason: 'Type asks how the control is implemented: on paper as a decision or policy (managerial), by people doing the work (operational), or by technology (technical). A log review is operational even though it reads technical data.',
    takeaway: 'Managerial = policy and risk decisions; operational = people; technical = systems.',
    hints: ['Who or what carries out each control?', 'A person reading logs is different from a system raising an alert.'],
    evidence: [ev('A', tyRows.map(aLine))], plausible: ['y-operational'] }, o));

  tasks.push(rowsTask('dropdown', { ...tag, id: 'risk', exhibitRefs: ['B'], concept: 'risk-responses', rules: ['RR-1', 'RR-2'],
    prompt: 'Which risk response does each register entry in Exhibit B represent?',
    choices: RR_CHOICES,
    rows: fa.decisions.map((d, i) => ({ id: `rr-${d.key}`, label: decIds[i], correct: `k-${d.resp}`, why: `${decIds[i]} is ${RISK_LABEL[d.resp].toLowerCase()}: ${RR_WHY[d.resp]}.` })),
    reason: 'Accept needs a documented decision by the risk owner; transfer moves the loss to another party; avoid stops the risky activity; mitigate reduces likelihood or impact. Closing a finding with no decision on record is not acceptance.',
    takeaway: 'No documented decision means no risk response, not acceptance.',
    hints: ['Look for who bears the loss and whether a decision was recorded.', 'Did the activity stop, or was a control added?'],
    evidence: [ev('B', fa.decisions.map((_, i) => i + 3))], plausible: ['k-accept'] }, o));

  const interim = [
    { id: 'ia-compensate', text: `Isolate ${fa.legacy} to the HR subnets; track it`, why: `Correct: a compensating control reduces the risk until the replacement goes live, and it is tracked (VM-6).` },
    { id: 'ia-rescore', text: `Lower ${fa.findingId}’s score since only HR staff use it`, why: 'Changing the score hides the risk; the score describes the flaw, and exceptions need approval (VM-7).' },
    { id: 'ia-accept-silent', text: `Mark ${fa.findingId} as accepted without an exception record`, why: 'Acceptance without a documented, approved exception is not acceptance; nothing reduces the risk (VM-6, RR-2).' },
    { id: 'ia-wait', text: `Leave ${fa.findingId} open until the replacement goes live`, why: 'Waiting four months leaves a known remote code execution open with no control (VM-8).' },
  ];
  tasks.push(single({ ...tag, id: 'interim', exhibitRefs: ['C'], concept: 'compensating-control', rules: ['VM-6', 'VM-7', 'VM-8'],
    prompt: `No patch will be released for ${fa.findingId} (Exhibit C). What should the team do now?`,
    options: interim, correct: 'ia-compensate',
    reason: 'When a fix cannot be applied, reduce the risk with a compensating control and track it until the real fix (here the replacement) lands. Rescoring, silent acceptance and waiting all leave the risk unmanaged.',
    takeaway: 'No patch available: compensate and track, never hide or ignore.',
    hints: ['Which option reduces the risk now?', 'Which options only change paperwork?'],
    evidence: [ev('C', [1, 2, 3])], plausible: ['ia-wait'] }, o));

  // Detection gap: the incident went unnoticed. A defined correct set (select all that apply): every control in
  // Exhibit A that watches the activity that went unnoticed (GAP_DETECTORS). Every other detective control in Exhibit A
  // is offered too, so "any detective control" is not enough; non-detective controls fill the rest.
  const watchers = fa.controls.filter((c) => GAP_DETECTORS[fa.inc.kind].includes(c.key));
  const otherDet = fa.controls.filter((c) => c.fn === 'detective' && !watchers.includes(c));
  const fillers = fa.controls.filter((c) => c.fn !== 'detective' && !GAP_EXCLUDE[fa.inc.kind].includes(c.key));
  const gapOpts = [...watchers, ...otherDet, ...fillers.filter((c) => c.fn).concat(fillers.filter((c) => !c.fn))].slice(0, 6);
  const notWatch: Record<string, string> = { siem: 'it alerts on failed sign-ins, which this incident did not involve', logreview: 'it covers VPN logs, which this incident does not appear in', fim: 'it watches the web servers, not where this activity happened', ids: 'it matches known exploit signatures, and no exploit was involved here', edr: 'it alerts on mass file encryption, which this incident did not involve' };
  const cid = (c: ControlDef) => ids[fa.controls.indexOf(c)];
  tasks.push(multi({ ...tag, id: 'gap', exhibitRefs: ['A'], concept: 'control-types', rules: ['CT-2'], announceCount: false,
    prompt: `The ${fa.incId} review found that ${fa.inc.gap} went unnoticed until much later. Which controls in Exhibit A would have made that activity visible to the team? Select all that apply.`,
    options: gapOpts.map((c) => ({ id: `g-${c.key}`, text: `${cid(c)} – ${c.text}`, why: watchers.includes(c) ? `Correct: ${cid(c)} is a detective control that watches this activity, so it would have made it visible.` : c.fn === 'detective' ? `${cid(c)} is detective, but ${notWatch[c.key]}.` : `${cid(c)} is ${c.fn ?? c.type}: ${c.fn ? FN_WHY[c.fn] : TY_WHY[c.type!]}; it does not make activity visible.` })),
    correct: watchers.map((c) => `g-${c.key}`),
    reason: `A gap in noticing activity is a detection gap; it is closed by detective controls (an alert, monitoring or a log review) that watch that activity: here ${watchers.map(cid).join(' and ')}. A detective control that watches something else would still have missed it, and preventative controls reduce how often it happens but do not tell anyone when it does.`,
    takeaway: 'A "nobody noticed" finding needs a detective control that watches that activity.',
    hints: ['Which controls would make someone aware of this activity?', 'Detective is not enough: does it watch where this happened?'],
    evidence: [ev('A', watchers.map(aLine))], plausible: otherDet.slice(0, 1).map((c) => `g-${c.key}`) }, o));

  // How the interim isolation from Exhibit C is classified: the stated rule CT-1 decides between compensating and
  // preventative (it also blocks).
  tasks.push(single({ ...tag, id: 'interimfn', exhibitRefs: ['C'], concept: 'control-types', rules: ['CT-1', 'CT-2'],
    prompt: `The team restricts access to ${fa.legacy} until the replacement for ${fa.findingId} goes live. Under rule CT-1 (classify by the role the control plays here), what is that control?`,
    options: [
      { id: 'n-compensating', text: 'Compensating', why: 'Correct: it stands in for the patch that cannot be applied (CT-1).' },
      { id: 'n-preventative', text: 'Preventative', why: 'It does block access, but CT-1 says to classify by its role here: a stand-in for the missing fix.' },
      { id: 'n-corrective', text: 'Corrective', why: 'Nothing is being repaired or restored after an event; the flaw remains (CT-2).' },
      { id: 'n-detective', text: 'Detective', why: 'Restricting access does not identify or alert on anything (CT-2).' },
    ], correct: 'n-compensating',
    reason: 'A control applied because the required control (here a patch) cannot be applied yet is compensating. It often also prevents, which is why the rule asks for the role it plays in this situation.',
    takeaway: 'Temporary stand-in for a fix you cannot apply = compensating.',
    hints: ['Why is the restriction being added at all?', 'What would normally fix this finding?'],
    evidence: [ev('C', [2, 3])], plausible: ['n-preventative'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'vuln-controls',
    title: ph.pick(['Control types after an incident', 'Post-incident control review', 'Controls and risk decisions', 'Classifying controls and risk responses']),
    intro: ph.pick([
      `In ${fa.incId}, ${fa.inc.text}. The annual review lists the controls from every incident this year and the risk decisions made since.`,
      `${fa.incId} is closed: ${fa.inc.text}. Audit wants the controls and risk decisions classified.`,
      `After ${fa.incId} (${fa.inc.text}), you are preparing the control summary for the risk committee.`,
      `The ${fa.incId} lessons-learned meeting is tomorrow; ${fa.inc.text}.`,
    ]),
    context: ph.pick([`${fa.org} reports controls by function and type to its audit committee.`, `${fa.org} keeps a risk register reviewed every quarter.`, `${fa.org} is preparing for an external audit of its security program.`]),
    variant: `${fa.inc.kind}-${fa.fpCount}`, artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: 'Classify each control twice: by what it does (function) and by how it is carried out (type).', evidenceRefs: [ev('A', fnRows.map(aLine))] },
      { text: 'Controls marked Interim stand in for a fix that cannot be applied yet: compensating (CT-1).' },
      { text: 'In the risk register, look for who bears the loss and whether a decision was documented; entries with no decision are not acceptance (RR-2).', evidenceRefs: [ev('B', fa.decisions.map((_, i) => i + 3))] },
      { text: `${fa.findingId} has no patch coming: compensate and track (VM-6).`, evidenceRefs: [ev('C', [1, 2])] },
      { text: 'Candidates lose points by calling every blocking control preventative and by treating a closed ticket as accepted risk.' },
    ],
    meta: { falsePositives: fa.fpCount, mixedFormat: level === 3 },
    fingerprint: ['vuln-controls', fa.incId, fa.controls.map((c) => c.key).join(','), fa.decisions.map((d) => d.key).join(',')],
  };
}

/* ---------- independent solver: reads the exhibit text and the rule table only ---------- */
function solve(seg: SolverView): SolverResult {
  const [A, B, C] = seg.artifacts;
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const controlOf = new Map<string, ControlDef>();
  for (const l of A.lines) {
    const row = /^(C-\d+)\s{2,}(.+?)\s{2,}(In place|Added after review|Interim)$/.exec(l) ?? /^(C-\d+): (.+) \((in place|added after review|interim)\)$/.exec(l);
    if (!row) continue;
    const c = controlByText(row[2]);
    if (!c) problems.push(`unknown control "${row[2]}"`); else controlOf.set(row[1], c);
  }
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const label = (s: string) => controlOf.get(/^(C-\d+)/.exec(s)?.[1] ?? '');
  const rowKeys = (id: string, pick: (c: ControlDef) => string | undefined) => {
    const task = t(id);
    if (!task) return;
    keys[id] = { rows: Object.fromEntries((task.rows ?? []).map((row) => { const c = label(row.label); const ch = c && choiceByLabel(task, pick(c) ?? ''); if (!ch) problems.push(`${id}: cannot classify ${row.label}`); return [row.id, ch ?? '?']; })) };
  };
  rowKeys('function', (c) => c.fn);
  rowKeys('type', (c) => c.type);
  const rk = t('risk');
  if (rk) {
    const decOf = new Map(B.lines.slice(2).map((l) => cells(l)).map((c) => [c[0], decisionByText(c.slice(1).join('  '))]));
    keys.risk = { rows: Object.fromEntries((rk.rows ?? []).map((row) => { const d = decOf.get(row.label); const ch = d && choiceByLabel(rk, RISK_LABEL[d.resp]); if (!ch) problems.push(`risk: cannot read ${row.label}`); return [row.id, ch ?? '?']; })) };
  }
  const it = t('interim');
  if (it) {
    if (!C.lines.some((l) => /no patch will be released/i.test(l))) problems.push('interim: Exhibit C does not say the patch is unavailable');
    const ok = it.options.filter((op) => classifyInterim(op.text) === 'compensate');
    if (ok.length !== 1) problems.push(`interim: ${ok.length} compensating options`); else keys.interim = { ids: [ok[0].id] };
  }
  const gp = t('gap');
  if (gp) {
    const kind = incidentKind(seg.intro);
    if (!kind) problems.push('gap: cannot read the incident');
    else {
      const ids = gp.options.filter((op) => GAP_DETECTORS[kind].includes(label(op.text)?.key ?? '')).map((op) => op.id);
      if (!ids.length) problems.push('gap: no option watches the unnoticed activity');
      if (gp.options.some((op) => GAP_EXCLUDE[kind].includes(label(op.text)?.key ?? ''))) problems.push('gap: an indirectly defensible control is offered');
      keys.gap = { ids };
    }
  }
  const nf = t('interimfn');
  if (nf) {
    // CT-1: a control added because the fix cannot be applied is compensating; requires Exhibit C to say so.
    const noFix = C.lines.some((l) => /no patch will be released/i.test(l));
    const id = noFix ? choiceByLabel(nf, 'Compensating') : undefined;
    if (!id) problems.push('interimfn: cannot apply CT-1'); else keys.interimfn = { ids: [id] };
  }
  return { keys, problems };
}

export const controls: PbqTemplate<Facts> = {
  id: 'vuln-controls', version: 4, topic: 'vuln', domain: 'Vulnerability Management', name: 'Control types and risk responses',
  concepts: ['control-types', 'risk-responses', 'compensating-control'],
  variants: ['vpn-<n>', 'web-<n>', 'ransom-<n>'], provides: [], accepts: [],
  drawFacts, build, solve,
};

/** Rule ids cited by this template (documented in docs/pbq-rules.md). */
export const CONTROL_RULE_IDS = CONTROL_RULES.map((r) => r.id);
