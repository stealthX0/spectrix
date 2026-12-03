/**
 * Vulnerability 4: control types and risk responses (objective 2.5). After an incident review, classify the listed
 * controls by function (preventative / detective / corrective / compensating) and by type (managerial / operational /
 * technical), classify risk-register decisions as accept / transfer / avoid / mitigate (or no valid response), pick the
 * interim action for a finding that cannot be patched, and pick the control that closes a detection gap. Keys come from
 * the rule table in rules/controls.ts (CT-1..3, RR-1..2) and rules/vuln.ts (VM-6..8).
 */
import { cells } from '../../engines/log';
import type { Streams } from '../../rng';
import { CONTROL_RULES, CONTROLS, GAP_DETECTORS, RISK_LABEL, controlByText, type ControlDef, type ControlFunction, type ControlType, type RiskResponse } from '../../rules/controls';
import { classifyInterim } from '../../rules/vuln';
import { choiceByLabel } from '../../solverView';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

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

type Kind = 'plain' | 'benign' | 'gap';
type Resp = RiskResponse;
/** A register entry: its response class is what the solver reads from the wording and the exception register. */
interface Entry { id: string; text: string; date: string; resp: Resp; exc?: string; excState?: 'approved' | 'expired' | 'rejected' | 'pending' | 'archived'; flagged?: boolean }
interface Exc { id: string; entry: string; approver: string; status: 'Approved' | 'Rejected' | 'Pending'; expires: string }
interface Facts { org: string; inc: (typeof INCIDENTS)[number]; incId: string; controls: ControlDef[]; entries: Entry[]; excs: Exc[]; legacy: string; findingId: string; level: Level; kind: Kind; year: number; renew: string }

const ASSETS = ['Kiosk OS', 'Lab printer', 'Payment gateway', 'Payroll hosting', 'Legacy FTP service', 'Field-office USB collection', 'Webmail', 'VPN appliance', 'Intranet', 'Backup server', 'HR portal', 'Badge system',
  'Guest Wi-Fi', 'CRM', 'Data warehouse', 'Build server', 'DNS resolver', 'Fax gateway', 'Visitor kiosk', 'Print server', 'SFTP gateway', 'Wiki', 'Ticketing system', 'Time clock', 'CCTV recorder', 'Mail relay',
  'File server', 'Test lab', 'Marketing site', 'Mobile app API', 'Door controller', 'Room booking app'];
const FLAWS = ['weak cipher', 'outdated library', 'unsupported OS', 'XSS finding', 'default SNMP community', 'TLS 1.0 enabled', 'missing patch', 'open SMB share', 'shared admin account', 'weak password policy'];
const TEXT: Record<Exclude<Resp, 'accept'>, ((a: string, fl: string) => string)[]> = {
  transfer: [(a) => `${a} fraud losses: cyber insurance now covers losses above the deductible`, (a) => `${a}: moved to a provider that contractually bears breach costs`],
  avoid: [(a) => `${a}: business agreed to shut the service down`, (a) => `${a}: process discontinued entirely`],
  mitigate: [(a, fl) => `${a} ${fl}: vendor patch installed and verified by rescan`, (a, fl) => `${a} ${fl}: firewall rule added and tested to block the exposure`, (a, fl) => `${a} ${fl}: configuration fixed and verified`],
  none: [(a, fl) => `${a} ${fl}: ticket closed as "won’t fix" with no owner sign-off`, (a, fl) => `${a} ${fl}: left out of the report with no recorded decision`, (a, fl) => `${a} ${fl}: marked resolved without a fix or an exception`],
};
const READ: [RegExp, Exclude<Resp, 'accept'>][] = [
  [/cyber insurance now covers|contractually bears breach costs/, 'transfer'], [/shut the service down|discontinued entirely/, 'avoid'],
  [/patch installed and verified|firewall rule added and tested|configuration fixed and verified/, 'mitigate'], [/no owner sign-off|no recorded decision|without a fix or an exception/, 'none'],
];
const ASOF = (y: number) => `${y}-06-30`;
const NEXT = (y: number) => `${y}-09-30`;
const CUTOFF = (y: number) => `${y}-01-01`;
const VERDICT = {
  right: 'Right: its exception is not both approved and current, so it is not valid',
  wrong: 'Wrong: its exception is approved and still current, so the acceptance stands',
  unknown: 'Cannot tell: its exception predates the export, so it is not listed there',
  any: 'Wrong: any entry that its owner marked as accepted is a valid risk response',
  never: 'Right: a risk that has a known fix available can never be accepted at all',
  transfer: 'Wrong: it is really a transfer, because the owner signed for the whole loss',
} as const;
const GAP = {
  request: 'Request the archived exception before reporting it either way',
  valid: 'Report it as a valid acceptance, since the owner accepted it',
  invalid: 'Report it as no valid response, since no exception is listed',
  remove: 'Delete the entry from the register until the archive is searched',
  mitigate: 'Record it as mitigated, since a decision was made at some point',
  renew: 'Ask the owner to sign a new exception dated before the cutoff',
} as const;

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  // A chained segment (core facts) is always plain: a benign or gap segment cannot hand a compromised host on.
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const inc = f.pick(INCIDENTS);
  // Controls: a detective control that would have noticed this incident (for the gap task), then at least one of each
  // function and each type, so both dropdowns can cover every choice.
  const need = [CONTROLS.filter((c) => GAP_DETECTORS[inc.kind].includes(c.key)), ...FN.map((x) => CONTROLS.filter((c) => c.fn === x)), ...TY.map((x) => CONTROLS.filter((c) => c.type === x))];
  const chosen = new Set<ControlDef>();
  for (const pool of need) if (!pool.some((c) => chosen.has(c))) chosen.add(f.pick(pool));
  const nC = level === 1 ? 8 : level === 2 ? 9 : 11;
  for (const c of f.shuffle(CONTROLS.filter((x) => !chosen.has(x)))) if (chosen.size < nC) chosen.add(c);
  const controls = f.shuffle([...chosen]);
  const year = f.pick([2024, 2025, 2026]);
  const nE = level === 1 ? f.int(17, 23) : level === 2 ? f.int(38, 46) : f.int(64, 72);
  const day = () => `${String(f.int(1, 28)).padStart(2, '0')}`;
  const after = () => `${year}-${String(f.int(1, 6)).padStart(2, '0')}-${day()}`;
  const before = () => `${year - 1}-${String(f.int(7, 12)).padStart(2, '0')}-${day()}`;
  const excNums = f.sample(Array.from({ length: 300 }, (_, i) => 100 + i), nE + 6);
  let xi = 0;
  const excId = () => `EXC-${excNums[xi++]}`;
  // Acceptances: the flagged one, two or three valid ones (one lapses before the next review), and near-misses.
  const accepts: { st: Entry['excState']; flagged?: boolean }[] = [
    { st: kind === 'benign' ? 'approved' : kind === 'gap' ? 'archived' : f.pick(['expired', 'rejected', 'pending'] as const), flagged: true },
    { st: 'approved' }, { st: 'approved' }, ...(level >= 2 ? [{ st: 'approved' as const }] : []),
    { st: f.pick(['expired', 'rejected'] as const) }, ...(level >= 2 ? [{ st: f.pick(['pending', 'expired'] as const) }] : []),
  ];
  const assets = f.shuffle([...ASSETS]);
  const entries: Entry[] = [];
  const excs: Exc[] = [];
  let renew = '';
  accepts.forEach((a, i) => {
    const asset = assets[i % assets.length]; const fl = f.pick(FLAWS); const exc = excId();
    const date = a.st === 'archived' ? before() : after();
    entries.push({ id: '', text: `${asset} ${fl}: owner accepted the risk under ${exc}`, date, resp: a.st === 'approved' ? 'accept' : 'none', exc, excState: a.st, flagged: a.flagged });
    if (a.st === 'archived') return;
    const status = a.st === 'approved' || a.st === 'expired' ? 'Approved' : a.st === 'rejected' ? 'Rejected' : 'Pending';
    // The second acceptance is the one that lapses before the next review; other valid ones run past it.
    const expires = a.st === 'expired' ? `${year}-${String(f.int(3, 6)).padStart(2, '0')}-${day()}` : i === 1 ? `${year}-${String(f.int(7, 9)).padStart(2, '0')}-${day()}` : `${year + 1}-${String(f.int(1, 12)).padStart(2, '0')}-${day()}`;
    if (a.st === 'expired' && expires >= ASOF(year)) return;
    if (i === 1) renew = exc;
    excs.push({ id: exc, entry: '', approver: f.pick(['CIO', 'CISO', 'Risk committee', 'Asset owner']), status, expires: status === 'Approved' ? expires : '-' });
  });
  const others: Resp[] = ['transfer', 'avoid', 'mitigate', 'none'];
  let k = accepts.length;
  while (entries.length < nE) {
    const resp = others[(entries.length + f.int(0, 3)) % 4];
    const asset = assets[k++ % assets.length];
    entries.push({ id: '', text: f.pick(TEXT[resp as Exclude<Resp, 'accept'>])(asset, f.pick(FLAWS)), date: after(), resp });
  }
  const shuffled = f.shuffle(entries);
  shuffled.forEach((e, i) => { e.id = `R-${String(i + 1).padStart(3, '0')}`; });
  for (const x of excs) x.entry = shuffled.find((e) => e.exc === x.id)!.id;
  // Decoy exceptions for entries in other registers.
  for (let i = 0; i < 2; i++) excs.push({ id: excId(), entry: `OPS-${f.int(10, 99)}`, approver: f.pick(['CIO', 'CISO', 'Risk committee']), status: 'Approved', expires: `${year + 1}-${String(f.int(1, 12)).padStart(2, '0')}-${day()}` });
  return { org: f.pick(ORGS), inc, incId: `INC-${f.int(2000, 8999)}`, controls, entries: shuffled, excs: f.shuffle(excs), legacy: f.pick(['SRV-HR-04', 'SRV-LAB-11', 'SRV-PAY-02', 'SRV-OPS-17']), findingId: `F-${f.int(10, 99)}`, level, kind, year, renew };
}

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const status = (c: ControlDef) => (c.key === 'waf' || c.key === 'vlan' ? 'Interim' : n.pick(['In place', 'In place', 'Added after review']));
  const ids = fa.controls.map((_, i) => `C-${i + 1}`);
  // L3 mixes formats: half the controls in a table, the rest as plan excerpt lines (CT ids stay the same).
  const split = level === 3 ? Math.ceil(fa.controls.length / 2) : fa.controls.length;
  const tableRows = fa.controls.slice(0, split).map((c, i) => [ids[i], c.text, status(c)]);
  const excerpt = fa.controls.slice(split).map((c, i) => `${ids[split + i]}: ${c.text} (${status(c).toLowerCase()})`);
  const A = { id: 'A', kind: 'report' as const, title: level === 3 ? `Controls listed in this year’s incident reviews, ${fa.incId} included (table and security plan excerpt)` : `Controls listed in this year’s incident reviews, ${fa.incId} included`, source: 'Post-incident review',
    lines: [...table(['ID', 'Control', 'Status'], tableRows), ...(excerpt.length ? ['', 'Security plan excerpt:', ...excerpt] : [])] };
  const aLine = (c: ControlDef) => { const i = fa.controls.indexOf(c); return i < split ? i + 3 : split + 2 + 3 + (i - split); };
  const B = { id: '', kind: 'table' as const, title: `Risk register: decisions recorded (as of ${ASOF(fa.year)})`, source: 'Risk register', ordered: false,
    lines: table(['ID', 'Risk and decision', 'Decided'], fa.entries.map((e) => [e.id, e.text, e.date])) };
  const R = referenceExhibit({ id: '', title: `Exception register as of ${ASOF(fa.year)}`, source: 'GRC tool export',
    columns: ['Exception', 'Register entry', 'Approved by', 'Status', 'Expires'], rows: fa.excs.map((x) => [x.id, x.entry, x.approver, x.status, x.expires]) });
  R.lines.push('', `Export note: exceptions approved before ${CUTOFF(fa.year)} are archived and not in this export.`);
  const noteLine = R.lines.length;
  const C = { id: '', kind: 'report' as const, title: `Open finding ${fa.findingId}`, source: 'Vulnerability management ticket', lines: [
    `${fa.findingId}: remote code execution in the HR application on ${fa.legacy}.`,
    'The vendor ends support next quarter; no patch will be released for this version.',
    'Replacement is planned but cannot go live for four months.',
    'The application is used by HR staff on the internal network only.',
  ] };
  const arts = [A, B, R, C];
  arts.forEach((a, i) => { a.id = 'ABCD'[i]; });
  const BI = B.id; const RI = R.id; const CI = C.id;
  const bLine = (e: Entry) => fa.entries.indexOf(e) + 3;
  const rLine = (exc?: string) => { const i = fa.excs.findIndex((x) => x.id === exc); return i < 0 ? [] : [i + 3]; };
  const tag = { topic: 'vuln' as const };
  const tasks: Task[] = [];
  const flagged = fa.entries.find((e) => e.flagged)!;
  const pickOpts = (key: Opt, others: Opt[]) => o.shuffle([key, ...o.shuffle(others)].slice(0, nOpts));
  const excOf = (e: Entry) => fa.excs.find((x) => x.id === e.exc);
  const stateWhy = (e: Entry) => ({ approved: `${e.exc} is approved and runs to ${excOf(e)?.expires}`, expired: `${e.exc} expired on ${excOf(e)?.expires}`, rejected: `${e.exc} was rejected`, pending: `${e.exc} is still pending approval`, archived: `${e.exc} predates the export` } as Record<string, string>)[e.excState ?? ''] ?? 'no exception is cited';

  // 1. the flagged acceptance (anchor)
  const vKey: keyof typeof VERDICT = benign ? 'wrong' : gapK ? 'unknown' : 'right';
  const vWhy: Record<keyof typeof VERDICT, string> = {
    right: vKey === 'right' ? `Correct (RR-3): ${stateWhy(flagged)}, so the acceptance is not a valid risk response.` : benign ? `Violates RR-3 the other way: ${stateWhy(flagged)}, so the acceptance stands.` : 'Violates AN-1: the exception is archived, not missing; nothing shows it is invalid.',
    wrong: vKey === 'wrong' ? `Correct (RR-1, RR-3, BN-1): ${stateWhy(flagged)}, so the acceptance stands and the flag can be closed.` : gapK ? 'Violates AN-1: the exception is not in the export, so nothing shows it is approved and current.' : `Violates RR-3: ${stateWhy(flagged)}.`,
    unknown: gapK ? `Correct (AN-1): ${flagged.id} was decided on ${flagged.date}, before the ${CUTOFF(fa.year)} cutoff, so its exception is archived and not in Exhibit ${RI}.` : `${flagged.exc} is in Exhibit ${RI}, so its status can be read.`,
    any: 'Violates RR-2 and RR-3: an owner’s mark is not enough; the exception must be approved and current.',
    never: 'Violates RR-1: acceptance is a valid response for any risk when the owner documents it.',
    transfer: 'Transfer means another party bears the loss (RR-1); an owner signing an exception is acceptance.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: [BI, RI], concept: 'risk-responses', rules: benign ? ['RR-1', 'RR-3', 'BN-1'] : gapK ? ['AN-1', 'RR-3'] : ['RR-2', 'RR-3'],
    prompt: `Audit flagged ${flagged.id} in Exhibit ${BI} for follow-up. Does that flag hold up?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as (keyof typeof VERDICT)[]).filter((x) => x !== vKey).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] }))), correct: `v-${vKey}`,
    reason: gapK ? `${flagged.id} cites ${flagged.exc} and was decided on ${flagged.date}. Exhibit ${RI} leaves out exceptions approved before ${CUTOFF(fa.year)}, so the absence of ${flagged.exc} proves nothing either way.`
      : `${flagged.id} cites ${flagged.exc}. In Exhibit ${RI}, ${stateWhy(flagged)} (as of ${ASOF(fa.year)}). ${benign ? 'The acceptance is valid, so the audit flag is a false positive.' : 'An acceptance counts only under an approved, unexpired exception, so this is not a valid risk response.'}`,
    takeaway: 'An acceptance is only as good as its exception record: approved and in date.',
    hints: [`Which exception does ${flagged.id} cite?`, `What does Exhibit ${RI} say about it on ${ASOF(fa.year)}?`],
    evidence: [ev(BI, [bLine(flagged)]), ev(RI, gapK ? [noteLine] : rLine(flagged.exc))], plausible: gapK ? ['v-right', 'v-wrong'] : benign ? ['v-right', 'v-any'] : ['v-wrong', 'v-any'] }, o));

  // 2. the archived exception (L3 gap anchor 2)
  if (gapK) {
    const gWhy: Record<keyof typeof GAP, string> = {
      request: 'Correct (AN-1, AN-2): the archive is an independent record of the same decision; read it before reporting.',
      valid: 'Violates RR-3: an owner’s statement is not the exception record; it may have expired or been rejected.',
      invalid: 'Violates AN-1: the export says older exceptions are archived, so its absence is a gap, not evidence.',
      remove: 'Deleting a register entry hides a known risk decision instead of checking it.',
      mitigate: 'Mitigate means a control was added (RR-1); nothing in the entry says so.',
      renew: 'A backdated exception is a false record; a new decision is dated when it is made.',
    };
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: [BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should ${flagged.id} be reported until ${flagged.exc} is found?`,
      options: o.shuffle((Object.keys(GAP) as (keyof typeof GAP)[]).map((id) => ({ id: `g-${id}`, text: GAP[id], why: gWhy[id] }))), correct: 'g-request',
      reason: `The register entry is older than the export’s cutoff (${CUTOFF(fa.year)}), so Exhibit ${RI} cannot show its exception either way. Get the archived record, then apply RR-3.`,
      takeaway: 'A record left out of an export is a gap to fill, not a negative result.',
      hints: [`When was ${flagged.id} decided?`, `What does the export note in Exhibit ${RI} say about older exceptions?`],
      evidence: [ev(BI, [bLine(flagged)]), ev(RI, [noteLine])], plausible: ['g-invalid', 'g-valid'] }, o));
  }

  // 3. risk response per entry (dropdown; more rows than distinct answers)
  const nonFlag = fa.entries.filter((e) => !e.flagged);
  const pickResp = (resp: Resp, k: number) => n.shuffle(nonFlag.filter((e) => e.resp === resp && (resp !== 'none' || !e.exc))).slice(0, k);
  const nearAccept = n.shuffle(nonFlag.filter((e) => e.exc && e.resp === 'none')).slice(0, 1);
  const rkRows = [...pickResp('accept', 1), ...nearAccept, ...pickResp('transfer', 1), ...pickResp('avoid', 1), ...pickResp('mitigate', 1), ...pickResp('none', level === 3 ? 1 : 0)].slice(0, level === 1 ? 4 : level === 2 ? 5 : 6);
  const rkRowsS = fa.entries.filter((e) => rkRows.includes(e));
  const rrWhy = (e: Entry) => (e.exc ? (e.resp === 'accept' ? `${e.id} is accept: ${stateWhy(e)} (RR-1, RR-3).` : `${e.id} is not a valid response: ${stateWhy(e)} (RR-3).`) : `${e.id} is ${RISK_LABEL[e.resp].toLowerCase()}: ${RR_WHY[e.resp]}.`);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'risk', exhibitRefs: [BI, RI], concept: 'risk-responses', rules: ['RR-1', 'RR-2', 'RR-3'],
    prompt: `Which risk response does each register entry in Exhibit ${BI} represent? Use Exhibit ${RI} for acceptances.`,
    choices: RR_CHOICES,
    rows: rkRowsS.map((e) => ({ id: `rr-${e.id}`, label: e.id, correct: `k-${e.resp}`, why: rrWhy(e) })),
    reason: 'Accept needs a documented decision under an approved, unexpired exception; transfer moves the loss to another party; avoid stops the risky activity; mitigate reduces likelihood or impact. Closing a finding with no decision on record, or citing a lapsed exception, is not acceptance.',
    takeaway: 'No current, approved exception means no risk acceptance.',
    hints: ['Look for who bears the loss and whether a decision was recorded.', `For acceptances, check the exception’s status and expiry in Exhibit ${RI}.`],
    evidence: [ev(BI, rkRowsS.map(bLine)), ev(RI, rkRowsS.flatMap((e) => rLine(e.exc)))], plausible: ['k-accept'] }, o));

  // 4. valid acceptances (multi)
  const validA = nonFlag.filter((e) => e.resp === 'accept');
  const accOthers = [...nonFlag.filter((e) => e.exc && e.resp === 'none'), ...n.shuffle(nonFlag.filter((e) => !e.exc && e.resp === 'none')), ...n.shuffle(nonFlag.filter((e) => e.resp === 'transfer'))];
  const accShown = fa.entries.filter((e) => [...validA, ...accOthers.slice(0, Math.max(nOpts, validA.length + 3) - validA.length)].includes(e));
  if (level >= 2) tasks.push(multi({ ...tag, id: 'accepts', exhibitRefs: [BI, RI], concept: 'risk-responses', rules: ['RR-1', 'RR-3'],
    prompt: `Apart from ${flagged.id}, which of these entries are valid risk acceptances on ${ASOF(fa.year)}? Select ${validA.length}.`,
    options: accShown.map((e) => ({ id: `ac-${e.id}`, text: `${e.id}: ${e.text}`, why: e.resp === 'accept' ? `Correct: ${stateWhy(e)}.` : e.exc ? `Not valid (RR-3): ${stateWhy(e)}.` : e.resp === 'none' ? `${e.id} records no decision at all (RR-2).` : `${e.id} is ${RISK_LABEL[e.resp].toLowerCase()}, not acceptance (RR-1).` })),
    correct: validA.map((e) => `ac-${e.id}`),
    reason: `Each acceptance cites an exception; only those that are Approved with an expiry after ${ASOF(fa.year)} in Exhibit ${RI} count: ${validA.map((e) => `${e.id} (${e.exc})`).join(', ')}.`,
    takeaway: 'Check status and expiry for every acceptance, not just that one is cited.',
    hints: ['Which entries say the owner accepted the risk?', `Which of their exceptions are approved and in date in Exhibit ${RI}?`],
    evidence: [ev(BI, validA.map(bLine)), ev(RI, validA.flatMap((e) => rLine(e.exc)))], plausible: accShown.filter((e) => e.exc && e.resp === 'none').slice(0, 2).map((e) => `ac-${e.id}`) }, o));

  // 5. the acceptance that lapses before the next review
  if (level === 3) {
    const rn = fa.entries.find((e) => e.exc === fa.renew)!;
    const rnOthers = n.shuffle(fa.excs.filter((x) => x.id !== fa.renew));
    tasks.push(single({ ...tag, id: 'renew', exhibitRefs: [BI, RI], concept: 'risk-responses', rules: ['RR-3'],
      prompt: `Which valid acceptance will lapse before the next quarterly review on ${NEXT(fa.year)} unless the owner renews it?`,
      options: pickOpts({ id: `rn-${fa.renew}`, text: `${fa.renew} (${rn.id})`, why: `Correct: approved, and it expires on ${excOf(rn)!.expires}, before ${NEXT(fa.year)}.` },
        rnOthers.map((x) => ({ id: `rn-${x.id}`, text: `${x.id} (${x.entry})`, why: x.status !== 'Approved' ? `${x.id} is ${x.status.toLowerCase()}, so it is not a valid acceptance now.` : x.expires < ASOF(fa.year) ? `${x.id} has already expired (${x.expires}); it is not valid now.` : x.entry.startsWith('OPS-') ? `${x.id} covers ${x.entry}, an entry in another register.` : `${x.id} runs to ${x.expires}, after the next review.` }))),
      correct: `rn-${fa.renew}`,
      reason: `${fa.renew} is approved and valid on ${ASOF(fa.year)}, but it expires on ${excOf(rn)!.expires}: before the next review, so ${rn.id} needs a renewal decision now.`,
      takeaway: 'Track exception expiry dates so acceptances do not lapse silently.',
      hints: [`List the Approved exceptions in Exhibit ${RI}.`, `Which expires between ${ASOF(fa.year)} and ${NEXT(fa.year)}?`],
      evidence: [ev(BI, [bLine(rn)]), ev(RI, rLine(fa.renew))], plausible: rnOthers.filter((x) => x.status === 'Approved' && x.expires < ASOF(fa.year)).slice(0, 1).map((x) => `rn-${x.id}`) }, o));
  }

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
  if (level === 1) tasks.push(rowsTask('dropdown', { ...tag, id: 'type', exhibitRefs: ['A'], concept: 'control-types', rules: ['CT-3'],
    prompt: 'Classify each control in Exhibit A as managerial, operational or technical.',
    choices: TY_CHOICES,
    rows: tyRows.map((c) => ({ id: `tr-${c.key}`, label: `${ids[fa.controls.indexOf(c)]}: ${c.text}`, correct: `y-${c.type}`, why: `${ids[fa.controls.indexOf(c)]} is ${c.type}: ${TY_WHY[c.type!]}.` })),
    reason: 'Type asks how the control is implemented: on paper as a decision or policy (managerial), by people doing the work (operational), or by technology (technical). A log review is operational even though it reads technical data.',
    takeaway: 'Managerial = policy and risk decisions; operational = people; technical = systems.',
    hints: ['Who or what carries out each control?', 'A person reading logs is different from a system raising an alert.'],
    evidence: [ev('A', tyRows.map(aLine))], plausible: ['y-operational'] }, o));

  const interim: Opt[] = [
    { id: 'ia-compensate', text: `Isolate ${fa.legacy} to the HR subnets; track it`, why: 'Correct: a compensating control reduces the risk until the replacement goes live, and it is tracked (VM-6).' },
    { id: 'ia-rescore', text: `Lower ${fa.findingId}’s score since only HR staff use it`, why: 'Changing the score hides the risk; the score describes the flaw, and exceptions need approval (VM-7).' },
    { id: 'ia-accept-silent', text: `Mark ${fa.findingId} as accepted without an exception record`, why: 'Acceptance without a documented, approved exception is not acceptance; nothing reduces the risk (VM-6, RR-2).' },
    { id: 'ia-wait', text: `Leave ${fa.findingId} open until the replacement goes live`, why: 'Waiting four months leaves a known remote code execution open with no control (VM-8).' },
    { id: 'ia-wait2', text: `Leave ${fa.findingId} open and recheck it at the next review`, why: 'A quarter with no control is still a known risk left open; the review changes nothing about it (VM-8).' },
    { id: 'ia-close', text: `Close ${fa.findingId} as risk accepted without approval for now`, why: 'Closing without an approved exception is not a valid response at all (RR-2, RR-3).' },
  ];
  tasks.push(single({ ...tag, id: 'interim', exhibitRefs: [CI], concept: 'compensating-control', rules: ['VM-6', 'VM-7', 'VM-8'],
    prompt: `No patch will be released for ${fa.findingId} (Exhibit ${CI}). What should the team do now?`,
    options: pickOpts(interim[0], interim.slice(1)), correct: 'ia-compensate',
    reason: 'When a fix cannot be applied, reduce the risk with a compensating control and track it until the real fix (here the replacement) lands. Rescoring, silent acceptance and waiting all leave the risk unmanaged.',
    takeaway: 'No patch available: compensate and track, never hide or ignore.',
    hints: ['Which option reduces the risk now?', 'Which options only change paperwork?'],
    evidence: [ev(CI, [1, 2, 3])], plausible: ['ia-wait'] }, o));

  // Detection gap (L1): every control in Exhibit A that watches the activity that went unnoticed (GAP_DETECTORS).
  const watchers = fa.controls.filter((c) => GAP_DETECTORS[fa.inc.kind].includes(c.key));
  const otherDet = fa.controls.filter((c) => c.fn === 'detective' && !watchers.includes(c));
  const fillers = fa.controls.filter((c) => c.fn !== 'detective' && !GAP_EXCLUDE[fa.inc.kind].includes(c.key));
  const gapOpts = [...watchers, ...otherDet, ...fillers.filter((c) => c.fn).concat(fillers.filter((c) => !c.fn))].slice(0, 6);
  const notWatch: Record<string, string> = { siem: 'it alerts on failed sign-ins, which this incident did not involve', logreview: 'it covers VPN logs, which this incident does not appear in', fim: 'it watches the web servers, not where this activity happened', ids: 'it matches known exploit signatures, and no exploit was involved here', edr: 'it alerts on mass file encryption, which this incident did not involve' };
  const cid = (c: ControlDef) => ids[fa.controls.indexOf(c)];
  if (level === 1) tasks.push(multi({ ...tag, id: 'detect', exhibitRefs: ['A'], concept: 'control-types', rules: ['CT-2'], announceCount: false,
    prompt: `The ${fa.incId} review found that ${fa.inc.gap} went unnoticed until much later. Which controls in Exhibit A would have made that activity visible to the team? Select all that apply.`,
    options: gapOpts.map((c) => ({ id: `d-${c.key}`, text: `${cid(c)} – ${c.text}`, why: watchers.includes(c) ? `Correct: ${cid(c)} is a detective control that watches this activity, so it would have made it visible.` : c.fn === 'detective' ? `${cid(c)} is detective, but ${notWatch[c.key]}.` : `${cid(c)} is ${c.fn ?? c.type}: ${c.fn ? FN_WHY[c.fn] : TY_WHY[c.type!]}; it does not make activity visible.` })),
    correct: watchers.map((c) => `d-${c.key}`),
    reason: `A gap in noticing activity is a detection gap; it is closed by detective controls (an alert, monitoring or a log review) that watch that activity: here ${watchers.map(cid).join(' and ')}. A detective control that watches something else would still have missed it, and preventative controls reduce how often it happens but do not tell anyone when it does.`,
    takeaway: 'A "nobody noticed" finding needs a detective control that watches that activity.',
    hints: ['Which controls would make someone aware of this activity?', 'Detective is not enough: does it watch where this happened?'],
    evidence: [ev('A', watchers.map(aLine))], plausible: otherDet.slice(0, 1).map((c) => `d-${c.key}`) }, o));

  // How the interim isolation is classified (L1): CT-1 decides between compensating and preventative.
  if (level === 1) tasks.push(single({ ...tag, id: 'interimfn', exhibitRefs: [CI], concept: 'control-types', rules: ['CT-1', 'CT-2'],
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
    evidence: [ev(CI, [2, 3])], plausible: ['n-preventative'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'vuln-controls',
    title: ph.pick(['Control types and risk decisions', 'Post-incident control and risk review', 'Controls and risk register audit']),
    intro: ph.pick([
      `In ${fa.incId}, ${fa.inc.text}. The annual review lists the controls from every incident this year, and audit flagged ${flagged.id} in the risk register.`,
      `${fa.incId} is closed: ${fa.inc.text}. Audit wants the controls classified and has flagged risk register entry ${flagged.id}.`,
    ]),
    context: ph.pick([`${fa.org} reports controls by function and type to its audit committee.`, `${fa.org} keeps a risk register reviewed every quarter; acceptances need an exception in the GRC tool.`]),
    variant: `${fa.inc.kind}-${kind}`, artifacts: arts, tasks,
    walkthrough: [
      { text: gapK ? `${flagged.id} predates the export’s cutoff: its exception is archived, so the flag cannot be settled yet (AN-1).` : `${flagged.id}: ${stateWhy(flagged)}, so ${benign ? 'the acceptance stands and the flag is a false positive' : 'it is no valid risk response'} (RR-3).`, evidenceRefs: [ev(BI, [bLine(flagged)])] },
      { text: `For every acceptance, check the exception’s status and expiry in Exhibit ${RI}; entries with no decision are not acceptance (RR-2).`, evidenceRefs: [ev(BI, validA.map(bLine))] },
      { text: 'Classify each control by what it does (function) and how it is carried out (type); Interim controls are compensating (CT-1).', evidenceRefs: [ev('A', fnRows.map(aLine))] },
      { text: `${fa.findingId} has no patch coming: compensate and track (VM-6).`, evidenceRefs: [ev(CI, [1, 2])] },
      { text: 'Candidates lose points by treating any cited exception as valid, and by calling every blocking control preventative.' },
    ],
    meta: { falsePositives: level === 1 ? 1 : level === 2 ? 2 : 3, mixedFormat: level === 3, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${flagged.id}’s exception is approved and current: the audit flag is a false positive.` : undefined },
    fingerprint: ['vuln-controls', fa.incId, kind, fa.controls.map((c) => c.key).join(','), fa.entries.slice(0, 5).map((e) => e.text).join('|')],
  };
}

/* ---------- independent solver: reads the exhibit text and the rule table only ---------- */
function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const A = seg.artifacts.find((a) => a.lines.some((l) => /^C-\d+/.test(l)));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Risk and decision'));
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Register entry'));
  const C = seg.artifacts.find((a) => a.lines.some((l) => /no patch will be released/i.test(l)));
  if (!A || !B || !R || !C) return { keys, problems: ['missing exhibits'] };
  if (R.lines.length <= 2) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const asOf = /as of (\d{4}-\d\d-\d\d)/.exec(R.title)?.[1] ?? '';
  const cutoff = R.lines.map((l) => /before (\d{4}-\d\d-\d\d) are archived/.exec(l)?.[1]).find(Boolean) ?? '';
  const next = (() => { const y = Number(asOf.slice(0, 4)); return `${y}-09-30`; })();
  const exc = new Map(R.lines.slice(2).filter((l) => /^EXC-/.test(l)).map(cells).map((c) => [c[0], { entry: c[1], status: c[3], expires: c[4] }]));
  const entries = new Map(B.lines.slice(2).map(cells).map((c) => [c[0], { text: c[1], date: c[2] }]));
  /** accept | transfer | avoid | mitigate | none | unknown */
  const respOf = (id: string): Resp | 'unknown' | undefined => {
    const e = entries.get(id); if (!e) return undefined;
    const m = /owner accepted the risk under (EXC-\d+)$/.exec(e.text);
    if (m) {
      const x = exc.get(m[1]);
      if (!x) return e.date < cutoff ? 'unknown' : 'none';
      return x.status === 'Approved' && x.expires >= asOf ? 'accept' : 'none';
    }
    const hit = READ.find(([re]) => re.test(e.text));
    return hit?.[1];
  };
  const controlOf = new Map<string, ControlDef>();
  for (const l of A.lines) {
    const row = /^(C-\d+)\s{2,}(.+?)\s{2,}(In place|Added after review|Interim)$/.exec(l) ?? /^(C-\d+): (.+) \((in place|added after review|interim)\)$/.exec(l);
    if (!row) continue;
    const c = controlByText(row[2]);
    if (!c) problems.push(`unknown control "${row[2]}"`); else controlOf.set(row[1], c);
  }
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = task.options.find((x) => x.text === text); if (op) keys[id] = { ids: [op.id] }; else problems.push(`${id}: no option "${text}"`); };
  const vt = t('verdict');
  if (vt) { const id = /flagged (R-\d+)/.exec(vt.prompt)?.[1] ?? ''; const rs = respOf(id); byText('verdict', rs === 'unknown' ? VERDICT.unknown : rs === 'accept' ? VERDICT.wrong : VERDICT.right); }
  if (t('gap')) { const id = /reported until/.test(t('gap')!.prompt) ? /How should (R-\d+)/.exec(t('gap')!.prompt)?.[1] ?? '' : ''; if (respOf(id) === 'unknown') byText('gap', GAP.request); else problems.push('gap: entry is not archived'); }
  const rk = t('risk');
  if (rk) keys.risk = { rows: Object.fromEntries((rk.rows ?? []).map((row) => { const rs = respOf(row.label); const ch = rs && rs !== 'unknown' ? choiceByLabel(rk, RISK_LABEL[rs]) : undefined; if (!ch) problems.push(`risk: cannot read ${row.label}`); return [row.id, ch ?? '?']; })) };
  const ac = t('accepts');
  if (ac) keys.accepts = { ids: ac.options.filter((op) => respOf(op.text.split(':')[0]) === 'accept').map((op) => op.id) };
  const rn = t('renew');
  if (rn) { const hits = rn.options.filter((op) => { const id = op.text.split(' ')[0]; const x = exc.get(id); return !!x && x.status === 'Approved' && x.expires >= asOf && x.expires < next && entries.has(x.entry); }); if (hits.length === 1) keys.renew = { ids: [hits[0].id] }; else problems.push(`renew: ${hits.length} lapsing acceptances`); }
  const label = (s: string) => controlOf.get(/^(C-\d+)/.exec(s)?.[1] ?? '');
  const rowKeys = (id: string, pick: (c: ControlDef) => string | undefined) => {
    const task = t(id);
    if (!task) return;
    keys[id] = { rows: Object.fromEntries((task.rows ?? []).map((row) => { const c = label(row.label); const ch = c && choiceByLabel(task, pick(c) ?? ''); if (!ch) problems.push(`${id}: cannot classify ${row.label}`); return [row.id, ch ?? '?']; })) };
  };
  rowKeys('function', (c) => c.fn);
  rowKeys('type', (c) => c.type);
  const it = t('interim');
  if (it) {
    const ok = it.options.filter((op) => classifyInterim(op.text) === 'compensate');
    if (ok.length !== 1) problems.push(`interim: ${ok.length} compensating options`); else keys.interim = { ids: [ok[0].id] };
  }
  const gp = t('detect');
  if (gp) {
    const kind = incidentKind(seg.intro);
    if (!kind) problems.push('detect: cannot read the incident');
    else {
      const ids = gp.options.filter((op) => GAP_DETECTORS[kind].includes(label(op.text)?.key ?? '')).map((op) => op.id);
      if (!ids.length) problems.push('detect: no option watches the unnoticed activity');
      if (gp.options.some((op) => GAP_EXCLUDE[kind].includes(label(op.text)?.key ?? ''))) problems.push('detect: an indirectly defensible control is offered');
      keys.detect = { ids };
    }
  }
  const nf = t('interimfn');
  if (nf) { const id = choiceByLabel(nf, 'Compensating'); if (!id) problems.push('interimfn: cannot apply CT-1'); else keys.interimfn = { ids: [id] }; }
  return { keys, problems };
}

export const controls: PbqTemplate<Facts> = {
  id: 'vuln-controls', version: 5, topic: 'vuln', domain: 'Vulnerability Management', name: 'Control types and risk responses: is the acceptance valid?',
  concepts: ['control-types', 'risk-responses', 'compensating-control', 'false-positive-triage', 'collection-gap'],
  variants: ['vpn-plain', 'web-plain', 'ransom-plain', 'vpn-benign', 'web-benign', 'ransom-benign', 'vpn-gap', 'web-gap', 'ransom-gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};

/** Rule ids cited by this template (documented in docs/pbq-rules.md). */
export const CONTROL_RULE_IDS = CONTROL_RULES.map((r) => r.id);
