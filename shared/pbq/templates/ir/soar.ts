/**
 * IR 5: a SOAR playbook run and the human decision (objective 1.3 SOAR; 1.5 standardize processes, automation,
 * enrichment, API integrations; 3.3 preparation: playbooks; review 3, phase 4). The SOAR platform ran a playbook for
 * many alerts; one run executed an action that the automation register says needs an analyst's approval first. Three
 * structures (playbooks): phishing (purge a message from every mailbox), malware (isolate a host) and account (disable
 * an account). Exhibit A is the SOAR run log (each step, its integration and result); Exhibit B is the case log
 * (analyst entries: comments, approvals, declines). The reference is the automation register: each action with its
 * mode (automatic or analyst approval) and owner, the integrations with their status, one of them disabled.
 * Kinds: plain (no approval for the run), late (the approval was recorded after the action ran), other (the analyst
 * approved a different action), benign (an approval of that action before it ran: BN-1/BN-3), and at L3 gap (the case
 * log export paused during the run, so the approval is unknown: AN-1; the SOAR approval queue history fills it, AN-2).
 * Which actions need approval is the register's (a team convention, not a CompTIA rule; no external facts).
 * Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { FIRST, LAST, distinct } from '../../engines/pools';
import { day, drawBaseTime, dt, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Family = 'phishing' | 'malware' | 'account';
type Kind = 'plain' | 'late' | 'other' | 'benign' | 'gap';
interface Action { name: string; integration: string; approval: boolean }
interface Play { playbook: string; alert: string; enrich: Action[]; auto: Action[]; gated: Action[]; unlisted: Action; disabled: string }

const PLAYS: Record<Family, Play> = {
  phishing: {
    playbook: 'Reported phishing', alert: 'PHISH',
    enrich: [{ name: 'parse headers and URLs', integration: 'Mail', approval: false }, { name: 'URL reputation lookup', integration: 'Threat intel', approval: false }, { name: 'detonate attachment', integration: 'Sandbox', approval: false }],
    auto: [{ name: 'quarantine reported copy', integration: 'Mail', approval: false }, { name: 'notify reporter', integration: 'Mail', approval: false }],
    gated: [{ name: 'purge from all mailboxes', integration: 'Mail', approval: true }, { name: 'block sender domain', integration: 'Mail gateway', approval: true }],
    unlisted: { name: 'add case tag', integration: 'Case manager', approval: false }, disabled: 'Legacy sandbox',
  },
  malware: {
    playbook: 'Endpoint malware', alert: 'EDR',
    enrich: [{ name: 'hash reputation lookup', integration: 'Threat intel', approval: false }, { name: 'pull process tree', integration: 'EDR', approval: false }, { name: 'list open connections', integration: 'EDR', approval: false }],
    auto: [{ name: 'kill process', integration: 'EDR', approval: false }, { name: 'collect triage package', integration: 'EDR', approval: false }],
    gated: [{ name: 'isolate host', integration: 'EDR', approval: true }, { name: 'delete file on all hosts', integration: 'EDR', approval: true }],
    unlisted: { name: 'add case tag', integration: 'Case manager', approval: false }, disabled: 'Legacy AV console',
  },
  account: {
    playbook: 'Account compromise', alert: 'IDP',
    enrich: [{ name: 'pull sign-in history', integration: 'Identity provider', approval: false }, { name: 'geolocate addresses', integration: 'Threat intel', approval: false }, { name: 'list MFA methods', integration: 'Identity provider', approval: false }],
    auto: [{ name: 'revoke sessions', integration: 'Identity provider', approval: false }, { name: 'notify the user', integration: 'Mail', approval: false }],
    gated: [{ name: 'disable account', integration: 'Identity provider', approval: true }, { name: 'reset password', integration: 'Identity provider', approval: true }],
    unlisted: { name: 'add case tag', integration: 'Case manager', approval: false }, disabled: 'Legacy VPN portal',
  },
};

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; span: number; offset: number;
  analysts: string[];
  /** Run ids and alert ids; run 0 executed the gated action, run 1 ran the automatic look-alike, run 2 was declined. */
  runs: string[]; alerts: string[];
  /** The gated action run 0 executed; the other gated action. */
  gated: Action; otherGated: Action;
  t0: number; refFirst: boolean;
}

const p2 = (n: number) => String(n).padStart(2, '0');
const ORGS = ['Calder Freight', 'Brightwater Credit Union', 'Hollis Manufacturing', 'Pinecrest University', 'Meridian Retail Group', 'Arcadia Software'];

function drawKind(f: Rng, level: Level): Kind {
  if (level === 1) return f.pick<Kind>(['plain', 'late', 'other']);
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['plain', 0.3], ['late', 0.3], ['other', 0.3]]);
  return f.weighted<Kind>([['benign', 0.16], ['gap', 0.26], ['plain', 0.2], ['late', 0.19], ['other', 0.19]]);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn = drawKind(f, level);
  const kind: Kind = core && drawn === 'benign' ? 'plain' : drawn;
  const family = f.pick<Family>(['phishing', 'malware', 'account']);
  const play = PLAYS[family];
  const N = level === 1 ? 4 : level === 2 ? 8 : 12;
  const runs = distinct(N, () => `RUN-${f.int(4100, 4999)}`).sort();
  const alerts = distinct(N, () => `${play.alert}-${f.int(20100, 29999)}`);
  const g = f.shuffle(play.gated);
  const span = level === 1 ? 90 : level === 2 ? 150 : 210;
  return {
    family, kind, level, org: f.pick(ORGS), base: drawBaseTime(f), span, offset: level === 3 ? f.pick([60, 120, -300, -240, 330]) : 0,
    analysts: distinct(3, () => `${f.pick(FIRST)}.${f.pick(LAST)}`), runs: f.shuffle(runs), alerts,
    gated: g[0], otherGated: g[1], t0: f.int(20, span - 25), refFirst: level >= 2 && f.chance(0.25),
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface ARow { t: number; seq: number; run: number; action: string; integration: string; result: string; tag: 'gated' | 'look' | 'pending' | 'step' }
interface BRow { t: number; seq: number; run: number | null; cols: string[]; tag: 'approval' | 'decline' | 'note' | 'pause' }
interface Built { A: Artifact; B: Artifact; R: Artifact; aRows: ARow[]; bRows: BRow[]; tGated: number; rLine: (p: (c: string[]) => boolean) => number[] }

function exhibits(fa: Facts, n: Rng): Built {
  const play = PLAYS[fa.family];
  const at = (m: number) => fa.base + m * MIN;
  let seq = 0;
  const aRows: ARow[] = [];
  const aRow = (t: number, run: number, a: Action, result: string, tag: ARow['tag']) => aRows.push({ t, seq: seq++, run, action: a.name, integration: a.integration, result, tag });
  const N = fa.runs.length;
  const goalA = fa.level === 1 ? n.int(16, 20) : fa.level === 2 ? n.int(33, 40) : n.int(57, 65);
  const per = Math.floor(goalA / N);
  let tGated = 0;
  const lookAlike = play.auto[0];
  for (let i = 0; i < N; i++) {
    let t = (i === 0 ? at(fa.t0) : at(n.int(2, fa.span - 10))) + n.int(0, 59) * SEC;
    if (i !== 0 && Math.abs(t - at(fa.t0)) < 3 * MIN) t += 6 * MIN;
    const steps = n.shuffle(play.enrich).slice(0, Math.max(1, Math.min(3, per - 2)));
    for (const s of steps) { aRow(t, i, s, n.pick(['no hits', 'completed', 'completed', 'no hits']), 'step'); t += n.int(8, 40) * SEC; }
    if (i === 0) { t += n.int(2, 6) * MIN; tGated = t; aRow(t, 0, fa.gated, 'success', 'gated'); t += n.int(10, 40) * SEC; }
    else if (i === 1) { aRow(t, 1, lookAlike, 'success', 'look'); t += n.int(10, 40) * SEC; }
    else if (i === 2 || n.chance(0.35)) { aRow(t, i, n.chance(0.7) ? fa.gated : fa.otherGated, 'pending approval', 'pending'); t += n.int(10, 40) * SEC; }
    const tail = n.shuffle([...play.auto.slice(1), play.unlisted]);
    for (let k = 0; aRows.filter((x) => x.run === i).length < per && k < tail.length; k++) { aRow(t, i, tail[k], 'completed', 'step'); t += n.int(10, 40) * SEC; }
  }
  // Top up with steps a run has not taken yet (a run takes each step once).
  const unused = (i: number) => [...play.enrich, ...play.auto.slice(1), play.unlisted].filter((a) => !aRows.some((x) => x.run === i && x.action === a.name));
  while (aRows.length < goalA) {
    const open = fa.runs.map((_, i) => i).filter((i) => i >= 3 && unused(i).length);
    if (!open.length) break;
    const i = n.pick(open); const last = Math.max(...aRows.filter((x) => x.run === i).map((x) => x.t));
    const a = n.pick(unused(i));
    aRow(last + n.int(10, 60) * SEC, i, a, play.enrich.includes(a) ? n.pick(['no hits', 'completed']) : 'completed', 'step');
  }
  aRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table', title: `SOAR run log: ${play.playbook} playbook (times UTC)`, source: 'SOAR platform export',
    lines: table(['time', 'run', 'alert', 'action', 'integration', 'result'], aRows.map((x) => [dt(x.t), fa.runs[x.run], fa.alerts[x.run], x.action, x.integration, x.result])) };

  // Exhibit B: the case log.
  const goalB = fa.level === 1 ? n.int(11, 13) : fa.level === 2 ? n.int(22, 27) : n.int(36, 42);
  const B0: BRow[] = [];
  const bRow = (t: number, run: number, who: string, entry: string, tag: BRow['tag']) => B0.push({ t, seq: seq++, run, cols: [fa.alerts[run], who, entry], tag });
  const [an0, an1, an2] = fa.analysts;
  const first = (i: number) => Math.min(...aRows.filter((x) => x.run === i).map((x) => x.t));
  if (fa.kind === 'late') bRow(tGated + n.int(3, 12) * MIN, 0, an0, `approved: ${fa.gated.name}`, 'approval');
  if (fa.kind === 'other') bRow(tGated - n.int(1, 4) * MIN, 0, an0, `approved: ${fa.otherGated.name}`, 'approval');
  if (fa.kind === 'benign' || fa.kind === 'gap') bRow(tGated - n.int(1, 4) * MIN, 0, an0, `approved: ${fa.gated.name}`, 'approval');
  bRow(first(0) + n.int(60, 150) * SEC, 0, an1, 'comment: reviewing', 'note');
  // The declined run.
  const pend2 = aRows.find((x) => x.run === 2 && x.tag === 'pending');
  if (pend2) bRow(pend2.t + n.int(2, 9) * MIN, 2, an2, `declined: ${pend2.action}`, 'decline');
  const notes = ['comment: reviewing', 'comment: user contacted', 'comment: no further action', 'closed: handled by playbook'];
  const note = (i: number) => {
    let t = first(i) + n.int(1, 25) * MIN + n.int(0, 59) * SEC;
    if (i === 0 && Math.abs(t - tGated) < 8 * MIN) t = tGated + n.int(15, 30) * MIN;
    bRow(t, i, n.pick(fa.analysts), n.pick(notes), 'note');
  };
  for (let i = 1; i < N && B0.length < goalB; i++) note(i);
  // Run 0 is the alert whose whole case history the verdict cites: keep it to as many entries as a typical run.
  while (B0.length < goalB) { const i = n.int(0, N - 1); if (i === 0 && B0.filter((x) => x.run === 0).length >= 3) continue; note(i); }
  let bRows = B0;
  if (fa.kind === 'gap') {
    const ps = Math.min(first(0), tGated - 5 * MIN) - n.int(60, 200) * SEC; const pe = tGated + n.int(120, 400) * SEC;
    bRows = B0.filter((x) => x.t < ps || x.t > pe);
    while (bRows.length < goalB - 2) { const i = n.int(1, N - 1); const t = first(i) + n.int(1, 25) * MIN + n.int(0, 59) * SEC; if (t > ps && t < pe) continue; bRows.push({ t, seq: seq++, run: i, cols: [fa.alerts[i], n.pick(fa.analysts), n.pick(notes)], tag: 'note' }); }
    const mk = (t: number, text: string): BRow => ({ t, seq: seq++, run: null, cols: ['-', '-', text], tag: 'pause' });
    bRows.push(mk(ps, '[export] case log export paused'), mk(pe, '[export] case log export resumed'));
  }
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmt = (t: number) => (off ? iso(t, off) : dt(t));
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const B: Artifact = { id: logId, kind: 'table', title: `Case log: analyst entries (${zone})`, source: 'Case manager export',
    lines: table(['time', 'alert', 'analyst', 'entry'], bRows.map((x) => [fmt(x.t), ...x.cols])) };

  const acts = [...play.enrich, ...play.auto, ...play.gated];
  const owner = (i: string) => (i === 'Threat intel' ? 'CTI team' : i === 'Identity provider' ? 'IAM team' : i === 'EDR' ? 'Endpoint team' : i === 'Sandbox' ? 'Malware team' : 'Messaging team');
  const ints = [...new Set(acts.map((a) => a.integration))];
  const rows: string[][] = [
    ...acts.map((a) => ['action', a.name, a.approval ? 'analyst approval' : 'automatic', owner(a.integration)]),
    ...ints.map((i) => ['integration', i, 'enabled', owner(i)]),
    ['integration', play.disabled, `disabled ${day(fa.base - n.int(20, 200) * 24 * 60 * MIN)}`, 'Endpoint team'],
  ];
  const R = referenceExhibit({ id: refId, title: 'Automation register: actions and integrations', source: 'SOC automation register', columns: ['Type', 'Name', 'Mode or status', 'Owner'], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, B, R, aRows, bRows, tGated, rLine };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  plain: 'Fault: a gated action ran with no analyst approval for that run at all',
  late: 'Fault: the approval was recorded only after the gated action had run',
  other: 'Fault: the analyst approved a different action than the one that ran',
  benign: 'No fault: an analyst approved that action for that run before it ran',
  unknown: 'Inconclusive: the case log paused while that run was still in progress',
  disabled: 'Fault: the playbook called an integration that the register lists as disabled',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  none: 'The case log holds no approval of any kind for that alert',
  late: 'The case log approves that action, but only after it ran',
  other: 'The case log approves a different action for that alert',
  covers: 'The case log approves that action for that alert before it ran',
  unknown: 'The case log paused during the run, so no approval can be read',
  declined: 'The case log shows an analyst declining that action for that alert',
} as const;
type ScopeId = keyof typeof SCOPE;

const NEXT = {
  fix: 'Gate the step behind approval again, and review the action with its owner',
  close: 'Close the review and link the analyst’s approval to the run in the case',
  disable: 'Disable the whole playbook until the next quarterly automation review is done',
  auto: 'Make the action automatic in the register, since the run caused no lasting harm',
  undo: 'Reverse every action every playbook took during this shift, then rerun',
  purge: 'Delete the run’s log rows so that the automation metrics stay accurate',
} as const;
type NextId = keyof typeof NEXT;

const GAP_FILL = 'Read the SOAR platform’s approval queue history for that run';
const GAP_OTHER = {
  close: 'Treat it as unapproved: no approval rows in the pause means none was given',
  pass: 'Treat it as approved: the playbook would not have run the action otherwise',
  wait: 'Wait for the next run of the playbook and check whether it asks for approval',
  reread: 'Read the approval from Exhibit A, which records who approved each step',
  tune: 'Make the action automatic so that the review no longer needs approvals',
} as const;

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-auto', text: `Runs automatically under Exhibit ${r}` },
  { id: 'cl-gated', text: `Needs an analyst’s approval under Exhibit ${r}` },
  { id: 'cl-none', text: `Not in Exhibit ${r}` },
];

const RULE = 'rule AUT-1 flags every playbook run that executes an action the register marks as needing analyst approval';
const INTROS = [
  `The automation review flagged one SOAR run: ${RULE}.`,
  `A weekly SOAR audit needs a decision on one run: ${RULE}.`,
  `Your task is the automation review for this shift: ${RULE}.`,
  `The SOC manager asks whether a playbook acted on its own: ${RULE}.`,
];
const CONTEXTS = [
  '%ORG% lets playbooks run automatic actions on their own; gated actions run only after an analyst approves them for that run in the case log. Exhibit %R% is the authoritative and complete register of modes.',
  'At %ORG%, Exhibit %R% sets the mode of every playbook action; a gated action needs an analyst’s approval of that action, for that run, recorded before it runs. Exhibit %R% is authoritative and complete.',
  '%ORG% keeps the mode of every action and the status of every integration in Exhibit %R%, the authoritative and complete automation register. Approvals are recorded in the case log.',
];
const TITLES = ['SOAR run review: who decided?', 'AUT-1: a gated action ran', 'Playbook automation and the human decision', 'Approved, late, or never asked?'];

/* ------------------------------------------------------------------------------------------------------------------ */
/* Build                                                                                                              */
/* ------------------------------------------------------------------------------------------------------------------ */

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const X = exhibits(fa, n);
  const { A, B, R, aRows, bRows } = X;
  const play = PLAYS[fa.family];
  const kind = fa.kind;
  const benign = kind === 'benign'; const gapK = kind === 'gap';
  const RI = R.id; const BI = B.id;
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const aLine = (pred: (x: ARow) => boolean) => aRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const gatedA = aLine((x) => x.tag === 'gated');
  const lookA = aLine((x) => x.tag === 'look');
  const pendA = aLine((x) => x.tag === 'pending').slice(0, 1);
  const apprB = bLine((x) => x.tag === 'approval');
  const runB = bLine((x) => x.run === 0);
  const pauseB = bLine((x) => x.tag === 'pause');
  const gRef = X.rLine((c) => c[0] === 'action' && c[1] === fa.gated.name);
  const oRef = X.rLine((c) => c[0] === 'action' && c[1] === fa.otherGated.name);
  const lookRef = X.rLine((c) => c[0] === 'action' && c[1] === play.auto[0].name);
  const tag = { topic: 'ir' as const };
  const tasks: Task[] = [];
  const run0 = fa.runs[0]; const alert0 = fa.alerts[0];
  const act = fa.gated.name; const otherAct = fa.otherGated.name;
  const [an0] = fa.analysts;

  // 1. verdict (anchor)
  const vKey: VerdictId = gapK ? 'unknown' : kind;
  const vWhy: Record<VerdictId, string> = {
    plain: vKey === 'plain' ? `Correct: Exhibit ${BI} has no approval for ${alert0}, yet ${run0} ran ${act}.` : gapK ? 'The case log paused, so a missing approval cannot be read as none.' : `Exhibit ${BI} has an approval entry by ${an0} for ${alert0}.`,
    late: vKey === 'late' ? `Correct: ${an0} approved ${act} for ${alert0} only after ${run0} had run it.` : kind === 'plain' ? `There is no approval for ${alert0} to be late.` : gapK ? 'No approval time can be read during the pause.' : kind === 'other' ? `The approval names ${otherAct}, not ${act}.` : `The approval came before ${run0} ran ${act}.`,
    other: vKey === 'other' ? `Correct: ${an0} approved ${otherAct}, but ${run0} ran ${act}.` : kind === 'plain' ? `No approval of any action exists for ${alert0}.` : gapK ? 'Which action, if any, was approved is unknown.' : `The approval names ${act}, the action that ran.`,
    benign: vKey === 'benign' ? `Correct (BN-1, BN-3): ${an0} approved ${act} for ${alert0} before ${run0} ran it.` : kind === 'plain' ? `Without any approval for ${alert0}, the gated action was not cleared.` : kind === 'late' ? 'An approval recorded after the action does not gate it.' : kind === 'other' ? `Approving ${otherAct} does not clear ${act}.` : 'Nothing shows an approval: the case log paused during the run.',
    unknown: vKey === 'unknown' ? `Correct (AN-1): Exhibit ${BI} paused before ${run0}'s gated step and resumed after it.` : `Exhibit ${BI} covers the whole run.`,
    disabled: `${run0} used ${fa.gated.integration}, which the register lists as enabled.`,
  };
  const vPl: VerdictId = benign ? 'late' : kind === 'late' ? 'benign' : kind === 'other' ? 'benign' : kind === 'plain' ? 'late' : 'benign';
  const vRest: VerdictId[] = [vPl, ...n.shuffle((Object.keys(VERDICT) as VerdictId[]).filter((x) => x !== vKey && x !== vPl))];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'soar',
    prompt: 'Correlate the exhibits and apply the register. Which conclusion is best supported?',
    options: cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] })), correct: `v-${vKey}`,
    rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-3'] : ['BN-3', 'BN-5'],
    reason: gapK ? `${run0} ran ${act}, which Exhibit ${RI} gates behind an analyst's approval, but the case log paused around the run, so whether an approval was recorded is unknown: report a gap.`
      : `${run0} ran ${act} for ${alert0}, and Exhibit ${RI} gates that action. ${kind === 'plain' ? `Exhibit ${BI} has no approval for ${alert0}.` : kind === 'late' ? `${an0} approved it only after it ran.` : kind === 'other' ? `${an0} approved ${otherAct}, not ${act}.` : `${an0} approved ${act} before it ran.`}`,
    takeaway: 'A gated action is cleared only by an analyst’s approval of that action, for that run, recorded before it runs.',
    hints: ['Find the run that executed a gated action in Exhibit A.', `Read the case log entries for its alert in Exhibit ${BI}.`],
    evidence: [ev('A', gatedA), ev(BI, gapK ? pauseB : kind === 'plain' ? runB : apprB), ev(RI, gRef)].filter((e) => e.lines.length),
    plausible: [`v-${vPl}`] }, o));

  // 2. gap
  if (gapK) {
    const opts: Opt[] = [
      { id: 'g-fill', text: GAP_FILL, why: 'Correct (AN-2): the platform records each approval request and who answered it, independently of the case log export.' },
      { id: 'g-close', text: GAP_OTHER.close, why: 'Violates AN-1: no rows during a pause means nothing was exported, not that nothing was approved.' },
      { id: 'g-pass', text: GAP_OTHER.pass, why: 'Violates AN-3: that the action ran is what is in question; it cannot prove its own approval.' },
      { id: 'g-wait', text: GAP_OTHER.wait, why: 'Violates AN-2: this run can be settled now from an independent record.' },
      { id: 'g-tune', text: GAP_OTHER.tune, why: 'Violates BN-5: the gate exists for disruptive actions; removing it does not answer whether this run was approved.' },
      { id: 'g-reread', text: GAP_OTHER.reread, why: 'Exhibit A records the action, the integration and the result, not who approved it.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `Exhibit ${BI} paused around the gated step. What should the analyst do before deciding?`,
      options: cap(opts[0], opts.slice(1), 4), correct: 'g-fill',
      reason: `The rows where Exhibit ${BI} paused and resumed${fa.offset ? ' (convert its local times to UTC)' : ''} span ${run0}'s gated step, so any approval is unknown. Fill the gap from the platform’s own approval history.`,
      takeaway: 'Missing events during an outage are unknown, not absent; fill the gap from an independent source.',
      hints: [`Find the paused and resumed rows in Exhibit ${BI} and convert them to UTC.`, 'Which other record shows who answered the approval request?'],
      evidence: [ev('A', gatedA), ev(BI, pauseB)], plausible: ['g-close', 'g-pass'] }, o));
  }

  // 3. source (which run fired)
  {
    const pool = [0, 1, 2, ...n.shuffle(fa.runs.map((_, i) => i).slice(3))];
    const why = (i: number) => i === 0 ? `Correct: ${run0} ran ${act}, which Exhibit ${RI} marks as needing approval.`
      : i === 1 ? `${fa.runs[1]} ran ${play.auto[0].name}, which Exhibit ${RI} marks as automatic.`
        : aRows.some((x) => x.run === i && x.tag === 'pending') ? `${fa.runs[i]} stopped at a gated step pending approval; it did not run it.` : `${fa.runs[i]} ran only automatic steps.`;
    tasks.push(single({ ...tag, id: 'source', exhibitRefs: ['A', RI], concept: 'soar',
      prompt: `Apply the rule in the scenario to Exhibit A with Exhibit ${RI}. Which run does it flag?`,
      options: pool.slice(0, nOpts(4)).map((i) => ({ id: i === 0 ? 's-key' : `s-${i}`, text: fa.runs[i], why: why(i) })), correct: 's-key',
      reason: `Only ${run0} executed a gated action (${act}); ${fa.runs[1]} ran an automatic action, and the runs that reached a gated step stopped pending approval.`,
      takeaway: 'Apply the rule to what ran: a step pending approval did not execute, and automatic actions are outside the rule.',
      hints: [`List the actions in Exhibit ${RI} that need approval.`, 'Find the run that executed one with a result of success.'],
      evidence: [ev('A', [...gatedA, ...lookA, ...pendA].sort((a, b) => a - b)), ev(RI, [...gRef, ...lookRef].sort((a, b) => a - b))], plausible: ['s-1'] }, o));
  }

  // 4. human decision (which step needed the analyst)
  {
    const steps = [...new Set(aRows.filter((x) => x.run === 0 && x.tag !== 'gated').map((x) => x.action))];
    const pool = [...new Set([...steps, play.auto[0].name, ...play.enrich.map((x) => x.name), ...play.auto.map((x) => x.name)])].filter((x) => x !== act && aRows.some((y) => y.action === x));
    const wc = (s: string) => s.split(' ').length;
    pool.sort((a, b) => Number(wc(a) !== wc(act)) - Number(wc(b) !== wc(act)));
    const hWhy = (s: string) => s === act ? `Correct: Exhibit ${RI} marks ${act} as needing analyst approval.` : play.unlisted.name === s ? `Exhibit ${RI} does not list ${s}; it changes nothing outside the case.` : `Exhibit ${RI} marks ${s} as automatic.`;
    tasks.push(single({ ...tag, id: 'human', exhibitRefs: ['A', RI], concept: 'soar',
      prompt: `Which step of the flagged run needed an analyst’s decision under Exhibit ${RI}?`,
      options: cap(act, pool, 4).map((s, i) => ({ id: i === 0 ? 'h-key' : `h-${i}`, text: s, why: hWhy(s) })), correct: 'h-key',
      reason: `Of ${run0}'s steps, only ${act} is marked "analyst approval" in Exhibit ${RI}; enrichment and the automatic actions may run on their own.`,
      takeaway: 'Enrichment and reversible actions run automatically; disruptive actions wait for a person.',
      hints: [`Read the mode of each action in Exhibit ${RI}.`, `Filter Exhibit A on ${run0}.`],
      evidence: [ev('A', gatedA), ev(RI, gRef)], plausible: ['h-1'] }, o));
  }

  // 5. scope (the approval)
  const sKey: ScopeId = gapK ? 'unknown' : kind === 'plain' ? 'none' : kind === 'late' ? 'late' : kind === 'other' ? 'other' : 'covers';
  {
    const sWhy: Record<ScopeId, string> = {
      none: sKey === 'none' ? `Correct: no entry in Exhibit ${BI} approves anything for ${alert0}.` : gapK ? 'The pause hides any approval, so none cannot be read from it.' : `${an0} entered an approval for ${alert0}.`,
      late: sKey === 'late' ? `Correct: the approval of ${act} came after ${run0} ran it.` : kind === 'plain' ? `There is no approval for ${alert0} to be late.` : gapK ? 'No approval time can be read during the pause.' : kind === 'other' ? `The approval names ${otherAct}.` : 'The approval came before the action ran.',
      other: sKey === 'other' ? `Correct: the approval names ${otherAct}; ${run0} ran ${act}.` : kind === 'plain' ? `No approval exists for ${alert0}, for any action.` : gapK ? 'Which action was approved, if any, is unknown.' : `The approval names ${act} itself.`,
      covers: sKey === 'covers' ? `Correct: ${an0} approved ${act} before ${run0} ran it.` : kind === 'plain' ? `With no approval for ${alert0}, nothing covers the action.` : kind === 'late' ? 'An approval after the action does not cover it.' : kind === 'other' ? `It covers ${otherAct}, not ${act}.` : 'The approval cannot be confirmed during the pause.',
      unknown: sKey === 'unknown' ? `Correct (AN-1): the paused and resumed rows in Exhibit ${BI} span the gated step.` : `Exhibit ${BI} has no pause around the run.`,
      declined: `The decline in Exhibit ${BI} is for another alert, not ${alert0}.`,
    };
    const sRest = (['declined', ...(gapK ? ['none', 'covers'] : []), 'none', 'late', 'other', 'covers', 'declined', ...(gapK ? [] : ['unknown'])] as ScopeId[]).filter((x, i, a) => x !== sKey && a.indexOf(x) === i);
    tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', BI], concept: 'soar', rules: ['BN-3', 'BN-5'],
      prompt: `Join Exhibit A to Exhibit ${BI}. Which statement about the flagged run is accurate?`,
      options: cap(sKey, sRest, 4).map((id) => ({ id: `sc-${id}`, text: SCOPE[id], why: sWhy[id] })), correct: `sc-${sKey}`,
      reason: gapK ? `Exhibit ${BI} paused before ${run0}'s gated step and resumed after it, so any approval for ${alert0} is unknown.`
        : `${run0} ran ${act} for ${alert0}${fa.offset ? ' (compare in UTC)' : ''}. ${kind === 'plain' ? `Exhibit ${BI} has no approval for ${alert0}.` : kind === 'late' ? `${an0}'s approval of ${act} came after it.` : kind === 'other' ? `${an0} approved ${otherAct}.` : `${an0} approved ${act} before it.`}`,
      takeaway: 'Check what was approved, for which run and when.',
      hints: [`Find ${run0}'s alert in Exhibit ${BI}.`, 'Compare the approval, if any, with the action and its time.'],
      evidence: [ev('A', gatedA), ev(BI, gapK ? pauseB : kind === 'plain' ? runB : apprB)].filter((e) => e.lines.length),
      plausible: [sKey === 'none' ? 'sc-late' : sKey === 'late' ? 'sc-covers' : sKey === 'other' ? 'sc-covers' : sKey === 'covers' ? 'sc-late' : 'sc-covers'] }, o));
  }

  // 6. next
  if (!gapK) {
    const nKey: NextId = benign ? 'close' : 'fix';
    const nWhy: Record<NextId, string> = {
      fix: benign ? 'The approval was given in time; the gate worked, so there is nothing to fix.' : `Correct (BN-5): ${act} ran without a valid approval, so restore the gate and have the owner review what it did.`,
      close: benign ? `Correct (BN-1): the approval of ${act} for ${alert0} came first; record the link and close the review.` : 'Violates BN-3: the gated action ran without a valid approval; closing hides a control failure.',
      disable: 'Violates BN-2: switching off the whole playbook stops the automatic steps that worked; fix the one step.',
      auto: benign ? 'Violates BN-2: one run that went well does not change which actions need a person.' : 'Violates BN-5: the gate exists for disruptive actions; removing it makes the failure the rule.',
      undo: 'Reversing every action of every playbook disrupts the business and undoes correct work.',
      purge: 'Log rows are evidence; deleting them destroys the record the review depends on.',
    };
    const rest = (Object.keys(NEXT) as NextId[]).filter((x) => x !== nKey);
    tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI, RI], concept: 'soar',
      prompt: 'What should the automation review do about this run?',
      options: cap(nKey, [benign ? 'fix' : 'close', ...n.shuffle(rest.filter((x) => x !== (benign ? 'fix' : 'close')))] as NextId[], 4).map((id) => ({ id: `n-${id}`, text: NEXT[id], why: nWhy[id] })), correct: `n-${nKey}`,
      rules: benign ? ['BN-1', 'BN-2'] : ['BN-3', 'BN-5'],
      reason: benign ? `${an0} approved ${act} for ${alert0} before it ran: link the approval to the run and close the review.` : `${act} ran for ${alert0} without a valid approval: put the gate back on the step and review the action with the ${fa.gated.integration} owner.`,
      takeaway: benign ? 'Record why the run was correct and close it.' : 'Fix the one step that bypassed its gate; keep the rest of the automation running.',
      hints: [`Decide first whether ${act} had a valid approval.`, 'Which option fixes only what failed?'],
      evidence: [ev('A', gatedA), ev(BI, kind === 'plain' ? runB : apprB), ev(RI, gRef)].filter((e) => e.lines.length), plausible: [benign ? 'n-fix' : 'n-close'] }, o));
  }

  // 7. classify actions
  const seen = [...new Set(aRows.map((x) => x.action))];
  const modeOf = (s: string) => [...play.enrich, ...play.auto, ...play.gated].find((a) => a.name === s);
  const statusOf = (s: string) => { const a = modeOf(s); return !a ? 'cl-none' : a.approval ? 'cl-gated' : 'cl-auto'; };
  const want = level === 1 ? 4 : level === 2 ? 5 : 6;
  const ordered = [act, ...n.shuffle(seen.filter((s) => s !== act && (s === play.unlisted.name || s === otherAct))), ...n.shuffle(seen.filter((s) => s !== act && s !== play.unlisted.name && s !== otherAct))];
  const clRows = [...new Set(ordered)].slice(0, want);
  const clWhy = (s: string) => { const a = modeOf(s); return !a ? `Exhibit ${RI} does not list ${s}.` : a.approval ? `Exhibit ${RI} marks ${s} as needing analyst approval.` : `Exhibit ${RI} marks ${s} as automatic.`; };
  const clRef = X.rLine((c) => c[0] === 'action' && clRows.includes(c[1]));
  const firstA = (s: string) => aLine((x) => x.action === s)[0];
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', RI], concept: 'soar',
    prompt: `Classify each action in Exhibit A by its mode in Exhibit ${RI}.`, choices: CLASS_CHOICES(RI),
    rows: clRows.map((s, i) => ({ id: `row-${i}`, label: s, correct: statusOf(s), why: clWhy(s) })),
    reason: 'The register decides which actions a playbook may take on its own; anything it does not list is not an approved automation.',
    takeaway: 'Know which steps are automatic and which wait for a person before reviewing a run.',
    hints: [`Look each action up in Exhibit ${RI}.`, 'Read its mode; an action the register does not list is not an approved automation.'],
    evidence: [ev('A', clRows.map(firstA).filter((x) => x !== undefined).sort((a, b) => a - b)), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-auto'] }, o));
  void oRef;

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = gapK ? `${run0} ran ${act}, but the case log paused during the run, so the approval is unknown until the platform's approval history fills the gap.`
    : benign ? `${run0} ran ${act} after ${an0} approved it: the gate worked.`
      : `${run0} ran ${act} without a valid approval (${kind === 'plain' ? 'none' : kind === 'late' ? 'approved only afterwards' : `approved ${otherAct} instead`}).`;
  return {
    templateId: 'ir-soar', title: ph.pick(TITLES), intro: ph.pick(INTROS), context: sub(ph.pick(CONTEXTS)),
    variant: kind, artifacts: fa.refFirst ? [A, R, B] : [A, B, R], tasks,
    walkthrough: [
      { text: `Apply the rule: only ${run0} executed a gated action (${act}).`, evidenceRefs: [ev('A', gatedA)] },
      { text: gapK ? `Exhibit ${BI} paused around the gated step: report the gap and read the platform's approval history (AN-1, AN-2).` : `Join to Exhibit ${BI}: ${kind === 'plain' ? 'no approval for the alert' : kind === 'late' ? 'the approval came after the action' : kind === 'other' ? `the approval names ${otherAct}` : 'the approval came first'}.`, evidenceRefs: [ev(BI, gapK ? pauseB : kind === 'plain' ? runB : apprB)] },
      { text: 'Common traps: a run pending approval, an automatic action that sounds disruptive, an approval after the fact or for another action, and a declined request on another alert.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined, verdict: verdictLine,
    },
    fingerprint: [`ir-soar:${fa.family}:${kind}`, run0, String(fa.base)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Mode or status'));
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('integration'));
  const B = seg.artifacts.find((a) => a !== R && a !== A);
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 4);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const mode = new Map(rRows.filter((c) => c[0] === 'action').map((c) => [c[1], c[2]]));
  const aRows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(`${c[0].replace(' ', 'T')}Z`)!, run: c[1], alert: c[2], action: c[3], result: c[5] }));
  const fired = aRows.filter((x) => mode.get(x.action) === 'analyst approval' && x.result === 'success');
  if (fired.length !== 1) return { keys, problems: [`expected one run to fire, found ${fired.length}`] };
  const g = fired[0];
  const bRows = B.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, alert: c[1], entry: c[3] }));
  const pauses = bRows.filter((x) => /paused|resumed/.test(x.entry));
  const runStart = Math.min(...aRows.filter((x) => x.run === g.run).map((x) => x.t));
  const gap = pauses.length === 2 && pauses[0].t <= Math.min(runStart, g.t) && pauses[1].t >= g.t;
  const appr = bRows.filter((x) => x.alert === g.alert && /^approved: /.test(x.entry));
  if (appr.length > 1) problems.push('more than one approval for the run');
  const ap = appr[0];
  const sId: ScopeId = gap ? 'unknown' : !ap ? 'none' : ap.entry !== `approved: ${g.action}` ? 'other' : ap.t > g.t ? 'late' : 'covers';
  const vId: VerdictId = sId === 'unknown' ? 'unknown' : sId === 'none' ? 'plain' : sId === 'late' ? 'late' : sId === 'other' ? 'other' : 'benign';
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  byText('source', g.run);
  byText('human', g.action);
  byText('scope', SCOPE[sId]);
  if (seg.tasks.some((x) => x.id === 'gap')) { if (gap) byText('gap', GAP_FILL); else problems.push('gap: no pause spans the run'); }
  if (seg.tasks.some((x) => x.id === 'next')) byText('next', NEXT[vId === 'benign' ? 'close' : 'fix']);
  const cls = seg.tasks.find((x) => x.id === 'class');
  if (cls) keys.class = { rows: Object.fromEntries((cls.rows ?? []).map((row) => {
    const m = mode.get(row.label);
    if (!aRows.some((x) => x.action === row.label)) problems.push(`class: ${row.label} not in Exhibit A`);
    const i = m === 'analyst approval' ? 1 : m === 'automatic' ? 0 : 2;
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[i].text) ?? '?'];
  })) };
  return { keys, problems };
}

export const soar: PbqTemplate<Facts> = {
  id: 'ir-soar', version: 2, topic: 'ir', domain: 'Incident Response and Management', name: 'SOAR playbook runs: gated actions and the analyst’s approval',
  concepts: ['soar', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap'],
  variants: ['plain', 'late', 'other', 'benign', 'gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
