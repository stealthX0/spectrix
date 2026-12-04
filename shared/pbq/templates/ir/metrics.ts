/**
 * IR 3: incident metrics and reporting. A quarter's incident tracker (many tickets: false positives, duplicates,
 * exercises and incidents from the previous quarter among the real ones), the forensic findings that give each
 * incident's first malicious activity, and the IR metrics policy (reference: reporting period, exclusions, containment
 * targets by severity, the regulator deadline and, at L3, the SOC clock's offset). Check a dashboard flag on one
 * incident's containment target (it may hold, be a false positive measured from the wrong start, or be unanswerable
 * because the containment time was never recorded), then compute time to detect, the longest dwell, mean time to
 * contain and the regulator deadline, and pick what each stakeholder receives and what a lessons-learned report holds.
 */
import { cells } from '../../engines/log';
import { iso, parseIso, MIN } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Kind = 'plain' | 'benign' | 'gap';
type Sev = 'Critical' | 'High' | 'Medium';
const SLA: Record<Sev, number> = { Critical: 4 * 60, High: 8 * 60, Medium: 24 * 60 };
const DAY = 86_400_000;
const STAKE = [
  { label: 'Executive leadership', id: 'k-exec' },
  { label: 'The board’s risk committee', id: 'k-exec' },
  { label: 'SOC and IT engineers', id: 'k-tech' },
  { label: 'The desktop support team rebuilding hosts', id: 'k-tech' },
  { label: 'Journalists asking about the breach', id: 'k-public' },
  { label: 'The data protection regulator', id: 'k-reg' },
];
const STAKE_CHOICES = [
  { id: 'k-exec', text: 'Summary of business impact and decisions needed' },
  { id: 'k-tech', text: 'IOCs, timeline and technical remediation steps' },
  { id: 'k-public', text: 'An approved statement through public relations' },
  { id: 'k-reg', text: 'Formal notification within the legal deadline' },
];
const VERDICT = {
  missed: 'Right: it was contained after its severity target, counted from detection',
  within: 'Wrong: counted from detection, it was contained inside its severity target',
  unknown: 'Cannot tell: the tracker never recorded when that incident was contained',
  first: 'Right: the target counts from the first malicious activity, which is earlier',
  any: 'Right: any incident that took more than four hours to contain missed its target',
  resolved: 'Wrong: it was resolved within a day, and resolution is what the target measures',
} as const;

interface Inc { id: string; sev: Sev; status: 'real' | 'old' | 'fp' | 'dup' | 'exercise'; first: number; det: number; ttc: number; ttr: number; pii: boolean; dupOf?: string; noCon?: boolean; host: string }
interface Facts { level: Level; kind: Kind; org: string; year: number; q: number; incs: Inc[]; x: string; ask: string; offset: number; notifyH: number }

const pStart = (y: number, q: number) => Date.UTC(y, 3 * (q - 1), 1);
const pEnd = (y: number, q: number) => Date.UTC(y, 3 * q, 1) - 1000;

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const year = f.pick([2024, 2025, 2026]); const q = f.int(1, 4);
  const p0 = pStart(year, q);
  const nTrue = level === 1 ? 3 : level === 2 ? 4 : 5;
  const nOld = level === 1 ? 1 : 2;
  const target = level === 1 ? f.int(16, 20) : level === 2 ? f.int(34, 42) : f.int(54, 62);
  const hostN = () => `WS-${f.pick(['FIN', 'HR', 'OPS', 'ENG', 'SAL', 'LEG'])}-${String(f.int(1, 199)).padStart(3, '0')}`;
  const minute = (t: number) => Math.floor(t / MIN) * MIN;
  // Real incidents in the period: distinct dwell times; X (the flagged one) never has the longest dwell.
  const ttds = f.shuffle([f.int(20, 90), f.int(120, 600), f.int(700, 2000), f.int(2100, 4000), f.int(4100, 6000)]).slice(0, nTrue);
  const xi = (ttds.indexOf(Math.max(...ttds)) + 1 + f.int(0, nTrue - 2)) % nTrue;
  const real: Inc[] = [];
  for (let i = 0; i < nTrue; i++) {
    const sev = f.pick<Sev>(['Critical', 'High', 'Medium']);
    let ttd = ttds[i];
    let ttc = f.int(Math.round(SLA[sev] * 0.15), SLA[sev] - 15);
    if (i === xi && kind === 'plain') ttc = SLA[sev] + f.int(30, 240);
    // Benign: inside the target from detection, but past it from first activity (the dashboard's mistake).
    if (i === xi && kind === 'benign') { ttc = f.int(Math.round(SLA[sev] * 0.5), SLA[sev] - 20); ttd = Math.max(ttd, SLA[sev] - ttc + f.int(30, 300)); }
    // Gap: no containment time; detection to resolution runs past the target, so resolution cannot settle it.
    const ttr = i === xi && kind === 'gap' ? SLA[sev] + f.int(60, 600) : f.int(240, 2880);
    const det = minute(p0 + f.int(3, 85) * DAY + f.int(0, 1300) * MIN);
    real.push({ id: '', sev, status: 'real', first: det - ttd * MIN, det, ttc, ttr, pii: false, noCon: i === xi && kind === 'gap', host: hostN() });
  }
  // The benign adjustment may lengthen X's dwell: keep another incident's dwell the longest.
  const dwellOf = (x: Inc) => (x.det - x.first) / MIN;
  const top = real.filter((_, i) => i !== xi).sort((a, b) => dwellOf(b) - dwellOf(a))[0];
  if (dwellOf(real[xi]) >= dwellOf(top)) top.first = top.det - (dwellOf(real[xi]) + 240) * MIN;
  // Exactly one in-period incident involved customer personal data (the regulator task).
  const piiI = (xi + 1) % nTrue;
  real[piiI].pii = true;
  const incs: Inc[] = [...real];
  for (let i = 0; i < nOld; i++) {
    const det = minute(p0 - f.int(4, 25) * DAY - f.int(0, 1300) * MIN);
    incs.push({ id: '', sev: f.pick<Sev>(['High', 'Medium']), status: 'old', first: det - f.int(6500, 12000) * MIN, det, ttc: f.int(60, 400), ttr: f.int(300, 2000), pii: false, host: hostN() });
  }
  while (incs.length < target) {
    const det = minute(p0 + f.int(1, 88) * DAY + f.int(0, 1300) * MIN);
    const st = f.weighted<Inc['status']>([['fp', 0.6], ['dup', 0.25], ['exercise', 0.15]]);
    incs.push({ id: '', sev: f.pick<Sev>(['High', 'Medium', 'Critical']), status: st, first: 0, det, ttc: f.int(10, 90), ttr: 0, pii: false, host: hostN() });
  }
  let num = f.int(2100, 2600);
  const sorted = [...incs].sort((a, b) => a.det - b.det);
  for (const x of sorted) x.id = `INC-${(num += f.int(1, 4))}`;
  const realS = sorted.filter((x) => x.status === 'real');
  const origs = sorted.filter((x) => x.status === 'real' || x.status === 'old');
  for (const x of sorted) if (x.status === 'dup') { const before = origs.filter((y) => y.det <= x.det); x.dupOf = f.pick(before.length ? before : origs).id; }
  const X = real[xi];
  const askPool = realS.filter((x) => x !== X && x !== top);
  return { level, kind, org: core?.org ?? f.pick(['Northwind Health', 'Pinecrest University', 'Brightwater Credit Union', 'Calder Freight']), year, q, incs: sorted, x: X.id, ask: f.pick(askPool).id, offset: level === 3 ? f.pick([60, 120, 330, -300]) : 0, notifyH: 72 };
}

export const dur = (m: number) => `${Math.floor(m / 60)} h ${String(Math.round(m % 60)).padStart(2, '0')} min`;
const utcMin = (t: number) => `${iso(t).slice(0, 16).replace('T', ' ')} UTC`;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const off = fa.offset;
  const loc = (t: number) => (off ? iso(t, off).slice(0, 16).replace('T', ' ') : iso(t).slice(0, 16).replace('T', ' '));
  const statusText = (x: Inc) => (x.status === 'fp' ? 'Closed: false positive' : x.status === 'dup' ? `Closed: duplicate of ${x.dupOf}` : x.status === 'exercise' ? 'Closed: exercise' : 'Resolved');
  const rows = fa.incs.map((x) => (x.status === 'real' || x.status === 'old'
    ? [x.id, x.sev, statusText(x), loc(x.det), x.noCon ? '(not recorded)' : loc(x.det + x.ttc * MIN), loc(x.det + (x.ttc + x.ttr) * MIN), x.pii ? 'Customer personal data' : 'None']
    : [x.id, x.sev, statusText(x), loc(x.det), loc(x.det + x.ttc * MIN), '-', '-']));
  const A = { id: '', kind: 'table' as const, title: off ? 'Incident tracker (SOC local time; see the metrics policy)' : 'Incident tracker (times UTC)', source: 'Case management export', ordered: false,
    lines: table(['ID', 'Severity', 'Status', 'Detected', 'Contained / closed', 'Resolved', 'Data involved'], rows) };
  const aL = (pred: (x: Inc) => boolean) => fa.incs.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  // Forensic findings: first malicious activity (UTC) for real and older incidents; nothing found for some false positives.
  const fx = fa.incs.filter((x) => x.status === 'real' || x.status === 'old' || (x.status === 'fp' && n.chance(0.4)));
  const C = { id: '', kind: 'table' as const, title: 'Forensic findings: first malicious activity (UTC)', source: 'DFIR case notes', ordered: false,
    lines: table(['Incident', 'Host', 'First malicious activity', 'Finding'], fx.map((x) => (x.status === 'fp' ? [x.id, x.host, '-', 'No malicious activity found'] : [x.id, x.host, utcMin(x.first), n.pick(['EDR telemetry', 'Proxy log', 'Mail gateway log', 'Memory image'])]))) };
  const cL = (pred: (x: Inc) => boolean) => fx.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const ps = iso(pStart(fa.year, fa.q)).slice(0, 10); const pe = iso(pEnd(fa.year, fa.q)).slice(0, 10);
  const offTxt = off ? `UTC${off < 0 ? '-' : '+'}${String(Math.floor(Math.abs(off) / 60)).padStart(2, '0')}:${String(Math.abs(off) % 60).padStart(2, '0')}` : 'UTC';
  const ordRef: string[][] = [
    ['Reporting period', `Q${fa.q} ${fa.year}: incidents detected ${ps} to ${pe}`],
    ['Excluded tickets', 'False positives, duplicates and exercises count in no metric'],
    ['Time to detect (dwell time)', 'First malicious activity to detection'],
    ['Time to contain', 'Detection to containment'],
    ['Containment target: Critical', '4 h from detection'],
    ['Containment target: High', '8 h from detection'],
    ['Containment target: Medium', '24 h from detection'],
    ['Regulator notice', `Within ${fa.notifyH} h of detection when customer personal data is involved`],
    ['SOC tracker clock', off ? `Times are SOC local time, ${offTxt}` : 'Times are UTC'],
    ['EDR isolation history', 'Every host isolation with its time, kept one year'],
  ];
  const R = referenceExhibit({ id: '', title: 'IR metrics policy (IR plan, section 7)', source: 'IR plan', columns: ['Item', 'Rule'], rows: ordRef });
  const arts = [A, C, R];
  arts.forEach((a, i) => { a.id = 'ABC'[i]; });
  const CI = C.id; const RI = R.id;
  const rL = (item: string) => { const i = ordRef.findIndex((x) => x[0] === item); return i < 0 ? [] : [i + 3]; };
  const tag = { topic: 'ir' as const };
  const tasks: Task[] = [];
  const pickOpts = (key: Opt, others: Opt[]) => o.shuffle([key, ...o.shuffle(others)].slice(0, nOpts));
  const real = fa.incs.filter((x) => x.status === 'real');
  const X = fa.incs.find((x) => x.id === fa.x)!;
  const tgt = (x: Inc) => `Containment target: ${x.sev}`;

  // 1. the dashboard flag (anchor)
  const vKey: keyof typeof VERDICT = benign ? 'within' : gapK ? 'unknown' : 'missed';
  const vWhy: Record<keyof typeof VERDICT, string> = {
    missed: vKey === 'missed' ? `Correct: ${X.id} is ${X.sev} (target ${dur(SLA[X.sev])} from detection) and took ${dur(X.ttc)} from detection to containment.` : benign ? `From detection ${X.id} took ${dur(X.ttc)}, inside its ${dur(SLA[X.sev])} target.` : `The tracker has no containment time for ${X.id}, so nothing shows it was late.`,
    within: vKey === 'within' ? `Correct (BN-1): ${X.id} is ${X.sev}; from detection to containment it took ${dur(X.ttc)}, inside the ${dur(SLA[X.sev])} target. The flag counted from first activity.` : gapK ? `The tracker has no containment time for ${X.id}, so nothing shows it was on time.` : `${X.id} took ${dur(X.ttc)} from detection, more than its ${dur(SLA[X.sev])} target.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${X.id}’s containment time reads “(not recorded)”, and detection to resolution (${dur(X.ttc + X.ttr)}) is longer than the target, so the tracker cannot settle it.` : `${X.id}’s containment time is in the tracker.`,
    first: `Exhibit ${RI} measures targets from detection, not from first activity.`,
    any: `Targets depend on severity (Exhibit ${RI}); only Critical has four hours.`,
    resolved: 'The target is for containment, not resolution (Exhibit C’s policy row).',
  };
  vWhy.resolved = `The target is for containment, not resolution (Exhibit ${RI}).`;
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', RI], concept: 'ir-metrics', rules: benign ? ['BN-1'] : gapK ? ['AN-1', 'AN-2'] : [],
    prompt: `The metrics dashboard flagged ${X.id} as having missed its containment target. Does that flag hold up?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as (keyof typeof VERDICT)[]).filter((k) => k !== vKey).map((k) => ({ id: `v-${k}`, text: VERDICT[k], why: vWhy[k] }))), correct: `v-${vKey}`,
    reason: gapK ? `${X.id} has no containment time in Exhibit A. Detection to resolution took ${dur(X.ttc + X.ttr)}, longer than the ${dur(SLA[X.sev])} target, so containment may have come before or after the target. The EDR isolation history in Exhibit ${RI} records the time independently.`
      : `${X.id} is ${X.sev}; Exhibit ${RI} sets ${dur(SLA[X.sev])} from detection. Detection to containment took ${dur(X.ttc)}, so ${benign ? 'the target was met: the dashboard measured from first activity, which the policy does not use' : 'the target was missed'}.`,
    takeaway: 'Containment targets run from detection and depend on severity.',
    hints: [`Find ${X.id}’s severity and its target in Exhibit ${RI}.`, 'Measure from detection to containment.'],
    evidence: [ev('A', aL((x) => x === X)), ev(RI, gapK ? rL('EDR isolation history') : rL(tgt(X)))],
    plausible: benign ? ['v-first', 'v-missed'] : gapK ? ['v-missed', 'v-resolved'] : ['v-within', 'v-any'] }, o));

  // 2. the missing containment time (L3 gap)
  if (gapK) {
    const G: Opt[] = [
      { id: 'g-edr', text: `Read ${X.id}’s isolation time in the EDR isolation history`, why: `Correct (AN-2): Exhibit ${RI} lists the EDR isolation history, an independent record of when the host was contained.` },
      { id: 'g-resolved', text: `Use ${X.id}’s resolved time as its containment time instead`, why: 'Resolution comes after containment; using it overstates time to contain and may report a miss that did not happen.' },
      { id: 'g-met', text: `Report ${X.id} as within target, since it was resolved`, why: 'Violates AN-1: no containment time is recorded, so nothing shows the target was met.' },
      { id: 'g-miss', text: `Report ${X.id} as a missed target, since no time is recorded`, why: 'Violates AN-1: a missing record is a gap, not evidence of a miss.' },
      { id: 'g-drop', text: `Leave ${X.id} out of every metric reported this quarter`, why: 'It is a real incident in the period; dropping it biases every metric.' },
      { id: 'g-median', text: `Estimate ${X.id}’s containment from the median of the others`, why: 'An estimate is not a measurement; the real time exists in another source.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the team settle whether ${X.id} met its target?`,
      options: o.shuffle(G), correct: 'g-edr',
      reason: `Exhibit A has no containment time for ${X.id}. Exhibit ${RI} lists the EDR isolation history, kept one year, which records when the host was isolated: read it before reporting either way.`,
      takeaway: 'Fill a missing record from an independent source; never guess or substitute.',
      hints: [`Which column is missing for ${X.id}?`, `Which source in Exhibit ${RI} records containment?`],
      evidence: [ev('A', aL((x) => x === X)), ev(RI, rL('EDR isolation history'))], plausible: ['g-resolved', 'g-miss'] }, o));
  }

  // 3. time to detect for one incident
  const Y = fa.incs.find((x) => x.id === fa.ask)!;
  const ttdY = Math.round((Y.det - Y.first) / MIN);
  const other = real.find((x) => x !== Y && x !== X)!;
  const naive = off ? ttdY + off : 0;
  const tv = [ttdY, Y.ttc, ttdY + Y.ttc, naive > 0 ? naive : Math.round((other.det - other.first) / MIN), Y.ttc + Y.ttr, Math.abs(ttdY - (off || 60))];
  const tw = [`Correct: ${Y.id}’s detection minus its first malicious activity${off ? ', after converting the SOC time to UTC' : ''}.`, `That is ${Y.id}’s time to contain (detection to containment).`, `That runs from first activity to containment for ${Y.id}, which is longer than time to detect.`, naive > 0 ? 'That subtracts the raw clock readings without converting the SOC local time to UTC.' : `That is the time to detect of ${other.id}, not ${Y.id}.`, `That is ${Y.id}’s detection to resolution.`, `That shifts the detection time by the clock offset in the wrong direction.`];
  const tOpts: Opt[] = [];
  tv.forEach((m, i) => { if (m > 0 && !tOpts.some((x) => x.text === dur(m))) tOpts.push({ id: `t-${i}`, text: dur(m), why: tw[i] }); });
  for (let k = 1; tOpts.length < 6; k++) { const m = ttdY + k * 97; if (!tOpts.some((x) => x.text === dur(m))) tOpts.push({ id: `t-x${k}`, text: dur(m), why: `${dur(m)} matches no interval for ${Y.id}.` }); }
  tasks.push(single({ ...tag, id: 'ttd', exhibitRefs: level === 3 ? ['A', CI, RI] : ['A', CI], concept: 'ir-metrics', prompt: `What was the time to detect for ${Y.id}?`,
    options: pickOpts(tOpts[0], tOpts.slice(1)), correct: 't-0',
    reason: `Time to detect runs from the first malicious activity (Exhibit ${CI}, UTC) to detection (Exhibit A): ${dur(ttdY)} for ${Y.id}.${off ? ` The tracker records SOC local time (${offTxt} in Exhibit ${RI}), so convert before subtracting.` : ''}`,
    takeaway: 'Time to detect = detection minus first malicious activity, in one time zone.',
    hints: [`Find ${Y.id} in both Exhibit A and Exhibit ${CI}.`, off ? `Convert the tracker’s time to UTC with Exhibit ${RI}.` : 'Subtract the two timestamps.'],
    evidence: [ev('A', aL((x) => x === Y)), ev(CI, cL((x) => x === Y)), ...(level === 3 ? [ev(RI, rL('SOC tracker clock'))] : [])], plausible: off ? ['t-3'] : ['t-2'] }, o));

  // 4. longest dwell (period only)
  const dw = (x: Inc) => Math.round((x.det - x.first) / MIN);
  const longest = [...real].sort((a, b) => dw(b) - dw(a))[0];
  const olds = fa.incs.filter((x) => x.status === 'old');
  const fps = fa.incs.filter((x) => x.status === 'fp' && fx.includes(x));
  const dShown = [longest, ...olds, ...real.filter((x) => x !== longest), ...fps].slice(0, nOpts);
  tasks.push(single({ ...tag, id: 'dwell', exhibitRefs: ['A', CI, RI], concept: 'ir-metrics', prompt: `Which incident in Q${fa.q} ${fa.year} had the longest dwell time?`,
    options: o.shuffle(dShown).map((x) => ({ id: `d-${x.id}`, text: x.id, why: x === longest ? `Correct: ${dur(dw(x))} from first activity to detection, the longest of the period’s real incidents.` : x.status === 'old' ? `${x.id}’s dwell is long, but it was detected before ${ps}, outside the reporting period in Exhibit ${RI}.` : x.status === 'fp' ? `${x.id} was a false positive: no malicious activity, so no dwell time.` : `${x.id}’s dwell time was ${dur(dw(x))}.` })),
    correct: `d-${longest.id}`,
    reason: `Dwell time is how long the attacker was present before detection. Within the period in Exhibit ${RI}, ${longest.id} had ${dur(dw(longest))}; older incidents detected before ${ps} belong to the previous report.`,
    takeaway: 'Dwell time = undetected time; report only the period’s real incidents.',
    hints: [`Which incidents fall inside the reporting period in Exhibit ${RI}?`, `Subtract Exhibit ${CI}’s first activity from each detection.`],
    evidence: [ev('A', aL((x) => x === longest)), ev(CI, cL((x) => x === longest || (x.status === 'old' && dShown.includes(x)))), ev(RI, rL('Reporting period'))], plausible: olds.slice(0, 1).map((x) => `d-${x.id}`) }, o));

  // 5. mean time to contain (period, real incidents only)
  const recorded = real.filter((x) => !x.noCon);
  const mean = Math.round(recorded.reduce((s, x) => s + x.ttc, 0) / recorded.length);
  const closedAll = fa.incs.filter((x) => x.status !== 'old' && !x.noCon);
  const meanAll = Math.round(closedAll.reduce((s, x) => s + x.ttc, 0) / closedAll.length);
  const withOld = [...recorded, ...olds];
  const meanOld = Math.round(withOld.reduce((s, x) => s + x.ttc, 0) / withOld.length);
  const meanTtd = Math.round(recorded.reduce((s, x) => s + dw(x), 0) / recorded.length);
  const meanTot = Math.round(recorded.reduce((s, x) => s + x.ttc + x.ttr, 0) / recorded.length);
  const mv = [mean, meanAll, meanOld, meanTtd, meanTot];
  const mw = ['Correct: the average of detection-to-containment over the period’s real incidents only.', `This average wrongly includes the false positives, duplicates and exercises, which Exhibit ${RI} excludes.`, `This average includes incidents detected before ${ps}, outside the period.`, 'This is the mean time to detect, not to contain.', 'This averages detection to full resolution, not to containment.'];
  const mOpts: Opt[] = [];
  mv.forEach((m, i) => { if (!mOpts.some((x) => x.text === dur(m))) mOpts.push({ id: `m-${i}`, text: dur(m), why: mw[i] }); });
  for (let k = 1; mOpts.length < 6; k++) { const m = mean + k * 41; if (!mOpts.some((x) => x.text === dur(m))) mOpts.push({ id: `m-x${k}`, text: dur(m), why: `${dur(m)} matches no definition in Exhibit ${RI}.` }); }
  if (!gapK) tasks.push(single({ ...tag, id: 'mttc', exhibitRefs: ['A', RI], concept: 'ir-metrics', prompt: `What is the mean time to contain for Q${fa.q} ${fa.year}?`,
    options: pickOpts(mOpts[0], mOpts.slice(1)), correct: 'm-0',
    reason: `Average detection-to-containment over the ${recorded.length} real incidents detected in the period (${recorded.map((x) => x.id).join(', ')}): ${dur(mean)}. Exhibit ${RI} excludes false positives, duplicates and exercises, and incidents from before ${ps} belong to the previous report.`,
    takeaway: 'Scope metrics to the period and exclude non-incidents.',
    hints: [`Which tickets does Exhibit ${RI} exclude, and which period does it cover?`, 'Containment minus detection, then average.'],
    evidence: [ev('A', aL((x) => recorded.includes(x))), ev(RI, [...rL('Reporting period'), ...rL('Excluded tickets')])], plausible: ['m-1', 'm-2'] }, o));

  // 6. regulator deadline
  const Z = real.find((x) => x.pii)!;
  const due = Z.det + fa.notifyH * 3600_000;
  const H = 3600_000;
  const nv: [number, string][] = [
    [due, `Correct: ${fa.notifyH} h from detection, as Exhibit ${RI} requires.`],
    [Z.det + 24 * H, `That allows only 24 h; Exhibit ${RI} sets ${fa.notifyH} h.`],
    [Z.first + fa.notifyH * H, 'That counts from first malicious activity; the deadline runs from detection.'],
    [Z.det + Z.ttc * MIN + fa.notifyH * H, 'That counts from containment; the deadline runs from detection.'],
    [Z.det + 48 * H, `That allows only 48 h; Exhibit ${RI} sets ${fa.notifyH} h.`],
    [Z.det + 96 * H, `That allows 96 h; Exhibit ${RI} sets ${fa.notifyH} h.`],
  ];
  const nOptsAll: Opt[] = [];
  nv.forEach(([tm, why], i) => { if (!nOptsAll.some((x) => x.text === loc(tm))) nOptsAll.push({ id: `n-${i}`, text: loc(tm), why }); });
  tasks.push(single({ ...tag, id: 'notify', exhibitRefs: ['A', RI], concept: 'ir-reporting', prompt: `One incident this quarter involved customer personal data. By when must the regulator be notified (in the tracker’s clock)?`,
    options: pickOpts(nOptsAll[0], nOptsAll.slice(1)), correct: 'n-0',
    reason: `${Z.id} lists customer personal data. Exhibit ${RI} requires notice within ${fa.notifyH} h of detection: detection ${loc(Z.det)} plus ${fa.notifyH} h is ${loc(due)}.`,
    takeaway: 'Regulator deadlines run from awareness (detection), not from containment or resolution.',
    hints: ['Which incident lists customer personal data?', `When does Exhibit ${RI}’s clock start, and how long is it?`],
    evidence: [ev('A', aL((x) => x === Z)), ev(RI, rL('Regulator notice'))], plausible: ['n-1', 'n-3'] }, o));

  // 7. stakeholders (more rows than choices)
  const st = n.sample(STAKE, level === 1 ? 5 : 6);
  const stOrdered = STAKE.filter((x) => st.includes(x));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'comms', exhibitRefs: [RI], concept: 'ir-reporting', prompt: 'For a breach of customer data, choose what each stakeholder should receive.', choices: STAKE_CHOICES,
    rows: stOrdered.map((x, i) => ({ id: `c-${i}`, label: x.label, correct: x.id, why: `${x.label}: ${STAKE_CHOICES.find((c) => c.id === x.id)!.text.toLowerCase()}.` })),
    reason: 'Communication is tailored: leaders and the board need impact and decisions, engineers and support staff need technical detail, the media and public get an approved statement through public relations, and regulators get formal notification within legal deadlines.',
    takeaway: 'Right message, right audience, right time.',
    hints: ['Who decides, who fixes, who must be notified by law?', 'Statements to the media go through public relations.'],
    evidence: [ev(RI, rL('Regulator notice'))], plausible: ['k-exec'] }, o));

  // 8. lessons-learned report
  tasks.push(multi({ ...tag, id: 'report', exhibitRefs: ['A'], concept: 'ir-reporting', prompt: 'What belongs in the quarter’s lessons-learned report? Select 3.',
    options: [
      { id: 'r-root', text: 'Root cause and contributing factors', why: 'Correct: the report explains why it happened so it does not happen again.' },
      { id: 'r-time', text: 'Timeline of detection and response', why: 'Correct: the timeline shows where time was lost, such as a missed target.' },
      { id: 'r-recs', text: 'Recommendations with owners and dates', why: 'Correct: actionable improvements with accountability.' },
      { id: 'r-blame', text: 'Names of staff to discipline', why: 'Lessons learned is blameless; naming people discourages honest reporting.' },
      { id: 'r-raw', text: 'Every raw log export from the case', why: 'Raw evidence stays in the case file; the report summarizes it.' },
      { id: 'r-guess', text: 'Speculation about who the attacker was', why: 'Unsupported attribution misleads readers; report only what evidence shows.' },
    ],
    correct: ['r-root', 'r-time', 'r-recs'],
    reason: 'A post-incident report records what happened, why, how the response went and what will change. It is blameless and evidence-based.',
    takeaway: 'Root cause, timeline, recommendations; blameless.',
    hints: ['What helps prevent a repeat?', 'Would naming people improve future reporting?'],
    evidence: [] }, o));

  const order = level === 1 ? ['verdict', 'mttc', 'ttd', 'dwell', 'notify', 'report']
    : level === 2 ? ['verdict', 'mttc', 'ttd', 'dwell', 'notify', 'comms', 'report']
      : gapK ? ['verdict', 'gap', 'ttd', 'dwell', 'notify', 'comms'] : ['verdict', 'mttc', 'ttd', 'dwell', 'notify', 'comms'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'ir-metrics', title: ph.pick(['Incident metrics review', 'Quarterly IR reporting', 'Time to detect and contain', 'IR performance against targets']),
    intro: ph.pick([`The CISO wants Q${fa.q}’s IR metrics for the board pack; the dashboard has flagged ${X.id}.`, `An auditor asked how quickly the team detects and contains incidents, and about the dashboard’s flag on ${X.id}.`, `You are checking the incident tracker before the quarterly report; the dashboard flagged ${X.id}.`]),
    context: ph.pick([`${fa.org} reports dwell time and containment time to its board every quarter.`, `${fa.org} runs its SOC from an office in another time zone.`, `${fa.org} must notify a regulator when customer data is exposed.`]),
    variant: `${off ? 'mixed-zones' : `fp-${fa.incs.filter((x) => x.status === 'fp').length > 10 ? 'many' : 'few'}`}-${kind}`, artifacts: arts, tasks: ordered,
    walkthrough: [
      { text: `Keep only real incidents detected in the period, as Exhibit ${RI} requires.`, evidenceRefs: [ev(RI, [...rL('Reporting period'), ...rL('Excluded tickets')])] },
      { text: off ? `Convert the tracker’s SOC local times to UTC (${offTxt}) before subtracting Exhibit ${CI}’s first activity.` : `Subtract Exhibit ${CI}’s first activity from each detection.`, evidenceRefs: [ev('A', aL((x) => x.status === 'real'))] },
      { text: benign ? `${X.id} met its target from detection: the dashboard flag is a false positive.` : gapK ? `${X.id} has no containment time: read the EDR isolation history.` : `${X.id} missed its ${X.sev} target.`, evidenceRefs: [ev('A', aL((x) => x === X))] },
      { text: 'Candidates lose points by averaging in excluded tickets or older incidents, or by measuring targets from first activity.' },
    ],
    meta: { falsePositives: level === 1 ? 1 : level === 2 ? 2 : 3, mixedFormat: off !== 0, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${X.id} met its containment target counted from detection: the dashboard flag is a false positive.` : undefined },
    fingerprint: ['ir-metrics', kind, fa.incs.map((x) => `${x.id}:${x.status}:${x.ttc}`).join(',')],
  };
}

/** Solver's own reading of who needs what in a data breach (CS0-003 4.2 stakeholder communication). */
const AUDIENCE: [RegExp, RegExp][] = [
  [/executive|leadership|board/i, /business impact/i], [/engineer|SOC|support team/i, /IOCs|technical/i], [/journalist|media|public/i, /public relations/i], [/regulator/i, /formal notification/i],
];

/* ---------- independent solver: reads the exhibit text and the rule table only ---------- */
function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const head = (a: { lines: readonly string[] }) => cells(a.lines[0] ?? '');
  const A = seg.artifacts.find((a) => head(a).includes('Detected'));
  const C = seg.artifacts.find((a) => head(a).includes('First malicious activity'));
  const R = seg.artifacts.find((a) => head(a).includes('Rule'));
  if (!A || !C || !R) return { keys, problems: ['missing exhibits'] };
  const pol = new Map(R.lines.slice(2).map(cells).map((c) => [c[0], c[1]]));
  if (!pol.size) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const period = /detected (\S+) to (\S+)$/.exec(pol.get('Reporting period') ?? '');
  if (!period) return { keys, problems: ['no reporting period'] };
  const off = (() => { const m = /UTC([+-])(\d\d):(\d\d)/.exec(pol.get('SOC tracker clock') ?? ''); return m ? (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])) : 0; })();
  const target = (sev: string) => { const h = /^(\d+) h from detection/.exec(pol.get(`Containment target: ${sev}`) ?? '')?.[1]; return h ? Number(h) * 60 : undefined; };
  const notifyH = Number(/Within (\d+) h of detection/.exec(pol.get('Regulator notice') ?? '')?.[1] ?? NaN);
  const utc = (s: string) => (s && s !== '-' && !s.startsWith('(') ? parseIso(`${s}:00Z`)! - off * MIN : undefined);
  const firstOf = new Map(C.lines.slice(2).map(cells).filter((c) => c[2] !== '-').map((c) => [c[0], parseIso(`${c[2].replace(' UTC', '')}:00Z`)!]));
  const rows = A.lines.slice(2).map(cells).map((c) => ({ id: c[0], sev: c[1], status: c[2], det: utc(c[3])!, con: utc(c[4]), res: utc(c[5]), pii: /personal data/.test(c[6]) }));
  const inPeriod = (x: { det: number }) => { const d = iso(x.det).slice(0, 10); return d >= period[1] && d <= period[2]; };
  const real = rows.filter((x) => x.status === 'Resolved' && inPeriod(x));
  const m = (a: number, b: number) => Math.round((b - a) / MIN);
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = task.options.find((x) => x.text === text); if (op) keys[id] = { ids: [op.id] }; else problems.push(`${id}: no option "${text}"`); };
  const vt = t('verdict');
  const xid = vt ? /flagged (INC-\d+)/.exec(vt.prompt)?.[1] : undefined;
  const X = rows.find((x) => x.id === xid);
  if (vt) {
    if (!X) problems.push('verdict: no flagged incident');
    else if (X.con === undefined) { if (pol.has('EDR isolation history') && X.res !== undefined && m(X.det, X.res) > (target(X.sev) ?? 0)) byText('verdict', VERDICT.unknown); else problems.push('verdict: resolution settles it'); }
    else { const tg = target(X.sev); if (tg === undefined) problems.push('verdict: no target'); else byText('verdict', m(X.det, X.con) > tg ? VERDICT.missed : VERDICT.within); }
  }
  const gp = t('gap');
  if (gp) { const op = gp.options.filter((x) => /EDR isolation history/.test(x.text)); if (X && X.con === undefined && op.length === 1) keys.gap = { ids: [op[0].id] }; else problems.push('gap: no missing containment time'); }
  const td = t('ttd');
  if (td) { const id = /for (INC-\d+)/.exec(td.prompt)?.[1]; const x = rows.find((y) => y.id === id); const f = id ? firstOf.get(id) : undefined; if (x && f !== undefined) byText('ttd', dur(m(f, x.det))); else problems.push('ttd: no first activity'); }
  const dwt = t('dwell');
  if (dwt) { const best = [...real].filter((x) => firstOf.has(x.id)).sort((a, b) => m(firstOf.get(b.id)!, b.det) - m(firstOf.get(a.id)!, a.det))[0]; byText('dwell', best.id); }
  const mt = t('mttc');
  if (mt) { const rec = real.filter((x) => x.con !== undefined); byText('mttc', dur(Math.round(rec.reduce((s, x) => s + m(x.det, x.con!), 0) / rec.length))); }
  const nt = t('notify');
  if (nt) { const z = real.filter((x) => x.pii); if (z.length !== 1 || !Number.isFinite(notifyH)) problems.push('notify: no single personal-data incident'); else byText('notify', iso(z[0].det + notifyH * 3600_000, off).slice(0, 16).replace('T', ' ')); }
  const co = t('comms');
  if (co) keys.comms = { rows: Object.fromEntries((co.rows ?? []).map((row) => { const want = AUDIENCE.find(([who]) => who.test(row.label))?.[1]; return [row.id, co.options.find((op) => want?.test(op.text))?.id ?? '?']; })) };
  const rp = t('report'); if (rp) keys.report = { ids: rp.options.filter((op) => /^(Root cause|Timeline|Recommendations)/.test(op.text)).map((op) => op.id) };
  return { keys, problems };
}

export const metrics: PbqTemplate<Facts> = {
  id: 'ir-metrics', version: 7, topic: 'ir', domain: 'Incident Response and Management', name: 'Incident metrics, targets and reporting',
  concepts: ['ir-metrics', 'ir-reporting', 'false-positive-triage', 'collection-gap'],
  variants: ['fp-few-plain', 'fp-many-plain', 'fp-few-benign', 'mixed-zones-plain', 'mixed-zones-benign', 'mixed-zones-gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
