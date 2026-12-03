/**
 * IR 3: incident metrics and reporting. From an incident tracker, compute time to detect, dwell time and mean time to
 * contain (excluding false-positive tickets), find the SLA breach, pick what each stakeholder receives and what belongs
 * in the post-incident report. At L3 detection-side times are in local time with an offset.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { drawBaseTime, iso, parseIso, MIN } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, multi, rowsTask, single } from '../helpers';

type Sev = 'Critical' | 'High' | 'Medium';
const SLA: Record<Sev, number> = { Critical: 4 * 60, High: 8 * 60, Medium: 24 * 60 };
const STAKE = [
  { label: 'Executive leadership', id: 'k-exec' },
  { label: 'SOC and IT engineers', id: 'k-tech' },
  { label: 'News media and the general public', id: 'k-public' },
  { label: 'The data protection regulator', id: 'k-reg' },
  { label: 'Legal counsel', id: 'k-legal' },
];
const STAKE_CHOICES = [
  { id: 'k-exec', text: 'Summary of business impact and decisions needed' },
  { id: 'k-tech', text: 'IOCs, timeline and technical remediation steps' },
  { id: 'k-public', text: 'An approved statement through public relations' },
  { id: 'k-reg', text: 'Formal notification within the legal deadline' },
  { id: 'k-legal', text: 'Early involvement to advise on obligations' },
];

interface Inc { id: string; late?: boolean; sev: Sev; fp: boolean; start: number; ttd: number; ttc: number; ttr: number }
interface Facts { incs: Inc[]; breach: number; ask: number; offset: number; stake: number[]; level: Level; org: string }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const nTrue = level === 1 ? 3 : 4;
  const nFp = Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]));
  // Whole minutes: a ticket tracker records minutes, and every metric here is a whole number of minutes.
  const base = Math.floor((core?.baseTime ?? drawBaseTime(f)) / MIN) * MIN;
  const breach = f.int(0, nTrue - 1);
  const ttds = f.shuffle([f.int(20, 90), f.int(120, 600), f.int(700, 2000), f.int(2100, 4000)]).slice(0, nTrue);
  const incs: Inc[] = [];
  for (let i = 0; i < nTrue; i++) {
    const sev = f.pick<Sev>(['Critical', 'High', 'Medium']);
    const ttc = i === breach ? SLA[sev] + f.int(30, 240) : f.int(Math.round(SLA[sev] * 0.15), SLA[sev] - 15);
    incs.push({ id: '', late: i === breach, sev, fp: false, start: base + i * f.int(2, 6) * 86_400_000 + f.int(0, 600) * MIN, ttd: ttds[i], ttc, ttr: f.int(240, 2880) });
  }
  for (let i = 0; i < nFp; i++) incs.push({ id: '', sev: f.pick<Sev>(['High', 'Medium']), fp: true, start: base + f.int(0, 20) * 86_400_000 + f.int(0, 600) * MIN, ttd: 0, ttc: f.int(10, 60), ttr: 0 });
  let num = 2400;
  // Ticket numbers follow the order tickets were opened (detection time), as a tracker assigns them.
  const sorted = [...incs].sort((a, b) => a.start + a.ttd * MIN - (b.start + b.ttd * MIN)).map((x) => ({ ...x, id: `INC-${(num += f.int(1, 4))}` }));
  const real = sorted.filter((x) => !x.fp);
  // The time-to-detect question names one incident: never the longest-dwell or the late one, which other tasks ask for.
  const longestTtd = [...real].sort((x, y) => y.ttd - x.ttd)[0];
  const askPool = real.filter((x) => !x.late && x !== longestTtd);
  return { incs: sorted, breach: sorted.findIndex((x) => x.late), ask: sorted.indexOf(askPool[f.int(0, askPool.length - 1)]), offset: level === 3 ? f.pick([60, 120, 330, -300]) : 0, stake: f.sample([0, 1, 2, 3, 4], 4), level, org: core?.org ?? f.pick(['Northwind Health', 'Pinecrest University', 'Brightwater Credit Union', 'Calder Freight']) };
}

export const dur = (m: number) => `${Math.floor(m / 60)} h ${String(Math.round(m % 60)).padStart(2, '0')} min`;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order;
  const off = fa.offset;
  const loc = (t: number) => iso(t, off);
  const rows = fa.incs.map((x) => {
    const det = x.start + x.ttd * MIN;
    return x.fp
      ? [x.id, x.sev, 'Closed: false positive', '-', loc(det), loc(det + x.ttc * MIN), '-']
      : [x.id, x.sev, 'Resolved', iso(x.start), loc(det), loc(det + x.ttc * MIN), loc(det + (x.ttc + x.ttr) * MIN)];
  });
  const A = { id: 'A', kind: 'table' as const, title: off ? 'Incident tracker (first activity from EDR in UTC; SOC times in local time, offset shown)' : 'Incident tracker (times UTC)', source: 'Case management export', ordered: false,
    lines: table(['ID', 'Severity', 'Status', 'First malicious activity', 'Detected', 'Contained / closed', 'Resolved'], rows) };
  const B = { id: 'B', kind: 'report' as const, title: 'IR metrics policy', source: 'IR plan, section 7', lines: [
    'Metric definitions:',
    '- Time to detect (dwell time): first malicious activity to detection.',
    '- Time to contain: detection to containment.',
    '- Tickets closed as false positives are excluded from all metrics.',
    'Containment targets, measured from detection: Critical 4 h, High 8 h, Medium 24 h.',
  ] };
  const real = fa.incs.filter((x) => !x.fp);
  const aL = (pred: (x: Inc) => boolean) => fa.incs.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const tag = { topic: 'ir' as const };
  const tasks = [];
  const X = fa.incs[fa.ask];
  const other = real.find((x) => x !== X)!;
  // At L3 the likeliest slip is subtracting the raw clock readings without converting the local time to UTC.
  const naive = off && X.ttd + off > 0 ? X.ttd + off : 0;
  const vals = [X.ttd, X.ttc, X.ttd + X.ttc, naive || other.ttd];
  const uniq = [...new Set(vals)];
  while (uniq.length < 4) uniq.push(uniq[uniq.length - 1] + 75);
  const whyT = [`Correct: ${X.id}’s detection minus its first malicious activity, after converting both to UTC.`, `That is ${X.id}’s time to contain (detection to containment).`, `That runs from first activity to containment for ${X.id}, which is longer than time to detect.`, naive ? `That subtracts the raw clock readings without converting the local detection time to UTC.` : `That is the time to detect of ${other.id}, not ${X.id}.`];
  tasks.push(single({ ...tag, id: 'ttd', exhibitRefs: ['A', 'B'], concept: 'ir-metrics', prompt: `What was the time to detect for ${X.id}?`,
    options: uniq.map((m, i) => ({ id: `t-${i}`, text: dur(m), why: whyT[vals.indexOf(m)] ?? `${dur(m)} does not match any interval for ${X.id}.` })),
    correct: 't-0',
    reason: `Time to detect runs from the first malicious activity to detection: ${dur(X.ttd)} for ${X.id}.${off ? ' The two columns are in different time zones, so convert before subtracting.' : ''}`,
    takeaway: 'Time to detect = detection minus first malicious activity.',
    hints: ['Use the definition in Exhibit B.', off ? 'Convert the local times to UTC first.' : 'Subtract the two timestamps on that row.'],
    evidence: [ev('A', aL((x) => x === X)), ev('B', [2])], plausible: ['t-1'] }, o));

  const longest = [...real].sort((a, b) => b.ttd - a.ttd)[0];
  const dOpts = real.slice(0, 4);
  if (!dOpts.includes(longest)) dOpts[3] = longest;
  const fp0 = fa.incs.find((x) => x.fp)!;
  tasks.push(single({ ...tag, id: 'dwell', exhibitRefs: ['A', 'B'], concept: 'ir-metrics', prompt: 'Which incident had the longest dwell time?',
    options: [...dOpts, ...(dOpts.length < 4 ? [fp0] : [])].map((x) => ({ id: `d-${x.id}`, text: x.id, why: x === longest ? `Correct: ${dur(x.ttd)} from first activity to detection, the longest of the real incidents.` : x.fp ? `${x.id} was closed as a false positive and has no dwell time.` : `${x.id}’s dwell time was ${dur(x.ttd)}.` })),
    correct: `d-${longest.id}`,
    reason: `Dwell time is how long the attacker was present before detection. ${longest.id} had ${dur(longest.ttd)}, more than any other real incident.`,
    takeaway: 'Dwell time = undetected time in the environment.',
    hints: ['Compute first activity to detection for each real incident.', 'False-positive tickets have no dwell time.'],
    evidence: [ev('A', aL((x) => !x.fp))], plausible: [`d-${[...real].sort((a, b) => b.ttc - a.ttc)[0].id}`].filter((id) => id !== `d-${longest.id}`) }, o));

  const mean = Math.round(real.reduce((s, x) => s + x.ttc, 0) / real.length);
  const meanAll = Math.round(fa.incs.reduce((s, x) => s + x.ttc, 0) / fa.incs.length);
  const meanTtd = Math.round(real.reduce((s, x) => s + x.ttd, 0) / real.length);
  const meanTot = Math.round(real.reduce((s, x) => s + x.ttc + x.ttr, 0) / real.length);
  const mv = [mean, meanAll, meanTtd, meanTot];
  const mu = [...new Set(mv)];
  while (mu.length < 4) mu.push(mu[mu.length - 1] + 45);
  const mw = ['Correct: the average of detection-to-containment over the real incidents only.', 'This average wrongly includes the false-positive tickets, which Exhibit B excludes.', 'This is the mean time to detect, not to contain.', 'This averages detection to full resolution, not to containment.'];
  tasks.push(single({ ...tag, id: 'mttc', exhibitRefs: ['A', 'B'], concept: 'ir-metrics', prompt: 'What is the mean time to contain for the period?',
    options: mu.map((m, i) => ({ id: `m-${i}`, text: dur(m), why: mw[mv.indexOf(m)] ?? `${dur(m)} matches no definition in Exhibit B.` })),
    correct: 'm-0',
    reason: `Average detection-to-containment over the ${real.length} real incidents: ${dur(mean)}. Including the false-positive tickets would make the team look ${meanAll < mean ? 'faster' : 'slower'} than it is.`,
    takeaway: 'Exclude false positives from response metrics.',
    hints: ['Use only rows with status Resolved.', 'Containment minus detection, then average.'],
    evidence: [ev('A', aL((x) => !x.fp)), ev('B', [3, 4])], plausible: ['m-1'] }, o));

  const br = fa.incs[fa.breach];
  tasks.push(single({ ...tag, id: 'sla', exhibitRefs: ['A', 'B'], concept: 'ir-metrics', prompt: 'Which incident missed its containment target?',
    options: [...real.slice(0, 4), ...(real.length < 4 ? [fp0] : [])].map((x) => ({ id: `s-${x.id}`, text: x.id, why: x === br ? `Correct: ${x.sev} target ${dur(SLA[x.sev])}, actual ${dur(x.ttc)}.` : x.fp ? `${x.id} is a false positive; targets do not apply.` : `${x.id} (${x.sev}) was contained in ${dur(x.ttc)}, inside its ${dur(SLA[x.sev])} target.` })),
    correct: `s-${br.id}`,
    reason: `Targets depend on severity and run from detection. ${br.id} is ${br.sev} (${dur(SLA[br.sev])}) but took ${dur(br.ttc)} to contain.`,
    takeaway: 'Compare each incident with the target for its own severity.',
    hints: ['Find each incident’s target from its severity.', 'Measure from detection, not from first activity.'],
    evidence: [ev('A', aL((x) => x === br)), ev('B', [5])], plausible: [`s-${[...real].filter((x) => x !== br).sort((a, b) => b.ttc - a.ttc)[0].id}`] }, o));

  const st = fa.stake.map((i) => STAKE[i]);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'comms', exhibitRefs: ['B'], concept: 'ir-reporting', prompt: 'For a breach of customer data, choose what each stakeholder should receive.', choices: STAKE_CHOICES,
    rows: st.map((x) => ({ id: `c-${x.id}`, label: x.label, correct: x.id, why: `${x.label}: ${STAKE_CHOICES.find((c) => c.id === x.id)!.text.toLowerCase()}.` })),
    reason: 'Communication is tailored: leaders need impact and decisions, engineers need technical detail, the media and public get an approved statement through public relations, regulators get formal notice within legal deadlines, and legal counsel is involved early.',
    takeaway: 'Right message, right audience, right time.',
    hints: ['Who decides, who fixes, who must be notified by law?', 'Statements to the media go through public relations.'],
    // A communication rule, not a reading of the exhibits: no evidence lines.
    evidence: [], plausible: ['k-exec'] }, o));

  tasks.push(multi({ ...tag, id: 'report', exhibitRefs: ['A'], concept: 'ir-reporting', prompt: 'What belongs in the lessons-learned report for the incident that missed its containment target? Select 3.',
    options: [
      { id: 'r-root', text: 'Root cause and contributing factors', why: 'Correct: the report explains why it happened so it does not happen again.' },
      { id: 'r-time', text: 'Timeline of detection and response', why: 'Correct: the timeline shows where time was lost, such as the missed target.' },
      { id: 'r-recs', text: 'Recommendations with owners and dates', why: 'Correct: actionable improvements with accountability.' },
      { id: 'r-blame', text: 'Names of staff to discipline', why: 'Lessons learned is blameless; naming people discourages honest reporting.' },
      { id: 'r-raw', text: 'Every raw log export from the case', why: 'Raw evidence stays in the case file; the report summarizes it.' },
      { id: 'r-guess', text: 'Speculation about who the attacker was', why: 'Unsupported attribution misleads readers; report only what evidence shows.' },
    ], correct: ['r-root', 'r-time', 'r-recs'],
    reason: 'A post-incident report records what happened, why, how the response went and what will change. It is blameless and evidence-based.',
    takeaway: 'Root cause, timeline, recommendations; blameless.',
    hints: ['What helps prevent a repeat?', 'Would naming people improve future reporting?'],
    evidence: [ev('A', aL((x) => x === br))], plausible: ['r-raw'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'ir-metrics', title: ph.pick(['Incident metrics review', 'Quarterly IR reporting', 'Time to detect and contain', 'IR performance against targets']),
    intro: ph.pick(['The CISO wants this quarter’s IR metrics for the board pack.', 'An auditor asked how quickly the team detects and contains incidents.', 'The SOC lead is preparing the post-incident review cycle.', 'You are checking the incident tracker before the monthly report.']),
    context: ph.pick([`${fa.org} reports dwell time and containment time to its board.`, `${fa.org} runs its SOC from an office in another time zone.`, `${fa.org} must notify a regulator when customer data is exposed.`]),
    variant: off ? 'mixed-zones' : `fp-${fa.incs.filter((x) => x.fp).length}`, artifacts: [A, B], tasks,
    walkthrough: [
      { text: 'Drop the false-positive tickets, as Exhibit B requires.', evidenceRefs: [ev('A', aL((x) => x.fp))] },
      { text: off ? 'Convert the SOC columns to UTC before subtracting from first activity.' : 'Subtract timestamps on each row for each metric.', evidenceRefs: [ev('A', aL((x) => !x.fp))] },
      { text: `Mean time to contain: ${dur(mean)}; ${br.id} missed its ${br.sev} target.`, evidenceRefs: [ev('A', aL((x) => x === br))] },
      { text: 'Candidates lose points by averaging in false positives or measuring targets from first activity.' },
    ],
    meta: { falsePositives: fa.incs.filter((x) => x.fp).length, mixedFormat: off !== 0 },
    fingerprint: ['ir-metrics', fa.incs.map((x) => `${x.id}:${x.ttd}:${x.ttc}`).join(',')],
  };
}

/** Solver's own reading of who needs what in a data breach (CS0-003 4.2 stakeholder communication). */
const AUDIENCE: [RegExp, RegExp][] = [
  [/executive|leadership|board/i, /business impact/i], [/engineer|SOC/i, /IOCs|technical/i], [/media|public/i, /public relations/i],
  [/regulator/i, /formal notification/i], [/legal/i, /advise on obligations/i],
];

function solve(seg: SolverView): SolverResult {
  const A = seg.artifacts[0];
  const rows = A.lines.slice(2).map(cells).map((c) => ({ id: c[0], sev: c[1] as Sev, fp: /false positive/.test(c[2]), start: parseIso(c[3]), det: parseIso(c[4])!, con: parseIso(c[5])!, res: parseIso(c[6]) }));
  const real = rows.filter((x) => !x.fp);
  const m = (a: number, b: number) => Math.round((b - a) / MIN);
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const td = t('ttd'); if (td) { const id = /for (INC-\d+)/.exec(td.prompt)![1]; const x = rows.find((y) => y.id === id)!; keys.ttd = { ids: [td.options.find((op) => op.text === dur(m(x.start!, x.det)))!.id] }; }
  const dw = t('dwell'); if (dw) { const best = [...real].sort((a, b) => m(b.start!, b.det) - m(a.start!, a.det))[0]; keys.dwell = { ids: [dw.options.find((op) => op.text === best.id)!.id] }; }
  const mt = t('mttc'); if (mt) { const mean = Math.round(real.reduce((s, x) => s + m(x.det, x.con), 0) / real.length); keys.mttc = { ids: [mt.options.find((op) => op.text === dur(mean))!.id] }; }
  // Containment targets come from the policy text in Exhibit B ("Critical 4 h, High 8 h, Medium 24 h").
  const target = (sev: string) => { const h = new RegExp(`${sev} (\\d+) h`).exec(seg.artifacts[1].lines.join(' '))?.[1]; return h ? Number(h) * 60 : Infinity; };
  const sl = t('sla'); if (sl) keys.sla = { ids: sl.options.filter((op) => { const x = real.find((y) => y.id === op.text); return !!x && m(x.det, x.con) > target(x.sev); }).map((op) => op.id) };
  const co = t('comms');
  if (co) keys.comms = { rows: Object.fromEntries((co.rows ?? []).map((row) => { const want = AUDIENCE.find(([who]) => who.test(row.label))?.[1]; return [row.id, co.options.find((op) => want?.test(op.text))?.id ?? '?']; })) };
  const rp = t('report'); if (rp) keys.report = { ids: rp.options.filter((op) => /^(Root cause|Timeline|Recommendations)/.test(op.text)).map((op) => op.id) };
  return { keys, problems: [] };
}

export const metrics: PbqTemplate<Facts> = {
  id: 'ir-metrics', version: 6, topic: 'ir', domain: 'Incident Response and Management', name: 'Incident metrics, targets and reporting',
  concepts: ['ir-metrics', 'ir-reporting'],
  variants: ['fp-1', 'fp-2', 'fp-3', 'mixed-zones'], provides: [], accepts: [],
  drawFacts, build, solve,
};
