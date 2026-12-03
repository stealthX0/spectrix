/**
 * Vulnerability 2: reading CVSS v3.1. Turn an advisory's wording into base metrics, read vectors to find remote
 * unauthenticated, local and scope-changed findings, map scores to qualitative ratings and name the metric group that
 * changes when exploit code appears. Scores come from the v3.1 calculator (engines/cvss.ts).
 */
import { DIFFICULTY } from '../../difficulty';
import { baseScore, parseVector, severity, vectorString, type CvssVector } from '../../engines/cvss';
import { cells } from '../../engines/log';
import type { Rng, Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { choiceByLabel, optionByText } from '../../solverView';
import { ev, multi, rowsTask, single } from '../helpers';

const PRODUCTS = ['Help desk app 4.2', 'VPN appliance 9.1', 'Print server 2.0', 'HR portal 7.3', 'Mail relay 3.8', 'Build agent 1.14', 'Wiki engine 5.5', 'Hypervisor 8.0', 'Badge reader firmware 2.1', 'Backup console 6.4', 'Router OS 15.2', 'Document viewer 11.0'];
const METRICS = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'] as const;
type M = (typeof METRICS)[number];
const ROW_LABEL: Record<M, string> = { AV: 'Attack Vector', AC: 'Attack Complexity', PR: 'Privileges Required', UI: 'User Interaction', S: 'Scope', C: 'Confidentiality impact', I: 'Integrity impact', A: 'Availability impact' };
const VALUE_TEXT: Record<string, string> = { N: 'None', L: 'Low', H: 'High', R: 'Required', U: 'Unchanged', C: 'Changed' };
const AV_TEXT: Record<string, string> = { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' };
const CHOICES = ['Network', 'Adjacent', 'Local', 'Physical', 'None', 'Low', 'High', 'Required', 'Unchanged', 'Changed'].map((x) => ({ id: `m-${x.toLowerCase()}`, text: x }));
const valueText = (m: M, v: string) => (m === 'AV' ? AV_TEXT[v] : VALUE_TEXT[v]);

/** Advisory sentences: each states one metric unambiguously. */
const SAY: Record<M, Record<string, string>> = {
  AV: { N: 'The flaw can be reached remotely over the network.', A: 'The attacker must be on the same network segment as the target.', L: 'The flaw can only be reached locally on the host, not over the network.', P: 'The attacker must touch the device physically.' },
  AC: { L: 'No special conditions are needed; the attack works reliably.', H: 'Success depends on winning a race condition the attacker does not control.' },
  PR: { N: 'No account is needed.', L: 'A standard user account is needed.', H: 'Administrator rights are needed.' },
  UI: { N: 'No action by any user is required.', R: 'A user must open a crafted file or follow a link.' },
  S: { U: 'Only the vulnerable component itself is affected.', C: 'The attacker can break out of the component and affect the host it runs on.' },
  C: { H: 'All data the component holds can be read.', L: 'Some limited data can be read.', N: 'No data is disclosed.' },
  I: { H: 'Any data can be modified.', L: 'Some data can be modified, with limited effect.', N: 'Data cannot be modified.' },
  A: { H: 'The service can be stopped completely.', L: 'Performance can be degraded but the service stays up.', N: 'Availability is not affected.' },
};

interface Finding { id: string; product: string; v: CvssVector; role: 'remote' | 'decoy' | 'local' | 'scope' | 'phys' }
interface Facts { advisory: CvssVector; advProduct: string; advId: string; findings: Finding[]; rows: M[]; level: Level; org: string; decoys: number }

const cia = (f: Rng): Pick<CvssVector, 'C' | 'I' | 'A'> => { const x = { C: f.pick(['H', 'L', 'N'] as const), I: f.pick(['H', 'L', 'N'] as const), A: f.pick(['H', 'L', 'N'] as const) }; if (x.C !== 'H' && x.I !== 'H' && x.A !== 'H') x.C = 'H'; return x; };

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const decoys = f.int(k.falsePositives[0], k.falsePositives[1]);
  const products = f.sample(PRODUCTS, 9);
  const nRemote = f.int(1, 2);
  const fs: Finding[] = [];
  // Spread of ratings (otherwise no finding is ever Low and Medium answers most rating rows): remote findings are
  // full-impact half the time (Critical/High), the physical-access one is a single low-impact half the time (Low, 2.4).
  const full = { C: 'H', I: 'H', A: 'H' } as const;
  const lowOne = (): Pick<CvssVector, 'C' | 'I' | 'A'> => f.pick([{ C: 'L', I: 'N', A: 'N' }, { C: 'N', I: 'L', A: 'N' }, { C: 'N', I: 'N', A: 'L' }] as const);
  for (let i = 0; i < nRemote; i++) fs.push({ id: '', product: products[fs.length], v: { AV: 'N', AC: f.pick(['L', 'H'] as const), PR: 'N', UI: 'N', S: 'U', ...(f.chance(0.5) ? full : cia(f)) }, role: 'remote' });
  // The scope-changed finding is one of the AV:N look-alikes when there are any; otherwise adjacent.
  fs.push({ id: '', product: products[fs.length], v: decoys > 0 ? { AV: 'N', AC: 'L', PR: 'L', UI: 'R', S: 'C', C: 'L', I: 'L', A: 'N' } : { AV: 'A', AC: 'L', PR: 'N', UI: 'N', S: 'C', ...cia(f) }, role: 'scope' });
  // L2/L3 add one more look-alike row (AV:N but needs an account or a click) so reading tasks need a scan of the table.
  for (let i = 1; i < decoys + (level >= 2 ? 1 : 0); i++) fs.push({ id: '', product: products[fs.length], v: f.chance(0.5) ? { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', ...cia(f) } : { AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'U', ...cia(f) }, role: 'decoy' });
  fs.push({ id: '', product: products[fs.length], v: { AV: 'L', AC: f.pick(['L', 'H'] as const), PR: 'L', UI: 'N', S: 'U', ...cia(f) }, role: 'local' });
  fs.push({ id: '', product: products[fs.length], v: { AV: 'P', AC: 'L', PR: 'N', UI: 'N', S: 'U', ...(f.chance(0.5) ? lowOne() : cia(f)) }, role: 'phys' });
  const shuffled = f.shuffle(fs).map((x, i) => ({ ...x, id: `F-${i + 1}` }));
  const adv: CvssVector = { AV: f.pick(['N', 'N', 'A', 'L'] as const), AC: f.pick(['L', 'H'] as const), PR: f.pick(['N', 'L', 'H'] as const), UI: f.pick(['N', 'R'] as const), S: f.pick(['U', 'U', 'C'] as const), C: f.pick(['H', 'L', 'N'] as const), I: f.pick(['H', 'L', 'N'] as const), A: f.pick(['H', 'L', 'N'] as const) };
  if (adv.C === 'N' && adv.I === 'N' && adv.A === 'N') adv.A = 'H';
  const nRows = level === 1 ? 5 : level === 2 ? 6 : 8;
  return { advisory: adv, advProduct: products[8], advId: `VA-${f.int(1000, 9999)}`, findings: shuffled, rows: f.sample([...METRICS], nRows).sort((a, b) => METRICS.indexOf(a) - METRICS.indexOf(b)), level, org: core?.org ?? f.pick(['Pinecrest University', 'Calder Freight', 'Meridian Retail Group', 'Larkspur County Services']), decoys };
}

const spaced = (v: CvssVector) => METRICS.map((m) => `${m}:${v[m]}`).join(' ');

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const adv = fa.advisory;
  const sentences = n.shuffle(METRICS.map((m) => SAY[m][adv[m]]));
  const A = { id: 'A', kind: 'report' as const, title: `Vendor advisory ${fa.advId}`, source: 'Security advisory', lines: [`Advisory ${fa.advId}: ${fa.advProduct}`, 'Summary of the flaw as described by the vendor:', ...sentences.map((s) => `- ${s}`), 'A fixed version is available.'] };
  const fmt = (x: Finding, i: number) => (level === 3 && i % 2 === 1 ? spaced(x.v) : vectorString(x.v));
  const B = { id: 'B', kind: 'table' as const, title: level === 3 ? 'Findings from two scanners (vector formats differ)' : 'Scanner findings with CVSS v3.1 vectors', source: 'Vulnerability scanner export', ordered: false,
    lines: table(['ID', 'Component', 'Vector', 'Base'], fa.findings.map((x, i) => [x.id, x.product, fmt(x, i), baseScore(x.v).toFixed(1)])) };
  const bL = (pred: (x: Finding) => boolean) => fa.findings.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const tag = { topic: 'vuln' as const };
  const tasks = [];

  tasks.push(rowsTask('dropdown', { ...tag, id: 'metrics', exhibitRefs: ['A'], concept: 'cvss-base', prompt: `From the wording of advisory ${fa.advId}, choose the value of each base metric.`, choices: CHOICES,
    rows: fa.rows.map((m) => ({ id: `r-${m}`, label: ROW_LABEL[m], correct: `m-${valueText(m, adv[m]).toLowerCase()}`, why: `“${SAY[m][adv[m]]}” means ${ROW_LABEL[m]} is ${valueText(m, adv[m])}.` })),
    reason: `Each sentence of the advisory maps to one base metric. Together they give ${vectorString(adv)}, a base score of ${baseScore(adv).toFixed(1)} (${severity(baseScore(adv))}).`,
    takeaway: 'Translate each statement of an advisory into one CVSS metric.',
    hints: ['Find the sentence about where the attacker must be.', 'Impact sentences say what can be read, changed or stopped.'],
    evidence: [ev('A', [3, 4, 5, 6, 7, 8, 9, 10])], plausible: ['m-low'] }, o));

  const remote = fa.findings.filter((x) => x.v.AV === 'N' && x.v.PR === 'N' && x.v.UI === 'N');
  const others = fa.findings.filter((x) => !remote.includes(x));
  tasks.push(multi({ ...tag, id: 'remote', exhibitRefs: ['B'], concept: 'cvss-base', prompt: `Which findings can be exploited remotely with no account and no user action? Select ${remote.length}.`,
    options: [
      ...remote.map((x) => ({ id: `x-${x.id}`, text: `${x.id} (${x.product})`, why: `Correct: ${x.id} is AV:N with PR:N and UI:N.` })),
      ...others.map((x) => ({ id: `x-${x.id}`, text: `${x.id} (${x.product})`, why: x.v.AV !== 'N' ? `${x.id} has AV:${x.v.AV}, so the attacker cannot reach it over the network.` : x.v.PR !== 'N' ? `${x.id} is network-reachable but needs an account (PR:${x.v.PR}).` : `${x.id} is network-reachable but a user must act (UI:R).` })),
    ], correct: remote.map((x) => `x-${x.id}`),
    reason: 'Remote and unauthenticated with no user involvement means all three of AV:N, PR:N and UI:N. A network vector alone is not enough if an account or a user’s click is required.',
    takeaway: 'AV:N + PR:N + UI:N = remotely exploitable by anyone.',
    hints: ['Check three metrics for each vector: AV, PR and UI.', 'AV:N alone is not sufficient.'],
    evidence: [ev('B', bL((x) => remote.includes(x)))], plausible: others.filter((x) => x.v.AV === 'N').map((x) => `x-${x.id}`).slice(0, 1) }, o));

  const local = fa.findings.find((x) => x.role === 'local')!;
  const pick3 = (exclude: Finding) => fa.findings.filter((x) => x !== exclude).slice(0, 3);
  tasks.push(single({ ...tag, id: 'local', exhibitRefs: ['B'], concept: 'cvss-base', prompt: 'Which finding needs local access to the host, rather than network, adjacent or physical access?',
    options: [local, ...pick3(local)].map((x) => ({ id: `l-${x.id}`, text: x.id, why: x === local ? `Correct: ${x.id} is AV:L (Local).` : x.v.AV === 'P' ? `${x.id} is AV:P: the attacker needs hands on the device, which is Physical, not Local.` : `${x.id} is AV:${x.v.AV} (${AV_TEXT[x.v.AV]}), so it is reachable without local access.` })),
    correct: `l-${local.id}`,
    reason: `AV:L means the flaw is not reachable over the network: the attacker needs local access (for example a session on the host, or a user tricked into running a file). ${local.id} is the only AV:L finding.`,
    takeaway: 'AV:L = needs local access; AV:P = needs physical access.',
    hints: ['Read the AV value of each vector.', 'Physical access is a different value from local.'],
    evidence: [ev('B', bL((x) => x === local))], plausible: fa.findings.some((x) => x.role === 'phys') ? [`l-${fa.findings.find((x) => x.role === 'phys')!.id}`].filter((id) => [local, ...pick3(local)].some((x) => `l-${x.id}` === id)) : [] }, o));

  const scope = fa.findings.find((x) => x.role === 'scope')!;
  tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['B'], concept: 'cvss-base', prompt: 'Which finding can affect resources beyond the vulnerable component itself?',
    options: [scope, ...pick3(scope)].map((x) => ({ id: `s-${x.id}`, text: x.id, why: x === scope ? `Correct: ${x.id} has S:C (scope changed).` : `${x.id} has S:U; its impact stays within the vulnerable component.` })),
    correct: `s-${scope.id}`,
    reason: 'Scope Changed (S:C) means exploitation affects components beyond the vulnerable one, such as a browser user hit by stored XSS or a host reached from a guest VM. It usually raises the score as well.',
    takeaway: 'S:C = impact crosses a security boundary.',
    hints: ['Look for the S metric in each vector.', 'Only one finding has S:C.'],
    evidence: [ev('B', bL((x) => x === scope))], plausible: [`s-${pick3(scope)[0].id}`] }, o));

  // Rows that cover different ratings where the findings allow it (otherwise "Medium" answers most rows), kept in
  // exhibit order so the row order says nothing.
  const firstOf = new Map<string, (typeof fa.findings)[number]>();
  for (const x of fa.findings) { const r = severity(baseScore(x.v)); if (!firstOf.has(r)) firstOf.set(r, x); }
  const chosen = new Set([...firstOf.values()].slice(0, 4));
  for (const x of fa.findings) if (chosen.size < 4) chosen.add(x);
  const band = fa.findings.filter((x) => chosen.has(x));
  const sevChoices = ['Low', 'Medium', 'High', 'Critical'].map((x) => ({ id: `b-${x.toLowerCase()}`, text: x }));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'bands', exhibitRefs: ['B'], concept: 'cvss-base', prompt: 'Choose the qualitative severity rating for each finding’s base score.', choices: sevChoices,
    rows: band.map((x) => { const s = baseScore(x.v); return { id: `q-${x.id}`, label: `${x.id} (${s.toFixed(1)})`, correct: `b-${severity(s).toLowerCase()}`, why: `${x.id}’s score of ${s.toFixed(1)} falls in the ${severity(s)} band (${{ Low: '0.1-3.9', Medium: '4.0-6.9', High: '7.0-8.9', Critical: '9.0-10.0', None: '0.0' }[severity(s)]}).` }; }),
    reason: 'CVSS v3.1 ratings: Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0. The rating is a label for the score, not a priority by itself.',
    takeaway: 'Low < 4.0 ≤ Medium < 7.0 ≤ High < 9.0 ≤ Critical.',
    hints: ['Read the Base column.', 'The boundaries are 4.0, 7.0 and 9.0.'],
    evidence: [ev('B', bL((x) => band.includes(x)))], plausible: ['b-high'] }, o));

  tasks.push(single({ ...tag, id: 'group', exhibitRefs: ['A'], concept: 'cvss-base', prompt: `Working exploit code for ${fa.advId} is published today. Which CVSS v3.1 metric group reflects that?`,
    options: [
      { id: 'g-temporal', text: 'Temporal', why: 'Correct: Exploit Code Maturity is a temporal metric; it changes over time as exploits appear.' },
      { id: 'g-base', text: 'Base', why: 'Base metrics describe the flaw itself and do not change when an exploit is released.' },
      { id: 'g-env', text: 'Environmental', why: 'Environmental metrics describe your own environment, such as asset requirements and mitigations.' },
      { id: 'g-none', text: 'No CVSS group covers this', why: 'Exploit availability is covered by the temporal group.' },
    ], correct: 'g-temporal',
    reason: 'The base score stays the same; the temporal group (Exploit Code Maturity, Remediation Level, Report Confidence) captures what changes over time, and the environmental group adapts the score to your organization.',
    takeaway: 'Base = the flaw; temporal = changes over time; environmental = your context.',
    hints: ['Does the flaw itself change when an exploit appears?', 'Which group changes over time?'],
    evidence: [ev('A', [1])], plausible: ['g-env'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'vuln-cvss', title: ph.pick(['Reading CVSS vectors', 'CVSS base metrics drill', 'Advisory to vector', 'Scanner vectors review']),
    intro: ph.pick([`A vendor advisory arrived without a CVSS vector, and the scanner export has several more.`, 'The vulnerability team asked you to sanity-check the scanner’s CVSS data.', 'Before the patch meeting, you need to explain what each vector means.', 'A new analyst asked how to read the vector strings in the scan report.']),
    context: ph.pick([`${fa.org} records a CVSS vector for every finding it tracks.`, level === 3 ? `${fa.org} uses two scanners that format vectors differently.` : `${fa.org} reviews scanner CVSS data before every patch meeting.`, `${fa.org} must score vendor advisories itself when no vector is published.`]),
    variant: `adv-${adv.AV.toLowerCase()}${adv.S.toLowerCase()}`, artifacts: [A, B], tasks,
    walkthrough: [
      { text: `Map each advisory sentence to one metric: ${vectorString(adv)}.`, evidenceRefs: [ev('A', [3, 4, 5, 6, 7, 8, 9, 10])] },
      { text: 'For remote unauthenticated findings check AV:N, PR:N and UI:N together.', evidenceRefs: [ev('B', bL((x) => remote.includes(x)))] },
      { text: `${local.id} is AV:L; ${scope.id} is S:C.` },
      { text: 'Candidates lose points by treating any AV:N finding as unauthenticated.' },
    ],
    meta: { falsePositives: fa.decoys, mixedFormat: level === 3 },
    fingerprint: ['vuln-cvss', fa.advId, vectorString(adv), fa.findings.map((x) => spaced(x.v)).join('|')],
  };
}

function solve(seg: SolverView): SolverResult {
  const [A, B] = seg.artifacts;
  const adv: Partial<CvssVector> = {};
  for (const l of A.lines) for (const m of METRICS) for (const [v, s] of Object.entries(SAY[m])) if (l === `- ${s}`) (adv as Record<string, string>)[m] = v;
  const rows = B.lines.slice(2).map(cells).map((c) => ({ id: c[0], v: parseVector(c[2].replace(/ /g, '/'))!, base: Number(c[3]) }));
  const problems: string[] = [];
  for (const x of rows) if (!x.v || baseScore(x.v) !== x.base) problems.push(`${x.id} score mismatch`);
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const me = t('metrics'); if (me) keys.metrics = { rows: Object.fromEntries((me.rows ?? []).map((row) => { const m = (Object.keys(ROW_LABEL) as M[]).find((k) => ROW_LABEL[k] === row.label)!; return [row.id, choiceByLabel(me, valueText(m, adv[m]!))!]; })) };
  const idOf = (text: string) => text.split(' ')[0];
  const find = (text: string) => rows.find((x) => x.id === idOf(text))!;
  const re = t('remote'); if (re) keys.remote = { ids: re.options.filter((op) => { const v = find(op.text).v; return v.AV === 'N' && v.PR === 'N' && v.UI === 'N'; }).map((op) => op.id) };
  const lo = t('local'); if (lo) keys.local = { ids: lo.options.filter((op) => find(op.text).v.AV === 'L').map((op) => op.id) };
  const sc = t('scope'); if (sc) keys.scope = { ids: sc.options.filter((op) => find(op.text).v.S === 'C').map((op) => op.id) };
  const bd = t('bands'); if (bd) keys.bands = { rows: Object.fromEntries((bd.rows ?? []).map((row) => [row.id, choiceByLabel(bd, severity(find(row.label).base))!])) };
  const gr = t('group'); if (gr) keys.group = { ids: [optionByText(gr, 'Temporal')!] };
  return { keys, problems };
}

export const cvssRead: PbqTemplate<Facts> = {
  id: 'vuln-cvss', version: 4, topic: 'vuln', domain: 'Vulnerability Management', name: 'Reading CVSS v3.1 vectors and advisories',
  concepts: ['cvss-base'],
  variants: ['adv-nu', 'adv-nc', 'adv-au', 'adv-ac', 'adv-lu', 'adv-lc'], provides: [], accepts: [],
  drawFacts, build, solve,
};
