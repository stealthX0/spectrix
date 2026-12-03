/**
 * Vulnerability 2 (review 3): reading CVSS v3.1. Exhibit A is a vendor advisory in words, Exhibit B a long scanner
 * export with vectors in two formats at L3, and the reference exhibit is the remediation policy: the v3.1 rating bands
 * with their remediation deadlines, next to the legacy scanner's CVSS v2 bands (a near-miss: v2 has no Critical).
 * Scores come from the v3.1 calculator (engines/cvss.ts).
 *
 * The scanner's alert says one finding (the headline) is remotely exploitable with no account and no user action.
 * Kinds, with the same title, intro, context and task list:
 *  - plain: its vector is AV:N/PR:N/UI:N, so the alert is right;
 *  - benign (L2 about 10%, L3 about 17%): its vector needs an account, a user's action or adjacent access, so the alert
 *    over-claims (BN-1);
 *  - gap (L3): the export has no vector for it, only a score that fits both a remote unauthenticated vector and one
 *    that is not (AN-1): the claim cannot be checked until the vector is obtained.
 */
import { baseScore, parseVector, vectorString, type CvssVector } from '../../engines/cvss';
import { cells } from '../../engines/log';
import type { Rng, Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { choiceByLabel, optionByText } from '../../solverView';
import { ev, multi, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

const PRODUCTS = ['Help desk app 4.2', 'VPN appliance 9.1', 'Print server 2.0', 'HR portal 7.3', 'Mail relay 3.8', 'Build agent 1.14', 'Wiki engine 5.5', 'Hypervisor 8.0', 'Badge reader firmware 2.1', 'Backup console 6.4', 'Router OS 15.2', 'Document viewer 11.0',
  'Ticketing API 3.3', 'File sync client 2.7', 'Monitoring agent 6.1', 'Web CMS 10.4', 'SSO gateway 4.0', 'Database engine 14.2', 'Container runtime 1.7', 'PDF library 9.9'];
const HOSTS = ['SRV-WEB-01', 'SRV-WEB-02', 'SRV-APP-03', 'SRV-DB-01', 'SRV-FS-02', 'SRV-MAIL-01', 'SRV-VPN-01', 'SRV-BLD-04', 'WS-FIN-014', 'WS-HR-022', 'WS-OPS-031', 'SRV-HV-01'];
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
/** v3.1 bands and deadlines (the policy), and the legacy scanner's v2 bands (no Critical). */
const BANDS31 = [['Critical', 9.0, 10.0, '7 days'], ['High', 7.0, 8.9, '30 days'], ['Medium', 4.0, 6.9, '90 days'], ['Low', 0.1, 3.9, '180 days']] as const;
const BANDS2 = [['High', 7.0, 10.0, '30 days'], ['Medium', 4.0, 6.9, '90 days'], ['Low', 0.0, 3.9, '180 days']] as const;
const rating31 = (s: number) => BANDS31.find(([, lo, hi]) => s >= lo && s <= hi)?.[0] ?? 'None';
/** Scores that a remote unauthenticated vector and a vector that is not both produce (for the gap kind). */
const AMBIG: Record<string, [string, string]> = {
  '7.5': ['AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H'],
  '8.1': ['AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', 'AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N'],
  '7.3': ['AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L', 'AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:N'],
  '6.5': ['AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', 'AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N'],
};
const VERDICT = {
  yes: 'Yes: its vector is AV:N with PR:N and UI:N, so the claim holds',
  pr: 'No: its vector needs an account on the system (PR:L or PR:H)',
  ui: 'No: its vector needs a user to open or click something (UI:R)',
  av: 'No: its vector needs adjacent, local or physical access, not AV:N',
  unknown: 'Cannot tell: no vector was exported, and the score fits both',
  score: 'Yes: its score is High or above, so it must be remotely reachable',
} as const;
const GAP = {
  lookup: 'Get its full vector from the vendor advisory or NVD first',
  assumeYes: 'Assume AV:N, PR:N and UI:N, because the score is above 6.0',
  assumeNo: 'Assume it needs an account, because the score is below 9.0',
  derive: 'Work the vector out from the score with the CVSS calculator',
  drop: 'Drop the finding until a later export includes a vector',
  v2: 'Rate it with the legacy CVSS v2 bands, which need no vector',
} as const;
const GROUP = {
  temporal: 'Temporal',
  base: 'Base',
  env: 'Environmental',
  none: 'No CVSS group covers this',
  expl: 'The exploitability sub-score',
  impact: 'The impact sub-score',
} as const;

type Kind = 'plain' | 'benign' | 'gap';
type Role = 'remote' | 'decoy' | 'local' | 'scope' | 'phys' | 'filler' | 'head' | 'adv' | 'adv-near';
interface Finding { id: string; host: string; product: string; v: CvssVector; role: Role; hideVec?: boolean }
interface Facts { advisory: CvssVector; advProduct: string; advId: string; findings: Finding[]; rows: M[]; level: Level; org: string; kind: Kind; head: string; ambig?: string; headDev?: 'pr' | 'ui' | 'av' }

const cia = (f: Rng): Pick<CvssVector, 'C' | 'I' | 'A'> => { const x = { C: f.pick(['H', 'L', 'N'] as const), I: f.pick(['H', 'L', 'N'] as const), A: f.pick(['H', 'L', 'N'] as const) }; if (x.C !== 'H' && x.I !== 'H' && x.A !== 'H') x.C = 'H'; return x; };

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  // A chained segment (core facts) is always plain: a benign or gap segment cannot hand a compromised host on.
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const nRows = level === 1 ? f.int(17, 23) : level === 2 ? f.int(41, 48) : f.int(60, 72);
  const adv: CvssVector = { AV: f.pick(['N', 'N', 'A', 'L'] as const), AC: f.pick(['L', 'H'] as const), PR: f.pick(['N', 'L', 'H'] as const), UI: f.pick(['N', 'R'] as const), S: f.pick(['U', 'U', 'C'] as const), C: f.pick(['H', 'L', 'N'] as const), I: f.pick(['H', 'L', 'N'] as const), A: f.pick(['H', 'L', 'N'] as const) };
  if (adv.C === 'N' && adv.I === 'N' && adv.A === 'N') adv.A = 'H';
  const advProduct = f.pick(PRODUCTS);
  const fs: Omit<Finding, 'id' | 'host'>[] = [];
  const prod = () => f.pick(PRODUCTS.filter((x) => x !== advProduct));
  // The advisory's product appears two or three times: once with the advisory's vector, otherwise one metric off.
  fs.push({ product: advProduct, v: { ...adv }, role: 'adv' });
  const flips: Partial<CvssVector>[] = f.shuffle([{ AV: adv.AV === 'N' ? 'A' : 'N' }, { PR: adv.PR === 'N' ? 'L' : 'N' }, { UI: adv.UI === 'N' ? 'R' : 'N' }, { AC: adv.AC === 'L' ? 'H' : 'L' }, { S: adv.S === 'U' ? 'C' : 'U' }]);
  for (const fl of flips.slice(0, level === 1 ? 1 : 2)) fs.push({ product: advProduct, v: { ...adv, ...fl } as CvssVector, role: 'adv-near' });
  const full = { C: 'H', I: 'H', A: 'H' } as const;
  const lowOne = (): Pick<CvssVector, 'C' | 'I' | 'A'> => f.pick([{ C: 'L', I: 'N', A: 'N' }, { C: 'N', I: 'L', A: 'N' }, { C: 'N', I: 'N', A: 'L' }] as const);
  // The headline: remote unauthenticated (plain), one access condition away from it (benign), or no vector (gap).
  let ambig: string | undefined; let headDev: Facts['headDev'];
  let hv: CvssVector;
  if (kind === 'gap') { ambig = f.pick(Object.keys(AMBIG)); hv = parseVector(`CVSS:3.1/${AMBIG[ambig][f.int(0, 1)]}`)!; }
  else if (kind === 'benign') { headDev = f.pick(['pr', 'ui', 'av'] as const); hv = { AV: headDev === 'av' ? 'A' : 'N', AC: 'L', PR: headDev === 'pr' ? 'L' : 'N', UI: headDev === 'ui' ? 'R' : 'N', S: 'U', ...full }; }
  else hv = { AV: 'N', AC: f.pick(['L', 'H'] as const), PR: 'N', UI: 'N', S: 'U', ...(f.chance(0.5) ? full : cia(f)) };
  fs.push({ product: prod(), v: hv, role: 'head', hideVec: kind === 'gap' });
  for (let i = 0; i < f.int(2, 3); i++) fs.push({ product: prod(), v: { AV: 'N', AC: f.pick(['L', 'H'] as const), PR: 'N', UI: 'N', S: 'U', ...(f.chance(0.5) ? full : cia(f)) }, role: 'remote' });
  fs.push({ product: prod(), v: { AV: 'N', AC: 'L', PR: 'L', UI: 'R', S: 'C', C: 'L', I: 'L', A: 'N' }, role: 'scope' });
  for (let i = 0; i < 2 + level; i++) fs.push({ product: prod(), v: f.chance(0.5) ? { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', ...cia(f) } : { AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'U', ...cia(f) }, role: 'decoy' });
  fs.push({ product: prod(), v: { AV: 'L', AC: f.pick(['L', 'H'] as const), PR: 'L', UI: 'N', S: 'U', ...cia(f) }, role: 'local' });
  fs.push({ product: prod(), v: { AV: 'P', AC: 'L', PR: 'N', UI: 'N', S: 'U', ...(f.chance(0.5) ? lowOne() : cia(f)) }, role: 'phys' });
  // Filler: authenticated or user-assisted network findings and adjacent ones, all scope unchanged and not AV:L, so
  // each single-answer task keeps one key.
  while (fs.length < nRows) fs.push({ product: prod(), v: { AV: f.pick(['N', 'N', 'A'] as const), AC: f.pick(['L', 'H'] as const), PR: f.pick(['L', 'H'] as const), UI: f.pick(['N', 'R'] as const), S: 'U', ...(f.chance(0.3) ? lowOne() : cia(f)) }, role: 'filler' });
  const findings: Finding[] = f.shuffle(fs).map((x, i) => ({ ...x, id: `F-${String(i + 1).padStart(3, '0')}`, host: f.pick(HOSTS) }));
  const nRowsM = level === 1 ? 5 : level === 2 ? 6 : 8;
  // Metric rows with at least one repeated answer, so the dropdown has more rows than distinct answers.
  let rows: M[] = [];
  for (let k = 0; k < 50; k++) {
    rows = f.sample([...METRICS], nRowsM).sort((a, b) => METRICS.indexOf(a) - METRICS.indexOf(b));
    if (new Set(rows.map((m) => valueText(m, adv[m]))).size < rows.length) break;
  }
  if (new Set(rows.map((m) => valueText(m, adv[m]))).size === rows.length) { adv.I = adv.C; if (!rows.includes('I')) rows[rows.length - 1] = 'I'; if (!rows.includes('C')) rows[0] = 'C'; rows.sort((a, b) => METRICS.indexOf(a) - METRICS.indexOf(b)); }
  return { advisory: adv, advProduct, advId: `VA-${f.int(1000, 9999)}`, findings, rows, level, org: f.pick(['Pinecrest University', 'Calder Freight', 'Meridian Retail Group', 'Larkspur County Services']), kind, head: findings.find((x) => x.role === 'head')!.id, ambig, headDev };
}

const spaced = (v: CvssVector) => METRICS.map((m) => `${m}:${v[m]}`).join(' ');
const remoteUnauth = (v: CvssVector) => v.AV === 'N' && v.PR === 'N' && v.UI === 'N';

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const adv = fa.advisory;
  const sentences = n.shuffle(METRICS.map((m) => SAY[m][adv[m]]));
  const A = { id: 'A', kind: 'report' as const, title: `Vendor advisory ${fa.advId}`, source: 'Security advisory', lines: [`Advisory ${fa.advId}: ${fa.advProduct}`, 'Summary of the flaw as described by the vendor:', ...sentences.map((s) => `- ${s}`), 'A fixed version is available.'] };
  const score = (x: Finding) => (x.hideVec ? Number(fa.ambig) : baseScore(x.v));
  const fmt = (x: Finding, i: number) => (x.hideVec ? '(not exported)' : level === 3 && i % 2 === 1 ? spaced(x.v) : vectorString(x.v));
  const B = { id: '', kind: 'table' as const, title: level === 3 ? 'Findings from two scanners (vector formats differ)' : 'Scanner findings with CVSS v3.1 vectors', source: 'Vulnerability scanner export', ordered: false,
    lines: table(['ID', 'Host', 'Component', 'Vector', 'Base'], fa.findings.map((x, i) => [x.id, x.host, x.product, fmt(x, i), score(x).toFixed(1)])) };
  const refRows = [['CVSS v3.1', 'None', '0.0', 'Not tracked'], ...[...BANDS31].reverse().map(([r0, lo, hi, d]) => ['CVSS v3.1', r0, `${lo.toFixed(1)}-${hi.toFixed(1)}`, d]), ...[...BANDS2].reverse().map(([r0, lo, hi, d]) => ['CVSS v2 (legacy scanner)', r0, `${lo.toFixed(1)}-${hi.toFixed(1)}`, d])];
  const R = referenceExhibit({ id: '', title: 'Remediation policy: rating bands and deadlines', source: 'Vulnerability management standard', columns: ['Scheme', 'Rating', 'Score range', 'Remediate within'], rows: refRows });
  const arts = [A, B, R];
  arts.forEach((a, i) => { a.id = 'ABC'[i]; });
  const BI = B.id; const RI = R.id;
  const bL = (pred: (x: Finding) => boolean) => fa.findings.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const rL = (rating: string) => [refRows.findIndex((x) => x[0] === 'CVSS v3.1' && x[1] === rating) + 3];
  const tag = { topic: 'vuln' as const };
  const tasks: Task[] = [];
  const hd = fa.findings.find((x) => x.id === fa.head)!;
  const pickOpts = (key: Opt, rest: Opt[]) => o.shuffle([key, ...o.shuffle(rest)].slice(0, nOpts));

  // 1. the headline claim (anchor)
  const vKey: keyof typeof VERDICT = gapK ? 'unknown' : benign ? fa.headDev! : 'yes';
  const [ex1, ex2] = fa.ambig ? AMBIG[fa.ambig] : ['', ''];
  const vWhy: Record<keyof typeof VERDICT, string> = {
    yes: vKey === 'yes' ? `Correct: ${hd.id}’s vector is AV:N with PR:N and UI:N.` : gapK ? 'Violates AN-1: there is no vector to show AV, PR or UI.' : `${hd.id}’s vector is ${vectorString(hd.v)}: not all three of AV:N, PR:N and UI:N.`,
    pr: vKey === 'pr' ? `Correct (BN-1): ${hd.id} is PR:L, so the attacker needs an account first.` : gapK ? 'Violates AN-1: without the vector, PR is unknown.' : `${hd.id}’s vector shows PR:${hd.v.PR}, so no account is the issue here.`,
    ui: vKey === 'ui' ? `Correct (BN-1): ${hd.id} is UI:R, so a user must act first.` : gapK ? 'Violates AN-1: without the vector, UI is unknown.' : `${hd.id}’s vector shows UI:${hd.v.UI}, so no user action is the issue here.`,
    av: vKey === 'av' ? `Correct (BN-1): ${hd.id} is AV:A, so the attacker must be on the same network segment.` : gapK ? 'Violates AN-1: without the vector, AV is unknown.' : `${hd.id}’s vector shows AV:${hd.v.AV}, so network access is not the issue here.`,
    unknown: gapK ? `Correct (AN-1): the export shows only ${fa.ambig}, and ${fa.ambig} is the score of ${ex1} (remote, no account) and of ${ex2} (not).` : `Exhibit ${BI} has the full vector for ${hd.id}.`,
    score: 'A score does not say how a flaw is reached: a local or authenticated flaw can score High or Critical.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: [BI], concept: 'cvss-base', rules: benign ? ['BN-1'] : gapK ? ['AN-1'] : undefined,
    prompt: `The scanner’s alert says ${hd.id} (${hd.product}) can be exploited remotely with no account and no user action. Is the alert right?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as (keyof typeof VERDICT)[]).filter((x) => x !== vKey).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] }))), correct: `v-${vKey}`,
    reason: gapK ? `Exhibit ${BI} has no vector for ${hd.id}, only a base score of ${fa.ambig}. That score fits a remote unauthenticated vector (${ex1}) and one that is not (${ex2}), so the claim cannot be checked from these exhibits.`
      : benign ? `${hd.id}’s vector is ${vectorString(hd.v)}. Remote and unauthenticated with no user involvement needs AV:N, PR:N and UI:N together; ${({ pr: 'PR:L means the attacker needs an account', ui: 'UI:R means a user must act', av: 'AV:A means the attacker must be on the same network segment' } as const)[fa.headDev!]}, so the alert over-claims.`
        : `${hd.id}’s vector is ${vectorString(hd.v)}: AV:N, PR:N and UI:N, so anyone who can reach it over the network can exploit it without help.`,
    takeaway: 'Remote and unauthenticated needs AV:N, PR:N and UI:N together; the score alone does not say how a flaw is reached.',
    hints: [`Find ${hd.id} in Exhibit ${BI}.`, 'Check AV, PR and UI, not the score.'],
    evidence: [ev(BI, bL((x) => x === hd))], plausible: gapK ? ['v-yes', 'v-score'] : benign ? ['v-yes'] : ['v-score'] }, o));

  // 2. the missing vector (L3 gap anchor 2)
  if (gapK) {
    const gWhy: Record<keyof typeof GAP, string> = {
      lookup: 'Correct (AN-1, AN-2): the vector is what decides; get it from an independent source that has it.',
      assumeYes: `Violates AN-1: ${fa.ambig} is also the score of ${ex2}, which is not remote and unauthenticated.`,
      assumeNo: `Violates AN-1: ${fa.ambig} is also the score of ${ex1}, which is remote and unauthenticated.`,
      derive: 'Many vectors share one score; the calculator goes from vector to score, not back.',
      drop: 'Violates VM-8: a finding left out of triage is a known risk left open.',
      v2: `The policy in Exhibit ${RI} rates v3.1 scores with the v3.1 bands; the v2 rows are for the legacy scanner.`,
    };
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: [BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the analyst handle ${hd.id} until its exploitability is known?`,
      options: o.shuffle((Object.keys(GAP) as (keyof typeof GAP)[]).map((id) => ({ id: `g-${id}`, text: GAP[id], why: gWhy[id] }))), correct: 'g-lookup',
      reason: `A score of ${fa.ambig} fits ${ex1} and ${ex2}, so neither assumption is safe. The vendor advisory or the NVD entry has the full vector; until then ${hd.id} keeps its ${rating31(Number(fa.ambig))} deadline from Exhibit ${RI}.`,
      takeaway: 'When a source lacks the field that decides, get it from a source that has it.',
      hints: [`What does Exhibit ${BI} show in ${hd.id}’s Vector column?`, 'Can one score come from different vectors?'],
      evidence: [ev(BI, bL((x) => x === hd)), ev(RI, rL(rating31(Number(fa.ambig))))], plausible: ['g-assumeYes', 'g-derive'] }, o));
  }

  // 3. the scanner row for the advisory (anchor 2 outside the gap kind)
  const advRows = fa.findings.filter((x) => x.role === 'adv' || x.role === 'adv-near');
  const advRow = advRows.find((x) => x.role === 'adv')!;
  const advScore = baseScore(adv);
  const mOthers = [...advRows.filter((x) => x !== advRow), ...n.shuffle(fa.findings.filter((x) => !advRows.includes(x) && x !== hd))];
  const mLabel = (x: Finding) => `${x.id} (${x.product} on ${x.host})`;
  const diff = (x: Finding) => METRICS.filter((m) => x.v[m] !== adv[m]).map((m) => `${m}:${x.v[m]}`).join(', ');
  tasks.push(single({ ...tag, id: 'match', exhibitRefs: ['A', BI], concept: 'cvss-base', prompt: `Which finding in Exhibit ${BI} is the flaw described in advisory ${fa.advId}?`,
    options: pickOpts({ id: `mt-${advRow.id}`, text: mLabel(advRow), why: `Correct: same product, and its vector ${vectorString(advRow.v)} states exactly what the advisory says.` }, mOthers.slice(0, nOpts - 1).map((x) => ({ id: `mt-${x.id}`, text: mLabel(x), why: x.product === fa.advProduct ? `Same product, but ${diff(x)} contradicts the advisory’s wording.` : `${x.id} is ${x.product}, not the product named in advisory ${fa.advId}.` }))),
    correct: `mt-${advRow.id}`,
    reason: `Advisory ${fa.advId} describes ${fa.advProduct} with ${vectorString(adv)}. ${advRows.length - 1 > 0 ? `${fa.advProduct} has ${advRows.length} findings in Exhibit ${BI}; only ${advRow.id}’s vector matches every sentence.` : `${advRow.id} is the matching row.`}`,
    takeaway: 'Match an advisory to a finding by product and by every metric, not by product alone.',
    hints: [`Find the ${fa.advProduct} rows in Exhibit ${BI}.`, 'Translate each advisory sentence into a metric and compare.'],
    evidence: [ev('A', [1]), ev(BI, bL((x) => x === advRow))], plausible: advRows.filter((x) => x !== advRow).slice(0, 2).map((x) => `mt-${x.id}`) }, o));

  const DEAD = BANDS31.map(([rt, , , d]) => ({ id: `dl-${rt.toLowerCase()}`, text: `${d} (${rt})` }));
  const deadOpts = (s0: number, trapA: string, trapB: string, whyFor: (rt: string) => string): Opt[] => {
    const rt = rating31(s0);
    return [...DEAD.map((x) => ({ id: x.id, text: x.text, why: x.id === `dl-${rt.toLowerCase()}` ? `Correct: ${s0.toFixed(1)} is in the CVSS v3.1 ${rt} band of Exhibit ${RI}.` : whyFor(x.text) })),
      { id: 'dl-trapA', text: trapA, why: `The policy in Exhibit ${RI} gives every v3.1 rating a deadline; ${s0.toFixed(1)} is ${rt}.` },
      { id: 'dl-trapB', text: trapB, why: `The v2 rows of Exhibit ${RI} apply only to the legacy scanner; v3.1 scores use the v3.1 bands.` }];
  };
  const pickDead = (opts: Opt[], key: string) => pickOpts(opts.find((x) => x.id === key)!, opts.filter((x) => x.id !== key));
  if (level >= 2) {
    const rt = rating31(advScore);
    tasks.push(single({ ...tag, id: 'advdead', exhibitRefs: ['A', BI, RI], concept: 'cvss-base', prompt: `Under the policy in Exhibit ${RI}, within how long must the flaw in advisory ${fa.advId} be fixed?`,
      options: pickDead(deadOpts(advScore, 'No deadline: an advisory is not a scanner finding', `${advScore >= 7 ? '30 days' : advScore >= 4 ? '90 days' : '180 days'}, from the legacy v2 band for the score`, (t0) => `${t0} is a different band; ${advScore.toFixed(1)} is ${rt}.`), `dl-${rt.toLowerCase()}`), correct: `dl-${rt.toLowerCase()}`,
      reason: `The advisory’s wording gives ${vectorString(adv)}, which scores ${advScore.toFixed(1)} (the matching scanner row, ${advRow.id}, shows the same). That is CVSS v3.1 ${rt}: ${BANDS31.find((b) => b[0] === rt)![3]}.`,
      takeaway: 'Score the advisory, then read the deadline from the policy’s v3.1 bands.',
      hints: [`Which row of Exhibit ${BI} matches the advisory?`, `Which v3.1 band of Exhibit ${RI} holds its score?`],
      evidence: [ev('A', [1]), ev(BI, bL((x) => x === advRow)), ev(RI, rL(rt))], plausible: ['dl-trapB'] }, o));
  }
  if (level === 3) {
    const s0 = score(hd); const rt = rating31(s0);
    tasks.push(single({ ...tag, id: 'hdead', exhibitRefs: [BI, RI], concept: 'cvss-base', prompt: `Under the policy in Exhibit ${RI}, within how long must ${hd.id} be fixed?`,
      options: pickDead(deadOpts(s0, 'No deadline until its exploitability is confirmed', `${s0 >= 7 ? '30 days' : s0 >= 4 ? '90 days' : '180 days'}, from the legacy v2 band for the score`, (t0) => `${t0} is a different band; ${s0.toFixed(1)} is ${rt}.`), `dl-${rt.toLowerCase()}`), correct: `dl-${rt.toLowerCase()}`,
      reason: `${hd.id}’s base score is ${s0.toFixed(1)}: CVSS v3.1 ${rt}, so ${BANDS31.find((b) => b[0] === rt)![3]}. The deadline follows the score whatever the alert claims about how it is reached.`,
      takeaway: 'The deadline comes from the v3.1 rating of the base score.',
      hints: [`Read ${hd.id}’s Base in Exhibit ${BI}.`, `Use the v3.1 rows of Exhibit ${RI}.`],
      evidence: [ev(BI, bL((x) => x === hd)), ev(RI, rL(rt))], plausible: ['dl-trapB'] }, o));
  }

  // 4. advisory to metrics (dropdown)
  if (level !== 2) tasks.push(rowsTask('dropdown', { ...tag, id: 'metrics', exhibitRefs: ['A'], concept: 'cvss-base', prompt: `From the wording of advisory ${fa.advId}, choose the value of each base metric.`, choices: CHOICES,
    rows: fa.rows.map((m) => ({ id: `r-${m}`, label: ROW_LABEL[m], correct: `m-${valueText(m, adv[m]).toLowerCase()}`, why: `“${SAY[m][adv[m]]}” means ${ROW_LABEL[m]} is ${valueText(m, adv[m])}.` })),
    reason: `Each sentence of the advisory maps to one base metric. Together they give ${vectorString(adv)}, a base score of ${baseScore(adv).toFixed(1)} (${rating31(baseScore(adv))}).`,
    takeaway: 'Translate each statement of an advisory into one CVSS metric.',
    hints: ['Find the sentence about where the attacker must be.', 'Impact sentences say what can be read, changed or stopped.'],
    evidence: [ev('A', [3, 4, 5, 6, 7, 8, 9, 10])], plausible: ['m-low'] }, o));

  // 5. remote unauthenticated findings (the headline is task 1's)
  const pool = fa.findings.filter((x) => x !== hd);
  const remote = pool.filter((x) => remoteUnauth(x.v));
  const near = n.shuffle(pool.filter((x) => !remoteUnauth(x.v) && x.v.AV === 'N' && (x.v.PR === 'N' || x.v.UI === 'N')));
  const otherR = n.shuffle(pool.filter((x) => !remoteUnauth(x.v) && !near.includes(x)));
  const rOpts = [...remote, ...near.slice(0, 3), ...otherR].slice(0, Math.max(nOpts + 1, remote.length + 4));
  const rWhy = (x: Finding) => (remoteUnauth(x.v) ? `Correct: ${x.id} is AV:N with PR:N and UI:N.` : x.v.AV !== 'N' ? `${x.id} has AV:${x.v.AV}, so the attacker cannot reach it over the network.` : x.v.PR !== 'N' ? `${x.id} is network-reachable but needs an account (PR:${x.v.PR}).` : `${x.id} is network-reachable but a user must act (UI:R).`);
  if (level === 2) tasks.push(multi({ ...tag, id: 'remote', exhibitRefs: [BI], concept: 'cvss-base', prompt: `Apart from ${hd.id}, which of these findings can be exploited remotely with no account and no user action? Select ${remote.length}.`,
    options: rOpts.map((x) => ({ id: `x-${x.id}`, text: `${x.id} (${x.product})`, why: rWhy(x) })), correct: remote.map((x) => `x-${x.id}`),
    reason: 'Remote and unauthenticated with no user involvement means all three of AV:N, PR:N and UI:N. A network vector alone is not enough if an account or a user’s click is required.',
    takeaway: 'AV:N + PR:N + UI:N = remotely exploitable by anyone.',
    hints: ['Check three metrics for each vector: AV, PR and UI.', 'AV:N alone is not sufficient.'],
    evidence: [ev(BI, bL((x) => remote.includes(x)))], plausible: near.slice(0, 2).filter((x) => rOpts.includes(x)).map((x) => `x-${x.id}`) }, o));

  // 5. local access
  const local = fa.findings.find((x) => x.role === 'local')!;
  const phys = fa.findings.find((x) => x.role === 'phys')!;
  const lOthers = [phys, ...n.shuffle(fa.findings.filter((x) => x.v.AV !== 'L' && x !== phys && x !== hd))];
  if (level === 1) tasks.push(single({ ...tag, id: 'local', exhibitRefs: [BI], concept: 'cvss-base', prompt: 'Which finding needs local access to the host, rather than network, adjacent or physical access?',
    options: pickOpts({ id: `l-${local.id}`, text: `${local.id} (${local.product})`, why: `Correct: ${local.id} is AV:L (Local).` }, lOthers.slice(0, nOpts - 1).map((x) => ({ id: `l-${x.id}`, text: `${x.id} (${x.product})`, why: x.v.AV === 'P' ? `${x.id} is AV:P: the attacker needs hands on the device, which is Physical, not Local.` : `${x.id} is AV:${x.v.AV} (${AV_TEXT[x.v.AV]}), so it is reachable without local access.` }))),
    correct: `l-${local.id}`,
    reason: `AV:L means the flaw is not reachable over the network: the attacker needs local access (for example a session on the host, or a user tricked into running a file). ${local.id} is the only AV:L finding.`,
    takeaway: 'AV:L = needs local access; AV:P = needs physical access.',
    hints: ['Read the AV value of each vector.', 'Physical access is a different value from local.'],
    evidence: [ev(BI, bL((x) => x === local))], plausible: [`l-${phys.id}`] }, o));

  // 6. scope changed
  const scope = fa.findings.find((x) => x.role === 'scope')!;
  const sOthers = n.shuffle(fa.findings.filter((x) => x.v.S === 'U' && x !== hd));
  if (level === 1) tasks.push(single({ ...tag, id: 'scope', exhibitRefs: [BI], concept: 'cvss-base', prompt: 'Which finding can affect resources beyond the vulnerable component itself?',
    options: pickOpts({ id: `s-${scope.id}`, text: `${scope.id} (${scope.product})`, why: `Correct: ${scope.id} has S:C (scope changed).` }, sOthers.slice(0, nOpts - 1).map((x) => ({ id: `s-${x.id}`, text: `${x.id} (${x.product})`, why: `${x.id} has S:U; its impact stays within the vulnerable component.` }))),
    correct: `s-${scope.id}`,
    reason: 'Scope Changed (S:C) means exploitation affects components beyond the vulnerable one, such as a browser user hit by stored XSS or a host reached from a guest VM. It usually raises the score as well.',
    takeaway: 'S:C = impact crosses a security boundary.',
    hints: ['Look for the S metric in each vector.', 'Only one finding has S:C.'],
    evidence: [ev(BI, bL((x) => x === scope))], plausible: [`s-${sOthers[0].id}`] }, o));

  // 7. ratings and deadlines (dropdown; more rows than distinct answers; the score is in the label)
  const firstOf = new Map<string, Finding>();
  for (const x of fa.findings) { if (x === hd) continue; const rt = rating31(score(x)); if (!firstOf.has(rt)) firstOf.set(rt, x); }
  const chosen = new Set([...firstOf.values()].slice(0, 3));
  for (const x of fa.findings) if (chosen.size < (level === 3 ? 5 : 4) && x !== hd && !chosen.has(x) && [...chosen].some((y) => rating31(score(y)) === rating31(score(x)))) chosen.add(x);
  const band = fa.findings.filter((x) => chosen.has(x));
  const dChoices = [...BANDS31.map(([rt, , , d]) => ({ id: `d-${rt.toLowerCase()}`, text: `${d} (${rt})` })), { id: 'd-none', text: 'Not tracked (None)' }, { id: 'd-v2high', text: '30 days (v2 High)' }];
  tasks.push(rowsTask('dropdown', { ...tag, id: 'bands', exhibitRefs: [BI, RI], concept: 'cvss-base', prompt: `Using the policy in Exhibit ${RI}, choose the remediation deadline for each finding’s CVSS v3.1 base score.`, choices: dChoices,
    rows: band.map((x) => { const s = score(x); const rt = rating31(s); return { id: `q-${x.id}`, label: `${x.id} (${s.toFixed(1)})`, correct: `d-${rt.toLowerCase()}`, why: `${x.id}’s score of ${s.toFixed(1)} is in the v3.1 ${rt} band, so ${BANDS31.find((b) => b[0] === rt)![3]}.` }; }),
    reason: 'The policy rates v3.1 scores with the v3.1 bands: Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0. The v2 rows apply only to the legacy scanner, which has no Critical band.',
    takeaway: 'Low < 4.0 ≤ Medium < 7.0 ≤ High < 9.0 ≤ Critical, in CVSS v3.1.',
    hints: [`Use the CVSS v3.1 rows of Exhibit ${RI}.`, 'The boundaries are 4.0, 7.0 and 9.0.'],
    evidence: [ev(BI, bL((x) => band.includes(x))), ev(RI, [...new Set(band.flatMap((x) => rL(rating31(score(x)))))].sort((a, b) => a - b))], plausible: ['d-high'] }, o));

  // 8. metric group
  const grWhy: Record<keyof typeof GROUP, string> = {
    temporal: 'Correct: Exploit Code Maturity is a temporal metric; it changes over time as exploits appear.',
    base: 'Base metrics describe the flaw itself and do not change when an exploit is released.',
    env: 'Environmental metrics describe your own environment, such as asset requirements and mitigations.',
    none: 'Exploit availability is covered by the temporal group.',
    expl: 'The exploitability sub-score is part of the base score: it describes how the flaw is reached, not whether exploit code exists.',
    impact: 'The impact sub-score is part of the base score: it describes the effect on C, I and A.',
  };
  if (level === 1) tasks.push(single({ ...tag, id: 'group', exhibitRefs: ['A'], concept: 'cvss-base', prompt: `Working exploit code for ${fa.advId} is published today. Which CVSS v3.1 metric group reflects that?`,
    options: pickOpts({ id: 'g-temporal', text: GROUP.temporal, why: grWhy.temporal }, (Object.keys(GROUP) as (keyof typeof GROUP)[]).filter((x) => x !== 'temporal').map((id) => ({ id: `gr-${id}`, text: GROUP[id], why: grWhy[id] }))), correct: 'g-temporal',
    reason: 'The base score stays the same; the temporal group (Exploit Code Maturity, Remediation Level, Report Confidence) captures what changes over time, and the environmental group adapts the score to your organization.',
    takeaway: 'Base = the flaw; temporal = changes over time; environmental = your context.',
    hints: ['Does the flaw itself change when an exploit appears?', 'Which group changes over time?'],
    evidence: [ev('A', [1])], plausible: ['gr-env'] }, o));

  // At L1 the deadline dropdown is the second anchor, so every L1 draw cites the policy.
  if (level === 1) { const i = tasks.findIndex((x) => x.id === 'bands'); tasks.splice(1, 0, ...tasks.splice(i, 1)); }
  const ph = r.phrase;
  return {
    templateId: 'vuln-cvss', title: ph.pick(['Reading CVSS vectors', 'CVSS base metrics review', 'Scanner vectors review']),
    intro: ph.pick([`The scanner raised an alert that ${hd.id} is remotely exploitable without credentials; a vendor advisory also arrived without a vector.`, `Before the patch meeting you need to check the scanner’s alert on ${hd.id} and score a vendor advisory.`, `A vendor advisory landed without a vector, and the scanner says ${hd.id} needs no credentials. Check both before triage.`]),
    context: ph.pick([`${fa.org} records a CVSS vector for every finding it tracks.`, level === 3 ? `${fa.org} uses two scanners that format vectors differently.` : `${fa.org} reviews scanner CVSS data before every patch meeting.`]),
    variant: `${kind}-${level === 3 ? 'mixed' : 'single'}`, artifacts: arts, tasks,
    walkthrough: [
      { text: gapK ? `${hd.id} has no vector, and ${fa.ambig} fits vectors with and without that access: get the vector (AN-1).` : `${hd.id}: ${vectorString(hd.v)}${benign ? ' is not AV:N/PR:N/UI:N, so the alert over-claims (BN-1).' : ' is remote and unauthenticated.'}`, evidenceRefs: [ev(BI, bL((x) => x === hd))] },
      { text: `Map each advisory sentence to one metric: ${vectorString(adv)}.`, evidenceRefs: [ev('A', [3, 4, 5, 6, 7, 8, 9, 10])] },
      { text: 'For remote unauthenticated findings check AV:N, PR:N and UI:N together.', evidenceRefs: [ev(BI, bL((x) => remote.includes(x)))] },
      { text: `${local.id} is AV:L; ${scope.id} is S:C. Deadlines use the v3.1 rows of Exhibit ${RI}.` },
      { text: 'Candidates lose points by treating any AV:N finding as unauthenticated, or by using the v2 bands.' },
    ],
    meta: { falsePositives: level === 1 ? 1 : level === 2 ? 2 : 3, mixedFormat: level === 3, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${hd.id} needs ${({ pr: 'an account', ui: 'a user action', av: 'adjacent access' } as const)[fa.headDev!]}: the alert over-claims.` : undefined },
    fingerprint: ['vuln-cvss', kind, fa.advId, vectorString(adv), fa.findings.slice(0, 6).map((x) => spaced(x.v)).join('|')],
  };
}

function solve(seg: SolverView): SolverResult {
  const keys: SolverResult['keys'] = {};
  const problems: string[] = [];
  const A = seg.artifacts.find((a) => a.lines.some((l) => /^Summary of the flaw/.test(l)));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Vector'));
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Remediate within'));
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const bands = R.lines.slice(2).map(cells).filter((c) => c[0] === 'CVSS v3.1').map((c) => { const [lo, hi] = c[2].split('-').map(Number); return { rating: c[1], lo, hi, d: c[3] }; });
  if (!bands.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const adv: Partial<CvssVector> = {};
  for (const l of A.lines) for (const m of METRICS) for (const [v, s] of Object.entries(SAY[m])) if (l === `- ${s}`) (adv as Record<string, string>)[m] = v;
  const rows = B.lines.slice(2).map(cells).map((c) => ({ id: c[0], v: /not exported/.test(c[3]) ? undefined : parseVector(c[3].replace(/ /g, '/')), base: Number(c[4]) }));
  for (const x of rows) if (x.v && baseScore(x.v) !== x.base) problems.push(`${x.id} score mismatch`);
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const find = (text: string) => rows.find((x) => x.id === text.split(' ')[0]);
  const advVec = vectorString(adv as CvssVector);
  const advProduct = /^Advisory \S+: (.*)$/.exec(A.lines[0])?.[1];
  const mt = t('match');
  if (mt) { const op = mt.options.filter((x) => { const row = find(x.text); return !!row?.v && vectorString(row.v) === advVec && x.text.includes(`(${advProduct} on `); }); if (op.length === 1) keys.match = { ids: [op[0].id] }; else problems.push('match: not exactly one row'); }
  const dead = (id: string, s0: number) => { const task = t(id); if (!task) return; const b = bands.find((x) => s0 >= x.lo && s0 <= x.hi); const op = b && task.options.find((x) => x.text === `${b.d} (${b.rating})`); if (op) keys[id] = { ids: [op.id] }; else problems.push(`${id}: no deadline option`); };
  dead('advdead', baseScore(adv as CvssVector));
  const hdt = t('hdead'); if (hdt) { const h = rows.find((x) => x.id === /must (F-\d+) be fixed/.exec(hdt.prompt)?.[1]); if (h) dead('hdead', h.base); else problems.push('hdead: no finding'); }
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = optionByText(task, text); if (op) keys[id] = { ids: [op] }; else problems.push(`${id}: no option "${text}"`); };
  const vt = t('verdict');
  if (vt) {
    const h = rows.find((x) => x.id === /alert says (F-\d+)/.exec(vt.prompt)?.[1]);
    if (!h) problems.push('verdict: no headline');
    else if (!h.v) byText('verdict', VERDICT.unknown);
    else if (remoteUnauth(h.v)) byText('verdict', VERDICT.yes);
    else { const devs = [h.v.PR !== 'N' && 'pr', h.v.UI !== 'N' && 'ui', h.v.AV !== 'N' && 'av'].filter(Boolean) as ('pr' | 'ui' | 'av')[]; if (devs.length === 1) byText('verdict', VERDICT[devs[0]]); else problems.push('verdict: more than one condition'); }
  }
  if (t('gap')) { const h = rows.find((x) => x.id === /handle (F-\d+)/.exec(t('gap')!.prompt)?.[1]); if (h && !h.v) byText('gap', GAP.lookup); else problems.push('gap: the finding has a vector'); }
  const me = t('metrics'); if (me) keys.metrics = { rows: Object.fromEntries((me.rows ?? []).map((row) => { const m = (Object.keys(ROW_LABEL) as M[]).find((k) => ROW_LABEL[k] === row.label)!; return [row.id, choiceByLabel(me, valueText(m, adv[m]!))!]; })) };
  const re = t('remote'); if (re) keys.remote = { ids: re.options.filter((op) => { const v = find(op.text)?.v; return !!v && remoteUnauth(v); }).map((op) => op.id) };
  const lo = t('local'); if (lo) keys.local = { ids: lo.options.filter((op) => find(op.text)?.v?.AV === 'L').map((op) => op.id) };
  const sc = t('scope'); if (sc) keys.scope = { ids: sc.options.filter((op) => find(op.text)?.v?.S === 'C').map((op) => op.id) };
  const bd = t('bands');
  if (bd) keys.bands = { rows: Object.fromEntries((bd.rows ?? []).map((row) => {
    const s = Number(/\((\d+\.\d)\)$/.exec(row.label)?.[1]);
    const b = bands.find((x) => s >= x.lo && s <= x.hi);
    return [row.id, b ? choiceByLabel(bd, `${b.d} (${b.rating})`) ?? '?' : '?'];
  })) };
  byText('group', GROUP.temporal);
  return { keys, problems };
}

export const cvssRead: PbqTemplate<Facts> = {
  id: 'vuln-cvss', version: 5, topic: 'vuln', domain: 'Vulnerability Management', name: 'Reading CVSS v3.1 vectors: the alert’s claim, advisories and deadlines',
  concepts: ['cvss-base', 'false-positive-triage', 'collection-gap'],
  variants: ['plain-single', 'plain-mixed', 'benign-single', 'benign-mixed', 'gap-mixed'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
