/**
 * Threat intel 3: threat actors and insider risk (review 3). Classify incident summaries by actor type, rank them by
 * the capability tiers stated in Exhibit C (a team convention, not an official ranking), decide whether the user that
 * behaviour analytics ranks as the top insider risk really is one, pick the real insider-risk indicators, and choose a
 * hunt hypothesis and a detection that survives infrastructure changes.
 *
 * Exhibit B is the analytics' flagged activity (exam-sized: most rows are routine work); the reference is the HR and IT
 * access register: leavers (HQ staff only), approved data transfers, registered USB devices, the DLP upgrade window and
 * the standing approvals by role. Decoys: a leaver who did only routine work, a transfer approval that had expired, a
 * USB device registered to someone else, a DLP stop inside or outside the upgrade window.
 * Kinds (the headline user downloaded 12 GB of design files):
 *  - plain: they resigned last week and no current approval covers the download.
 *  - benign (L2 10%, L3 17%): an approved transfer covers it and they are not leaving (BN-1).
 *  - gap (L3 30%): they work at the branch, whose leavers are not in this register, and nothing covers the download,
 *    so their status cannot be told from it (AN-1); branch HR is the independent record (AN-2).
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { distinct, username } from '../../engines/pools';
import { day, drawBaseTime, iso, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { choiceByLabel } from '../../solverView';
import { ev, multi, ordering, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Kind = 'plain' | 'benign' | 'gap';
type Actor = 'nation' | 'crime' | 'hacktivist' | 'insider' | 'unskilled';
type Motive = 'espionage' | 'financial' | 'ideology' | 'revenge';
const ACTOR_TEXT: Record<Actor, string> = { nation: 'Nation-state', crime: 'Organized crime', hacktivist: 'Hacktivist', insider: 'Insider threat', unskilled: 'Script kiddie' };
const MOTIVE_TEXT: Record<Motive, string> = { espionage: 'Espionage', financial: 'Financial gain', ideology: 'Ideology or a cause', revenge: 'Revenge or grievance' };
/** motive null: the summary shows no motive (an unskilled attacker running a public tool), so it is never asked. */
const INCIDENTS: { actor: Actor; motive: Motive | null; text: string }[] = [
  { actor: 'nation', motive: 'espionage', text: 'Months of quiet access to engineering shares with a custom implant never seen before; bid documents for a defense contract were copied; no ransom, no public claim.' },
  { actor: 'nation', motive: 'espionage', text: 'Mail of the policy team was read for a year through a stolen token; the tools were bespoke and the operators worked to a fixed office-hours schedule.' },
  { actor: 'crime', motive: 'financial', text: 'Servers were encrypted overnight and a note demanded payment in cryptocurrency, threatening to publish stolen files on a leak site.' },
  { actor: 'crime', motive: 'financial', text: 'A supplier’s mailbox was taken over and used to change bank details on invoices; the money went to mule accounts abroad.' },
  { actor: 'hacktivist', motive: 'ideology', text: 'The public website was defaced with a slogan the day after a policy announcement, and a group claimed a denial-of-service attack on social media.' },
  { actor: 'hacktivist', motive: 'ideology', text: 'Staff names and emails were dumped on a paste site with a statement opposing the company’s environmental record.' },
  { actor: 'insider', motive: 'revenge', text: 'An administrator deleted backup jobs and changed shared passwords hours after a disciplinary meeting.' },
  { actor: 'unskilled', motive: null, text: 'A public proof-of-concept was run unchanged against the VPN, with the tool’s default user agent; every attempt failed on a patched system.' },
];
const CAPABILITY: Actor[] = ['unskilled', 'hacktivist', 'crime', 'nation'];
/** Capability tiers stated in Exhibit C: observable behaviour, not reputation, places an incident (convention). */
const TIERS = [
  'Tier 1: runs public tools or proof-of-concept code unchanged, and does not adapt when it fails.',
  'Tier 2: simple, visible attacks for publicity: defacement, denial-of-service claims, dumps of easily reached data.',
  'Tier 3: an organized operation run for profit: ransomware with a leak site, or payment fraud through mule accounts.',
  'Tier 4: custom tooling never seen before, and long, quiet access aimed at strategic information.',
  'Insider incidents are rated by the access they abuse, not by tooling, and get no tier.',
];

/** Flagged activity: indicators (nothing covers them) and decoys (the register covers them). */
type Sig = 'outside-role' | 'dlp-off' | 'personal-mail' | 'usb';
type Decoy = 'usb-reg' | 'dlp-maint' | 'quarter-end' | 'hr-files' | 'backup' | 'ticket';
const SIG: Record<Sig, { role: string; act: (f: Facts) => string; why: string }> = {
  'outside-role': { role: 'Warehouse supervisor', act: () => 'Opened 40 payroll files', why: 'access to data far outside the role, with no approval' },
  'dlp-off': { role: 'Sales manager', act: () => 'Stopped the DLP agent service on their laptop', why: 'a monitoring control disabled outside the upgrade window' },
  'personal-mail': { role: 'Account executive', act: () => 'Emailed the customer list to a personal webmail address', why: 'company data sent to a personal account' },
  usb: { role: 'Lab technician', act: (f) => `Copied 3,000 files to USB device ${f.usbBad}`, why: 'mass copying to a device that is not registered to them' },
};
const DECOY: Record<Decoy, { role: string; act: (f: Facts) => string }> = {
  'usb-reg': { role: 'Field engineer', act: (f) => `Copied 2,400 files to USB device ${f.usbOk}` },
  'dlp-maint': { role: 'Sales manager', act: () => 'Stopped the DLP agent service on their laptop' },
  'quarter-end': { role: 'Accountant', act: () => 'Ran bulk ledger exports from the finance system' },
  'hr-files': { role: 'HR business partner', act: () => 'Opened 60 employee records' },
  backup: { role: 'Backup service account', act: () => 'Read 400 GB from the file server' },
  ticket: { role: 'Project manager', act: () => 'Exported the 2019 project archive to the migration share' },
};
const HEAD_ACT = 'Downloaded 12 GB of design files from the PLM system';

interface Facts {
  kind: Kind; nearHead: 'none' | 'expired'; incidents: number[]; motiveIdx: number; sigs: Sig[]; decoys: Decoy[]; users: string[]; head: string; leaver2: string;
  usbOk: string; usbBad: string; usbOther: string; chg: number[]; base: number; offset: number; level: Level; org: string; group: string;
}

const VERDICT = {
  leaver: 'Yes: a bulk download right after resigning, and no approval covers it',
  ticket: 'No: an approved transfer covers that download, and they are not leaving',
  unknown: 'Cannot tell: branch leavers are not in this register, and nothing covers it',
  size: 'Yes: any download over 10 GB is an insider-risk indicator on its own',
  trust: 'No: design engineers are expected to read design files, so it is normal',
  site: 'Yes: branch staff sit outside head-office monitoring, so the risk is higher',
} as const;
const GAP = {
  hr: 'Ask branch HR whether they have resigned, then apply the same test',
  report: 'Report them as an insider risk, since the download is large and unapproved',
  close: 'Close the flag, since they are not on the leavers register at all',
  disable: 'Disable their sign-in now, before anyone checks their status',
  ask: 'Ask the user directly whether they are planning to leave soon',
  wait: 'Wait for next week’s analytics run and see if they are flagged again',
} as const;

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  // Five incidents (four at L1) with one actor type repeated, so the dropdown has more rows than answers.
  // At L1 all three types are tiered, so the capability ordering always has three items.
  const types = level === 1 ? f.sample<Actor>(['nation', 'crime', 'hacktivist', 'unskilled'], 3) : f.sample<Actor>(['nation', 'crime', 'hacktivist', 'insider', 'unskilled'], 4);
  const dup = f.pick(types.filter((a) => a === 'nation' || a === 'crime' || a === 'hacktivist').concat(types.includes('nation') ? [] : ['crime']));
  const byActor = (a: Actor) => INCIDENTS.map((x, i) => [x, i] as const).filter(([x]) => x.actor === a).map(([, i]) => i);
  const picks = types.map((a) => f.pick(byActor(a)));
  const second = byActor(dup).find((i) => !picks.includes(i));
  const incidents = f.shuffle(second !== undefined ? [...picks, second] : picks);
  const nD = level === 1 ? 2 : level === 2 ? 3 : 4;
  const decoys = f.sample<Decoy>(['usb-reg', 'dlp-maint', 'quarter-end', 'hr-files', 'backup', 'ticket'], Math.max(nD, f.int(k.falsePositives[0], k.falsePositives[1])));
  const sigs = f.sample<Sig>(['outside-role', 'dlp-off', 'personal-mail', 'usb'], level === 1 ? 2 : 3);
  const sn = () => `SN-${f.int(1000, 9999)}`;
  const serials = distinct(3, sn);
  return {
    kind, nearHead: kind === 'plain' ? f.pick(['none', 'expired'] as const) : 'none', incidents, motiveIdx: f.int(0, incidents.length - 1), sigs, decoys,
    users: distinct(40, () => username(f)), head: '', leaver2: '', usbOk: serials[0], usbBad: serials[1], usbOther: serials[2], chg: distinct(3, () => f.int(4100, 4899)),
    base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, -300, 330]) : 0, level, org: core?.org ?? f.pick(['Hollis Manufacturing', 'Arcadia Software', 'Pinecrest University', 'Calder Freight']), group: f.pick(['Group 14', 'Cluster K', 'Actor set 7']),
  };
}

function build(fa0: Facts, r: Streams, level: Level): PbqSegment {
  const fa = { ...fa0, head: fa0.users[0], leaver2: fa0.users[1] };
  const n = r.noise; const o = r.order;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const DAY = 86_400_000;
  const noon = fa.base - (fa.base % DAY) + 12 * 3600_000;
  const at = (d: number) => noon + d * DAY + n.int(-240, 240) * MIN + n.int(0, 59) * SEC;
  const inc = fa.incidents.map((i) => INCIDENTS[i]);
  const A: Artifact = { id: '', kind: 'report', title: 'Incident summaries from the sector sharing group', source: 'ISAC quarterly digest', lines: inc.map((x, i) => `I-${i + 1}: ${x.text}`) };
  const C: Artifact = { id: '', kind: 'report', title: 'Capability tiers used in threat briefings', source: 'Threat intelligence team standard', lines: TIERS };

  // Flagged activity: the headline, indicators, decoys and routine rows (users 2+ are spread over the rows).
  interface Row { t: number; site: 'HQ' | 'Branch'; user: string; role: string; act: string; kind: string }
  const rows: Row[] = [];
  let u = 2;
  // users 2-15: flagged people; 16-19: register-only people; 20-39: routine rows.
  const next = () => fa.users[u++];
  const crowd = () => n.pick(fa.users.slice(20));
  const siteFor = () => n.pick(['HQ', 'Branch'] as const);
  rows.push({ t: at(0), site: gapK ? 'Branch' : 'HQ', user: fa.head, role: 'Design engineer', act: HEAD_ACT, kind: 'head' });
  const sigUser: Record<string, string> = {};
  for (const s of fa.sigs) { sigUser[s] = next(); rows.push({ t: at(s === 'dlp-off' ? 0 : n.int(-3, 0)), site: siteFor(), user: sigUser[s], role: SIG[s].role, act: SIG[s].act(fa), kind: s }); }
  const decoyUser: Record<string, string> = {};
  for (const d of fa.decoys) { decoyUser[d] = d === 'backup' ? 'svc_backup' : next(); rows.push({ t: at(d === 'dlp-maint' ? -2 : n.int(-3, 0)), site: siteFor(), user: decoyUser[d], role: DECOY[d].role, act: DECOY[d].act(fa), kind: d }); }
  // The second leaver did only routine work (a near-miss for "every leaver is a risk").
  rows.push({ t: at(n.int(-3, 0)), site: 'HQ', user: fa.leaver2, role: 'Accountant', act: 'Ran bulk ledger exports from the finance system', kind: 'leaver2' });
  const oncall = [next(), next()];
  const goal = level === 1 ? n.int(17, 22) : level === 2 ? n.int(34, 44) : n.int(52, 64);
  const routine: (() => Omit<Row, 't' | 'site'>)[] = [
    () => ({ user: 'svc_backup', role: 'Backup service account', act: `Read ${n.int(300, 500)} GB from the file server`, kind: 'noise' }),
    () => ({ user: crowd(), role: 'Accountant', act: 'Ran bulk ledger exports from the finance system', kind: 'noise' }),
    () => ({ user: crowd(), role: 'HR business partner', act: `Opened ${n.int(30, 80)} employee records`, kind: 'noise' }),
    () => ({ user: n.pick(oncall), role: 'Network engineer', act: `Signed in to the VPN at 0${n.int(1, 4)}:${n.int(10, 59)} from home`, kind: 'noise' }),
  ];
  while (rows.length < goal) { const x = n.pick(routine)(); rows.push({ t: at(n.int(-3, 0)), site: x.user === 'svc_backup' ? 'HQ' : siteFor(), ...x }); }
  rows.sort((a, b) => a.t - b.t);
  const stamp = (x: Row) => (fa.offset && x.site === 'Branch' ? iso(x.t, fa.offset) : iso(x.t));
  const B: Artifact = { id: '', kind: 'table', title: fa.offset ? 'User activity flagged by analytics (HQ in UTC; Branch in local time, offset shown)' : 'User activity flagged by analytics (UTC)', source: 'User behaviour analytics',
    lines: table(['time', 'site', 'user', 'role', 'activity'], rows.map((x) => [stamp(x), x.site, x.user, x.role, x.act])) };
  const bL = (pred: (x: Row) => boolean) => rows.flatMap((x, i) => (pred(x) ? [i + 3] : []));

  // Reference: the HR and IT access register.
  const d = (k: number) => day(noon + k * DAY);
  const [chgHead, chgTicket, chgOther] = fa.chg;
  const reg: string[][] = [
    ['LV-1', 'Leaver', `${benign || gapK ? fa.users[17] : fa.head} (resignation submitted ${d(-5)})`, `${d(-5)} onward`],
    ['LV-2', 'Leaver', `${fa.leaver2} (resignation submitted ${d(-9)})`, `${d(-9)} onward`],
    ['LV-0', 'Register note', 'Leavers above are HQ staff only; branch leavers are held by branch HR', 'standing'],
    [`CHG-${chgHead}`, 'Approved data transfer', benign ? `${fa.head}: design files to the PLM migration share` : fa.nearHead === 'expired' ? `${fa.head}: design files to the PLM migration share` : `${fa.users[16]}: design files to the PLM migration share`, benign ? `${d(-1)} to ${d(2)}` : fa.nearHead === 'expired' ? `${d(-30)} to ${d(-20)}` : `${d(-1)} to ${d(2)}`],
    [`CHG-${chgTicket}`, 'Approved data transfer', `${decoyUser.ticket ?? fa.users[17]}: 2019 project archive to the migration share`, `${d(-4)} to ${d(1)}`],
    [`CHG-${chgOther}`, 'Approved data transfer', `${fa.users[18]}: CRM export to the new vendor`, `${d(-40)} to ${d(-35)}`],
    ['USB-7', 'Registered USB device', `${fa.usbOk} for ${decoyUser['usb-reg'] ?? fa.users[19]}`, 'until revoked'],
    ['USB-9', 'Registered USB device', `${fa.usbOther} for ${fa.users[16]}`, 'until revoked'],
    ['IT-MNT', 'DLP agent upgrade', 'IT stops the DLP agent on every laptop for the 7.4 upgrade', d(-2)],
    ['FIN-QE', 'Quarter-end close', 'Accountants may run bulk ledger exports', `${d(-5)} to ${d(3)}`],
    ['HR-REV', 'Annual review cycle', 'HR business partners open employee records', `${d(-20)} to ${d(10)}`],
    ['BKP', 'Backups', 'svc_backup reads the file servers nightly', 'standing'],
    ['ONC', 'On-call rota', `${oncall.join(' and ')} may sign in to the VPN at night`, 'this week'],
  ];
  const R = referenceExhibit({ id: '', title: 'HR and IT access register (current)', source: 'GRC and HR systems', columns: ['ID', 'Entry', 'Details', 'Valid'], rows: n.shuffle(reg) });
  const rL = (id: string) => R.lines.flatMap((l, i) => (i >= 2 && l.startsWith(`${id} `) ? [i + 1] : []));
  const arts = [A, B, R, C];
  arts.forEach((a, i) => { a.id = 'ABCD'[i]; });
  const AI = A.id; const BI = B.id; const RI = R.id; const CI = C.id;
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const pickOpts = (key: Opt, others: Opt[]) => o.shuffle([key, ...o.shuffle(others)].slice(0, nOpts));
  const tag = { topic: 'intel' as const };
  const tasks: Task[] = [];
  const headLine = bL((x) => x.kind === 'head');

  // 1. is the headline user an insider risk? (anchor)
  const vKey: keyof typeof VERDICT = benign ? 'ticket' : gapK ? 'unknown' : 'leaver';
  const vWhy: Record<keyof typeof VERDICT, string> = {
    leaver: vKey === 'leaver' ? `Correct: ${fa.head} resigned on ${d(-5)} (LV-1), and ${fa.nearHead === 'expired' ? `CHG-${chgHead} had expired on ${d(-20)}` : 'no approved transfer names them'}.` : benign ? `${fa.head} is not on the leavers register, and CHG-${chgHead} covers the download.` : `The register cannot show that ${fa.head}, a branch employee, resigned.`,
    ticket: benign ? `Correct (BN-1): CHG-${chgHead} approves ${fa.head}’s transfer for these dates, and they are not leaving.` : gapK ? `No approved transfer names ${fa.head}.` : fa.nearHead === 'expired' ? `CHG-${chgHead} expired on ${d(-20)}, before the download.` : `CHG-${chgHead} approves a transfer for another user, not ${fa.head}.`,
    unknown: gapK ? `Correct (AN-1): ${fa.head} works at the branch, LV-0 says branch leavers are not in this register, and nothing covers the download.` : `${fa.head} works at head office, so the register would list them if they were leaving.`,
    size: 'Size alone is not an indicator: the role, an approval and the person’s status decide it.',
    trust: 'Reading design files fits the role, but bulk collection right before leaving is the indicator.',
    site: 'The site does not make activity riskier; it only changes which records hold their status.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: [BI, RI], concept: 'insider-threat', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1'] : undefined,
    prompt: `Analytics ranks ${fa.head}’s activity in Exhibit ${BI} as this week’s top insider risk. Is that justified?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as (keyof typeof VERDICT)[]).filter((x) => x !== vKey).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] }))), correct: `v-${vKey}`,
    reason: benign ? `CHG-${chgHead} approves ${fa.head}’s export of design files to the migration share for ${d(-1)} to ${d(2)}, and they are not on the leavers register: the flag is a false positive.`
      : gapK ? `${fa.head} is a branch employee. The register only lists HQ leavers (LV-0), and no transfer approval covers the download, so whether this is collection before leaving cannot be told from it.`
        : `${fa.head} submitted their resignation on ${d(-5)} and then downloaded 12 GB of design files; ${fa.nearHead === 'expired' ? `CHG-${chgHead} had already expired` : 'the only design-file transfer approval names another user'}. Bulk collection before leaving is a classic insider-risk indicator.`,
    takeaway: 'Judge insider risk by role, status and approvals, not by volume alone.',
    hints: [`Look ${fa.head} up in Exhibit ${RI}: leavers and approved transfers.`, `Check the site column in Exhibit ${BI}.`],
    evidence: [ev(BI, headLine), ev(RI, benign ? rL(`CHG-${chgHead}`) : gapK ? rL('LV-0') : [...rL('LV-1'), ...rL(`CHG-${chgHead}`)])],
    plausible: benign ? ['v-size', 'v-leaver'] : gapK ? ['v-trust', 'v-leaver'] : ['v-trust', 'v-ticket'] }, o));

  // 2. how to settle it (L3 gap anchor 2)
  if (gapK) {
    const gWhy: Record<keyof typeof GAP, string> = {
      hr: 'Correct (AN-2): branch HR holds the independent record of whether they are leaving; then apply the same test.',
      report: 'Violates AN-3: a large download fits the role too; only their status or an approval tells the two apart.',
      close: 'Violates AN-1: the register does not cover branch staff, so their absence from it proves nothing.',
      disable: 'Acting before the facts are known disrupts someone who may simply be doing their job.',
      ask: 'Asking the user tips them off and is not an independent record.',
      wait: 'Waiting leaves a possible collection before departure unexamined.',
    };
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: [BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `What should the analyst do before reporting on ${fa.head}?`,
      options: o.shuffle((Object.keys(GAP) as (keyof typeof GAP)[]).map((id) => ({ id: `g-${id}`, text: GAP[id], why: gWhy[id] }))), correct: 'g-hr',
      reason: 'The missing fact is their employment status, and the record that holds it for branch staff is branch HR’s. Get it, then decide as for anyone else.',
      takeaway: 'Fill a records gap from the system that actually holds the record.',
      hints: ['Which fact would decide this?', `Who holds it, according to Exhibit ${RI}?`],
      evidence: [ev(BI, headLine), ev(RI, rL('LV-0'))], plausible: ['g-report', 'g-close'] }, o));
  }

  // 3. real insider-risk indicators (multi; decoys covered by the register)
  const rowOf = (k: string) => rows.find((x) => x.kind === k)!;
  const decoyShown = fa.decoys.slice(0, level === 1 ? 2 : 3);
  const coverWhy: Record<Decoy, string> = {
    'usb-reg': `${fa.usbOk} is registered to them (USB-7)`, 'dlp-maint': `it happened on ${d(-2)}, the DLP upgrade day (IT-MNT)`, 'quarter-end': 'quarter-end close allows bulk ledger exports (FIN-QE)',
    'hr-files': 'the annual review cycle covers HR business partners (HR-REV)', backup: 'it is the nightly backup job (BKP)', ticket: `CHG-${chgTicket} approves that export`,
  };
  const covId: Record<Decoy, string> = { 'usb-reg': 'USB-7', 'dlp-maint': 'IT-MNT', 'quarter-end': 'FIN-QE', 'hr-files': 'HR-REV', backup: 'BKP', ticket: `CHG-${chgTicket}` };
  const oText = (x: Row) => `${x.user}: ${x.act}`;
  tasks.push(multi({ ...tag, id: 'insider', exhibitRefs: [BI, RI], concept: 'insider-threat', prompt: `Apart from ${fa.head}, which flagged activities are real insider-risk indicators? Select ${fa.sigs.length}.`,
    options: [
      ...fa.sigs.map((s) => ({ id: `s-${s}`, text: oText(rowOf(s)), why: `Correct: ${SIG[s].why}.` })),
      ...decoyShown.map((dd) => ({ id: `d-${dd}`, text: oText(rowOf(dd)), why: `Covered: ${coverWhy[dd]}.` })),
      ...(level >= 2 ? [{ id: 'd-leaver2', text: oText(rowOf('leaver2')), why: `${fa.leaver2} is leaving (LV-2), but quarter-end exports are their routine job (FIN-QE).` }] : []),
    ], correct: fa.sigs.map((s) => `s-${s}`),
    reason: 'Insider risk shows as access that does not fit the role, evading controls and moving data out, with nothing in the register to explain it. Approved transfers, registered devices, the DLP upgrade day and standing role approvals explain the rest.',
    takeaway: 'Role, context and approvals separate insider risk from normal work.',
    hints: ['Does the activity fit the person’s role?', `Is there a current entry in Exhibit ${RI} that covers it?`],
    evidence: [ev(BI, bL((x) => (fa.sigs as string[]).includes(x.kind))), ev(RI, decoyShown.flatMap((dd) => rL(covId[dd])))], plausible: decoyShown.filter((dd) => dd === 'dlp-maint' || dd === 'usb-reg').map((dd) => `d-${dd}`) }, o));

  // 4. which register entry covers a decoy (L2 and L3)
  const cov = fa.decoys.find((dd) => dd !== 'backup') ?? fa.decoys[0];
  const regWhy = (id: string) => ({ 'USB-7': `USB-7 registers ${fa.usbOk}`, 'USB-9': `USB-9 registers ${fa.usbOther} to ${fa.users[16]}`, 'IT-MNT': `IT-MNT covers DLP stops on ${d(-2)} only`, 'FIN-QE': 'FIN-QE covers accountants’ ledger exports', 'HR-REV': 'HR-REV covers HR business partners reading records', BKP: 'BKP covers svc_backup', 'ONC': 'ONC covers night-time VPN sign-ins', 'LV-1': 'LV-1 is a leaver record, not an approval', 'LV-2': 'LV-2 is a leaver record, not an approval' } as Record<string, string>)[id] ?? (id === `CHG-${chgTicket}` ? `CHG-${chgTicket} approves the 2019 project archive export` : id === `CHG-${chgOther}` ? `CHG-${chgOther} is for a CRM export weeks ago` : `CHG-${chgHead} is a design-file transfer`);
  const covOpts: Opt[] = [covId[cov], 'USB-7', 'USB-9', 'IT-MNT', 'FIN-QE', 'HR-REV', `CHG-${chgTicket}`, `CHG-${chgOther}`, 'LV-2'].filter((x, i, a) => a.indexOf(x) === i)
    .map((id) => ({ id: `c-${id}`, text: id, why: id === covId[cov] ? `Correct: ${coverWhy[cov]}.` : `${regWhy(id)}, which does not cover this row.` }));
  if (level >= 2) tasks.push(single({ ...tag, id: 'covers', exhibitRefs: [BI, RI], concept: 'insider-threat', rules: ['BN-3'],
    prompt: `Which entry in Exhibit ${RI} explains ${rowOf(cov).user}’s flagged activity?`,
    options: pickOpts(covOpts[0], covOpts.slice(1)), correct: `c-${covId[cov]}`,
    reason: `${rowOf(cov).user} (${rowOf(cov).role.toLowerCase()}): ${rowOf(cov).act.toLowerCase()}. ${coverWhy[cov].replace(/^./, (c) => c.toUpperCase())}, so it is not an indicator.`,
    takeaway: 'Name the approval that explains a flag before closing it.',
    hints: [`Find ${rowOf(cov).user} in Exhibit ${BI}.`, 'Match the activity, the person and the date to one entry.'],
    evidence: [ev(BI, bL((x) => x.kind === cov)), ev(RI, rL(covId[cov]))], plausible: covOpts.slice(1, 3).map((x) => x.id) }, o));

  // 5. actor types (dropdown; one type repeats)
  const actorChoices = (Object.keys(ACTOR_TEXT) as Actor[]).map((a) => ({ id: `a-${a}`, text: ACTOR_TEXT[a] }));
  const clue: Record<Actor, string> = { nation: 'bespoke tools, long dwell time and theft of strategic information without any payment demand', crime: 'a direct money motive and an organized operation', hacktivist: 'a public claim tied to a cause', insider: 'misuse of legitimate, trusted access', unskilled: 'an unmodified public tool that failed against a patched system' };
  tasks.push(rowsTask('dropdown', { ...tag, id: 'actors', exhibitRefs: [AI], concept: 'threat-actors', prompt: `Classify the likely actor type behind each incident in Exhibit ${AI}.`, choices: actorChoices,
    rows: inc.map((x, i) => ({ id: `ia-${i}`, label: `I-${i + 1}`, correct: `a-${x.actor}`, why: `I-${i + 1} shows ${clue[x.actor]}: ${ACTOR_TEXT[x.actor].toLowerCase()}.` })),
    reason: 'Actor types differ in motivation and capability: nation-states seek intelligence with bespoke tools and patience, organized crime seeks money, hacktivists want publicity for a cause, insiders abuse trusted access, and script kiddies run public tools as-is. Two incidents can share a type.',
    takeaway: 'Motive plus capability points to the actor type.',
    hints: ['Ask what each attacker wanted.', 'Custom tools and long, quiet access suggest the most capable actor.'],
    evidence: [ev(AI, inc.map((_, i) => i + 1))], plausible: ['a-crime'] }, o));

  // 6. capability ranking by the stated tiers (one incident per tiered type; insiders get no tier)
  const tiered = inc.map((x, i) => ({ x, i })).filter(({ x }, j, a) => CAPABILITY.includes(x.actor) && a.findIndex((y) => y.x.actor === x.actor) === j).sort((a, b) => CAPABILITY.indexOf(a.x.actor) - CAPABILITY.indexOf(b.x.actor));
  const tierOf = (a: Actor) => CAPABILITY.indexOf(a) + 1;
  const tierWhy: Record<Actor, string> = { unskilled: 'a public proof-of-concept run unchanged that failed', hacktivist: 'a simple, visible attack for publicity', crime: 'an organized operation for profit', nation: 'custom tooling and long, quiet access', insider: '' };
  tasks.push(ordering({ ...tag, id: 'capability', exhibitRefs: [AI, CI], concept: 'threat-actors', prompt: `Using the tiers in Exhibit ${CI}, order these incidents by the capability they show, lowest first.`,
    items: tiered.map(({ x, i }) => ({ id: `c-${x.actor}`, text: `I-${i + 1}`, why: `I-${i + 1} is Tier ${tierOf(x.actor)}: ${tierWhy[x.actor]}.` })),
    correctOrder: tiered.map(({ x }) => `c-${x.actor}`),
    reason: `Place each incident by the behaviour Exhibit ${CI} describes: ${tiered.map(({ x, i }) => `I-${i + 1} Tier ${tierOf(x.actor)}`).join(', ')}. The tiers are this team’s convention for briefings; the exam objectives list actor types without ranking them, and capable groups exist in every type.`,
    takeaway: 'Rate an incident by the capability it shows, against a stated scale.',
    hints: ['Match each incident to the behaviour in one tier.', 'Custom tools and months of quiet access are the top tier.'],
    evidence: [ev(AI, tiered.map(({ i }) => i + 1)), ev(CI, [...new Set(tiered.map(({ x }) => tierOf(x.actor)))].sort((a, b) => a - b))] }, o));

  // 7. motive (L1)
  const mi = inc[fa.motiveIdx].motive ? fa.motiveIdx : inc.findIndex((x) => x.motive);
  const mx = inc[mi];
  const motive = mx.motive as Motive;
  const motiveClue: Record<Motive, string> = { espionage: 'strategic information was copied over a long, quiet operation, and nothing was demanded or claimed', financial: 'the actor demanded or diverted money', ideology: 'a public claim tied to a cause', revenge: 'deliberate damage right after a disciplinary meeting' };
  if (level === 1) tasks.push(single({ ...tag, id: 'motive', exhibitRefs: [AI], concept: 'threat-actors', prompt: `What was the most likely motivation behind I-${mi + 1}?`,
    options: (Object.keys(MOTIVE_TEXT) as Motive[]).map((m) => ({ id: `m-${m}`, text: MOTIVE_TEXT[m], why: m === motive ? `Correct: in I-${mi + 1}, ${motiveClue[m]}.` : m === 'espionage' ? 'No strategic information was the aim here.' : m === 'financial' ? 'Nothing here points to an attempt to make money.' : m === 'ideology' ? 'No cause was claimed or publicized.' : 'There is no sign of a personal grievance.' })),
    correct: `m-${motive}`,
    reason: `Motivation is read from what the actor did and did not do: ${motiveClue[motive]}.`,
    takeaway: 'Look at what was taken, demanded or claimed.',
    hints: [`Reread I-${mi + 1}: what did the actor get?`, 'Was there a payment demand or a public claim?'],
    evidence: [ev(AI, [mi + 1])], plausible: [motive === 'espionage' ? 'm-financial' : 'm-espionage'] }, o));

  // 8. hunt hypothesis (L2) and 9. durable detection (L3): they rest on the intel quoted in the prompt.
  const hunt: Opt[] = [
    { id: 'h-hyp', text: 'Updater-named scheduled tasks on our hosts are launching HTTPS beacons', why: 'Correct: a specific, testable statement built from the intel, which task and network data can confirm or refute.' },
    { id: 'h-vague', text: `${fa.group} may already be present somewhere in our network environment`, why: 'Too vague to test: it names no behaviour or data source to search.' },
    { id: 'h-wait', text: 'Our EDR will raise an alert on its own if the group is ever present here', why: 'Hunting starts from the assumption that detections may have missed it.' },
    { id: 'h-feed', text: `Block every IP address ever linked to ${fa.group} at the perimeter firewall`, why: 'Blocking is a response; it tests nothing and IPs change quickly.' },
    { id: 'h-hash', text: `Search last week’s proxy logs for the hash in the latest ${fa.group} report`, why: 'A one-off indicator sweep, not a behavioural hypothesis; proxy logs hold no file hashes anyway.' },
  ];
  if (level === 2) tasks.push(single({ ...tag, id: 'hunt', exhibitRefs: [AI], concept: 'threat-hunting', prompt: `Intel says ${fa.group} persists through jobs that pose as software updaters and open encrypted callbacks. Which is the best hunt hypothesis?`,
    options: o.shuffle(hunt), correct: 'h-hyp',
    reason: 'Threat hunting starts with a hypothesis drawn from intelligence about adversary behaviour, then searches the data to prove or disprove it.',
    takeaway: 'Hunt = testable hypothesis from intel, then search the data.',
    hints: ['Which option can be proven true or false with data?', 'Hunting assumes alerts can miss things.'],
    evidence: [], plausible: ['h-vague'] }, o));
  const detect: Opt[] = [
    { id: 'd-ttp', text: 'Alert on new scheduled tasks that start HTTPS beacons', why: 'Correct: it detects behaviour (a TTP), which the group cannot change as easily as servers or files.' },
    { id: 'd-ip', text: 'Block the group’s C2 address from last month’s report at the firewall', why: 'New infrastructure means a new address; the block stops working.' },
    { id: 'd-hash', text: 'Block the SHA-256 hash of the latest sample on every endpoint', why: 'A recompiled sample has a new hash.' },
    { id: 'd-domain', text: `Sinkhole the C2 domain named in the last ${fa.group} report`, why: 'Domains are cheap to replace.' },
    { id: 'd-ua', text: 'Alert on the user agent string seen in last month’s beacons', why: 'A network artifact: harder to change than a domain, but one config edit away.' },
    { id: 'd-name', text: 'Alert on the loader’s exact file name in the temp folder', why: 'A host artifact: a rename with each build defeats it.' },
  ];
  if (level === 3) tasks.push(single({ ...tag, id: 'detect', exhibitRefs: [AI], concept: 'pyramid-of-pain', prompt: `Intel says ${fa.group} persists through jobs that pose as software updaters and open encrypted callbacks. Which detection is most likely to keep working after the group changes its servers, domains and malware builds?`,
    options: o.shuffle(detect), correct: 'd-ttp',
    reason: 'Hashes, addresses and domains sit low on the Pyramid of Pain and change with each campaign; artifacts such as user agents and file names are one edit away. Behavioural detections cover the technique itself.',
    takeaway: 'Detect behaviour to survive infrastructure changes.',
    hints: ['Which option does not depend on a specific server, file or string?', 'Think Pyramid of Pain.'],
    evidence: [], plausible: ['d-ua'] }, o));

  const order = level === 1 ? ['verdict', 'insider', 'actors', 'capability', 'motive'] : level === 2 ? ['verdict', 'insider', 'capability', 'covers', 'actors', 'hunt'] : ['verdict', 'gap', 'insider', 'capability', 'covers', 'actors', 'detect'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));

  const ph = r.phrase;
  return {
    templateId: 'intel-actor', title: ph.pick(['Threat actor profiling', 'Who is behind it?', 'Actors, motives and insider risk', 'Sector threat briefing review']),
    intro: ph.pick([`User behaviour analytics ranked ${fa.head} as this week’s top insider risk, and the sector digest is in.`, `You are preparing a threat briefing; analytics also flagged ${fa.head} and several others.`, `Leadership asked about attacker types, and analytics flagged ${fa.head}’s downloads this week.`]),
    context: ph.pick([`${fa.org} belongs to a sector ISAC that shares incident summaries.`, `${fa.org} recently announced layoffs in two departments.`, `${fa.org} has staff at a head office and a branch in another time zone.`]),
    variant: `${gapK ? 'branch-gap' : benign ? 'approved-benign' : `leaver-${fa.nearHead}`}`, artifacts: arts, tasks: ordered,
    walkthrough: [
      { text: benign ? `CHG-${chgHead} covers ${fa.head}’s download, and they are not leaving (BN-1).` : gapK ? `${fa.head} is branch staff: LV-0 says the register cannot show their status (AN-1).` : `${fa.head} resigned on ${d(-5)}, and nothing current covers the download.`, evidenceRefs: [ev(BI, headLine)] },
      { text: `For every other flag, look for an entry in Exhibit ${RI} that covers that person, activity and date.`, evidenceRefs: [ev(BI, bL((x) => (fa.decoys as string[]).includes(x.kind)))] },
      { text: 'For each incident, note what the actor took, demanded or claimed, and how capable they looked.', evidenceRefs: [ev(AI, inc.map((_, i) => i + 1))] },
      { text: 'Candidates lose points by flagging every large download or leaver, or by trusting a device or approval that names someone else.' },
    ],
    meta: { falsePositives: Math.min(level === 1 ? 1 : level === 2 ? 2 : 3, decoyShown.length), mixedFormat: fa.offset !== 0, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${fa.head}’s download is covered by an approved transfer and they are not leaving: the analytics flag is a false positive.` : undefined },
    fingerprint: ['intel-actor', kind, fa.incidents.join(','), fa.sigs.join(','), fa.head],
  };
}

/*
 * Solver: an analyst's reading of each summary (its own cue table), the register (leavers, approvals, devices,
 * windows), the tiers in Exhibit C and the Pyramid of Pain.
 */
const ACTOR_CUES: [RegExp, string][] = [
  [/custom implant|bespoke/, 'Nation-state'], [/disciplinary meeting/, 'Insider threat'], [/proof-of-concept was run unchanged|default user agent/, 'Script kiddie'],
  [/defaced|slogan|statement opposing/, 'Hacktivist'], [/demanded payment|bank details|mule accounts/, 'Organized crime'],
];
const MOTIVE_CUES: [RegExp, string][] = [
  [/disciplinary meeting/, 'Revenge or grievance'], [/bid documents|was read for a year/, 'Espionage'], [/slogan|statement opposing/, 'Ideology or a cause'],
  [/demanded payment|bank details|mule accounts/, 'Financial gain'],
];
const TIER_CUES: [RegExp, number][] = [
  [/proof-of-concept was run unchanged/, 1], [/defaced|statement opposing|paste site/, 2], [/leak site|mule accounts/, 3], [/custom implant|bespoke/, 4],
];
const PAIN: [RegExp, number][] = [[/scheduled task|process that|behaviour/i, 5], [/user agent|file name/i, 3], [/domain/i, 2], [/address|\bIP\b/i, 1], [/hash/i, 0]];
function solve(seg: SolverView): SolverResult {
  const A = seg.artifacts.find((a) => a.lines.some((l) => /^I-1: /.test(l)));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('activity'));
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Valid'));
  const C = seg.artifacts.find((a) => a.lines.some((l) => /^Tier 1:/.test(l)));
  if (!A || !B || !R) return { keys: {}, problems: ['missing exhibits'] };
  const problems: string[] = [];
  const summary = (label: string) => A.lines.find((l) => l.startsWith(`${label}: `)) ?? '';
  const cue = (tbl: [RegExp, string][], s: string) => { const hit = tbl.find(([re]) => re.test(s))?.[1]; if (!hit) problems.push(`no cue in: ${s}`); return hit ?? ''; };
  const reg = R.lines.slice(2).map(cells).map((c) => ({ id: c[0], entry: c[1], det: c[2], valid: c[3] }));
  const range = (v: string): [string, string] => { const m = /^(\d{4}-\d\d-\d\d)(?: to (\d{4}-\d\d-\d\d)| onward)?$/.exec(v); return m ? [m[1], m[2] ?? (/onward/.test(v) ? '9999' : m[1])] : ['0000', '9999']; };
  const within = (date: string, v: string) => { const [a, b] = range(v); return date >= a && date <= b; };
  const rows = B.lines.slice(2).map(cells).map((c) => ({ date: c[0].slice(0, 10), site: c[1], user: c[2], role: c[3], act: c[4] }));
  const leavers = reg.filter((x) => x.entry === 'Leaver').map((x) => x.det.split(' ')[0]);
  const branchUnlisted = reg.some((x) => /branch leavers are held by branch HR/.test(x.det));
  /** The register entry that covers a row, if any. */
  const cover = (x: (typeof rows)[number]) => reg.find((e) => {
    if (e.entry === 'Approved data transfer') { const [who, what] = e.det.split(': '); return who === x.user && within(x.date, e.valid) && x.act.toLowerCase().includes(what.split(' to ')[0].replace(/^design files$/, 'design files').toLowerCase()); }
    if (e.entry === 'Registered USB device') { const [sn, , who] = e.det.split(' '); return x.act.includes(`USB device ${sn}`) && who === x.user; }
    if (e.entry === 'DLP agent upgrade') return /Stopped the DLP agent/.test(x.act) && within(x.date, e.valid);
    if (e.entry === 'Quarter-end close') return x.role === 'Accountant' && /ledger exports/.test(x.act) && within(x.date, e.valid);
    if (e.entry === 'Annual review cycle') return x.role === 'HR business partner' && /employee records/.test(x.act) && within(x.date, e.valid);
    if (e.entry === 'Backups') return x.user === 'svc_backup';
    if (e.entry === 'On-call rota') return e.det.includes(x.user) && /VPN/.test(x.act);
    return false;
  });
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const vt = t('verdict');
  const head = /ranks (\S+)’s activity/.exec(vt?.prompt ?? '')?.[1] ?? '';
  const hRow = rows.find((x) => x.user === head && /Downloaded/.test(x.act));
  let verdict: keyof typeof VERDICT | '' = '';
  if (hRow) verdict = cover(hRow) && !leavers.includes(head) ? 'ticket' : leavers.includes(head) ? 'leaver' : hRow.site === 'Branch' && branchUnlisted ? 'unknown' : '';
  if (vt) { const op = vt.options.find((x) => verdict && x.text === VERDICT[verdict]); if (op) keys.verdict = { ids: [op.id] }; else problems.push(`verdict: cannot settle ${head}`); }
  const gp = t('gap'); if (gp) { if (verdict !== 'unknown') problems.push('gap: status is known'); const op = gp.options.find((x) => x.text === GAP.hr); if (op) keys.gap = { ids: [op.id] }; }
  const rowByText = (s: string) => rows.find((x) => `${x.user}: ${x.act}` === s);
  const ins = t('insider'); if (ins) keys.insider = { ids: ins.options.filter((op) => { const x = rowByText(op.text); if (!x) problems.push(`insider: no row "${op.text}"`); return !!x && !cover(x); }).map((op) => op.id) };
  const cv = t('covers');
  if (cv) { const who = /explains (\S+)’s flagged/.exec(cv.prompt)?.[1]; const x = rows.find((y) => y.user === who && cover(y)); const id = x && cover(x)?.id; const op = cv.options.find((y) => y.text === id); if (op) keys.covers = { ids: [op.id] }; else problems.push('covers: no entry'); }
  const ac = t('actors'); if (ac) keys.actors = { rows: Object.fromEntries((ac.rows ?? []).map((row) => [row.id, choiceByLabel(ac, cue(ACTOR_CUES, summary(row.label))) ?? '?'])) };
  const mo = t('motive'); if (mo) keys.motive = { ids: [choiceByLabel(mo, cue(MOTIVE_CUES, summary(/I-\d+/.exec(mo.prompt)![0])))!] };
  const ca = t('capability');
  if (ca) {
    if (!C || !TIERS.every((l) => C.lines.includes(l))) problems.push('capability: Exhibit C does not state the tiers');
    const tier = (label: string) => { const s = summary(label); const hit = TIER_CUES.find(([re]) => re.test(s))?.[1]; if (!hit) problems.push(`capability: no tier for ${label}`); return hit ?? 0; };
    keys.capability = { ids: [...ca.options].sort((a, b) => tier(a.text) - tier(b.text)).map((op) => op.id) };
  }
  // A hypothesis is a testable statement about behaviour: not a response, not reliance on alerts, not a vague
  // possibility, not a one-off indicator sweep.
  const hu = t('hunt'); if (hu) keys.hunt = { ids: hu.options.filter((op) => !/^(Block|Disable)\b|alert on its own|may already be|^Search .*hash/.test(op.text)).map((op) => op.id) };
  const de = t('detect');
  if (de) { const lvl = (s: string) => PAIN.find(([re]) => re.test(s))?.[1] ?? -1; const top = Math.max(...de.options.map((op) => lvl(op.text))); keys.detect = { ids: de.options.filter((op) => lvl(op.text) === top).map((op) => op.id) }; }
  return { keys, problems };
}

export const actors: PbqTemplate<Facts> = {
  id: 'intel-actor', version: 7, topic: 'intel', domain: 'Security Operations', name: 'Threat actors, insider risk and hunting: is the top flag real?',
  concepts: ['threat-actors', 'insider-threat', 'threat-hunting', 'pyramid-of-pain', 'false-positive-triage', 'collection-gap'],
  variants: ['leaver-none', 'leaver-expired', 'approved-benign', 'branch-gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
