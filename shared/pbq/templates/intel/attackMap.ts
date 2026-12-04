/**
 * Threat intel 1: map an intrusion's events to ATT&CK tactics and techniques (vetted table only), order them on the
 * Kill Chain, assign Diamond Model vertices and match an IOC feed against local sightings, then decide whether the
 * activity is the authorised red-team exercise in the register (review 3).
 *
 * Exhibit A is the SIEM event log for the incident window, padded with routine events; some routine events look like
 * attacker steps (the vulnerability scanner's port sweep, an updater's scheduled task, admin RDP from the jump host)
 * and are approved in the reference. The reference is the security operations register: the red-team exercise
 * (source, C2, window, scope), an older exercise as a decoy, the exercise stop rule and the approved routine activity.
 * Kinds:
 *  - plain: the activity is not the exercise: the window had ended, the exercise registered a different C2 domain,
 *    or the harmful step is on a server the exercise excludes (BN-5).
 *  - benign (L2 10%, L3 17%): source, C2, window and scope all match the exercise (BN-1): leave it running (BN-4).
 *  - gap (L3 30%): the register says the exercise's source and C2 are held by the white cell, so the register cannot
 *    tell; the stated stop rule decides: handle unconfirmed activity as real (AN-3).
 */
import { DIFFICULTY } from '../../difficulty';
import { KILL_CHAIN, TACTICS, TECHNIQUES, tacticName, technique } from '../../constants/attack';
import { choiceByLabel } from '../../solverView';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, DOC_NETS, EXT_DOMAINS, distinct } from '../../engines/pools';
import { day, drawBaseTime, iso, MIN } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import { ATTACK_ATTRIBUTION } from '../../topics';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, ordering, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Kind = 'plain' | 'benign' | 'gap';
type Miss = 'ended' | 'c2' | 'scope';
interface Beh { key: string; tech: string; kc: number; host: 'edge' | 'mail' | 'ws' | 'fs'; text: (f: Facts) => string; active?: boolean }
const BEHAVIOURS: Beh[] = [
  { key: 'scan', tech: 'T1595', kc: 0, host: 'edge', text: (f) => `External host ${f.src} probed every port on the public web servers` },
  { key: 'phish', tech: 'T1566.001', kc: 2, host: 'mail', text: (f) => `An email from an external sender delivered a macro-enabled invoice attachment to ${f.user}` },
  { key: 'ps', tech: 'T1059.001', kc: 3, host: 'ws', text: (f) => `Word launched hidden PowerShell that downloaded a script from ${f.c2}` },
  { key: 'task', tech: 'T1053.005', kc: 4, host: 'ws', text: () => 'A scheduled task named UpdateCheck was created by powershell.exe to relaunch the script at logon' },
  { key: 'lsass', tech: 'T1003.001', kc: 6, host: 'ws', text: () => 'An unsigned process read the memory of lsass.exe' },
  { key: 'rdp', tech: 'T1021.001', kc: 6, host: 'fs', text: (f) => `The account ${f.stolen} opened an RDP session from ${f.ws} with a stolen password` },
  { key: 'c2', tech: 'T1071.001', kc: 5, host: 'ws', text: (f) => `HTTPS requests to ${f.c2} every 60 seconds` },
  { key: 'exfil', tech: 'T1567', kc: 6, host: 'fs', text: () => 'Archives from \\\\FS-01\\finance\\rt-canary are being uploaded to a cloud file-sharing service', active: true },
  { key: 'encrypt', tech: 'T1486', kc: 6, host: 'fs', text: () => 'Files under \\\\FS-01\\finance\\rt-canary are being encrypted and renamed with a .lock extension', active: true },
];
/** Routine events that look like attacker steps; the register approves each (near-miss rows). */
interface Near { key: string; host: 'edge' | 'ws' | 'fs'; text: (f: Facts) => string }
const NEAR: Near[] = [
  { key: 'vscan', host: 'edge', text: (f) => `Vulnerability scanner ${f.scanner} probed every port on the public web servers` },
  { key: 'upd', host: 'ws', text: () => 'A scheduled task named GoogleUpdateTaskMachineUA was created by GoogleUpdate.exe' },
  { key: 'adm', host: 'fs', text: (f) => `The account ${f.admin} opened an RDP session from JMP-01` },
  { key: 'sync', host: 'ws', text: (f) => `OneDrive synced files from ${f.user}’s Documents folder to the corporate tenant` },
];
const ROUTINE = 'Routine activity approved in the register';

interface Feed { ind: string; type: 'domain' | 'ipv4'; conf: 'High' | 'Medium' | 'Low'; daysAgo: number; tag: string; seen: boolean }
interface Facts {
  variant: 'exfil' | 'ransom'; kind: Kind; miss?: Miss; behs: string[]; near: string[];
  src: string; scanner: string; c2: string; regC2: string; oldEx: { src: string; c2: string };
  user: string; ws: string; stolen: string; admin: string; exId: string; oldId: string;
  base: number; feed: Feed[]; org: string; level: Level;
}

const VERDICT = {
  yes: 'Yes: its source, C2, window and scope all match the exercise entry',
  ended: 'No: the exercise window had already ended when this activity began',
  c2: 'No: the exercise registered a different C2 domain from the one seen',
  scope: 'No: the harmful step is on a server that the exercise scope excludes',
  unknown: 'Cannot tell from the register: it does not list the source or C2',
  any: 'Yes: any activity that falls inside an exercise window is the exercise',
} as const;
const GAP = {
  real: 'Handle it as real: contain the step in progress and keep asking',
  wait: 'Leave everything running until the white cell confirms or denies it',
  close: 'Close it as the exercise, since the window and the scope both match',
  stop: 'Tell the red team to stop every exercise until the next quarterly review',
  wipe: 'Reimage the workstation and the file server before asking anyone',
  feed: 'Block every indicator in the feed extract at the edge firewall now',
} as const;

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const miss = kind === 'plain' ? f.pick(['ended', 'c2', 'scope'] as const) : undefined;
  const variant = f.chance(0.5) ? 'exfil' : 'ransom';
  const extra = f.sample(['lsass', 'rdp'], level === 1 ? 0 : level === 2 ? 1 : 2);
  const behs = ['scan', 'phish', 'ps', 'task', 'c2', ...extra, variant === 'exfil' ? 'exfil' : 'encrypt'];
  const near = f.shuffle(NEAR.map((x) => x.key));
  const nets = f.shuffle(DOC_NETS);
  const ips = distinct(4, () => `${nets[0]}.${f.int(2, 254)}`);
  const src = core?.actorIp ?? ips[0];
  const doms = f.sample(EXT_DOMAINS.filter((d) => d !== core?.c2Domain), 6);
  const c2 = core?.c2Domain ?? doms[0];
  const regC2 = miss === 'c2' ? doms[1] : c2;
  // Feed: indicators unrelated to this incident, seen or not across the company. Actionable ones are recent,
  // seen locally and not Low; near-misses are stale (just over 90 days or long ago), Low confidence shared hosting,
  // or never seen.
  const feed: Feed[] = [];
  const nAct = level === 1 ? 1 : 2;
  const fdoms = f.sample(EXT_DOMAINS.filter((d) => !doms.includes(d) && d !== core?.c2Domain), 14);
  // Never the incident's own source (a Mixed chain's actor address can fall in this range); redrawn only then.
  const fips = distinct(6, () => { let x: string; do x = `${nets[1]}.${f.int(2, 254)}`; while (x === src || x === core?.actorIp2); return x; });
  for (let i = 0; i < nAct; i++) feed.push({ ind: i === 0 ? fdoms[0] : fips[0], type: i === 0 ? 'domain' : 'ipv4', conf: f.pick(['High', 'Medium'] as const), daysAgo: f.int(2, 60), tag: f.pick(['phishing kit', 'loader C2', 'credential harvesting']), seen: true });
  const nFp = f.int(k.falsePositives[0], k.falsePositives[1]);
  const fpPool: Feed[] = [
    { ind: fdoms[1], type: 'domain', conf: 'Medium', daysAgo: f.int(91, 99), tag: 'loader C2', seen: true },
    { ind: f.pick(BENIGN_DOMAINS), type: 'domain', conf: 'Low', daysAgo: f.int(10, 60), tag: 'shared CDN hosting', seen: true },
    { ind: fips[1], type: 'ipv4', conf: 'High', daysAgo: f.int(400, 700), tag: 'old TOR exit', seen: true },
    { ind: fdoms[2], type: 'domain', conf: 'Low', daysAgo: f.int(5, 40), tag: 'parked domain', seen: true },
  ];
  feed.push(...f.sample(fpPool, Math.min(nFp, fpPool.length)));
  const nUnseen = level === 1 ? 3 : level === 2 ? 6 : 10;
  for (let i = 0; i < nUnseen; i++) feed.push(i % 3 === 2
    ? { ind: fips[2 + (i % 4)], type: 'ipv4', conf: f.pick(['High', 'Medium', 'Low'] as const), daysAgo: f.int(2, 80), tag: f.pick(['C2', 'scanner', 'botnet']), seen: false }
    : { ind: fdoms[3 + i], type: 'domain', conf: f.pick(['High', 'Medium', 'Low'] as const), daysAgo: f.int(2, 80), tag: f.pick(['phishing kit', 'loader C2', 'typosquat']), seen: false });
  const people = f.sample(['m.okafor', 'j.alvarez', 'p.nair', 'r.lindqvist', 's.haddad'], 2);
  return {
    variant, kind, miss, behs, near, src, scanner: ips[1], c2, regC2, oldEx: { src: ips[2], c2: doms[2] },
    user: people[0], ws: `WS-FIN-0${f.int(1, 9)}`, stolen: `adm.${people[1].split('.')[1]}`, admin: f.pick(['adm.k.ortiz', 'adm.t.bauer', 'adm.l.chen']),
    exId: `RT-${f.int(10, 49)}`, oldId: `RT-0${f.int(1, 9)}`,
    base: core?.baseTime ?? drawBaseTime(f), feed: f.shuffle(feed), org: core?.org ?? f.pick(['Calder Freight', 'Arcadia Software', 'Brightwater Credit Union']), level,
  };
}

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const DAY = 24 * 60 * MIN;
  const behs = fa.behs.map((k) => BEHAVIOURS.find((b) => b.key === k)!);
  const nears = fa.near.map((k) => NEAR.find((x) => x.key === k)!);
  const hostOf = (h: Beh['host']) => ({ edge: 'EDGE-FW-01', mail: 'MAIL-GW-01', ws: fa.ws, fs: 'FS-01' }[h]);
  const srcOf = (h: Beh['host']) => ({ edge: 'firewall', mail: 'mail gateway', ws: 'EDR', fs: 'EDR' }[h]);
  // Kill-chain order, ties broken by catalog order; the scan comes three days before the rest.
  const timeline = [...behs].sort((a, b) => a.kc - b.kc || BEHAVIOURS.indexOf(a) - BEHAVIOURS.indexOf(b));
  let t = fa.base - 3 * DAY;
  const times = new Map<string, number>();
  timeline.forEach((b, i) => { t += (i === 0 ? 0 : b.key === 'phish' ? 2 * DAY : n.int(5, 90) * MIN) + n.int(0, 59) * 1000; times.set(b.key, t); });
  const first = fa.base - 3 * DAY; const last = t;
  // Exercise window: covers the activity, except when it had ended (plain, ended).
  const exStart = fa.miss === 'ended' ? first - 20 * DAY : first - 4 * DAY;
  const exEnd = fa.miss === 'ended' ? first - 5 * DAY : last + 3 * DAY;

  interface Ev { t: number; host: string; src: string; text: string; role: string }
  const E: Ev[] = [];
  for (const b of timeline) E.push({ t: times.get(b.key)!, host: hostOf(b.host), src: srcOf(b.host), text: `${b.text(fa)}${b.active ? ' (still in progress)' : ''}`, role: b.key });
  const span = (k: number) => first + Math.floor(((last - first) * k) / 1000) + n.int(0, 59) * 1000;
  for (const x of nears) E.push({ t: span(n.int(50, 950)), host: hostOf(x.host), src: x.host === 'edge' ? 'firewall' : 'EDR', text: x.text(fa), role: x.key });
  const goal = level === 1 ? n.int(17, 22) : level === 2 ? n.int(36, 46) : n.int(68, 74);
  const noise = [
    () => ({ host: fa.ws, src: 'EDR', text: `Defender signature update ${n.int(1, 9)}.${n.int(400, 450)}.${n.int(100, 999)} installed` }),
    () => ({ host: n.pick([fa.ws, 'WS-FIN-11', 'WS-HR-03']), src: 'EDR', text: `${n.pick(['OUTLOOK.EXE', 'msedge.exe', 'Teams.exe', 'EXCEL.EXE'])} started by explorer.exe` }),
    () => ({ host: 'FS-01', src: 'EDR', text: `Backup agent on SRV-BKP-01 read ${n.int(200, 900)} files from \\\\FS-01\\${n.pick(['finance', 'hr', 'projects'])}` }),
    () => ({ host: 'EDGE-FW-01', src: 'firewall', text: `Outbound HTTPS from ${n.pick([fa.ws, 'WS-FIN-11', 'WS-HR-03'])} to ${n.pick(BENIGN_DOMAINS)} allowed` }),
    () => ({ host: 'MAIL-GW-01', src: 'mail gateway', text: `Delivered a message from ${n.pick(['billing', 'news', 'hr', 'it'])}@${n.pick(BENIGN_DOMAINS)} to ${n.pick(['finance', 'all-staff', fa.user])}` }),
    () => ({ host: n.pick([fa.ws, 'WS-FIN-11']), src: 'EDR', text: `Windows Update installed ${n.pick(['a cumulative update', 'a .NET security update', 'a driver update'])}` }),
    () => ({ host: 'EDGE-FW-01', src: 'firewall', text: `Inbound TCP/443 to the public web servers from ${DOC_NETS[n.int(0, 2)]}.${n.int(2, 254)} allowed` }),
  ];
  while (E.length < goal) { const x = n.pick(noise)(); E.push({ t: span(n.int(0, 1000)), ...x, role: 'noise' }); }
  E.sort((a, b) => a.t - b.t);
  const A: Artifact = { id: '', kind: 'log', title: `SIEM events for the incident window (UTC), exported ${day(fa.base)}`, source: 'SIEM search',
    lines: E.map((e) => `${iso(e.t)}  ${e.host.padEnd(10)}  ${e.src.padEnd(12)}  ${e.text}`) };
  const aL = (role: string) => E.findIndex((e) => e.role === role) + 1;

  // Reference: the security operations register.
  const scope = fa.miss === 'scope' ? `finance workstations only; FS-01 is excluded` : `finance workstations and FS-01 (seeded test data in \\\\FS-01\\finance\\rt-canary only)`;
  const exRow = [`${fa.exId} red team exercise`, gapK ? 'Source and C2 held by the white cell (not in this register)' : `Source ${fa.src}; C2 ${fa.regC2}`, `${day(exStart)} to ${day(exEnd)}`, scope];
  const regRows: string[][] = [
    exRow,
    [`${fa.oldId} red team exercise`, `Source ${fa.oldEx.src}; C2 ${fa.oldEx.c2}`, `${day(first - 70 * DAY)} to ${day(first - 60 * DAY)}`, 'public web servers'],
    ['Exercise stop rule', 'Activity the white cell has not confirmed within 15 minutes is handled as a real incident', 'all exercises', 'all'],
    ['Vulnerability scanner', `Source ${fa.scanner}; full port scans of the public web servers`, 'weekly', 'DMZ'],
    ['Admin RDP', 'adm.* accounts from the jump host JMP-01 only', 'any time', 'servers'],
    ['Software updaters', 'Scheduled tasks GoogleUpdateTaskMachineUA and OneDrive Standalone Update Task', 'any time', 'all workstations'],
    ['OneDrive sync', 'Staff Documents folders sync to the corporate tenant', 'any time', 'all workstations'],
    ['Backups', 'SRV-BKP-01 reads FS-01 shares nightly', '01:00-03:00', 'FS-01'],
  ];
  const R = referenceExhibit({ id: '', title: 'Security operations register: exercises and approved activity', source: 'SOC register', columns: ['Entry', 'Details', 'Window', 'Scope'], rows: n.shuffle(regRows) });
  const rL = (re: RegExp) => R.lines.flatMap((l, i) => (i >= 2 && re.test(l) ? [i + 1] : []));
  const exLine = rL(new RegExp(`^${fa.exId} `));

  const feedRows = fa.feed;
  const B: Artifact = { id: '', kind: 'table', title: `Threat intelligence feed extract (as of ${day(fa.base)})`, source: 'Commercial TI feed',
    lines: table(['Indicator', 'Type', 'Confidence', 'Last seen', 'Tag'], feedRows.map((x) => [x.ind, x.type, x.conf, day(fa.base - x.daysAgo * DAY), x.tag])) };
  const seen = feedRows.filter((x) => x.seen);
  const localOnly = n.sample(BENIGN_DOMAINS.filter((d) => !feedRows.some((x) => x.ind === d)), level === 1 ? 3 : level === 2 ? 6 : 9);
  const sight = n.shuffle([...seen.map((x) => ({ ind: x.ind, by: x.type === 'domain' ? 'DNS resolver' : 'Edge firewall' })), ...localOnly.map((d) => ({ ind: d, by: 'DNS resolver' }))]);
  const C: Artifact = { id: '', kind: 'table', title: 'Local sightings across the company (DNS and firewall, last 7 days)', source: 'SIEM lookup',
    lines: table(['Indicator', 'Seen by', 'Count'], sight.map((x) => [x.ind, x.by, String(n.int(2, 400))])) };
  const arts = [A, R, B, C];
  arts.forEach((a, i) => { a.id = 'ABCD'[i]; });
  const AI = A.id; const RI = R.id; const BI = B.id; const CI = C.id;
  const bL = (ind: string) => feedRows.findIndex((x) => x.ind === ind) + 3;
  const cL = (ind: string) => sight.findIndex((x) => x.ind === ind) + 3;

  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const pickOpts = (key: Opt, others: Opt[]) => o.shuffle([key, ...o.shuffle(others)].slice(0, nOpts));
  const tag = { topic: 'intel' as const };
  const tasks: Task[] = [];
  const label = (b: Beh) => b.text(fa);
  const act = behs.find((b) => b.active)!;

  // 1. is it the exercise? (anchor)
  const vKey: keyof typeof VERDICT = benign ? 'yes' : gapK ? 'unknown' : fa.miss!;
  const vWhy: Record<keyof typeof VERDICT, string> = {
    yes: benign ? `Correct (BN-1, BN-3): source ${fa.src}, C2 ${fa.c2}, the dates and FS-01’s test share are all inside ${fa.exId}.` : gapK ? 'The register does not list the source or C2, so a match cannot be shown.' : `Not all four match: ${VERDICT[vKey].slice(4)}.`,
    ended: fa.miss === 'ended' ? `Correct (BN-5): ${fa.exId} ran ${day(exStart)} to ${day(exEnd)}; this activity began on ${day(first)} with the scan from ${fa.src}.` : `${fa.exId} runs ${day(exStart)} to ${day(exEnd)}, which covers this activity.`,
    c2: fa.miss === 'c2' ? `Correct (BN-5): ${fa.exId} registered ${fa.regC2}, but the workstation beacons to ${fa.c2}.` : gapK ? 'The register lists no C2 for the exercise, so it cannot differ.' : `${fa.exId} registered ${fa.regC2}, the domain that the workstation beacons to.`,
    scope: fa.miss === 'scope' ? `Correct (BN-5): ${fa.exId} excludes FS-01, where the ${act.key === 'exfil' ? 'upload' : 'encryption'} is running.` : `The scope of ${fa.exId} includes the test share on FS-01 where it runs.`,
    unknown: gapK ? `Correct (AN-1): the register says the white cell holds the source and C2 of ${fa.exId}, so it cannot settle this.` : `The register lists the source and C2 for ${fa.exId}, so it can be checked.`,
    any: 'Violates BN-5: an approval covers its source, C2 and scope too, not only the dates.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: [AI, RI], concept: 'false-positive-triage', domain: 'Security Operations', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1'] : ['BN-5'],
    prompt: `The red team says this could be ${fa.exId}. Is the activity in Exhibit ${AI} that exercise?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as (keyof typeof VERDICT)[]).filter((x) => x !== vKey).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] }))), correct: `v-${vKey}`,
    reason: benign ? `Every check passes: the scan came from ${fa.src}, the beacon goes to ${fa.c2}, the activity falls inside ${day(exStart)} to ${day(exEnd)}, and the ${act.key === 'exfil' ? 'upload' : 'encryption'} touches only the seeded test share. It is the exercise.`
      : gapK ? `The dates and scope fit ${fa.exId}, but its source and C2 are not in the register, so it cannot show whether ${fa.c2} is the exercise’s C2.`
        : `${vWhy[vKey].replace(/^Correct \(BN-5\): /, '')} An approval covers only its stated scope, so this is not the exercise.`,
    takeaway: 'An exercise covers activity only when the source, C2, window and scope all match.',
    hints: [`Find the ${fa.exId} entry in Exhibit ${RI}.`, 'Compare its source, C2, dates and scope with the events.'],
    evidence: [ev(AI, fa.miss === 'ended' ? [aL('scan')] : fa.miss === 'scope' ? [aL(act.key)] : [aL('c2')]), ev(RI, exLine)],
    plausible: benign ? ['v-any', 'v-unknown'] : gapK ? ['v-yes', 'v-c2'] : ['v-yes', 'v-any'] }, o));

  // 2. the stop rule (L3 gap anchor 2)
  if (gapK) {
    const gWhy: Record<keyof typeof GAP, string> = {
      real: 'Correct (AN-3): the stop rule in the register settles it: unconfirmed activity is handled as real (IR-4).',
      wait: 'Violates the stated stop rule: unconfirmed activity is handled as real, and the harm is in progress (IR-4).',
      close: 'Violates BN-1: the source and C2 are not shown to match, so nothing proves it is the exercise.',
      stop: 'Cancelling every exercise does not deal with the activity in front of you now.',
      wipe: 'Violates IR-3: reimaging first destroys the evidence and skips the white cell entirely.',
      feed: 'None of the feed’s indicators is this activity’s C2; blocking them does not contain the step in progress.',
    };
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: [AI, RI], concept: 'collection-gap', domain: 'Security Operations', rules: ['AN-3', 'IR-4'],
      prompt: `The white cell has not answered for 20 minutes. What should the SOC do about the activity in Exhibit ${AI}?`,
      options: o.shuffle((Object.keys(GAP) as (keyof typeof GAP)[]).map((id) => ({ id: `g-${id}`, text: GAP[id], why: gWhy[id] }))), correct: 'g-real',
      reason: `Two explanations fit (the exercise or a real intrusion). The register’s stop rule is the governing assumption: activity not confirmed within 15 minutes is handled as a real incident, so contain the ${act.key === 'exfil' ? 'upload' : 'encryption'} now and keep asking.`,
      takeaway: 'When an exercise cannot be confirmed, the stop rule decides: treat it as real.',
      hints: [`Read the stop rule in Exhibit ${RI}.`, 'Which step is still in progress?'],
      evidence: [ev(AI, [aL(act.key)]), ev(RI, [...exLine, ...rL(/^Exercise stop rule/)])], plausible: ['g-wait', 'g-close'] }, o));
  }

  // 3. tactics (dropdown, routine rows map to the register)
  const tactChoices = [...TACTICS.filter((x) => ['TA0001', 'TA0002', 'TA0003', 'TA0006', 'TA0008', 'TA0011', 'TA0010', 'TA0040'].includes(x.id)).map((x) => ({ id: x.id, text: x.name })), { id: 'routine', text: ROUTINE }];
  const tacticFor = (b: Beh) => (b.tech === 'T1053.005' ? 'TA0003' : technique(b.tech).tactics[0]);
  const nAtt = level === 1 ? 2 : 4;
  const tactAtt = o.sample(behs.filter((b) => b.key !== 'scan'), nAtt);
  const nearPick = (keys: string[], k: number) => nears.filter((x) => keys.includes(x.key)).slice(0, k);
  const tactNear = nearPick(['upd', 'adm', 'sync'], level === 1 ? 2 : 2);
  const nearWhy: Record<string, string> = { upd: 'the register approves the GoogleUpdateTaskMachineUA task', adm: 'the register approves adm.* RDP from JMP-01', sync: 'the register approves OneDrive sync to the corporate tenant', vscan: `the register approves full port scans from ${fa.scanner}` };
  tasks.push(rowsTask('dropdown', { ...tag, id: 'tactic', exhibitRefs: [AI, RI], concept: 'attack-mapping', prompt: `Map each event from Exhibit ${AI} to the ATT&CK tactic that best describes the adversary’s goal. If Exhibit ${RI} approves the event as routine, choose that instead.`, choices: tactChoices,
    rows: [...tactAtt.map((b, i) => ({ id: `ta-${i}`, label: label(b), correct: tacticFor(b), why: `${technique(b.tech).name} (${b.tech}) serves ${tacticName(tacticFor(b))}${b.tech === 'T1053.005' ? ': ATT&CK also lists Execution and Privilege Escalation for scheduled tasks, but this one exists to relaunch the script at logon, which is Persistence' : ''}.` })),
      ...tactNear.map((x) => ({ id: `ta-${x.key}`, label: x.text(fa), correct: 'routine', why: `Routine: ${nearWhy[x.key]}.` }))],
    reason: 'A tactic is the adversary’s goal at that step (why); the technique is how. Events that the register approves as routine are not adversary steps at all, however similar they look.',
    takeaway: 'Tactic = why; check the register before mapping a look-alike.',
    hints: ['Ask what each step lets the attacker do next.', `Look up the account, task name or host of each event in Exhibit ${RI}.`],
    evidence: [ev(AI, [...tactAtt.map((b) => aL(b.key)), ...tactNear.map((x) => aL(x.key))]), ev(RI, [...new Set(tactNear.flatMap((x) => rL(x.key === 'upd' ? /^Software updaters/ : x.key === 'adm' ? /^Admin RDP/ : /^OneDrive sync/)))])], plausible: ['TA0002', 'routine'] }, o));

  // 4. actionable IOC matches (B and C)
  const actionable = feedRows.filter((x) => x.seen && x.conf !== 'Low' && x.daysAgo <= 90);
  const fps = feedRows.filter((x) => x.seen && !actionable.includes(x));
  const unseen = feedRows.filter((x) => !x.seen);
  const iShown = feedRows.filter((x) => actionable.includes(x) || fps.includes(x) || unseen.slice(0, Math.max(1, nOpts + 1 - actionable.length - fps.length)).includes(x));
  if (level >= 2) tasks.push(multi({ ...tag, id: 'ioc', exhibitRefs: [BI, CI], concept: 'ioc-matching', domain: 'Security Operations', prompt: `Treat a feed indicator as actionable when it was seen locally, its confidence is not Low and the feed last saw it within 90 days. Which indicators are actionable? Select ${actionable.length}.`,
    options: iShown.map((x) => ({ id: `ioc-${x.ind}`, text: x.ind,
      why: actionable.includes(x) ? `Correct: ${x.ind} was seen locally, ${x.conf.toLowerCase()} confidence and last seen ${x.daysAgo} days before the extract (${x.tag}).` : !x.seen ? `${x.ind} is in the feed but was never seen locally, so there is nothing to act on here.` : x.daysAgo > 90 ? `${x.ind} matches, but the feed last saw it ${x.daysAgo} days ago (${x.tag}): stale, likely a false positive.` : `${x.ind} matches, but it is Low confidence ${x.tag}; shared infrastructure causes false positives.` })),
    correct: actionable.map((x) => `ioc-${x.ind}`),
    reason: `An actionable match is seen locally AND recent AND reasonably confident: ${actionable.map((x) => x.ind).join(' and ')}. Stale indicators and Low-confidence shared hosting match but are false positives.`,
    takeaway: 'A feed hit is only as good as the indicator’s age, confidence and context.',
    hints: [`First find indicators present in both Exhibit ${BI} and Exhibit ${CI}.`, 'Then check the confidence and last-seen date of each.'],
    evidence: [ev(BI, actionable.map((x) => bL(x.ind))), ev(CI, actionable.map((x) => cL(x.ind)))], plausible: fps.slice(0, 2).map((x) => `ioc-${x.ind}`) }, o));

  // 5. contain first
  const prio = [act, ...['task', 'phish', 'scan', 'ps'].map((k) => BEHAVIOURS.find((b) => b.key === k)!)];
  const pWhy = (b: Beh) => (b === act ? (benign ? `The ${act.key === 'exfil' ? 'upload' : 'encryption'} is the exercise’s seeded test, inside its scope (BN-4).` : 'Correct: it is still in progress and causes direct harm now (IR-4).')
    : b.key === 'scan' ? 'The scan happened days earlier and caused no harm by itself.' : b.key === 'phish' ? 'The phishing email was the entry point; it is over, and its effects are what matter now.'
      : b.key === 'ps' ? 'The download already happened; containing the harm in progress comes first.' : 'The task is persistence to remove during eradication, after the active harm is contained.');
  const short: Record<string, string> = { exfil: 'The upload of the rt-canary archives', encrypt: 'The encryption of the rt-canary files', task: `The UpdateCheck scheduled task on ${fa.ws}`, phish: `The invoice email delivered to ${fa.user}`, scan: `The port scan from ${fa.src}`, ps: `The PowerShell download on ${fa.ws}` };
  const pOpts: Opt[] = [...prio.map((b) => ({ id: `pr-${b.key}`, text: short[b.key], why: pWhy(b) })),
    { id: 'pr-none', text: 'None of them: it is the red team exercise, so leave it running', why: benign ? `Correct (BN-4): ${fa.exId} covers every event, so containing it disrupts the test and fixes nothing.` : 'Not shown to be the exercise, so containment cannot wait (IR-4).' }];
  const pKey = benign ? 'pr-none' : `pr-${act.key}`;
  tasks.push(single({ ...tag, id: 'priority', exhibitRefs: [AI, RI], concept: 'alert-priority', domain: 'Incident Response and Management', rules: benign ? ['BN-4'] : ['IR-4'],
    prompt: `Which event in Exhibit ${AI} should the team contain first?`,
    options: pickOpts(pOpts.find((x) => x.id === pKey)!, pOpts.filter((x) => x.id !== pKey)), correct: pKey,
    reason: benign ? `${fa.exId} covers the source, C2, dates and test share, so nothing here needs containment (BN-4).` : `The ${act.key === 'exfil' ? 'upload' : 'encryption'} is happening now and is not covered by ${fa.exId}${gapK ? ' (unconfirmed, so it is handled as real)' : ''}. Completed steps inform scoping but do not need containment first.`,
    takeaway: 'Contain activity in progress first, unless the register shows it is approved.',
    hints: ['Which event is marked as still in progress?', `Does Exhibit ${RI} cover it?`],
    evidence: [ev(AI, [aL(act.key)]), ev(RI, exLine)], plausible: benign ? [`pr-${act.key}`] : ['pr-none', 'pr-task'] }, o));

  // 6. diamond model (match; more rows than vertices)
  const dChoices = ['Adversary', 'Capability', 'Infrastructure', 'Victim'].map((x) => ({ id: `dm-${x.toLowerCase()}`, text: x }));
  const dRows = [
    { id: 'dm-a', label: `The operator who controls ${fa.c2}`, correct: 'dm-adversary', why: 'Whoever runs the intrusion is the adversary vertex.' },
    { id: 'dm-c1', label: 'The macro-enabled invoice attachment', correct: 'dm-capability', why: 'Malicious documents used by the adversary are capabilities.' },
    { id: 'dm-c2', label: 'The PowerShell script that the macro downloaded', correct: 'dm-capability', why: 'Tools and malware the adversary uses are capabilities.' },
    { id: 'dm-i1', label: `The domain ${fa.c2}`, correct: 'dm-infrastructure', why: 'Domains used to deliver or control are infrastructure.' },
    { id: 'dm-i2', label: `The scanning address ${fa.src}`, correct: 'dm-infrastructure', why: 'Addresses the adversary operates from are infrastructure.' },
    { id: 'dm-v', label: `${fa.org} finance workstation ${fa.ws}`, correct: 'dm-victim', why: 'The targeted organization and its assets are the victim vertex.' },
  ].slice(0, level === 1 ? 5 : 6);
  tasks.push(rowsTask('match', { ...tag, id: 'diamond', exhibitRefs: [AI], concept: 'diamond-model', prompt: 'Assign each item from this incident to its Diamond Model vertex.', choices: dChoices,
    rows: dRows,
    reason: 'Every intrusion event links an adversary, using a capability, over infrastructure, against a victim. Several items can share a vertex: two tools are both capabilities, a domain and an address are both infrastructure.',
    takeaway: 'Diamond: adversary, capability, infrastructure, victim.',
    hints: ['Who, with what, over what, against whom?', 'Malware is a capability; a domain or address is infrastructure.'],
    evidence: [ev(AI, [aL('ps'), aL('scan')])] }, o));

  // 7. techniques (match; routine rows map to the register) and 8. kill chain (L1 and L2 only)
  // At L2 and L3 the technique rows reuse the tactic rows' events, so the two tasks cite the same lines.
  const techAtt = level === 1 ? o.sample(behs.filter((b) => b.key !== 'scan'), 3) : o.sample(tactAtt, 3);
  const techNear = level === 1 ? nearPick(['vscan', 'upd', 'adm'], 1) : tactNear.slice(0, 1);
  const AMBIGUOUS = ['T1204.002', 'T1105', 'T1046', 'T1685.005'];
  const pool = TECHNIQUES.map((x) => x.id).filter((id) => !AMBIGUOUS.includes(id) && !techAtt.some((b) => b.tech === id));
  const techChoices = [...o.shuffle([...new Set([...techAtt.map((b) => b.tech), ...o.sample(pool, 2)])]).map((id) => ({ id: `te-${id}`, text: `${id} ${technique(id).name}` })), { id: 'te-routine', text: ROUTINE }];
  tasks.push(rowsTask('match', { ...tag, id: 'technique', exhibitRefs: [AI, RI], concept: 'attack-mapping', prompt: `Match each event to its ATT&CK technique, or to routine activity where Exhibit ${RI} approves it.`, choices: techChoices,
    rows: [...techAtt.map((b, i) => ({ id: `te-r${i}`, label: label(b), correct: `te-${b.tech}`, why: `${b.tech} ${technique(b.tech).name}: ${label(b).toLowerCase().slice(0, 40)}….` })),
      ...techNear.map((x) => ({ id: `te-${x.key}`, label: x.text(fa), correct: 'te-routine', why: `Routine: ${nearWhy[x.key]}.` }))],
    reason: 'Each attacker event corresponds to one technique in the vetted list; sub-techniques (the .001 suffixes) name the exact method. A look-alike that the register approves is not a technique use at all.',
    takeaway: 'Map the observable method to the most specific technique you can defend.',
    hints: ['Look for the tool or mechanism named in each event.', `Check Exhibit ${RI} for look-alikes.`],
    evidence: [ev(AI, [...techAtt.map((b) => aL(b.key)), ...techNear.map((x) => aL(x.key))]), ev(RI, techNear.flatMap((x) => rL(x.key === 'vscan' ? /^Vulnerability scanner/ : x.key === 'upd' ? /^Software updaters/ : x.key === 'adm' ? /^Admin RDP/ : /^OneDrive sync/)))] }, o));
  const kcItems = ['phish', 'ps', 'c2', act.key].map((k) => BEHAVIOURS.find((b) => b.key === k)!);
  if (level <= 2) tasks.push(ordering({ ...tag, id: 'killchain', exhibitRefs: [AI], concept: 'kill-chain', prompt: 'Order these events by Cyber Kill Chain phase, earliest phase first.',
    items: kcItems.map((b) => ({ id: `kc-${b.key}`, text: label(b), why: `This step belongs to the ${KILL_CHAIN[b.kc].toLowerCase()} phase of the Kill Chain.` })), correctOrder: kcItems.map((b) => `kc-${b.key}`),
    reason: 'Delivery (the attachment), exploitation (code runs), command and control (beacons), then actions on objectives (exfiltration or encryption).',
    takeaway: 'Kill Chain: recon, weaponize, deliver, exploit, install, C2, act.',
    hints: ['What has to happen before code can run?', 'Actions on objectives always come last.'],
    evidence: [ev(AI, kcItems.map((b) => aL(b.key)))] }, o));

  // Level order: anchors first, then the tasks that keep correlation and reference counts when one is dropped.
  const order = level === 1 ? ['verdict', 'tactic', 'technique', 'killchain', 'diamond'] : level === 2 ? ['verdict', 'tactic', 'priority', 'ioc', 'technique', 'killchain'] : ['verdict', 'gap', 'tactic', 'priority', 'ioc', 'diamond', 'technique'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));

  const ph = r.phrase;
  return {
    templateId: 'intel-attack', title: ph.pick(['Mapping an intrusion to ATT&CK', 'Threat intel review of an active incident', 'Framework mapping for the IR report', 'Intel enrichment and IOC triage']),
    intro: ph.pick([`The SIEM raised an alert for hidden PowerShell on ${fa.ws}; the red team thinks it may be ${fa.exId}.`, `An alert on ${fa.ws} needs mapping for the intel team, and the red team mentions ${fa.exId}.`, `You are preparing the intel section of an alert on ${fa.ws} that may be the ${fa.exId} exercise.`]),
    context: ph.pick([`${fa.org} shares sanitized ATT&CK mappings with its industry ISAC.`, `${fa.org} subscribes to a commercial feed that includes old and shared indicators.`, `${fa.org} measures detection coverage against ATT&CK techniques.`]),
    variant: `${fa.variant}-${fa.miss ?? kind}`, artifacts: arts, tasks: ordered, attribution: ATTACK_ATTRIBUTION,
    walkthrough: [
      { text: gapK ? `${fa.exId}’s source and C2 are not in the register, so the stop rule decides: handle it as real (AN-3).` : benign ? `Source, C2, window and scope all match ${fa.exId}: the exercise (BN-1).` : `${VERDICT[vKey].slice(4)}: not the exercise (BN-5).`, evidenceRefs: [ev(RI, exLine)] },
      { text: 'Write the goal (tactic) next to each event, after ruling out the look-alikes that the register approves.', evidenceRefs: [ev(AI, tactNear.map((x) => aL(x.key)))] },
      { text: 'Intersect the feed with the local sightings, then drop stale and Low-confidence indicators.' },
      { text: benign ? 'Nothing needs containment: the exercise is approved (BN-4).' : `${label(act)} is still in progress: contain it first.`, evidenceRefs: [ev(AI, [aL(act.key)])] },
      { text: 'Candidates lose points by accepting an exercise on its dates alone, or by mapping the updater’s task as persistence.' },
    ],
    meta: { falsePositives: fps.length, mixedFormat: level === 3, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `The activity is the authorised ${fa.exId} red team exercise: source, C2, window and scope all match the register.` : undefined },
    fingerprint: [`intel:${fa.variant}`, kind, fa.miss ?? '', fa.c2, fa.src, fa.exId],
  };
}

/* Solver: its own keyword catalog (independent of the template's catalog), the register and the vetted constants. */
const KEYWORDS: [RegExp, string][] = [
  [/probed every port/, 'T1595'], [/macro-enabled .*attachment/, 'T1566.001'], [/hidden PowerShell/, 'T1059.001'], [/scheduled task/i, 'T1053.005'],
  [/memory of lsass/, 'T1003.001'], [/RDP session/, 'T1021.001'], [/HTTPS requests to .* every \d+ seconds/, 'T1071.001'],
  [/uploaded to a cloud file-sharing/, 'T1567'], [/encrypted .*\.lock extension/, 'T1486'],
];
const KC_KEY: [RegExp, (typeof KILL_CHAIN)[number]][] = [[/delivered .*attachment/, 'Delivery'], [/hidden PowerShell/, 'Exploitation'], [/every \d+ seconds/, 'Command and control'], [/uploaded|encrypted/, 'Actions on objectives']];
const VERTEX: [RegExp, string][] = [[/^The operator/, 'Adversary'], [/attachment|script/, 'Capability'], [/^The (domain|scanning address)/, 'Infrastructure'], [/workstation/, 'Victim']];
function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const A = seg.artifacts.find((a) => a.kind === 'log');
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Scope'));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Confidence'));
  const C = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Seen by'));
  if (!A || !R) return { keys, problems: ['missing exhibits'] };
  const reg = R.lines.slice(2).map(cells);
  const regRow = (re: RegExp) => reg.find((c) => re.test(c[0]));
  const scanner = /Source (\S+);/.exec(regRow(/^Vulnerability scanner/)?.[1] ?? '')?.[1] ?? '?';
  const tasksOk = /Scheduled tasks (.+)$/.exec(regRow(/^Software updaters/)?.[1] ?? '')?.[1] ?? '';
  const routine = (s: string) => (/probed every port/.test(s) && s.includes(scanner)) || (/scheduled task named (\S+)/.exec(s) ? tasksOk.includes(/scheduled task named (\S+)/.exec(s)![1]) : false)
    || (/^The account adm\.\S+ opened an RDP session from JMP-01$/.test(s)) || /^OneDrive synced/.test(s);
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const techOf = (s: string) => { const id = KEYWORDS.find(([re]) => re.test(s))?.[1]; if (!id) problems.push(`no technique reads from: ${s}`); return id ?? ''; };
  const events = A.lines.map((l) => ({ t: Date.parse(l.slice(0, 20)), text: l.split(/\s{2,}/).slice(3).join('  ') })).filter((e) => !routine(e.text.replace(/ \(still in progress\)$/, '')) && KEYWORDS.some(([re]) => re.test(e.text)));
  const active = events.filter((e) => e.text.endsWith('(still in progress)'));
  if (active.length !== 1) problems.push('expected one active event');
  // Which exercise? The one the prompt names.
  const vt = t('verdict');
  const exId = /could be (RT-\d+)/.exec(vt?.prompt ?? '')?.[1] ?? '';
  const ex = regRow(new RegExp(`^${exId} `));
  let verdict: 'yes' | 'ended' | 'c2' | 'scope' | 'unknown' = 'unknown';
  if (ex) {
    const [from, to] = ex[2].split(' to ').map((d) => Date.parse(d));
    const c2 = /C2 (\S+)$/.exec(ex[1])?.[1];
    const seenC2 = /HTTPS requests to (\S+) every/.exec(events.find((e) => /every \d+ seconds/.test(e.text))?.text ?? '')?.[1];
    const inWindow = events.every((e) => e.t >= from && e.t < to + 86_400_000);
    const fsExcluded = /FS-01 is excluded/.test(ex[3]);
    verdict = !inWindow ? 'ended' : !c2 ? 'unknown' : c2 !== seenC2 ? 'c2' : fsExcluded ? 'scope' : 'yes';
  } else problems.push('verdict: exercise not in the register');
  if (vt) { const want = VERDICT[verdict]; const op = vt.options.find((x) => x.text === want); if (op) keys.verdict = { ids: [op.id] }; else problems.push(`verdict: no option "${want}"`); }
  const gt = t('gap');
  if (gt) { if (verdict !== 'unknown') problems.push('gap: the register settles it'); const stop = regRow(/^Exercise stop rule/); const op = gt.options.find((x) => x.text === GAP.real); if (stop && op) keys.gap = { ids: [op.id] }; else problems.push('gap: no stop rule'); }
  const ta = t('tactic');
  if (ta) keys.tactic = { rows: Object.fromEntries((ta.rows ?? []).map((row) => {
    if (routine(row.label)) return [row.id, choiceByLabel(ta, ROUTINE) ?? '?'];
    const te = techOf(row.label); const tac = te === 'T1053.005' && /relaunch .* at logon/.test(row.label) ? 'TA0003' : te ? technique(te).tactics[0] : '';
    return [row.id, choiceByLabel(ta, tacticName(tac)) ?? '?'];
  })) };
  const te = t('technique');
  if (te) keys.technique = { rows: Object.fromEntries((te.rows ?? []).map((row) => { if (routine(row.label)) return [row.id, choiceByLabel(te, ROUTINE) ?? '?']; const id = techOf(row.label); return [row.id, te.options.find((x) => x.text.startsWith(`${id} `))?.id ?? '?']; })) };
  const kc = t('killchain');
  const phase = (s: string) => KILL_CHAIN.indexOf(KC_KEY.find(([re]) => re.test(s))?.[1] ?? ('?' as never));
  if (kc) keys.killchain = { ids: [...kc.options].sort((a, b) => phase(a.text) - phase(b.text)).map((x) => x.id) };
  const dm = t('diamond');
  if (dm) keys.diamond = { rows: Object.fromEntries((dm.rows ?? []).map((row) => [row.id, choiceByLabel(dm, VERTEX.find(([re]) => re.test(row.label))?.[1] ?? '') ?? '?'])) };
  const it = t('ioc');
  if (it && B && C) {
    const asOf = Date.parse(/as of (\d{4}-\d{2}-\d{2})/.exec(B.title)![1]);
    const local = new Set(C.lines.slice(2).map((l) => cells(l)[0]));
    const days = Number(/within (\d+) days/.exec(it.prompt)?.[1] ?? NaN);
    const act = B.lines.slice(2).map(cells).filter((c) => local.has(c[0]) && c[2] !== 'Low' && asOf - Date.parse(c[3]) <= days * 86_400_000).map((c) => c[0]);
    keys.ioc = { ids: it.options.filter((x) => act.includes(x.text)).map((x) => x.id) };
  }
  const pt = t('priority');
  if (pt) {
    const want = verdict === 'yes' ? pt.options.find((x) => /^None of them/.test(x.text)) : pt.options.find((x) => /(upload|encryption) of the rt-canary/.test(x.text) && (/uploaded/.test(active[0]?.text ?? '') ? /upload/ : /encryption/).test(x.text));
    if (want) keys.priority = { ids: [want.id] }; else problems.push('priority: no option');
  }
  return { keys, problems };
}

export const attackMap: PbqTemplate<Facts> = {
  id: 'intel-attack', version: 9, topic: 'intel', domain: 'Security Operations', name: 'ATT&CK, Kill Chain, Diamond Model and IOC matching: is it the red team?',
  concepts: ['attack-mapping', 'kill-chain', 'diamond-model', 'ioc-matching', 'alert-priority', 'false-positive-triage', 'collection-gap'],
  variants: ['exfil-ended', 'exfil-c2', 'exfil-scope', 'ransom-ended', 'ransom-c2', 'ransom-scope', 'exfil-benign', 'ransom-benign', 'exfil-gap', 'ransom-gap'], provides: [], accepts: ['compromised-host'],
  review3: true,
  drawFacts, build, solve,
};
