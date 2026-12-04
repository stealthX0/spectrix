/**
 * Intel 5: from a hunt hypothesis to a finding (objective 1.4: threat hunting, IoC collection, analysis and
 * application, focus areas; confidence and timeliness of indicators; review 3, phase 4). A hunt ran a broad query over
 * the last weeks; the analyst applies the team's indicator and approved-use register to the results. Three structures:
 *  - registry: Run key values created (the indicator is the path a Run key launches).
 *  - network: first-seen outbound destinations (the indicator is a domain).
 *  - account: local accounts created (the indicator is an account name).
 * Exhibit A is the hunt result table (time, host, address, value); Exhibit B is the EDR event table (which program was
 * behind each value). The reference is the register: indicators with their validity period, approved uses of
 * dual-use values with the program and an end date, and the data sources with how many days each keeps.
 * One host has a hit on a live indicator; another has a hit on an indicator that had expired before its hit (the
 * near miss). Kinds: found (no approved use names the value), offproc (an approved use names the value for another
 * program), lapsed (the approved use had ended before the hit), benign (the approved program, within its approval:
 * BN-1/BN-3), and at L3 gap (the EDR console keeps fewer days than the age of the hit, so the program is unknown: AN-1;
 * the archive fills it, AN-2). Indicator expiry and approvals are the register's (team conventions, no external facts).
 * Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, EXT_DOMAINS, FIRST, LAST, distinct } from '../../engines/pools';
import { day, drawBaseTime, dt, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Family = 'registry' | 'network' | 'account';
type Kind = 'found' | 'offproc' | 'lapsed' | 'benign' | 'gap';
interface Host { name: string; ip: string; user: string; proc: string }

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; offset: number;
  /** Hunt window and console retention, in days back from the hunt run. */
  window: number; keep: number;
  /** 0 the host with the live-indicator hit, 1 the host with the expired-indicator hit, then ordinary hosts. */
  hosts: Host[];
  /** The live indicator's value, the expired indicator's value, an approved-only common value, a live indicator not seen. */
  live: string; stale: string; common: string; unseen: string; others: string[];
  /** Days back from the run: the live hit, the expired hit. */
  dLive: number; dStale: number;
  /** Indicator validity (days back from the run; negative = after the run). */
  liveFrom: number; liveTo: number; staleFrom: number; staleTo: number;
  /** The program behind the live hit; the approved program for the live value (none in found); approval end. */
  proc: string; okProc: string; approvedUntil: number; commonProc: string; staleProc: string;
  refFirst: boolean;
}

const DAY = 24 * 60 * MIN;
const p2 = (n: number) => String(n).padStart(2, '0');
const ORGS = ['Calder Freight', 'Brightwater Credit Union', 'Hollis Manufacturing', 'Pinecrest University', 'Meridian Retail Group', 'Arcadia Software'];
const WS_PROCS = ['msedge.exe', 'outlook.exe', 'teams.exe', 'excel.exe'];

interface Fam {
  query: string; column: string; event: (v: string) => string; hypothesis: string;
  live: string[]; common: string[]; ok: string; bad: string[]; commonProc: string;
}
const FAMS: Record<Family, Fam> = {
  registry: {
    query: 'Run key values created', column: 'run key data', event: (v) => `Run key set: ${v}`,
    hypothesis: 'an intrusion set that persists through Run keys that launch remote-access tools',
    live: ['C:\\ProgramData\\RelayDesk\\rdesk.exe', 'C:\\ProgramData\\TetherView\\tview.exe', 'C:\\ProgramData\\NodeLink\\nlink.exe', 'C:\\ProgramData\\Farcast\\fcast.exe'],
    common: ['Tessaly\\PrintHub.exe', 'Quillon\\InvTray.exe', 'Nimbus\\SyncTray.exe', 'Obrecht\\RSTray.exe', 'Larchmont\\BkTray.exe', 'Vantor\\MonTray.exe', 'Kestrel\\LicTray.exe', 'Parcelbox\\BoxTray.exe', 'Halden\\VpnTray.exe', 'Corvid\\ScanTray.exe'].map((x) => `C:\\Program Files\\${x}`),
    ok: 'DeployAgent.exe', bad: ['powershell.exe', 'reg.exe', 'cmd.exe'], commonProc: 'PkgInstaller.exe',
  },
  network: {
    query: 'first-seen outbound destinations', column: 'destination', event: (v) => `connection to ${v}`,
    hypothesis: 'an intrusion set that reaches relay domains used by remote-access tools',
    live: [], common: [],
    ok: 'RelayDesk.exe', bad: ['rundll32.exe', 'powershell.exe', 'mshta.exe'], commonProc: 'BkAgentSvc.exe',
  },
  account: {
    query: 'local accounts created', column: 'new account', event: (v) => `account created: ${v}`,
    hypothesis: 'an intrusion set that creates local accounts with support-style names',
    live: ['support_adm', 'helpdesk_svc', 'it_remote', 'sysop_temp'],
    common: ['kiosk_user', 'lab_admin', 'scan_user', 'train_user', 'print_svc', 'backup_local', 'conf_room', 'av_display', 'test_local', 'field_tech'],
    ok: 'AcctProvision.exe', bad: ['net.exe', 'net1.exe', 'powershell.exe'], commonProc: 'KioskProvisioner.exe',
  },
};

function drawKind(f: Rng, level: Level): Kind {
  if (level === 1) return f.pick<Kind>(['found', 'offproc', 'lapsed']);
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['found', 0.3], ['offproc', 0.3], ['lapsed', 0.3]]);
  return f.weighted<Kind>([['benign', 0.16], ['gap', 0.26], ['found', 0.2], ['offproc', 0.19], ['lapsed', 0.19]]);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn = drawKind(f, level);
  const kind: Kind = core && drawn === 'benign' ? 'found' : drawn;
  const family = f.pick<Family>(['registry', 'network', 'account']);
  const fam = FAMS[family];
  const H = level === 1 ? 5 : level === 2 ? 6 : 7;
  const net = f.pick(['10.20.30', '10.40.12', '172.16.8', '192.168.50']);
  const names = distinct(H, () => (f.chance(0.3) ? `SRV-${f.pick(['APP', 'FS', 'OPS', 'DB'])}-${p2(f.int(1, 20))}` : `WS-${f.pick(['FIN', 'HR', 'OPS', 'ENG', 'SAL'])}-${String(f.int(1, 140)).padStart(3, '0')}`));
  const ips = distinct(H, () => `${net}.${f.int(10, 250)}`);
  const users = distinct(H, () => `${f.pick(FIRST)}.${f.pick(LAST)}`);
  const hosts: Host[] = names.map((name, i) => ({ name, ip: ips[i], user: users[i], proc: WS_PROCS[(i + f.int(0, 3)) % WS_PROCS.length] }));
  const liveVals = family === 'network' ? f.shuffle(EXT_DOMAINS.filter((_, i) => i % 3 === 2)).slice(0, 3) : f.shuffle(fam.live).slice(0, 3);
  const commons = family === 'network' ? f.shuffle(BENIGN_DOMAINS.slice(0, 10)) : f.shuffle(fam.common);
  const window = level === 1 ? 14 : level === 2 ? 21 : 30;
  const keep = kind === 'gap' ? f.pick([7, 10, 14]) : f.pick([30, 45, 60].filter((x) => x >= window));
  const dLive = kind === 'gap' ? f.int(keep + 3, window - 2) : f.int(2, window - 3);
  let dStale = f.int(2, window - 3);
  if (dStale === dLive) dStale = dLive > 2 ? dLive - 1 : dLive + 1;
  const staleTo = dStale + f.int(2, 20);
  const okProc = fam.ok;
  const bad = f.pick(fam.bad);
  const proc = kind === 'found' || kind === 'offproc' ? bad : okProc;
  return {
    family, kind, level, org: f.pick(ORGS), base: drawBaseTime(f), offset: level === 3 ? f.pick([60, 120, -300, -240, 330]) : 0,
    window, keep, hosts,
    live: liveVals[0], stale: liveVals[1], unseen: liveVals[2], common: commons[0], others: commons.slice(1),
    dLive, dStale,
    liveFrom: window + f.int(10, 60), liveTo: -f.int(20, 120),
    staleFrom: staleTo + f.int(40, 120), staleTo,
    proc, okProc, approvedUntil: kind === 'lapsed' ? dLive + f.int(2, 15) : -f.int(30, 200),
    commonProc: fam.commonProc, staleProc: f.pick(fam.bad.filter((x) => x !== bad)),
    refFirst: level >= 2 && f.chance(0.25),
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface ARow { t: number; seq: number; h: number; v: string; tag: 'live' | 'stale' | 'common' | 'noise' }
interface BRow { t: number; seq: number; h: number; cols: string[]; tag: 'actor' | 'stale' | 'common' | 'noise' }
interface Built { A: Artifact; B: Artifact; R: Artifact; aRows: ARow[]; bRows: BRow[]; rLine: (p: (c: string[]) => boolean) => number[] }

function exhibits(fa: Facts, n: Rng): Built {
  const fam = FAMS[fa.family];
  const run = fa.base;
  const back = (d: number) => run - d * DAY;
  const onDay = (d: number) => back(d) - n.int(1, 7 * 60) * MIN - n.int(0, 59) * SEC;
  let seq = 0;
  const aRows: ARow[] = [];
  const aRow = (t: number, h: number, v: string, tag: ARow['tag']) => aRows.push({ t, seq: seq++, h, v, tag });
  const tLive = onDay(fa.dLive);
  const tStale = onDay(fa.dStale);
  aRow(tLive, 0, fa.live, 'live');
  aRow(tStale, 1, fa.stale, 'stale');
  const H = fa.hosts.length;
  const commonHosts = n.shuffle(fa.hosts.map((_, i) => i).slice(2)).slice(0, Math.min(3, H - 2));
  const tCommon = commonHosts.map((h) => { const t = onDay(n.int(1, fa.window - 1)); aRow(t, h, fa.common, 'common'); return [h, t] as const; });
  const goalA = fa.level === 1 ? n.int(16, 20) : fa.level === 2 ? n.int(33, 40) : n.int(57, 65);
  // Each host shows a value at most once (a value is created or first seen once per host).
  const free = (h: number) => fa.others.filter((v) => !aRows.some((x) => x.h === h && x.v === v));
  const noise = (h: number) => { const c = free(h); if (c.length) aRow(onDay(n.int(1, fa.window - 1)), h, n.pick(c), 'noise'); };
  for (let h = 0; h < H; h++) for (let i = aRows.filter((x) => x.h === h).length; i < Math.floor(goalA / H); i++) noise(h);
  while (aRows.length < goalA && fa.hosts.some((_, h) => free(h).length)) { const open = fa.hosts.map((_, h) => h).filter((h) => free(h).length); noise(n.pick(open)); }
  aRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table', title: `Hunt results: ${fam.query} (run ${dt(run)} UTC, last ${fa.window} days, times UTC)`, source: 'Hunt query export',
    lines: table(['time', 'host', 'ip', fam.column], aRows.map((x) => [dt(x.t), fa.hosts[x.h].name, fa.hosts[x.h].ip, x.v])) };

  // Exhibit B: EDR events kept by the console (the last `keep` days, or the whole window).
  const from = back(Math.min(fa.keep, fa.window));
  const goalB = fa.level === 1 ? n.int(11, 13) : fa.level === 2 ? n.int(22, 27) : n.int(36, 42);
  const bRows: BRow[] = [];
  const bRow = (t: number, h: number, user: string, proc: string, event: string, tag: BRow['tag']) => bRows.push({ t, seq: seq++, h, cols: [fa.hosts[h].name, user, proc, event], tag });
  const kept = (t: number) => t >= from;
  if (kept(tLive)) bRow(tLive - n.int(1, 4) * SEC, 0, fa.family === 'network' ? fa.hosts[0].user : 'SYSTEM', fa.proc, fam.event(fa.live), 'actor');
  if (kept(tStale)) bRow(tStale - n.int(1, 4) * SEC, 1, fa.hosts[1].user, fa.staleProc, fam.event(fa.stale), 'stale');
  for (const [h, t] of tCommon) if (kept(t)) bRow(t - n.int(1, 4) * SEC, h, 'SYSTEM', fa.commonProc, fam.event(fa.common), 'common');
  // The approved program also runs elsewhere (and on the hit host in the found and offproc kinds), doing other work.
  bRow(onDay(n.int(1, Math.min(fa.keep, fa.window) - 1)), n.int(2, H - 1), 'SYSTEM', fa.okProc, 'process start', 'noise');
  const addB = (h: number) => {
    const host = fa.hosts[h];
    let t = onDay(n.int(0, Math.min(fa.keep, fa.window) - 1));
    if (h === 0 && Math.abs(t - tLive) < 2 * 60 * MIN) t -= 3 * 60 * MIN;
    const p = n.chance(0.7) ? host.proc : n.pick(WS_PROCS);
    bRow(t, h, host.user, p, n.pick(['process start', 'network connection', 'file write']), 'noise');
  };
  const per = Math.max(1, Math.floor(goalB / H));
  for (let h = 0; h < H; h++) for (let i = bRows.filter((x) => x.h === h).length; i < per; i++) addB(h);
  while (bRows.length < goalB) addB(n.int(0, H - 1));
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmt = (t: number) => (off ? iso(t, off) : dt(t));
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const B: Artifact = { id: logId, kind: 'table', title: `EDR console events on the hunted hosts (${zone})`, source: 'EDR console export',
    lines: table(['time', 'host', 'user', 'process', 'event'], bRows.map((x) => [fmt(x.t), ...x.cols])) };

  const range = (a: number, b: number) => `${day(back(a))} to ${day(back(b))}`;
  const ids = n.shuffle([11, 12, 13, 14, 15, 16, 17, 18, 19]).slice(0, 3).sort((a, b) => a - b);
  const rows: string[][] = [
    [`IND-${ids[0]}${n.int(0, 9)}`, 'indicator', fa.live, '-', range(fa.liveFrom, fa.liveTo)],
    [`IND-${ids[1]}${n.int(0, 9)}`, 'indicator', fa.stale, '-', range(fa.staleFrom, fa.staleTo)],
    [`IND-${ids[2]}${n.int(0, 9)}`, 'indicator', fa.unseen, '-', range(fa.window + n.int(5, 30), -n.int(20, 90))],
    [`APR-${n.int(20, 49)}`, 'approved use', fa.common, fa.commonProc, `until ${day(back(-n.int(60, 300)))}`],
    ['EDR console', 'data source', 'process events', '-', `keeps ${fa.keep} days`],
    ['EDR archive', 'data source', 'process events', '-', 'keeps 180 days'],
  ];
  if (fa.kind !== 'found') rows.push([`APR-${n.int(50, 79)}`, 'approved use', fa.live, fa.okProc, `until ${day(back(fa.approvedUntil))}`]);
  const R = referenceExhibit({ id: refId, title: 'Hunt register: indicators, approved uses and data sources', source: 'Threat intelligence team register', columns: ['Entry', 'Type', 'Value', 'Program', 'Valid or kept'], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, B, R, aRows, bRows, rLine };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  found: 'Finding: a live indicator was hit, and no approved use names that value',
  offproc: 'Finding: that value is approved, but only for another program than this',
  lapsed: 'Finding: the approved use of that value had already ended before the hit',
  benign: 'No finding: the approved program was behind it, inside its approval period',
  unknown: 'Inconclusive: no events are kept for that day, so no program can be named',
  expired: 'Finding: the hit on the indicator whose validity had ended before the hit date',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  none: 'No approved use in the register names the value of that hit',
  other: 'An approved use names the value, but for a different program',
  ended: 'An approved use names the value and program, but it had ended',
  covers: 'An approved use names the value and program, and it was current',
  unknown: 'The program is unknown: the console keeps too few days for it',
  expired: 'The indicator had expired, so the approved uses do not matter',
} as const;
type ScopeId = keyof typeof SCOPE;

const GAP_FILL = 'Restore the archived EDR events for that day and read the program';
const GAP_OTHER = {
  close: 'Close the hunt: no events kept for that day means nothing ran',
  escalate: 'Report a finding now: a missing day proves someone hid the program',
  widen: 'Extend the console’s retention so that later hunts see more days',
  rerun: 'Rerun the same hunt next month and compare the two result sets',
  reread: 'Read the program from Exhibit A, which records one for each hit',
} as const;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the approved use, and tune the hunt' },
  { id: 'escalate-contain', text: 'Escalate as an incident: contain the host and preserve the evidence' },
  { id: 'close-no-note', text: 'Close the alert without a note: one hit on one host is too few to matter' },
  { id: 'disable-rule', text: 'Disable the detection rule: the indicator matches approved software too' },
  { id: 'suppress-host', text: 'Suppress all hits from that host in hunts for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for the value to show up on more hosts' },
];
const NEXT_WHY: Record<string, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the approved use covers the value, the program and the date; record it and tune the hunt for that program only.' : 'Violates BN-3: nothing approves this hit, so closing would dismiss a live finding.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: the approved program inside its approval is not an incident; containing the host fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): a live indicator hit that no current approval covers is a finding: contain the host and preserve the evidence.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the register entry recorded.' : 'Violates BN-3: one quiet foothold is exactly what a hunt is for.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the approved program; dropping the indicator hides the next misuse.' : 'Violates BN-5: the approval does not cover this hit; dropping the indicator would hide it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: excluding the whole host hides unrelated activity; exclude only the approved program.' : 'Violates BN-5: excluding the host hides the finding on it.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains the hit; waiting adds nothing.' : 'Violates BN-3: waiting gives the foothold time; the evidence is enough to act.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-live', text: `An indicator in Exhibit ${r}, live on the day of the hit` },
  { id: 'cl-expired', text: `An indicator in Exhibit ${r} that had expired by the hit` },
  { id: 'cl-approved', text: `An approved use in Exhibit ${r}, not an indicator` },
  { id: 'cl-none', text: `Not in Exhibit ${r}` },
];

const RULE = 'rule HNT-6: a hit is a finding when its value matches an indicator that was live on the day of the hit, unless a current approved use names that value and the program behind it';
const INTROS = [
  `A hunt for %HYP% has finished. The team applies ${RULE}.`,
  `You review the results of a hunt for %HYP%, applying the team’s ${RULE}.`,
  `The hunt lead asks for a decision on a hunt for %HYP%. The team applies ${RULE}.`,
  `Your shift starts with the results of a hunt for %HYP%; the team applies ${RULE}.`,
];
const CONTEXTS = [
  '%ORG% keeps its indicators, the approved uses of dual-use tools and its data sources in Exhibit %R%, the authoritative and complete hunt register.',
  'At %ORG%, the threat intelligence team keeps the indicators with their validity, the approved uses and the retention of each data source in Exhibit %R%; it is authoritative and complete.',
  '%ORG% applies hunt results against Exhibit %R% only: indicators expire on the date it gives, and an approved use covers only the value and program it names. It is authoritative and complete.',
];
const TITLES = ['Hunt results: finding or not?', 'Apply the hunt register', 'From hypothesis to finding', 'HNT-6: indicators, expiry and approvals'];

/* ------------------------------------------------------------------------------------------------------------------ */
/* Build                                                                                                              */
/* ------------------------------------------------------------------------------------------------------------------ */

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const X = exhibits(fa, n);
  const { A, B, R, aRows, bRows } = X;
  const kind = fa.kind;
  const benign = kind === 'benign'; const gapK = kind === 'gap';
  const RI = R.id; const BI = B.id;
  const [h0, h1] = fa.hosts;
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const aLine = (pred: (x: ARow) => boolean) => aRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const liveA = aLine((x) => x.tag === 'live');
  const staleA = aLine((x) => x.tag === 'stale');
  const actB = bLine((x) => x.tag === 'actor');
  const liveRef = X.rLine((c) => c[1] === 'indicator' && c[2] === fa.live);
  const staleRef = X.rLine((c) => c[1] === 'indicator' && c[2] === fa.stale);
  const aprRef = X.rLine((c) => c[1] === 'approved use' && c[2] === fa.live);
  const anyApr = X.rLine((c) => c[1] === 'approved use');
  const keepRef = X.rLine((c) => c[1] === 'data source');
  const tag = { topic: 'intel' as const };
  const tasks: Task[] = [];
  const liveDay = day(fa.base - fa.dLive * DAY);
  const until = day(fa.base - fa.approvedUntil * DAY);

  // 1. verdict (anchor)
  const vKey: VerdictId = gapK ? 'unknown' : kind;
  const vWhy: Record<VerdictId, string> = {
    found: vKey === 'found' ? `Correct: ${fa.live} was a live indicator on ${liveDay}, and no approved use in Exhibit ${RI} names it.` : `An approved use in Exhibit ${RI} names ${fa.live}.`,
    offproc: vKey === 'offproc' ? `Correct: the approved use names ${fa.okProc} for ${fa.live}, but Exhibit ${BI} shows ${fa.proc} behind the hit.` : kind === 'found' ? `No approved use names ${fa.live} at all.` : gapK ? 'The program is unknown, so it cannot be compared with the approval.' : `Exhibit ${BI} shows ${fa.proc}, the program the approved use names.`,
    lapsed: vKey === 'lapsed' ? `Correct: the approved use for ${fa.live} and ${fa.okProc} ended ${until}, before the hit on ${liveDay}.` : kind === 'found' ? `There is no approval for ${fa.live} that could have ended.` : `The approved use runs until ${until}, after the hit.`,
    benign: vKey === 'benign' ? `Correct (BN-1, BN-3): Exhibit ${BI} shows ${fa.okProc}, and the approved use names it for ${fa.live} until ${until}.` : gapK ? 'Nothing shows the approved program: the console no longer keeps that day.' : kind === 'found' ? `Without an approved use, no program is cleared for ${fa.live}.` : kind === 'offproc' ? `Exhibit ${BI} shows ${fa.proc}, not ${fa.okProc}.` : `The approved use had ended ${until}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): the console keeps ${fa.keep} days and the hit is ${fa.dLive} days old, so no event names the program.` : `Exhibit ${BI} keeps the day of the hit and names the program.`,
    expired: `The hit on ${fa.stale} came after that indicator expired; it is not a match.`,
  };
  const vPl: VerdictId = benign ? 'lapsed' : kind === 'lapsed' ? 'benign' : kind === 'offproc' ? 'benign' : kind === 'found' ? 'offproc' : 'benign';
  const vRest: VerdictId[] = [vPl, ...n.shuffle((Object.keys(VERDICT) as VerdictId[]).filter((x) => x !== vKey && x !== vPl))];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'threat-hunting',
    prompt: 'Correlate the exhibits and apply the rule and the register. What is the outcome of the hunt?',
    options: cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] })), correct: `v-${vKey}`,
    rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-3'] : ['BN-3', 'BN-5'],
    reason: gapK ? `${h0.name} has a hit on ${fa.live}, live on ${liveDay}. An approved use names that value for ${fa.okProc} only, but the console keeps ${fa.keep} days and the hit is ${fa.dLive} days old, so the program behind it is unknown: report a gap.`
      : `${h0.name} has a hit on ${fa.live}, a live indicator on ${liveDay}. ${kind === 'found' ? `No approved use names it: a finding.` : kind === 'offproc' ? `The approved use names ${fa.okProc}; Exhibit ${BI} shows ${fa.proc}: a finding.` : kind === 'lapsed' ? `Exhibit ${BI} shows ${fa.okProc}, but its approved use ended ${until}: a finding.` : `Exhibit ${BI} shows ${fa.okProc}, approved for it until ${until}: no finding.`}`,
    takeaway: 'An indicator hit is a finding only while the indicator is live, and only an approval for the same value, program and date clears it.',
    hints: ['Find the hit whose value is a live indicator in the register.', `Read the program behind it in Exhibit ${BI}, then check the approved uses.`],
    evidence: [ev('A', liveA), ev(BI, gapK ? [] : actB), ev(RI, [...new Set([...liveRef, ...(kind === 'found' ? anyApr : aprRef), ...(gapK ? keepRef : [])])].sort((a, b) => a - b))].filter((e) => e.lines.length),
    plausible: [`v-${vPl}`] }, o));

  // 2. gap (L3 gap anchor 2)
  if (gapK) {
    const opts: Opt[] = [
      { id: 'g-fill', text: GAP_FILL, why: 'Correct (AN-2): the register says the archive keeps 180 days of the same process events, so it covers the day of the hit.' },
      { id: 'g-close', text: GAP_OTHER.close, why: 'Violates AN-1: events the console no longer keeps are unknown, not absent.' },
      { id: 'g-escalate', text: GAP_OTHER.escalate, why: 'Violates AN-3: retention explains the missing day; it is not evidence of tampering.' },
      { id: 'g-widen', text: GAP_OTHER.widen, why: 'Violates AN-2: that helps later hunts, but this hit can be settled now from the archive.' },
      { id: 'g-rerun', text: GAP_OTHER.rerun, why: 'Violates AN-2: a new run does not bring back the program for this hit; the archive does.' },
      { id: 'g-reread', text: GAP_OTHER.reread, why: 'Exhibit A records the time, host, address and value, not the program.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `The hit is older than Exhibit ${BI} goes back. What should the analyst do before deciding?`,
      options: cap(opts[0], opts.slice(1), 4), correct: 'g-fill',
      reason: `The console keeps ${fa.keep} days, and the hit on ${h0.name} is ${fa.dLive} days old, so Exhibit ${BI} cannot name the program. Exhibit ${RI} lists the EDR archive, which keeps 180 days of the same events: restore that day and apply the approved use.`,
      takeaway: 'Data older than a source’s retention is unknown, not absent; fill it from a source that still holds that period.',
      hints: [`Compare the age of the hit with the data sources in Exhibit ${RI}.`, 'Which listed source still holds that day?'],
      evidence: [ev('A', liveA), ev(RI, keepRef)], plausible: ['g-close', 'g-rerun'] }, o));
  }

  // 3. source (live) and 4. expiry (stale): the same host pool.
  const pool = [0, 1, ...n.shuffle(fa.hosts.map((_, i) => i).slice(2))];
  const hostWhy = (i: number, live: boolean) => i === 0 ? (live ? `Correct: ${h0.name} hit ${fa.live} on ${liveDay}, inside that indicator’s validity.` : `${h0.name} hit ${fa.live}, which was live on the day of its hit.`)
    : i === 1 ? (live ? `${h1.name} hit ${fa.stale} after that indicator had expired.` : `Correct: ${h1.name} hit ${fa.stale} after that indicator’s validity ended.`)
      : `${fa.hosts[i].name} has hits only on values that match no indicator.`;
  {
    const shown = pool.slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'source', exhibitRefs: ['A', RI], concept: 'threat-hunting',
      prompt: `Match Exhibit A against the indicators in Exhibit ${RI}. Which host has a hit that was live on its day?`,
      options: shown.map((i) => ({ id: i === 0 ? 's-key' : `s-${i}`, text: fa.hosts[i].name, why: hostWhy(i, true) })), correct: 's-key',
      reason: `Only ${h0.name}’s hit on ${fa.live} falls inside an indicator’s validity; ${h1.name}’s hit on ${fa.stale} came after that indicator expired.`,
      takeaway: 'Check the validity period of an indicator against the date of each hit.',
      hints: [`Find each value of Exhibit A among the indicators in Exhibit ${RI}.`, 'Compare the hit date with the validity period.'],
      evidence: [ev('A', [...liveA, ...staleA].sort((a, b) => a - b)), ev(RI, [...liveRef, ...staleRef].sort((a, b) => a - b))], plausible: ['s-1'] }, o));
    const shown2 = [1, 0, ...pool.slice(2)].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'expiry', exhibitRefs: ['A', RI], concept: 'ioc-matching',
      prompt: `Which host’s hit matches an indicator in Exhibit ${RI} that had already expired?`,
      options: shown2.map((i) => ({ id: i === 1 ? 'e-key' : `e-${i}`, text: fa.hosts[i].name, why: hostWhy(i, false) })), correct: 'e-key',
      reason: `${h1.name} hit ${fa.stale} on ${day(fa.base - fa.dStale * DAY)}; that indicator was valid only until ${day(fa.base - fa.staleTo * DAY)}.`,
      takeaway: 'An expired indicator no longer counts as a match: timeliness is part of an indicator’s confidence.',
      hints: [`Read the validity of each indicator in Exhibit ${RI}.`, 'Which hit came after the end date?'],
      evidence: [ev('A', staleA), ev(RI, staleRef)], plausible: ['e-0'] }, o));
  }

  // 5. scope (approved uses)
  const sKey: ScopeId = gapK ? 'unknown' : kind === 'found' ? 'none' : kind === 'offproc' ? 'other' : kind === 'lapsed' ? 'ended' : 'covers';
  {
    const sWhy: Record<ScopeId, string> = {
      none: sKey === 'none' ? `Correct: no approved use in Exhibit ${RI} names ${fa.live}.` : `An approved use names ${fa.live} for ${fa.okProc}.`,
      other: sKey === 'other' ? `Correct: the approved use names ${fa.okProc}; Exhibit ${BI} shows ${fa.proc}.` : kind === 'found' ? `No approved use names ${fa.live}.` : gapK ? 'The program is unknown, so nothing shows it differs.' : `Exhibit ${BI} shows ${fa.okProc}, the program the approval names.`,
      ended: sKey === 'ended' ? `Correct: the approved use ended ${until}, before the hit on ${liveDay}.` : kind === 'found' ? `There is no approved use for ${fa.live} that could have ended.` : `The approved use runs until ${until}.`,
      covers: sKey === 'covers' ? `Correct: ${fa.okProc} is the approved program for ${fa.live} until ${until}, and Exhibit ${BI} shows it.` : kind === 'found' ? `With no approved use for ${fa.live}, nothing covers the hit.` : kind === 'offproc' ? `Exhibit ${BI} shows ${fa.proc}, not ${fa.okProc}.` : kind === 'lapsed' ? `The approval ended ${until}.` : 'The program is unknown, so the approval cannot be confirmed.',
      unknown: sKey === 'unknown' ? `Correct (AN-1): the console keeps ${fa.keep} days; the hit is ${fa.dLive} days old.` : `Exhibit ${BI} keeps the day of the hit.`,
      expired: `${fa.live} was live on ${liveDay}; the expired indicator is ${fa.stale}.`,
    };
    const sRest = ([...(gapK ? ['covers', 'other'] : []), 'none', 'other', 'ended', 'covers', 'expired', ...(gapK ? [] : ['unknown'])] as ScopeId[]).filter((x, i, a) => x !== sKey && a.indexOf(x) === i);
    tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', BI, RI], concept: 'false-positive-triage', rules: ['BN-3', 'BN-5'],
      prompt: `Use Exhibit ${RI}. Which statement about the approved uses fits the live hit?`,
      options: cap(sKey, sRest, 4).map((id) => ({ id: `sc-${id}`, text: SCOPE[id], why: sWhy[id] })), correct: `sc-${sKey}`,
      reason: gapK ? `Exhibit ${RI} names ${fa.okProc} for ${fa.live}, but the console keeps ${fa.keep} days and the hit is ${fa.dLive} days old, so the program cannot be compared yet.`
        : kind === 'found' ? `No approved use in Exhibit ${RI} names ${fa.live}.` : `The approved use names ${fa.okProc} for ${fa.live} until ${until}; Exhibit ${BI} shows ${fa.proc} on ${liveDay}.`,
      takeaway: 'An approval covers one value, one program and a period; anything else is outside it.',
      hints: [`Find the approved uses in Exhibit ${RI} for the value of the live hit.`, `Compare the program and the date with Exhibit ${BI}.`],
      evidence: [ev('A', liveA), ev(BI, gapK ? [] : actB), ev(RI, gapK ? [...aprRef, ...keepRef].sort((a, b) => a - b) : kind === 'found' ? anyApr : aprRef)].filter((e) => e.lines.length),
      plausible: [sKey === 'none' ? 'sc-other' : sKey === 'other' ? 'sc-covers' : sKey === 'ended' ? 'sc-covers' : sKey === 'covers' ? 'sc-ended' : 'sc-covers'] }, o));
  }

  // 6. trace
  if (!gapK) {
    const procs = [...new Set(bRows.map((x) => x.cols[2]))].filter((p) => p !== fa.proc);
    const long = (p: string) => p.length >= fa.proc.length;
    const mixed = n.shuffle(procs);
    const pool2 = [...new Set([...(fa.okProc !== fa.proc ? [fa.okProc] : [fa.staleProc]), ...mixed.filter(long).slice(0, 1), ...mixed])].filter((p) => p !== fa.proc);
    const tWhy = (p: string) => p === fa.proc ? `Correct: Exhibit ${BI} shows ${p} on ${h0.name} at the time of the hit.`
      : p === fa.staleProc ? `${p} was behind the hit on ${h1.name}, not ${h0.name}.` : p === fa.okProc ? `${p} is the approved program, but it ${fa.kind === 'found' ? 'ran on another host' : 'was not behind this hit'}.`
        : `${p} did other work; it is not behind the hit.`;
    tasks.push(single({ ...tag, id: 'trace', exhibitRefs: ['A', BI], concept: 'log-correlation',
      prompt: `Join Exhibit A to Exhibit ${BI}. Which program was behind the live hit?`,
      options: cap(fa.proc, pool2, 4).map((t, i) => ({ id: i === 0 ? 't-key' : `t-${i}`, text: t, why: tWhy(t) })), correct: 't-key',
      reason: `Exhibit A gives the host and time of the hit; Exhibit ${BI} shows ${fa.proc} on ${h0.name} at that time${fa.offset ? ' (after converting to UTC)' : ''}.`,
      takeaway: 'Join on the host, the value and the time together.',
      hints: ['Note the host and time of the live hit in Exhibit A.', `Find the event for that value in Exhibit ${BI}.`],
      evidence: [ev('A', liveA), ev(BI, actB)], plausible: ['t-1'] }, o));
  }

  // 7. disposition
  if (!gapK) {
    const d = bestDisposition(NEXT.map((x) => x.id), { benign });
    const shown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication',
      prompt: `Use the exhibits and Exhibit ${RI}. What should the analyst do with this hit?`, options: shown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) })), correct: `n-${d.best}`,
      rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
      reason: benign ? `The approved use covers ${fa.live}, ${fa.okProc} and the date: close as a false positive with that entry as the reason, and tune the hunt for that program only.`
        : `A live indicator hit that no current approval covers is a finding: escalate, contain ${h0.name} and preserve the evidence.`,
      takeaway: benign ? 'Close benign hits with the evidence recorded, then tune narrowly.' : 'A hunt finding is handled like any confirmed alert: contain and investigate.',
      hints: [`Decide first whether Exhibit ${RI} approves the hit.`, 'Which option follows the triage rules for that outcome?'],
      evidence: [ev('A', liveA), ev(BI, actB), ev(RI, kind === 'found' ? liveRef : aprRef)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));
  }

  // 8. classify values
  const vals = [...new Set(aRows.map((x) => x.v))];
  const statusOf = (v: string) => v === fa.live ? 'cl-live' : v === fa.stale ? 'cl-expired' : v === fa.common ? 'cl-approved' : 'cl-none';
  const want = level === 1 ? 4 : level === 2 ? 5 : 6;
  const ordered = [fa.live, fa.stale, fa.common, ...n.shuffle(vals.filter((v) => v !== fa.live && v !== fa.stale && v !== fa.common))];
  const clRows = o.shuffle(ordered.slice(0, want));
  const clWhy = (v: string) => v === fa.live ? `${v} is an indicator in Exhibit ${RI}, valid on the day of its hit.` : v === fa.stale ? `${v} is an indicator in Exhibit ${RI}, but its validity ended before its hit.` : v === fa.common ? `Exhibit ${RI} lists ${v} as an approved use only.` : `Exhibit ${RI} does not list ${v}.`;
  const clRef = X.rLine((c) => clRows.includes(c[2]));
  const firstA = (v: string) => aLine((x) => x.v === v)[0];
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', RI], concept: 'ioc-matching',
    prompt: `Classify each value in Exhibit A by Exhibit ${RI} and the date of its hit.`, choices: CLASS_CHOICES(RI),
    rows: clRows.map((v, i) => ({ id: `row-${i}`, label: v, correct: statusOf(v), why: clWhy(v) })),
    reason: 'A hunt hit matters only when its value is an indicator that was live on the day of the hit; approved-only values and values the register does not list are not matches.',
    takeaway: 'Apply every indicator with its validity period: a match after expiry is not a match.',
    hints: [`Look each value up in Exhibit ${RI}.`, 'For indicators, compare the hit date with the validity period.'],
    evidence: [ev('A', clRows.map(firstA).filter((x) => x !== undefined).sort((a, b) => a - b)), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-expired'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%R%/g, RI).replace(/%HYP%/g, FAMS[fa.family].hypothesis);
  const ph = r.phrase;
  const verdictLine = gapK ? `${h0.name} hit the live indicator ${fa.live}, but the console no longer keeps that day, so the program is unknown until the archive fills the gap.`
    : benign ? `${h0.name}'s hit on ${fa.live} was made by ${fa.okProc} within its approved use: no finding.`
      : `${h0.name}'s hit on the live indicator ${fa.live} is a finding (${kind === 'found' ? 'no approved use' : kind === 'offproc' ? `${fa.proc}, not the approved ${fa.okProc}` : 'the approved use had ended'}).`;
  return {
    templateId: 'intel-hunt', title: ph.pick(TITLES), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS)),
    variant: kind, artifacts: fa.refFirst ? [A, R, B] : [A, B, R], tasks,
    walkthrough: [
      { text: `Match Exhibit A against the indicators: only ${h0.name}'s hit on ${fa.live} is inside a validity period; ${h1.name}'s hit on ${fa.stale} came after that indicator expired.`, evidenceRefs: [ev('A', [...liveA, ...staleA].sort((a, b) => a - b))] },
      { text: gapK ? `The console keeps ${fa.keep} days and the hit is ${fa.dLive} days old: report the gap and restore that day from the archive (AN-1, AN-2).` : `Join to Exhibit ${BI}: ${fa.proc} was behind the hit.`, evidenceRefs: gapK ? [ev(RI, keepRef)] : [ev(BI, actB)] },
      { text: gapK ? 'Do not decide until the program is known.' : `Apply the approved uses in Exhibit ${RI}: ${kind === 'found' ? 'none names the value' : kind === 'offproc' ? 'the approval names another program' : kind === 'lapsed' ? 'the approval had ended' : 'the approval covers the value, the program and the date'}.`, evidenceRefs: [ev(RI, kind === 'found' ? liveRef : aprRef)] },
      { text: 'Common traps: an expired indicator, an approval for another program or one that has ended, and treating days a source no longer keeps as clean.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined, verdict: verdictLine,
    },
    fingerprint: [`intel-hunt:${fa.family}:${kind}`, h0.name, String(fa.base)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Valid or kept'));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('process'));
  const A = seg.artifacts.find((a) => a !== R && a !== B);
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const inds = rRows.filter((c) => c[1] === 'indicator').map((c) => { const m = /^(\S+) to (\S+)$/.exec(c[4]); return { v: c[2], from: m?.[1] ?? '', to: m?.[2] ?? '' }; });
  const aprs = rRows.filter((c) => c[1] === 'approved use').map((c) => ({ v: c[2], proc: c[3], until: c[4].replace(/^until /, '') }));
  const keepM = rRows.find((c) => c[0] === 'EDR console')?.[4].match(/keeps (\d+) days/);
  if (!keepM) problems.push('no console retention in the register');
  const keep = Number(keepM?.[1] ?? 0);
  const runM = /run (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC/.exec(A.title);
  if (!runM) return { keys, problems: ['Exhibit A states no run time'] };
  const run = parseIso(`${runM[1].replace(' ', 'T')}Z`)!;
  const aRows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(`${c[0].replace(' ', 'T')}Z`)!, d: c[0].slice(0, 10), host: c[1], v: c[3] }));
  const match = (x: { d: string; v: string }) => inds.find((i) => i.v === x.v);
  const live = aRows.filter((x) => { const i = match(x); return i && i.from <= x.d && x.d <= i.to; });
  const stale = aRows.filter((x) => { const i = match(x); return i && x.d > i.to; });
  if (live.length !== 1) return { keys, problems: [`expected one live hit, found ${live.length}`] };
  if (stale.length !== 1) problems.push(`expected one expired hit, found ${stale.length}`);
  const hit = live[0];
  const bRows = B.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, host: c[1], proc: c[3], event: c[4] }));
  const behind = bRows.filter((x) => x.host === hit.host && x.event.endsWith(hit.v) && Math.abs(x.t - hit.t) <= 2 * MIN);
  const age = Math.floor((run - hit.t) / DAY);
  const gap = !behind.length && age > keep;
  if (!gap && behind.length !== 1) problems.push(`trace: ${behind.length} events behind the live hit`);
  const proc = behind[0]?.proc ?? '';
  const apr = aprs.find((x) => x.v === hit.v);
  const sId: ScopeId = gap ? 'unknown' : !apr ? 'none' : apr.proc !== proc ? 'other' : apr.until < hit.d ? 'ended' : 'covers';
  const vId: VerdictId = sId === 'unknown' ? 'unknown' : sId === 'none' ? 'found' : sId === 'other' ? 'offproc' : sId === 'ended' ? 'lapsed' : 'benign';
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  byText('source', hit.host);
  if (stale.length === 1) byText('expiry', stale[0].host);
  byText('scope', SCOPE[sId]);
  if (seg.tasks.some((x) => x.id === 'trace') && proc) byText('trace', proc);
  if (seg.tasks.some((x) => x.id === 'gap')) {
    if (gap && rRows.some((c) => c[1] === 'data source' && Number(/keeps (\d+) days/.exec(c[4])?.[1] ?? 0) > age)) byText('gap', GAP_FILL);
    else problems.push('gap: no source fills the hit day');
  }
  const next = seg.tasks.find((x) => x.id === 'next');
  if (next) {
    const acts = next.options.map((x) => ({ id: x.id, a: classifyTriage(x.text) }));
    if (acts.some((x) => !x.a)) problems.push('next: an option does not read as a disposition');
    const dd = bestDisposition(acts.flatMap((x) => (x.a ? [x.a] : [])), { benign: vId === 'benign' });
    const hitN = acts.filter((x) => x.a === dd.best);
    if (hitN.length === 1) keys.next = { ids: [hitN[0].id] }; else problems.push('next: rules do not give exactly one answer');
  }
  const cls = seg.tasks.find((x) => x.id === 'class');
  if (cls) keys.class = { rows: Object.fromEntries((cls.rows ?? []).map((row) => {
    const v = row.label;
    const rows = aRows.filter((x) => x.v === v);
    if (!rows.length) { problems.push(`class: ${v} not in Exhibit A`); return [row.id, '?']; }
    const ind = inds.find((x) => x.v === v);
    const i = ind ? (rows.some((x) => ind.from <= x.d && x.d <= ind.to) ? 0 : 1) : aprs.some((x) => x.v === v) ? 2 : 3;
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[i].text) ?? '?'];
  })) };
  return { keys, problems };
}

export const hunt: PbqTemplate<Facts> = {
  id: 'intel-hunt', version: 1, topic: 'intel', domain: 'Security Operations', name: 'Hunt results: live or expired indicators, approved uses and retention gaps',
  concepts: ['threat-hunting', 'indicator-lifecycle', 'ioc-matching', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'containment-vs-eradication'],
  variants: ['found', 'offproc', 'lapsed', 'benign', 'gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
