/**
 * Recon 4: scanning an OT segment (objective 2.1 critical infrastructure: OT, ICS, SCADA; special considerations for
 * scheduling, operations and sensitivity; passive vs active), three structures (review 3, phase 4):
 *  - plc: one source reaches several controllers on an industrial protocol port (Modbus/TCP, S7comm or EtherNet/IP).
 *  - hmi: one source reaches several operator HMIs over SMB.
 *  - remote: one source reaches several remote RTUs over DNP3.
 * Exhibit A is the OT network monitor's connection events; Exhibit B is the EDR process event table on the IT and
 * engineering hosts (which account and tool ran). The reference is the OT asset and scanner register: asset groups
 * with their subnet, port and whether active polling is allowed (fragile groups are passive monitoring only), the
 * approved scanners with host, account, tool and window, and a retired scanner. The rule in the intro counts assets
 * in the register's groups, so it cannot be applied without the register.
 * Kinds: plain (the source is no approved scanner), window (the approved scanner outside its window), group (the
 * approved scanner in its window, but the group it reached is passive only), benign (BN-1/BN-3), and at L3 gap (the
 * EDR upload paused during the scan: AN-1; the conduit firewall fills it, AN-2).
 * Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { FIRST, LAST, distinct } from '../../engines/pools';
import { drawBaseTime, dt, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Family = 'plc' | 'hmi' | 'remote';
type Kind = 'plain' | 'window' | 'group' | 'benign' | 'gap';
interface Host { name: string; ip: string; user: string; proc: string }
interface Group { entry: string; net: string; port: number; active: boolean; assets: string[] }
interface Scanner { entry: string; host: string; user: string; proc: string; win: [number, number] }

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; span: number; offset: number;
  /** 0 the scanning source, 1 an engineering host that talks to two controllers (near miss), then ordinary hosts. */
  hosts: Host[];
  /** 0 the group the scan reaches, 1 the historian group every host reads from, 2 another group. */
  groups: Group[];
  /** 0 the scanner entry the kinds turn on (lists host 0 except in plain), 1 a scanner for another host. */
  scanners: Scanner[];
  retired: { host: string; date: string };
  /** Assets of group 0 the scan reaches; the minute it starts. */
  hit: string[]; t0: number;
  actor: { user: string; proc: string };
  gap: boolean;
  refFirst: boolean;
}

const p2 = (n: number) => String(n).padStart(2, '0');
const mod = (m: number) => `${p2(Math.floor(m / 60))}:${p2(m % 60)}`;
const tod = (t: number) => Math.floor((t % 86_400_000) / 60_000);
const ORGS = ['Calder Water Authority', 'Hollis Manufacturing', 'Larkspur County Utilities', 'Meridian Foods', 'Northwind Energy', 'Arcadia Chemicals'];
/** Industrial and Windows service ports and the protocol names the monitor shows (B-ledger: IANA registry). */
const PROTO: Record<number, string> = { 502: 'Modbus/TCP', 102: 'S7comm', 44818: 'EtherNet/IP', 20000: 'DNP3', 445: 'SMB', 1433: 'MS-SQL' };
const G0: Record<Family, { entries: string[]; ports: number[] }> = {
  plc: { entries: ['Line 2 PLCs', 'Packaging PLCs', 'Mixer PLCs', 'Boiler PLCs'], ports: [502, 102, 44818] },
  hmi: { entries: ['Operator HMIs', 'Control room HMIs', 'Line HMIs'], ports: [445] },
  remote: { entries: ['Pump station RTUs', 'Substation RTUs', 'Reservoir RTUs'], ports: [20000] },
};
const ROGUE = ['pscan.exe', 'netprobe.exe', 'devfind.exe', 'ipwalk.exe'];
const WS_PROCS = ['msedge.exe', 'outlook.exe', 'excel.exe', 'teams.exe', 'winword.exe'];

function drawKind(f: Rng, level: Level): Kind {
  if (level === 1) return f.chance(0.5) ? 'plain' : 'window';
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['plain', 0.35], ['window', 0.25], ['group', 0.3]]);
  return f.weighted<Kind>([['benign', 0.16], ['gap', 0.26], ['plain', 0.22], ['window', 0.16], ['group', 0.2]]);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const family = f.pick<Family>(['plc', 'hmi', 'remote']);
  const drawn = drawKind(f, level);
  // A Mixed chain passes core facts: a benign segment cannot hand on a compromised host, so it is never drawn then.
  const kind: Kind = core && drawn === 'benign' ? 'plain' : drawn;
  const H = level === 1 ? 5 : level === 2 ? 6 : 7;
  const itNet = f.pick(['10.20.30', '10.40.12', '172.16.8', '192.168.50']);
  const otNets = distinct(3, () => `10.${f.int(50, 89)}.${f.int(1, 40)}`);
  const names = distinct(H + 3, () => (f.chance(0.4) ? `ENG-WS-${p2(f.int(1, 30))}` : `WS-OPS-${String(f.int(1, 140)).padStart(3, '0')}`));
  const ips = distinct(H, () => `${itNet}.${f.int(10, 250)}`);
  const users = distinct(H, () => `${f.pick(FIRST)}.${f.pick(LAST)}`);
  const wsProcs = f.shuffle(WS_PROCS);
  const hosts: Host[] = names.slice(0, H).map((name, i) => ({ name, ip: ips[i], user: users[i], proc: wsProcs[i % wsProcs.length] }));
  const elsewhere = names.slice(H, H + 3);
  const fam0 = G0[family];
  const otherFam = f.pick((['plc', 'hmi', 'remote'] as Family[]).filter((x) => x !== family));
  const assets = (net: string, k: number) => distinct(k, () => `${net}.${f.int(11, 60)}`);
  const kind0Active = kind === 'group' ? false : kind === 'plain' ? f.chance(0.5) : true;
  const groups: Group[] = [
    { entry: f.pick(fam0.entries), net: otNets[0], port: f.pick(fam0.ports), active: kind0Active, assets: assets(otNets[0], 7) },
    { entry: 'Historian servers', net: otNets[1], port: 1433, active: true, assets: assets(otNets[1], 2) },
    { entry: f.pick(G0[otherFam].entries), net: otNets[2], port: f.pick(G0[otherFam].ports), active: f.chance(0.5), assets: assets(otNets[2], 4) },
  ];
  const span = level === 1 ? 30 : level === 2 ? 45 : 60;
  const base = drawBaseTime(f);
  const t0 = Math.round(span * (0.35 + f.next() * 0.25));
  const hit = f.sample(groups[0].assets, level === 1 ? 3 : level === 2 ? f.int(3, 4) : f.int(4, 5));
  const aS = tod(base + t0 * MIN); const aE = tod(base + (t0 + 8) * MIN);
  const fl = (m: number) => Math.floor(m / 15) * 15;
  const ce = (m: number) => Math.ceil(m / 15) * 15;
  const win: [number, number] = kind === 'window' ? (() => { const e = fl(aS - f.int(10, 40)); return [e - f.int(4, 8) * 15, e] as [number, number]; })() : [fl(aS - f.int(20, 70)), ce(aE + f.int(20, 80))];
  const svc = f.pick(['svc_otinv', 'svc_otscan', 'svc_assetinv']);
  const scanners: Scanner[] = [
    { entry: 'OT asset inventory', host: kind === 'plain' ? f.pick([...elsewhere.slice(0, 2), hosts[2].name]) : hosts[0].name, user: svc, proc: 'OTInventory.exe', win },
    { entry: 'Vulnerability scanner', host: elsewhere[2], user: 'svc_scan', proc: 'ScanAgent.exe', win: [f.pick([60, 120, 1260]), 0] },
  ];
  scanners[1].win = [scanners[1].win[0], scanners[1].win[0] + f.pick([90, 120, 150])];
  const actor = kind === 'plain' ? { user: hosts[0].user, proc: f.pick(ROGUE) } : { user: svc, proc: 'OTInventory.exe' };
  return {
    family, kind, level, org: f.pick(ORGS), base, span, offset: level === 3 ? f.pick([60, 120, -300, -240, 330]) : 0,
    hosts, groups, scanners, retired: { host: elsewhere[1], date: `2024-${p2(f.int(1, 12))}-${p2(f.int(1, 28))}` }, hit, t0, actor,
    gap: kind === 'gap', refFirst: level >= 2 && f.chance(0.25),
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface ARow { t: number; seq: number; h: number; cols: string[]; tag: 'scan' | 'near' | 'noise' }
interface BRow { t: number; seq: number; h: number | null; cols: string[]; tag: 'actor' | 'noise' | 'pause' }
interface Built { A: Artifact; B: Artifact; R: Artifact; aRows: ARow[]; bRows: BRow[]; rLine: (p: (c: string[]) => boolean) => number[] }

function exhibits(fa: Facts, n: Rng): Built {
  const at = (m: number) => fa.base + m * MIN;
  const T0 = at(fa.t0);
  let seq = 0;
  const between = (a: number, b: number) => a + n.int(0, Math.max(0, Math.floor((b - a) / SEC))) * SEC;
  const awayFrom = (lo: number, hi: number, a: number, b: number) => {
    const before = a - lo; const after = hi - b;
    return after > 0 && (before <= 0 || n.chance(after / (before + after))) ? between(b, hi) : between(lo, Math.max(lo, a));
  };
  const [g0, g1] = fa.groups;
  const aRows: ARow[] = [];
  const aRow = (t: number, h: number, dst: string, port: number, event: string, tag: ARow['tag']): ARow =>
    ({ t, seq: seq++, h, cols: [fa.hosts[h].ip, dst, String(port), PROTO[port], event], tag });
  // The scan: one connection per asset, a read request on some, all within a few minutes.
  let tc = T0 + n.int(1, 20) * SEC;
  for (const a of fa.hit) {
    aRows.push(aRow(tc, 0, a, g0.port, 'new connection', 'scan'));
    tc += n.int(20, 75) * SEC;
  }
  const TE = tc;
  // The near miss: an engineering host that talks to two controllers of the same group, over the whole period.
  const pair = n.sample(g0.assets.filter((a) => !fa.hit.includes(a)).concat(fa.hit).slice(0, 4), 2);
  const nearN = fa.level === 1 ? 2 : 3;
  for (let i = 0; i < nearN; i++) aRows.push(aRow(between(at(1), at(fa.span - 1)), 1, pair[i % 2], g0.port, n.pick(['read request', 'new connection']), 'near'));
  const goalA = fa.level === 1 ? n.int(16, 20) : fa.level === 2 ? n.int(33, 40) : n.int(48, 56);
  const per = Math.floor(goalA / fa.hosts.length);
  // Everyone else reads from one historian; the scanning host's own reads stay clear of the scan.
  const hist = fa.hosts.map(() => n.pick(g1.assets));
  const addA = (h: number) => {
    const t = h === 0 ? awayFrom(at(0), at(fa.span), T0 - 12 * MIN, TE + 12 * MIN) : between(at(0), at(fa.span));
    aRows.push(aRow(t, h, h === 1 ? n.pick(pair) : hist[h], h === 1 ? g0.port : g1.port, n.pick(['read request', 'read request', 'new connection']), h === 1 ? 'near' : 'noise'));
  };
  for (let h = 0; h < fa.hosts.length; h++) for (let i = aRows.filter((x) => x.h === h).length; i < per + (h <= 1 ? 0 : n.int(0, 1)); i++) addA(h);
  while (aRows.length < goalA) addA(n.int(2, fa.hosts.length - 1));
  aRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table', title: 'OT network monitor, connection events (times UTC)', source: 'OT monitoring export',
    lines: table(['time', 'src', 'dst', 'dport', 'protocol', 'event'], aRows.map((x) => [dt(x.t), ...x.cols])) };

  // Exhibit B: EDR process events on the IT and engineering hosts.
  const goalB = fa.level === 1 ? n.int(11, 13) : fa.level === 2 ? n.int(22, 27) : n.int(30, 36);
  const perB = Math.max(1, Math.floor(goalB / fa.hosts.length));
  const B0: BRow[] = [];
  const bRow = (t: number, h: number, user: string, proc: string, event: string, tag: BRow['tag']): BRow => ({ t, seq: seq++, h, cols: [fa.hosts[h].name, fa.hosts[h].ip, user, proc, event], tag });
  const nAct = fa.level === 1 ? 1 : 2;
  for (let i = 0; i < nAct; i++) B0.push(bRow(i === 0 ? T0 - n.int(5, 40) * SEC : between(T0 + 20 * SEC, TE), 0, fa.actor.user, fa.actor.proc, i === 0 ? 'process start' : 'network connections', 'actor'));
  const other = n.int(2, fa.hosts.length - 1);
  B0.push(bRow(between(at(0), at(fa.span)), other, fa.hosts[other].user, fa.hosts[other].proc, 'network connections', 'noise'));
  // The near-miss host runs its vendor tool.
  B0.push(bRow(between(at(0), at(fa.span)), 1, fa.hosts[1].user, 'VendorConfig.exe', 'network connections', 'noise'));
  const addB = (h: number) => {
    const t = h === 0 ? awayFrom(at(-4), at(fa.span + 2), T0 - 6 * MIN, TE + 4 * MIN) : between(at(-4), at(fa.span + 2));
    const host = fa.hosts[h];
    B0.push(bRow(t, h, host.user, n.chance(0.6) ? host.proc : n.pick(['msedge.exe', 'explorer.exe', 'onedrive.exe', 'svchost.exe']), n.pick(['process start', 'process start', 'file write', 'network connection']), 'noise'));
  };
  for (let h = 0; h < fa.hosts.length; h++) for (let i = B0.filter((x) => x.h === h).length; i < perB + (h === 0 ? 0 : n.int(0, 1)); i++) addB(h);
  while (B0.length < goalB) addB(n.int(1, fa.hosts.length - 1));
  let bRows = B0;
  if (fa.gap) {
    const ps = T0 - n.int(45, 100) * SEC; const pe = TE + n.int(20, 120) * SEC;
    bRows = B0.filter((x) => x.t < ps || x.t > pe);
    const mk = (t: number, text: string): BRow => ({ t, seq: seq++, h: null, cols: ['-', '-', '-', '-', text], tag: 'pause' });
    bRows.push(mk(ps, '[agent] event upload paused'), mk(pe, '[agent] event upload resumed'));
  }
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmt = (t: number) => (off ? iso(t, off) : dt(t));
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const B: Artifact = { id: logId, kind: 'table', title: `EDR process events, IT and engineering hosts (${zone})`, source: 'EDR console export',
    lines: table(['time', 'host', 'ip', 'user', 'process', 'event'], bRows.map((x) => [fmt(x.t), ...x.cols])) };

  const rows = [
    ...fa.groups.map((g) => [g.entry, 'asset group', `${g.net}.0/24`, String(g.port), g.active ? 'active polling by approved scanners' : 'passive monitoring only (crash history)', '-']),
    ...fa.scanners.map((s) => [s.entry, 'approved scanner', s.host, 'listed groups', `${s.proc} as ${s.user}`, `daily ${mod(s.win[0])}-${mod(s.win[1])}`]),
    ['Legacy asset discovery', `retired ${fa.retired.date}`, fa.retired.host, '-', 'decommissioned', '-'],
  ];
  const R = referenceExhibit({ id: refId, title: 'OT asset and scanner register (windows UTC)', source: 'OT engineering register', columns: ['Entry', 'Type', 'Subnet or host', 'Port', 'Detail', 'Window'], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, B, R, aRows, bRows, rLine };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  unlisted: 'No scanner entry covers the source host: treat the scan as hostile',
  unscoped: 'A listed scanner, but outside its window or on a passive-only group',
  approved: 'The approved scanner in its window, on a group that allows polling',
  unknown: 'The scanner and group match, but who ran the scan is still unknown',
  noise: 'Routine engineering traffic: the source polled its usual controllers',
  retired: 'A retired scanner: the register shows the source no longer scans',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  in: 'A listed scanner host, inside its window, on a group that allows polling',
  none: 'No approved scanner entry anywhere in the register lists this source host',
  window: 'A scanner entry lists this host, but the scan fell outside its daily window',
  group: 'The host and window match, but the group reached is passive monitoring only',
  retired: 'The source host is the host that the register lists as a retired scanner',
  ports: 'The scan used a port that the register does not list for the group it reached',
} as const;
type ScopeId = keyof typeof SCOPE;

const FOLLOW = {
  listed: 'The scan ran as the account and tool that its scanner entry lists',
  unlisted: 'The scan ran as an account and tool that no scanner entry lists',
  gap: 'The EDR upload paused during the scan, so who ran it is unknown',
  none: 'The EDR events show no activity on that host around the scan time',
  other: 'The EDR events show the scan ran from a host other than the source',
  normal: 'The EDR events show only the routine processes every host runs',
} as const;
type FollowId = keyof typeof FOLLOW;

const GAP_FILL = 'Pull the IT-to-OT conduit firewall log for the paused period';
const GAP_OTHER = {
  close: 'Close it as benign: no rows during the pause means nothing ran then',
  contain: 'Isolate the host now: a paused agent proves an intruder tampered',
  wait: 'Wait for the next scan from that host before deciding anything',
  tune: 'Add the host to the scanner entry again so that the alert stops',
  reread: 'Rebuild the paused rows from Exhibit A, which records the tool',
} as const;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the scanner entry, and tune the rule for it' },
  { id: 'escalate-contain', text: 'Escalate as an incident: isolate the source host and stop the scan' },
  { id: 'close-no-note', text: 'Close the alert without a note, because the controllers kept running' },
  { id: 'disable-rule', text: 'Disable the detection rule, because OT scans are mostly approved ones' },
  { id: 'suppress-host', text: 'Suppress all alerts from the source host for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for a second scan before taking action' },
];
const NEXT_WHY: Record<string, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the scanner entry covers the host, the window, the tool and a group that allows polling; record it and tune the rule for that scanner only.' : 'Violates BN-3: nothing approves this scan within its scope, so closing it would dismiss a live finding.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: the approved scanner on its listed host and group in its window is not an incident; isolating it breaks the inventory and fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): nothing approves this scan of the OT segment, so isolate the source host and stop it before a fragile device is disrupted.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the register entry recorded.' : 'Violates BN-3: the controllers surviving says nothing about who scanned them or why.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the approved scanner; disabling the rule blinds the plant to the next unapproved scan.' : 'Violates BN-5: this scan is a true finding; disabling the rule would hide it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every alert for the host hides unrelated activity; exclude only the approved scan.' : 'Violates BN-5: suppressing the host hides a source that is still scanning.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains the scan; waiting adds nothing.' : 'Violates BN-3: active scanning can disrupt OT devices; waiting for a second scan risks exactly that.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-fire-no', text: `Fired the rule; not a listed scanner in Exhibit ${r}` },
  { id: 'cl-fire-yes', text: `Fired the rule; a listed scanner in Exhibit ${r}` },
  { id: 'cl-quiet-yes', text: `Did not fire the rule; a listed scanner in Exhibit ${r}` },
  { id: 'cl-quiet-no', text: `Did not fire the rule; not a listed scanner in Exhibit ${r}` },
];

const RULE = (r: string) => `rule OT-5 fires when one source connects to 3 or more different assets in the asset groups of Exhibit ${r} within 10 minutes`;
const INTROS = [
  'The OT monitor raised an alert: %RULE%. It fired once in the last hour.',
  'An OT network alert needs triage: %RULE%; it fired on one source.',
  'Your shift starts with one open OT alert: %RULE%.',
  'The plant engineer asks for a second opinion on an alert: %RULE%.',
];
const CONTEXTS = [
  '%ORG% allows active scanning of its OT segment only through the register. Exhibit %R% is authoritative and complete: a scanner, tool, group or window not listed is not approved.',
  '%ORG% treats its controllers as fragile. Exhibit %R% is the authoritative, complete register of asset groups, what each tolerates, and the approved scanners.',
  'At %ORG%, OT engineering keeps the asset and scanner register (Exhibit %R%) authoritative and complete; anything outside an entry’s scope is not approved.',
];
const TITLES = ['OT scan alert', 'OT-5 alert: assets contacted', 'Scan traffic on the OT segment', 'OT scan: approved inventory or not?'];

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
  const s0 = fa.scanners[0]; const g0 = fa.groups[0];
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const aLine = (pred: (x: ARow) => boolean) => aRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const scanLines = aLine((x) => x.tag === 'scan');
  const scanEv = [scanLines[0], scanLines[scanLines.length - 1]];
  const nearEv = aLine((x) => x.tag === 'near').slice(0, 2);
  const actB = bLine((x) => x.tag === 'actor');
  const pauseB = bLine((x) => x.tag === 'pause');
  const nameLine = actB[0] ?? bLine((x) => x.h === 0)[0];
  const groupRef = X.rLine((c) => c[0] === g0.entry);
  const scannerRef = X.rLine((c) => c[1] === 'approved scanner');
  const entryRef = X.rLine((c) => c[1] === 'approved scanner' && c[2] === h0.name);
  const winTxt = (s: { win: [number, number] }) => `daily ${mod(s.win[0])}-${mod(s.win[1])}`;
  const actorTxt = `${fa.actor.user} via ${fa.actor.proc}`;
  const listedActor = `${s0.user} via ${s0.proc}`;
  const scannerHosts = fa.scanners.map((s) => s.host);
  const notListed = `Exhibit ${RI} lists ${scannerHosts.join(' and ')} as approved scanners; ${h0.name} is not one of them`;
  const proto = `${PROTO[g0.port]} (${g0.port})`;
  const scopeWhy = kind === 'window' ? `${h0.name} is the listed scanner, but only ${winTxt(s0)} UTC, and the scan came after that window`
    : kind === 'group' ? `${h0.name} is the listed scanner in its window, but ${g0.entry} (${g0.net}.0/24) is marked passive monitoring only` : '';
  const tag = { topic: 'recon' as const };
  const tasks: Task[] = [];

  // 1. verdict (anchor)
  const vKey: VerdictId = kind === 'plain' ? 'unlisted' : kind === 'window' || kind === 'group' ? 'unscoped' : benign ? 'approved' : 'unknown';
  const vWhy: Record<VerdictId, string> = {
    unlisted: vKey === 'unlisted' ? `Correct (BN-3): ${notListed}.` : `${h0.name} is the listed scanner host in Exhibit ${RI}; the question is whether this scan fits its entry.`,
    unscoped: vKey === 'unscoped' ? `Correct (BN-5): ${scopeWhy}.` : vKey === 'unlisted' ? 'No scanner entry lists the source host, so there is no entry whose scope the scan could fall outside.' : `The scan falls in the ${winTxt(s0)} UTC window, and ${g0.entry} allows active polling.`,
    approved: vKey === 'approved' ? `Correct (BN-1, BN-3): ${h0.name} is the listed scanner, the scan falls in its window, ${g0.entry} allows polling, and Exhibit ${BI} shows ${listedActor}.` : vKey === 'unknown' ? `The host, window and group match, but Exhibit ${BI} paused during the scan, so the tool and account cannot be checked.` : vKey === 'unlisted' ? `${h0.name} is in no scanner entry, so nothing approves the scan.` : `The approval does not cover this scan: ${scopeWhy}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${h0.name} is the listed scanner in its window on a group that allows polling, but Exhibit ${BI} paused during the scan and resumed after it, so who ran it is unknown.` : `Exhibit ${BI} has no pause during the scan; its rows already show who ran it.`,
    noise: `${h0.ip} reached ${fa.hit.length} different ${g0.entry} assets within minutes; the engineering host ${h1.ip} is the one that talks to the same two controllers all day.`,
    retired: `The retired entry is ${fa.retired.host}, not ${h0.name}.`,
  };
  const vPl: VerdictId = benign ? 'unscoped' : vKey === 'unscoped' || vKey === 'unknown' ? 'approved' : 'noise';
  const vRest: VerdictId[] = [vPl, ...n.shuffle((['unscoped', 'approved', 'unlisted', 'unknown', 'retired', 'noise'] as VerdictId[]).filter((x) => x !== vKey && x !== vPl))];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'ot-scanning',
    prompt: 'Correlate the exhibits. What is the best-supported verdict for this alert?',
    options: cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] })), correct: `v-${vKey}`,
    rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    reason: vKey === 'unlisted' ? `${h0.ip} (${h0.name}) reached ${fa.hit.length} ${g0.entry} assets over ${proto} within minutes. ${notListed}; under the complete-register statement the scan is not approved.`
      : vKey === 'unscoped' ? `${h0.ip} (${h0.name}) reached ${fa.hit.length} ${g0.entry} assets over ${proto}. ${scopeWhy[0].toUpperCase()}${scopeWhy.slice(1)}. An approval covers only its stated scope (BN-5).`
        : vKey === 'approved' ? `${h0.ip} (${h0.name}) polled ${g0.entry} inside the ${winTxt(s0)} UTC window of its scanner entry, the group allows active polling, and Exhibit ${BI} shows ${listedActor} behind it. Approved inventory inside its scope is a false positive for this rule.`
          : `${h0.name} is the listed scanner, in its window, on a group that allows polling, but the Exhibit ${BI} agent paused during the scan and resumed after. Without that period the tool cannot be checked: report it as a gap.`,
    takeaway: 'An OT scan is benign only when the register covers the host, the window, the tool and a group that tolerates active polling.',
    hints: [`Use the subnets in Exhibit ${RI} to count the assets each source reached in Exhibit A.`, `Look the source host up among the scanners in Exhibit ${RI}, then check the tool in Exhibit ${BI}.`],
    evidence: [ev('A', scanEv.slice(0, 1)), ev(BI, [...new Set([nameLine, ...(gapK ? pauseB : actB.slice(-1))])].sort((a, b) => a - b)), ev(RI, [...new Set([...(vKey === 'unlisted' ? scannerRef : entryRef), ...groupRef])].sort((a, b) => a - b))],
    plausible: [`v-${vPl}`] }, o));

  // 2. gap (L3 gap anchor 2)
  if (gapK) {
    const opts: Opt[] = [
      { id: 'g-fill', text: GAP_FILL, why: 'Correct (AN-2): the conduit firewall records every IT-to-OT connection for the same period, independently of the paused EDR upload.' },
      { id: 'g-close', text: GAP_OTHER.close, why: 'Violates AN-1: no rows while the agent was paused means nothing was collected, not that nothing ran.' },
      { id: 'g-contain', text: GAP_OTHER.contain, why: 'Violates AN-3: nothing shows who or what paused the agent; the most alarming explanation is not evidence, and BN-4 warns against containing the approved scanner.' },
      { id: 'g-wait', text: GAP_OTHER.wait, why: 'Violates AN-2: the gap can be filled now from an independent source; waiting leaves it open.' },
      { id: 'g-tune', text: GAP_OTHER.tune, why: `Violates BN-2: ${h0.name} is already the listed scanner; editing the register does not fill the gap.` },
      { id: 'g-reread', text: GAP_OTHER.reread, why: 'Exhibit A records connections by address and port only; it names no tool or account.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `Exhibit ${BI} paused around the scan. What should the analyst do before deciding the alert?`,
      options: cap(opts[0], opts.slice(1), 4), correct: 'g-fill',
      reason: `The rows where Exhibit ${BI} paused and resumed${fa.offset ? ' (convert its local times to UTC)' : ''} span the scan from ${h0.ip} in Exhibit A. ${h0.name} is the listed scanner in its window in Exhibit ${RI}, so only the tool and account are unknown; fill them from a source that recorded the same period.`,
      takeaway: 'Missing events during an outage are unknown, not absent; fill the gap from an independent source.',
      hints: [`Find the paused and resumed rows in Exhibit ${BI} and convert them to UTC.`, 'Which other source records IT-to-OT traffic for that period?'],
      evidence: [ev('A', scanEv.slice(0, 1)), ev(BI, pauseB), ev(RI, entryRef)], plausible: ['g-close', 'g-contain'] }, o));
  }

  // 3. source
  {
    const pool = [0, 1, ...n.shuffle(fa.hosts.map((_, i) => i).slice(2))];
    const why = (i: number) => i === 0 ? `Correct: ${h0.ip} reached ${fa.hit.length} different ${g0.entry} assets within minutes.`
      : i === 1 ? `${h1.ip} talks to the same two ${g0.entry} assets all day: two assets, one short of the rule.`
        : `${fa.hosts[i].ip} reads from one historian only.`;
    tasks.push(single({ ...tag, id: 'source', exhibitRefs: ['A', RI], concept: 'ot-scanning',
      prompt: 'Apply the rule in the scenario to Exhibit A. Which source address fired it?',
      options: pool.slice(0, nOpts(4)).map((i) => ({ id: i === 0 ? 's-key' : `s-${i}`, text: fa.hosts[i].ip, why: why(i) })), correct: 's-key',
      reason: `Only ${h0.ip} reached ${fa.hit.length} different assets in ${g0.entry} (${g0.net}.0/24) within 10 minutes; ${h1.ip} reaches the same group, but only two assets.`,
      takeaway: 'Count distinct assets in the register’s groups per source and time window, not rows.',
      hints: [`Note the subnets of the asset groups in Exhibit ${RI}.`, 'For each source in Exhibit A, count the different assets it reached within 10 minutes.'],
      evidence: [ev('A', [...scanEv, ...nearEv].sort((a, b) => a - b)), ev(RI, groupRef)], plausible: ['s-1'] }, o));
  }

  // 4. scope
  const sKey: ScopeId = kind === 'plain' ? 'none' : kind === 'window' ? 'window' : kind === 'group' ? 'group' : 'in';
  const sWhy: Record<ScopeId, string> = {
    in: sKey === 'in' ? `Correct: ${h0.name} is the listed scanner, the scan falls in its ${winTxt(s0)} UTC window, and ${g0.entry} allows active polling.` : sKey === 'none' ? `No scanner entry lists ${h0.name}.` : `${scopeWhy}.`,
    none: sKey === 'none' ? `Correct: ${notListed}.` : `Exhibit ${RI} lists ${h0.name} as the host of the ${s0.entry} entry.`,
    window: sKey === 'window' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? `${h0.name} is not a listed scanner, so there is no window to check.` : `The scan falls inside the ${winTxt(s0)} UTC window.`,
    group: sKey === 'group' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? `${h0.name} is not a listed scanner, so the group question does not arise.` : g0.active ? `${g0.entry} allows active polling by approved scanners.` : `${g0.entry} is passive only, but the window is the first thing that fails.`,
    retired: `The retired entry is ${fa.retired.host}, not ${h0.name}.`,
    ports: `Exhibit ${RI} lists port ${g0.port} for ${g0.entry}, the port the scan used.`,
  };
  const sRest = (['window', 'in', 'none', 'group', 'retired', 'ports'] as ScopeId[]).filter((x) => x !== sKey);
  tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', BI, RI], concept: 'ot-scanning', rules: ['BN-3', 'BN-5'],
    prompt: `Use Exhibit ${RI}. Which statement about this alert is accurate?`,
    options: cap(sKey, sRest, 4).map((id) => ({ id: `sc-${id}`, text: SCOPE[id], why: sWhy[id] })), correct: `sc-${sKey}`,
    reason: `Exhibit ${RI} is authoritative and complete. ${sKey === 'none' ? `${h0.name} appears in no scanner row of it, so nothing approves its scan.` : sKey === 'window' ? `The ${s0.entry} row allows ${h0.name} ${winTxt(s0)} UTC; the scan in Exhibit A starts after that window closes.` : sKey === 'group' ? `The ${s0.entry} row names ${h0.name} and its window spans the scan, but the ${g0.entry} row says passive monitoring only.` : `The ${s0.entry} row names ${h0.name}, its ${winTxt(s0)} UTC window spans the scan, and the ${g0.entry} row allows active polling.`}`,
    takeaway: 'An approval covers one scanner host, in its window, on groups that tolerate active polling; check all three.',
    hints: ['Read the source host, the scan times and the group it reached.', `Find the host among the scanners in Exhibit ${RI}, then read the group’s row.`],
    evidence: [ev('A', scanEv), ev(BI, [nameLine]), ev(RI, [...new Set([...(sKey === 'none' ? scannerRef : entryRef), ...groupRef])].sort((a, b) => a - b))], plausible: [sKey === 'in' ? 'sc-group' : sKey === 'none' ? 'sc-retired' : 'sc-in'] }, o));

  // 5. trace
  if (!gapK) {
    const pairs = [...new Set(bRows.filter((x) => x.tag !== 'pause').map((x) => `${x.cols[2]} via ${x.cols[3]}`))];
    const extra = [listedActor, `${s0.user} via ${fa.actor.proc}`, `${s0.user} via ${h0.proc}`, ...fa.scanners.map((x) => `${x.user} via ${x.proc}`), `${h0.user} via ${s0.proc}`, `${h0.user} via ${fa.actor.proc}`, `${h0.user} via ${h0.proc}`, `${h1.user} via VendorConfig.exe`];
    const seen = new Set([...bRows.flatMap((x) => [x.cols[2], x.cols[3]]), ...fa.scanners.flatMap((x) => [x.user, x.proc])]);
    const tPool = [actorTxt, ...n.shuffle([...new Set(extra)].filter((x) => x !== actorTxt && x.split(' via ').every((v) => seen.has(v)))), ...n.shuffle(pairs.filter((x) => x !== actorTxt))];
    const shapeOf = (t: string) => t.replace(/[A-Za-z]+/g, 'a').replace(/\d+/g, '9');
    const dedup = [...new Set(tPool)];
    const keyUser = actorTxt.split(' via ')[0];
    const mates = dedup.slice(1).filter((t) => t.split(' via ')[0] === keyUser).slice(0, 2);
    if (!mates.some((t) => shapeOf(t) === shapeOf(actorTxt))) { const m = dedup.slice(1).find((t) => shapeOf(t) === shapeOf(actorTxt)); if (m) mates.push(m); }
    const uniq = [actorTxt, ...mates, ...dedup.slice(1).filter((t) => !mates.includes(t))];
    const tWhy = (t: string) => t === actorTxt ? `Correct: the Exhibit ${BI} rows for ${h0.name} around the scan show ${t}.`
      : !pairs.includes(t) ? `No Exhibit ${BI} row shows ${t}.`
        : bRows.some((x) => x.h === 0 && `${x.cols[2]} via ${x.cols[3]}` === t) ? `${t} ran on ${h0.name}, but not around the scan.` : `${t} appears only on other hosts.`;
    tasks.push(single({ ...tag, id: 'trace', exhibitRefs: ['A', BI], concept: 'log-correlation',
      prompt: `Join Exhibit A to Exhibit ${BI}. Which account and tool on the source host ran the scan?`,
      options: cap(actorTxt, uniq.slice(1), 4).map((t, i) => ({ id: i === 0 ? 't-key' : `t-${i}`, text: t, why: tWhy(t) })), correct: 't-key',
      reason: `Exhibit A gives the source address and the scan times; the Exhibit ${BI} rows for ${h0.ip} around those times${fa.offset ? ' (after converting to UTC)' : ''} show ${actorTxt}.`,
      takeaway: 'Join on the host and the time together; what ran on the host at another time is not the scan.',
      hints: ['Note the source address and the scan times in Exhibit A.', `Filter Exhibit ${BI} on that address around those times.`],
      evidence: [ev('A', scanEv.slice(0, 1)), ev(BI, actB)], plausible: ['t-1'] }, o));
  }

  // 6. follow
  const fKey: FollowId = gapK ? 'gap' : kind === 'plain' ? 'unlisted' : 'listed';
  const fWhy: Record<FollowId, string> = {
    listed: fKey === 'listed' ? `Correct: Exhibit ${BI} shows ${listedActor}, which the ${s0.entry} entry lists.` : fKey === 'gap' ? `Exhibit ${BI} paused during the scan, so it cannot show the listed tool.` : `Exhibit ${BI} shows ${actorTxt}; the scanner entries list ${fa.scanners.map((s) => `${s.user} via ${s.proc}`).join(' and ')}.`,
    unlisted: fKey === 'unlisted' ? `Correct: Exhibit ${BI} shows ${actorTxt}, and no scanner entry in Exhibit ${RI} lists that pair.` : fKey === 'listed' ? `${listedActor} is the pair its entry lists.` : 'The tool is unknown during the pause, not unlisted.',
    gap: fKey === 'gap' ? `Correct (AN-1): the paused and resumed rows in Exhibit ${BI} span the scan.` : `Exhibit ${BI} has no pause around the scan.`,
    none: `Exhibit ${BI} has rows for ${h0.name} around the scan${gapK ? ' before the pause' : ''}.`,
    other: `The rows around the scan carry ${h0.ip}, the source address in Exhibit A.`,
    normal: gapK ? 'The paused period shows nothing at all, routine or not.' : `${actorTxt} runs on no other host in Exhibit ${BI}.`,
  };
  const fRest = (['listed', 'unlisted', 'gap', 'none', 'other', 'normal'] as FollowId[]).filter((x) => x !== fKey);
  tasks.push(single({ ...tag, id: 'follow', exhibitRefs: ['A', BI, RI], concept: 'ot-scanning', rules: gapK ? ['AN-1'] : ['BN-3'],
    prompt: `What does Exhibit ${BI} show about the scan, measured against Exhibit ${RI}?`,
    options: cap(fKey, fRest, 4).map((id) => ({ id: `f-${id}`, text: FOLLOW[id], why: fWhy[id] })), correct: `f-${fKey}`,
    reason: gapK ? `Exhibit ${BI} paused around the scan from ${h0.ip} and resumed only after it, so the tool is a collection gap (AN-1).`
      : fKey === 'listed' ? `The ${BI} rows for ${h0.name} around the scan show ${actorTxt}, the account and tool the ${s0.entry} entry lists.`
        : `The ${BI} rows for ${h0.name} around the scan show ${actorTxt}; Exhibit ${RI} lists only ${fa.scanners.map((s) => `${s.user} via ${s.proc}`).join(' and ')} for its scanners.`,
    takeaway: 'The tool matters in OT: an approved inventory tool polls gently; an ad-hoc scanner can crash a controller.',
    hints: [`Filter Exhibit ${BI} on the source host around the scan times.`, `Compare the account and tool with the scanner entries in Exhibit ${RI}.`],
    evidence: [ev('A', scanEv.slice(0, 1)), ev(BI, gapK ? pauseB : actB.slice(-1)), ev(RI, scannerRef)], plausible: [fKey === 'listed' ? 'f-unlisted' : 'f-listed'] }, o));

  // 7. disposition
  if (!gapK) {
    const d = bestDisposition(NEXT.map((x) => x.id), { benign });
    const shown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication',
      prompt: `Use the exhibits and Exhibit ${RI}. What should the analyst do with this alert?`, options: shown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) })), correct: `n-${d.best}`,
      rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
      reason: benign ? `The ${s0.entry} entry covers ${h0.name} in its window with ${listedActor}, on a group that allows polling: close as a false positive with that entry as the reason, and tune the rule for that scanner only.`
        : `${kind === 'plain' ? notListed : scopeWhy}. Nothing in the register covers the scan, so escalate it: isolate the source host and stop the scan.`,
      takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'An unapproved scan of fragile OT devices is stopped and escalated, not tuned away.',
      hints: [`Decide first whether Exhibit ${RI} covers the scan in its scope.`, 'Which option follows the triage rules for that verdict?'],
      evidence: [ev('A', scanEv.slice(0, 1)), ev(BI, [nameLine]), ev(RI, kind === 'plain' ? scannerRef : kind === 'group' ? [...new Set([...entryRef, ...groupRef])].sort((a, b) => a - b) : entryRef)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));
  }

  // 8. classify sources
  const firstLine = (h: number) => aLine((x) => x.h === h && (h === 0 ? x.tag === 'scan' : true))[0];
  const isScanner = (h: number) => scannerHosts.includes(fa.hosts[h].name);
  const clHosts = [0, 1, ...n.shuffle(fa.hosts.map((_, i) => i).slice(2))].slice(0, level === 1 ? 4 : level === 2 ? 5 : 6);
  if (kind === 'plain' && fa.hosts.some((h) => h.name === s0.host)) { const ti = fa.hosts.findIndex((h) => h.name === s0.host); if (!clHosts.includes(ti)) clHosts[clHosts.length - 1] = ti; }
  const clWhy = (h: number) => `${fa.hosts[h].name} ${h === 0 ? `reached ${fa.hit.length} assets within minutes` : h === 1 ? 'reached two assets, one short of the rule' : 'reached one historian only'}; ${isScanner(h) ? `Exhibit ${RI} lists it as a scanner` : 'no scanner entry lists it'}.`;
  const clRef = X.rLine((c) => c[1] === 'approved scanner' && clHosts.some((h) => fa.hosts[h].name === c[2]));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', BI, RI], concept: 'ot-scanning',
    prompt: `Classify each source address: did it fire the rule (Exhibit A), and is its host (Exhibit ${BI}) a scanner in Exhibit ${RI}?`, choices: CLASS_CHOICES(RI),
    rows: clHosts.map((h, i) => ({ id: `row-${i}`, label: fa.hosts[h].ip, correct: h === 0 ? (isScanner(0) ? 'cl-fire-yes' : 'cl-fire-no') : isScanner(h) ? 'cl-quiet-yes' : 'cl-quiet-no', why: clWhy(h) })),
    reason: `Firing is about distinct assets within 10 minutes; being a listed scanner is a separate question, and the window, group and tool still decide approval. ${isScanner(0) ? 'Here the source is a listed scanner host.' : 'Here the source is no listed scanner, which is what makes it the finding.'}`,
    takeaway: 'Two separate questions: does it meet the rule, and is it an approved scanner?',
    hints: [`Count the assets each source reached in Exhibit A, using the subnets in Exhibit ${RI}.`, `Look each host up among the scanners in Exhibit ${RI}.`],
    evidence: [ev('A', clHosts.map(firstLine).filter((x) => x !== undefined)), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-quiet-no'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%RULE%/g, RULE(RI)).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = benign ? `${h0.name} is the approved scanner; it polled ${g0.entry} in its window as ${listedActor}, and the group allows polling: a false positive.`
    : gapK ? `${h0.name} is the approved scanner in its window, but Exhibit ${BI} paused during the scan, so the tool is unknown until another source fills the gap.`
      : kind === 'plain' ? `${h0.name} is no approved scanner and reached ${fa.hit.length} ${g0.entry} assets as ${actorTxt}: an unapproved OT scan.`
        : `${h0.name} is the approved scanner, but the scan fell outside its ${kind === 'window' ? 'window' : 'allowed groups (passive monitoring only)'}: not approved.`;
  return {
    templateId: 'recon-ot', title: ph.pick(TITLES), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS)),
    variant: `${fa.family}-${kind}`, artifacts: fa.refFirst ? [A, R, B] : [A, B, R], tasks,
    walkthrough: [
      { text: `Use the subnets in Exhibit ${RI} on Exhibit A: only ${h0.ip} reached ${fa.hit.length} different ${g0.entry} assets within 10 minutes.`, evidenceRefs: [ev('A', scanEv.slice(0, 1))] },
      { text: `Look ${h0.name} up among the scanners in Exhibit ${RI}: ${kind === 'plain' ? 'no entry lists it' : kind === 'window' ? 'its window ended before the scan' : kind === 'group' ? 'its window covers the scan, but the group is passive only' : 'its entry covers the scan and the group allows polling'}.`, evidenceRefs: entryRef.length ? [ev(RI, entryRef)] : undefined },
      { text: gapK ? `Exhibit ${BI} paused during the scan: report the gap and fill it from the conduit firewall (AN-1, AN-2).` : `Exhibit ${BI} shows who ran it: ${actorTxt}${kind === 'plain' ? ', which no entry lists' : ', the listed tool'}.`, evidenceRefs: [ev(BI, gapK ? pauseB : actB.slice(-1))] },
      { text: 'Common traps: an engineering host that talks to two controllers all day, a retired scanner, a passive-only group, and a scanner outside its window.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined, verdict: verdictLine,
    },
    fingerprint: [`recon-ot:${fa.family}:${kind}`, h0.name, String(fa.base)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Detail'));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('process'));
  const A = seg.artifacts.find((a) => a !== R && a !== B);
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 6);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const rm = /connects to (\d+) or more different assets .* within (\d+) minutes/.exec(seg.intro);
  if (!rm) return { keys, problems: ['intro states no rule'] };
  const need = Number(rm[1]); const winMin = Number(rm[2]);
  const groups = rRows.filter((c) => c[1] === 'asset group').map((c) => ({ entry: c[0], net: c[2].replace(/\.0\/24$/, ''), port: c[3], active: /^active polling/.test(c[4]) }));
  const scanners = rRows.filter((c) => c[1] === 'approved scanner').map((c) => {
    const w = /^daily (\d\d):(\d\d)-(\d\d):(\d\d)$/.exec(c[5]); const a = /^(\S+) as (\S+)$/.exec(c[4]);
    return { host: c[2], proc: a?.[1] ?? '', user: a?.[2] ?? '', win: w ? [+w[1] * 60 + +w[2], +w[3] * 60 + +w[4]] : [0, -1] };
  });
  const ah = cells(A.lines[0]);
  const aRows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(`${c[0].replace(' ', 'T')}Z`)!, src: c[ah.indexOf('src')], dst: c[ah.indexOf('dst')] }));
  const groupOf = (ip: string) => groups.find((g) => ip.startsWith(`${g.net}.`));
  const inGroups = aRows.filter((x) => groupOf(x.dst));
  const best = new Map<string, { n: number; from: number; to: number }>();
  for (const x of inGroups) {
    const w = inGroups.filter((y) => y.src === x.src && y.t >= x.t && y.t < x.t + winMin * MIN);
    const d = new Set(w.map((y) => y.dst)).size;
    if (d > (best.get(x.src)?.n ?? 0)) best.set(x.src, { n: d, from: x.t, to: Math.max(...w.map((y) => y.t)) });
  }
  const firing = [...best.entries()].filter(([, v]) => v.n >= need);
  if (firing.length !== 1) return { keys, problems: [`expected one source to fire, found ${firing.length}`] };
  const [ip0, run] = firing[0];
  const T0 = run.from; const T1 = run.to;
  const reached = [...new Set(inGroups.filter((x) => x.src === ip0 && x.t >= T0 && x.t <= T1).map((x) => groupOf(x.dst)!.entry))];
  if (reached.length !== 1) problems.push(`scan reached ${reached.length} groups`);
  const G = groups.find((g) => g.entry === reached[0])!;
  const bh = cells(B.lines[0]);
  const bRows = B.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, c }));
  const pauses = bRows.filter((x) => /paused|resumed/.test(x.c[bh.indexOf('event')] ?? ''));
  const ps = pauses.length === 2 ? [pauses[0].t, pauses[1].t] : null;
  const gap = !!ps && ps[0] <= T1 && ps[1] >= T0;
  const name0 = bRows.find((x) => x.c[bh.indexOf('ip')] === ip0)?.c[bh.indexOf('host')];
  if (!name0) return { keys, problems: ['source host not in Exhibit B'] };
  const around = bRows.filter((x) => !pauses.includes(x) && x.c[bh.indexOf('ip')] === ip0 && x.t >= T0 - 5 * MIN && x.t <= T1 + 3 * MIN);
  const actors = [...new Set(around.map((x) => `${x.c[bh.indexOf('user')]} via ${x.c[bh.indexOf('process')]}`))];
  const E = scanners.find((s) => s.host === name0);
  const inWin = !!E && [T0, T1].every((t) => tod(t) >= E.win[0] && tod(t) <= E.win[1]);
  const listedActor = !!E && actors.length === 1 && actors[0] === `${E.user} via ${E.proc}`;
  if (!gap && actors.length !== 1) problems.push(`trace: ${actors.length} actors around the scan`);
  const vId: VerdictId = !E ? 'unlisted' : !inWin || !G.active ? 'unscoped' : gap ? 'unknown' : listedActor ? 'approved' : 'unscoped';
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  byText('source', ip0);
  byText('scope', SCOPE[!E ? 'none' : !inWin ? 'window' : !G.active ? 'group' : 'in']);
  if (seg.tasks.some((x) => x.id === 'trace') && actors.length === 1) byText('trace', actors[0]);
  byText('follow', FOLLOW[gap ? 'gap' : listedActor ? 'listed' : 'unlisted']);
  if (seg.tasks.some((x) => x.id === 'gap')) { if (gap) byText('gap', GAP_FILL); else problems.push('gap: no pause overlaps the scan'); }
  const next = seg.tasks.find((x) => x.id === 'next');
  if (next) {
    const acts = next.options.map((x) => ({ id: x.id, a: classifyTriage(x.text) }));
    if (acts.some((x) => !x.a)) problems.push('next: an option does not read as a disposition');
    const dd = bestDisposition(acts.flatMap((x) => (x.a ? [x.a] : [])), { benign: vId === 'approved' });
    const hit = acts.filter((x) => x.a === dd.best);
    if (hit.length === 1) keys.next = { ids: [hit[0].id] }; else problems.push('next: rules do not give exactly one answer');
  }
  const cls = seg.tasks.find((x) => x.id === 'class');
  if (cls) keys.class = { rows: Object.fromEntries((cls.rows ?? []).map((row) => {
    const ip = row.label;
    const h = bRows.find((x) => x.c[bh.indexOf('ip')] === ip)?.c[bh.indexOf('host')];
    if (!h) { problems.push(`class: no host for ${ip}`); return [row.id, '?']; }
    const fire = ip === ip0;
    const sc = scanners.some((s) => s.host === h);
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[fire ? (sc ? 1 : 0) : sc ? 2 : 3].text) ?? '?'];
  })) };
  return { keys, problems };
}

export const otScan: PbqTemplate<Facts> = {
  id: 'recon-ot', version: 1, topic: 'recon', domain: 'Vulnerability Management', name: 'OT segment scans: approved inventory, wrong window or fragile group',
  concepts: ['ot-scanning', 'active-passive', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'containment-vs-eradication'],
  variants: ['plc-plain', 'plc-window', 'plc-group', 'plc-benign', 'plc-gap', 'hmi-plain', 'hmi-window', 'hmi-group', 'hmi-benign', 'hmi-gap', 'remote-plain', 'remote-window', 'remote-group', 'remote-benign', 'remote-gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
