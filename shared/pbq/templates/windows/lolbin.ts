/**
 * Windows 5: living-off-the-land binaries (objective 1.2/1.3: unusual processes and network activity; ATT&CK T1105
 * Ingress Tool Transfer, T1197 BITS Jobs, T1218.005 Mshta), three structures (review 3, phase 4):
 *  - certutil: certutil.exe fetches a file (T1105; certutil also decodes, T1140).
 *  - bits: bitsadmin.exe queues a download (T1197).
 *  - mshta: mshta.exe loads a remote HTA page (T1218.005).
 * Exhibit A is the EDR event table on the hosts (process starts and network connections, which name no destination:
 * every connection goes to the proxy); Exhibit B is the proxy log (which URL each client fetched). The reference is the
 * watched-binary and approved-use register: the watched binaries, the approved uses with host, binary, destination
 * and window, and a retired use. The rule in the intro fires on the watched list, so it cannot be applied without it.
 * Kinds: plain (no approved use lists the host and binary), window (the approved use outside its window), dest (the
 * approved use in its window, but the proxy shows a destination its entry does not list), benign (BN-1/BN-3), and at
 * L3 gap (the proxy log paused during the connection: AN-1; the DNS resolver log fills it, AN-2).
 * Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, EXT_DOMAINS, FIRST, LAST, distinct } from '../../engines/pools';
import { drawBaseTime, dt, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Family = 'certutil' | 'bits' | 'mshta';
type Kind = 'plain' | 'window' | 'dest' | 'benign' | 'gap';
interface Host { name: string; ip: string; user: string; proc: string }
interface Use { entry: string; host: string; bin: string; domain: string; win: [number, number] }

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; span: number; offset: number;
  /** 0 the host whose watched binary connects, 1 a host that runs a watched binary without a connection (near miss), then ordinary hosts. */
  hosts: Host[];
  bin: string;
  /** 0 the approved use the kinds turn on (lists host 0 and the binary except in plain), 1 a use for another host. */
  uses: Use[];
  retired: { host: string; date: string; bin: string };
  /** Where the binary went; the minute it ran. */
  domain: string; path: string; t0: number;
  user: string;
  gap: boolean;
  refFirst: boolean;
}

const p2 = (n: number) => String(n).padStart(2, '0');
const mod = (m: number) => `${p2(Math.floor(m / 60))}:${p2(m % 60)}`;
const tod = (t: number) => Math.floor((t % 86_400_000) / 60_000);
const ORGS = ['Calder Freight', 'Brightwater Credit Union', 'Hollis Manufacturing', 'Pinecrest University', 'Meridian Retail Group', 'Larkspur County Services'];
/** Watched binaries and the ATT&CK technique each is listed under (B-ledger: ATT&CK v20.1 pages). */
const WATCHED: Record<string, string> = { 'certutil.exe': 'T1105 Ingress Tool Transfer', 'bitsadmin.exe': 'T1197 BITS Jobs', 'mshta.exe': 'T1218.005 Mshta', 'regsvr32.exe': 'T1218.010 Regsvr32' };
const BIN: Record<Family, string> = { certutil: 'certutil.exe', bits: 'bitsadmin.exe', mshta: 'mshta.exe' };
const PATHS: Record<Family, string[]> = {
  certutil: ['/pki/issuing.crt', '/dl/update.cab', '/files/cert.cer', '/pki/chain.p7b'],
  bits: ['/dist/agent.msi', '/patch/kb-update.cab', '/pkg/client.zip', '/dist/setup.exe'],
  mshta: ['/apps/kiosk.hta', '/forms/request.hta', '/hr/menu.hta', '/tools/launch.hta'],
};
const USE: Record<Family, string[]> = { certutil: ['Certificate chain refresh', 'PKI client update'], bits: ['Patch staging', 'Agent distribution'], mshta: ['HR kiosk menu', 'Front desk forms app'] };
const WS_PROCS = ['msedge.exe', 'outlook.exe', 'excel.exe', 'teams.exe', 'winword.exe'];
const BROWSE = BENIGN_DOMAINS.slice(0, 10);

function drawKind(f: Rng, level: Level): Kind {
  if (level === 1) return f.chance(0.5) ? 'plain' : 'window';
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['plain', 0.35], ['window', 0.25], ['dest', 0.3]]);
  return f.weighted<Kind>([['benign', 0.16], ['gap', 0.26], ['plain', 0.22], ['window', 0.16], ['dest', 0.2]]);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const family = f.pick<Family>(['certutil', 'bits', 'mshta']);
  const drawn = drawKind(f, level);
  // A Mixed chain passes core facts: a benign segment cannot hand on a compromised host, so it is never drawn then.
  const kind: Kind = core && drawn === 'benign' ? 'plain' : drawn;
  const H = level === 1 ? 5 : level === 2 ? 6 : 7;
  const net = f.pick(['10.20.30', '10.40.12', '172.16.8', '192.168.50']);
  const names = distinct(H + 3, () => (f.chance(0.4) ? `SRV-${f.pick(['APP', 'OPS', 'PKI', 'DIST'])}-${p2(f.int(1, 20))}` : `WS-${f.pick(['FIN', 'HR', 'OPS', 'ENG', 'SAL'])}-${String(f.int(1, 140)).padStart(3, '0')}`));
  const ips = distinct(H, () => `${net}.${f.int(10, 250)}`);
  const users = distinct(H, () => `${f.pick(FIRST)}.${f.pick(LAST)}`);
  const wsProcs = f.shuffle(WS_PROCS);
  const hosts: Host[] = names.slice(0, H).map((name, i) => ({ name, ip: ips[i], user: users[i], proc: wsProcs[i % wsProcs.length] }));
  const elsewhere = names.slice(H, H + 3);
  const bin = BIN[family];
  const doms = f.shuffle([...EXT_DOMAINS.filter((_, i) => i % 3 === 0), ...BENIGN_DOMAINS.slice(10).filter((_, i) => i % 3 === 0)]).slice(0, 4);
  const span = level === 1 ? 30 : level === 2 ? 45 : 60;
  const base = drawBaseTime(f);
  const t0 = Math.round(span * (0.35 + f.next() * 0.3));
  const aS = tod(base + t0 * MIN); const aE = tod(base + (t0 + 3) * MIN);
  const fl = (m: number) => Math.floor(m / 15) * 15;
  const ce = (m: number) => Math.ceil(m / 15) * 15;
  const win: [number, number] = kind === 'window' ? (() => { const e = fl(aS - f.int(10, 40)); return [e - f.int(4, 8) * 15, e] as [number, number]; })() : [fl(aS - f.int(20, 70)), ce(aE + f.int(20, 80))];
  const otherFam = f.pick((['certutil', 'bits', 'mshta'] as Family[]).filter((x) => x !== family));
  const uses: Use[] = [
    { entry: f.pick(USE[family]), host: kind === 'plain' ? f.pick([elsewhere[0], hosts[2].name]) : hosts[0].name, bin, domain: doms[0], win },
    { entry: f.pick(USE[otherFam]), host: elsewhere[2], bin: BIN[otherFam], domain: doms[1], win: [0, 0] },
  ];
  const s1 = f.pick([60, 120, 1260]); uses[1].win = [s1, s1 + f.pick([90, 120, 150])];
  const domain = kind === 'dest' || kind === 'plain' ? doms[2] : doms[0];
  return {
    family, kind, level, org: f.pick(ORGS), base, span, offset: level === 3 ? f.pick([60, 120, -300, -240, 330]) : 0,
    hosts, bin, uses, retired: { host: elsewhere[1], date: `2024-${p2(f.int(1, 12))}-${p2(f.int(1, 28))}`, bin: f.pick(['regsvr32.exe', bin]) },
    domain, path: f.pick(PATHS[family]), t0, user: kind === 'plain' ? hosts[0].user : f.pick(['svc_deploy', 'svc_pki', 'svc_kiosk']),
    gap: kind === 'gap', refFirst: level >= 2 && f.chance(0.25),
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface ARow { t: number; seq: number; h: number; cols: string[]; tag: 'fire' | 'start' | 'near' | 'noise' }
interface BRow { t: number; seq: number; h: number | null; cols: string[]; url: string; tag: 'fetch' | 'noise' | 'pause' }
interface Built { A: Artifact; B: Artifact; R: Artifact; aRows: ARow[]; bRows: BRow[]; rLine: (p: (c: string[]) => boolean) => number[] }

function exhibits(fa: Facts, n: Rng): Built {
  const at = (m: number) => fa.base + m * MIN;
  const T0 = at(fa.t0) + n.int(1, 40) * SEC;
  let seq = 0;
  const between = (a: number, b: number) => a + n.int(0, Math.max(0, Math.floor((b - a) / SEC))) * SEC;
  const awayFrom = (lo: number, hi: number, a: number, b: number) => {
    const before = a - lo; const after = hi - b;
    return after > 0 && (before <= 0 || n.chance(after / (before + after))) ? between(b, hi) : between(lo, Math.max(lo, a));
  };
  const aRows: ARow[] = [];
  const aRow = (t: number, h: number, user: string, proc: string, event: string, tag: ARow['tag']) => aRows.push({ t, seq: seq++, h, cols: [fa.hosts[h].name, fa.hosts[h].ip, user, proc, event], tag });
  // The finding: the watched binary starts, then connects.
  aRow(T0 - n.int(2, 8) * SEC, 0, fa.user, fa.bin, 'process start', 'start');
  aRow(T0, 0, fa.user, fa.bin, 'network connection', 'fire');
  // The near miss: a host runs a watched binary locally (no connection).
  const nearBin = fa.family === 'certutil' ? 'certutil.exe' : n.pick(['certutil.exe', fa.bin]);
  const nearN = fa.level === 1 ? 2 : 3;
  for (let i = 0; i < nearN; i++) aRow(between(at(1), at(fa.span - 1)), 1, fa.hosts[1].user, nearBin, i === 0 ? 'process start' : 'file write', 'near');
  const goalA = fa.level === 1 ? n.int(16, 20) : fa.level === 2 ? n.int(33, 40) : n.int(50, 58);
  const per = Math.floor(goalA / fa.hosts.length);
  const addA = (h: number) => {
    const t = h === 0 ? awayFrom(at(0), at(fa.span), T0 - 8 * MIN, T0 + 6 * MIN) : between(at(0), at(fa.span));
    const host = fa.hosts[h];
    const proc = n.chance(0.6) ? host.proc : n.pick(['msedge.exe', 'explorer.exe', 'onedrive.exe', 'svchost.exe']);
    aRow(t, h, host.user, proc, n.pick(['process start', 'network connection', 'network connection', 'file write']), 'noise');
  };
  for (let h = 0; h < fa.hosts.length; h++) for (let i = aRows.filter((x) => x.h === h).length; i < per + (h <= 1 ? 0 : n.int(0, 1)); i++) addA(h);
  while (aRows.length < goalA) addA(n.int(2, fa.hosts.length - 1));
  aRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table', title: 'EDR events, servers and workstations (times UTC; outbound connections go to the proxy)', source: 'EDR console export',
    lines: table(['time', 'host', 'ip', 'user', 'process', 'event'], aRows.map((x) => [dt(x.t), ...x.cols])) };

  // Exhibit B: the proxy log, one row per request.
  const goalB = fa.level === 1 ? n.int(11, 13) : fa.level === 2 ? n.int(22, 27) : n.int(30, 36);
  const B0: BRow[] = [];
  const DL = n.shuffle(BENIGN_DOMAINS.slice(10).filter((x) => !fa.uses.some((u) => u.domain === x) && x !== fa.domain)).slice(0, 3);
  const bRow = (t: number, h: number, url: string, status: string, bytes: number, tag: BRow['tag']) => B0.push({ t, seq: seq++, h, url, cols: [fa.hosts[h].ip, 'GET', url, status, String(bytes)], tag });
  bRow(T0 + n.int(0, 1) * SEC, 0, `https://${fa.domain}${fa.path}`, '200', n.int(8, 900) * 100 + n.int(1, 99), 'fetch');
  // Browser traffic from every host, the finding host's own away from the fetch.
  const browse = (h: number) => {
    const t = h === 0 ? awayFrom(at(0), at(fa.span), T0 - 5 * MIN, T0 + 5 * MIN) : between(at(0), at(fa.span));
    const file = n.chance(0.4);
    const d = file ? n.pick(DL) : n.chance(0.85) ? n.pick(BROWSE) : n.pick([fa.uses[1].domain, n.pick(BROWSE)]);
    const path = file ? n.pick(PATHS[n.pick<Family>(['certutil', 'bits', 'mshta'])]) : n.pick(['/', '/index.html', '/news', '/login', '/static/app.js', '/api/v1/status']);
    bRow(t, h, `https://${d}${path}`, n.pick(['200', '200', '304']), n.int(4, 120) * 100 + n.int(1, 99), 'noise');
  };
  for (let h = 0; h < fa.hosts.length; h++) browse(h);
  while (B0.length < goalB) browse(n.int(0, fa.hosts.length - 1));
  let bRows = B0;
  if (fa.gap) {
    const ps = T0 - n.int(45, 140) * SEC; const pe = T0 + n.int(40, 160) * SEC;
    bRows = B0.filter((x) => x.t < ps || x.t > pe);
    while (bRows.length < goalB - 2) { const h = n.int(1, fa.hosts.length - 1); const t = awayFrom(at(0), at(fa.span), ps - MIN, pe + MIN); bRows.push({ t, seq: seq++, h, url: `https://${n.pick(BROWSE)}/`, cols: [fa.hosts[h].ip, 'GET', `https://${n.pick(BROWSE)}/`, '200', String(n.int(4, 120) * 100 + n.int(1, 99))], tag: 'noise' }); }
    const mk = (t: number, text: string): BRow => ({ t, seq: seq++, h: null, url: '', cols: ['-', '-', text, '-', '-'], tag: 'pause' });
    bRows.push(mk(ps, '[proxy] log upload paused'), mk(pe, '[proxy] log upload resumed'));
  }
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmt = (t: number) => (off ? iso(t, off) : dt(t));
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const B: Artifact = { id: logId, kind: 'table', title: `Web proxy log (${zone})`, source: 'Proxy log export',
    lines: table(['time', 'client', 'method', 'url', 'status', 'bytes'], bRows.map((x) => [fmt(x.t), ...x.cols])) };

  const watched = Object.entries(WATCHED).filter(([b]) => b === fa.bin || b === 'regsvr32.exe' || n.chance(0.5));
  const rows = [
    ...watched.map(([b, t]) => ['Watched binary', 'watched', b, t, '-']),
    ...fa.uses.map((u) => [u.entry, 'approved use', u.host, `${u.bin} to ${u.domain}`, `daily ${mod(u.win[0])}-${mod(u.win[1])}`]),
    ['Legacy software push', `retired ${fa.retired.date}`, fa.retired.host, `${fa.retired.bin}, decommissioned`, '-'],
  ];
  const R = referenceExhibit({ id: refId, title: 'Watched binaries and approved uses (windows UTC)', source: 'Endpoint engineering register', columns: ['Entry', 'Type', 'Host or binary', 'Detail', 'Window'], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, B, R, aRows, bRows, rLine };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  unlisted: 'No approved use covers the host and the binary: treat it as hostile',
  unscoped: 'A listed use, but outside its window or to an unlisted destination',
  approved: 'The approved use in its window, to the destination that it lists',
  unknown: 'The host, binary and window match, but the destination is unknown',
  noise: 'Routine browser traffic: the host visited the sites it always visits',
  retired: 'A retired use: the register shows that this host no longer runs it',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  in: 'An approved use covers this host, binary, window and destination',
  none: 'No approved use in the register lists this host with this binary',
  window: 'An approved use lists the host and binary, but its window closed',
  dest: 'The host, binary and window match, but not the destination',
  retired: 'The host is the one host that the register lists under a retired use',
  unwatched: 'The binary that connected is not on the watched list of the register',
} as const;
type ScopeId = keyof typeof SCOPE;

const FOLLOW = {
  listed: 'The proxy shows the binary fetched from its listed destination',
  unlisted: 'The proxy shows a fetch from a destination no approved use lists',
  gap: 'The proxy log paused at that time, so the fetched URL is unknown',
  none: 'The proxy shows no request at all from that host around that time',
  blocked: 'The proxy blocked the request, so the binary fetched nothing',
  browse: 'The proxy shows only the usual browser requests from that host',
} as const;
type FollowId = keyof typeof FOLLOW;

const GAP_FILL = 'Pull the DNS resolver log for that host for the paused period';
const GAP_OTHER = {
  close: 'Close it as benign: no proxy rows during the pause means no fetch',
  contain: 'Isolate the host now: a paused proxy log proves an intruder hid it',
  wait: 'Wait for the binary to connect again before deciding anything',
  tune: 'Add the destination to the approved use so that the alert stops',
  reread: 'Read the destination from Exhibit A, which records each address',
} as const;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the approved use, and tune the rule' },
  { id: 'escalate-contain', text: 'Escalate as an incident: isolate the host and collect the file' },
  { id: 'close-no-note', text: 'Close the alert without a note: these are signed Windows binaries' },
  { id: 'disable-rule', text: 'Disable the detection rule: admins run these binaries every day' },
  { id: 'suppress-host', text: 'Suppress all alerts from the host for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for a second connection first' },
];
const NEXT_WHY: Record<string, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the approved use covers the host, the binary, the window and the destination; record it and tune the rule for that use only.' : 'Violates BN-3: nothing approves this connection within its scope, so closing would dismiss a live finding.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: the approved use on its listed host, in its window, to its listed destination is not an incident; isolating the host fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): nothing approves this fetch, so isolate the host and collect what the binary wrote before it runs.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the register entry recorded.' : 'Violates BN-3: a signed binary is exactly what living-off-the-land abuse relies on; the signature says nothing about this use.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the approved use; disabling the rule hides the next abuse.' : 'Violates BN-5: this fetch is a true finding; disabling the rule would hide it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every alert for the host hides unrelated activity; exclude only the approved use.' : 'Violates BN-5: suppressing the host hides whatever runs next on it.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains the connection; waiting adds nothing.' : 'Violates BN-3: the file is already on the host; waiting gives it time to run.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-fire-no', text: `Fired the rule; no approved use for it in Exhibit ${r}` },
  { id: 'cl-fire-yes', text: `Fired the rule; an approved use for it in Exhibit ${r}` },
  { id: 'cl-quiet-yes', text: `Did not fire the rule; an approved use for it in Exhibit ${r}` },
  { id: 'cl-quiet-no', text: `Did not fire the rule; no approved use for it in Exhibit ${r}` },
];

const RULE = (r: string) => `rule LOL-2 fires when a binary on the watched list of Exhibit ${r} opens a network connection`;
const INTROS = [
  'The EDR raised an alert: %RULE%. It fired once in the last hour.',
  'An endpoint alert needs triage: %RULE%; it fired on one host.',
  'Your shift starts with one open endpoint alert: %RULE%.',
  'The endpoint team asks for a second opinion on an alert: %RULE%.',
];
const CONTEXTS = [
  '%ORG% allows watched binaries to reach the network only through the register. Exhibit %R% is authoritative and complete: a host, binary, destination or window not listed is not approved.',
  '%ORG% watches the Windows binaries attackers abuse. Exhibit %R% is the authoritative, complete register of watched binaries and their approved uses.',
  'At %ORG%, endpoint engineering keeps the watched-binary register (Exhibit %R%) authoritative and complete; anything outside an entry’s scope is not approved.',
];
const TITLES = ['Watched binary alert', 'LOL-2 alert: network connection', 'A Windows binary went online', 'Living off the land: approved use or not?'];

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
  const u0 = fa.uses[0];
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const aLine = (pred: (x: ARow) => boolean) => aRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const fireA = aLine((x) => x.tag === 'fire');
  const startA = aLine((x) => x.tag === 'start');
  const nearA = aLine((x) => x.tag === 'near').slice(0, 2);
  const fetchB = bLine((x) => x.tag === 'fetch');
  const pauseB = bLine((x) => x.tag === 'pause');
  const watchRef = X.rLine((c) => c[1] === 'watched' && c[2] === fa.bin);
  const useRef = X.rLine((c) => c[1] === 'approved use');
  const entryRef = X.rLine((c) => c[1] === 'approved use' && c[2] === h0.name);
  const winTxt = (u: Use) => `daily ${mod(u.win[0])}-${mod(u.win[1])}`;
  const url = `https://${fa.domain}${fa.path}`;
  const useHosts = fa.uses.map((u) => `${u.host} (${u.bin})`);
  const notListed = `Exhibit ${RI} lists approved uses only for ${useHosts.join(' and ')}; ${h0.name} with ${fa.bin} is not one of them`;
  const scopeWhy = kind === 'window' ? `${h0.name} has the ${u0.entry} use for ${fa.bin}, but only ${winTxt(u0)} UTC, and the connection came after that window`
    : kind === 'dest' ? `${h0.name} has the ${u0.entry} use for ${fa.bin} in its window, but Exhibit ${BI} shows it fetched from ${fa.domain}, and the entry lists ${u0.domain}` : '';
  const tag = { topic: 'windows' as const };
  const tasks: Task[] = [];

  // 1. verdict (anchor)
  const vKey: VerdictId = kind === 'plain' ? 'unlisted' : kind === 'window' || kind === 'dest' ? 'unscoped' : benign ? 'approved' : 'unknown';
  const vWhy: Record<VerdictId, string> = {
    unlisted: vKey === 'unlisted' ? `Correct (BN-3): ${notListed}.` : `Exhibit ${RI} lists ${h0.name} with ${fa.bin} under ${u0.entry}; the question is whether this connection fits it.`,
    unscoped: vKey === 'unscoped' ? `Correct (BN-5): ${scopeWhy}.` : vKey === 'unlisted' ? 'No approved use lists the host with this binary, so there is no entry whose scope it could fall outside.' : `The connection falls in the ${winTxt(u0)} UTC window${gapK ? '' : `, to ${u0.domain}`}.`,
    approved: vKey === 'approved' ? `Correct (BN-1, BN-3): ${h0.name} has the ${u0.entry} use for ${fa.bin}, the connection falls in its window, and Exhibit ${BI} shows the fetch from ${u0.domain}.` : vKey === 'unknown' ? `The host, binary and window match, but Exhibit ${BI} paused during the connection, so the destination cannot be checked.` : vKey === 'unlisted' ? `${h0.name} has no approved use for ${fa.bin}, so nothing approves it.` : `The approval does not cover this connection: ${scopeWhy}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${h0.name} has the ${u0.entry} use for ${fa.bin} in its window, but Exhibit ${BI} paused during the connection and resumed after it, so the destination is unknown.` : `Exhibit ${BI} has no pause around the connection; its rows already show the URL.`,
    noise: `${fa.bin} is on the watched list in Exhibit ${RI}, and Exhibit A shows it opening a connection on ${h0.name}; browser traffic does not fire the rule.`,
    retired: `The retired entry is ${fa.retired.host}, not ${h0.name}.`,
  };
  const vPl: VerdictId = benign ? 'unscoped' : vKey === 'unscoped' || vKey === 'unknown' ? 'approved' : 'noise';
  const vRest: VerdictId[] = [vPl, ...n.shuffle((['unscoped', 'approved', 'unlisted', 'unknown', 'retired', 'noise'] as VerdictId[]).filter((x) => x !== vKey && x !== vPl))];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'lolbins',
    prompt: 'Correlate the exhibits. What is the best-supported verdict for this alert?',
    options: cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] })), correct: `v-${vKey}`,
    rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    reason: vKey === 'unlisted' ? `${fa.bin} on ${h0.name} (${h0.ip}) opened a network connection and fetched ${url}. ${notListed}; under the complete-register statement it is not approved.`
      : vKey === 'unscoped' ? `${fa.bin} on ${h0.name} (${h0.ip}) opened a network connection. ${scopeWhy[0].toUpperCase()}${scopeWhy.slice(1)}. An approval covers only its stated scope (BN-5).`
        : vKey === 'approved' ? `${fa.bin} on ${h0.name} (${h0.ip}) connected inside the ${winTxt(u0)} UTC window of the ${u0.entry} use, and Exhibit ${BI} shows the fetch from ${u0.domain}, its listed destination. An approved use inside its scope is a false positive for this rule.`
          : `${h0.name} has the ${u0.entry} use for ${fa.bin} in its window, but the proxy log paused during the connection and resumed after it. Without that period the destination cannot be checked: report it as a gap.`,
    takeaway: 'A watched binary going online is benign only when the register covers the host, the binary, the window and the destination.',
    hints: [`Find the watched binary's connection in Exhibit A using the list in Exhibit ${RI}.`, `Look the host and binary up among the approved uses, then check the URL in Exhibit ${BI}.`],
    evidence: [ev('A', fireA), ev(BI, gapK ? pauseB : fetchB), ev(RI, [...new Set([...(vKey === 'unlisted' ? useRef : entryRef), ...watchRef])].sort((a, b) => a - b))],
    plausible: [`v-${vPl}`] }, o));

  // 2. gap (L3 gap anchor 2)
  if (gapK) {
    const opts: Opt[] = [
      { id: 'g-fill', text: GAP_FILL, why: 'Correct (AN-2): the resolver logs the name the host looked up for the same period, independently of the paused proxy upload.' },
      { id: 'g-close', text: GAP_OTHER.close, why: 'Violates AN-1: no rows while the log was paused means nothing was collected, not that nothing was fetched.' },
      { id: 'g-contain', text: GAP_OTHER.contain, why: 'Violates AN-3: nothing shows who or what paused the upload; the most alarming explanation is not evidence, and BN-4 warns against containing an approved use.' },
      { id: 'g-wait', text: GAP_OTHER.wait, why: 'Violates AN-2: the gap can be filled now from an independent source; waiting leaves it open.' },
      { id: 'g-tune', text: GAP_OTHER.tune, why: 'Violates BN-2: the destination is unknown; approving an unknown destination is not tuning.' },
      { id: 'g-reread', text: GAP_OTHER.reread, why: 'Exhibit A records that a connection opened, not where it went: outbound traffic goes to the proxy.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `Exhibit ${BI} paused around the connection. What should the analyst do before deciding the alert?`,
      options: cap(opts[0], opts.slice(1), 4), correct: 'g-fill',
      reason: `The rows where Exhibit ${BI} paused and resumed${fa.offset ? ' (convert its local times to UTC)' : ''} span the connection from ${h0.ip} in Exhibit A. ${h0.name} has the ${u0.entry} use in its window in Exhibit ${RI}, so only the destination is unknown; fill it from a source that recorded the same period.`,
      takeaway: 'Missing events during an outage are unknown, not absent; fill the gap from an independent source.',
      hints: [`Find the paused and resumed rows in Exhibit ${BI} and convert them to UTC.`, 'Which other source records where the host went in that period?'],
      evidence: [ev('A', fireA), ev(BI, pauseB), ev(RI, entryRef)], plausible: ['g-close', 'g-contain'] }, o));
  }

  // 3. source
  {
    const pool = [0, 1, ...n.shuffle(fa.hosts.map((_, i) => i).slice(2))];
    const nearBin = aRows.find((x) => x.tag === 'near')!.cols[3];
    const why = (i: number) => i === 0 ? `Correct: ${fa.bin} on ${h0.ip} opened a network connection, and ${fa.bin} is on the watched list.`
      : i === 1 ? `${h1.ip} ran ${nearBin}, a watched binary, but it opened no connection.`
        : `${fa.hosts[i].ip} connected only with unwatched processes.`;
    tasks.push(single({ ...tag, id: 'source', exhibitRefs: ['A', RI], concept: 'lolbins',
      prompt: 'Apply the rule in the scenario to Exhibit A. Which host address fired it?',
      options: pool.slice(0, nOpts(4)).map((i) => ({ id: i === 0 ? 's-key' : `s-${i}`, text: fa.hosts[i].ip, why: why(i) })), correct: 's-key',
      reason: `Only ${h0.ip} shows a watched binary (${fa.bin}) opening a network connection; ${h1.ip} ran ${nearBin} without one, and the other connections are by unwatched processes.`,
      takeaway: 'The rule needs both parts: a binary on the watched list, and a network connection by it.',
      hints: [`Note the watched binaries in Exhibit ${RI}.`, 'In Exhibit A, find a watched binary with a network connection event.'],
      evidence: [ev('A', [...fireA, ...nearA].sort((a, b) => a - b)), ev(RI, watchRef)], plausible: ['s-1'] }, o));
  }

  // 4. scope
  const sKey: ScopeId = kind === 'plain' ? 'none' : kind === 'window' ? 'window' : kind === 'dest' ? 'dest' : 'in';
  const sWhy: Record<ScopeId, string> = {
    in: sKey === 'in' ? `Correct: the ${u0.entry} use lists ${h0.name} and ${fa.bin}, ${winTxt(u0)} UTC, to ${u0.domain}.` : sKey === 'none' ? `No approved use lists ${h0.name} with ${fa.bin}.` : `${scopeWhy}.`,
    none: sKey === 'none' ? `Correct: ${notListed}.` : `Exhibit ${RI} lists ${h0.name} with ${fa.bin} under ${u0.entry}.`,
    window: sKey === 'window' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? `${h0.name} has no approved use, so there is no window to check.` : `The connection falls inside the ${winTxt(u0)} UTC window.`,
    dest: sKey === 'dest' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? `${h0.name} has no approved use, so there is no destination to compare.` : kind === 'window' ? 'The window is the first thing that fails.' : gapK ? 'The destination is unknown during the pause, not a mismatch.' : `Exhibit ${BI} shows ${u0.domain}, the listed destination.`,
    retired: `The retired entry is ${fa.retired.host}, not ${h0.name}.`,
    unwatched: `Exhibit ${RI} lists ${fa.bin} as a watched binary.`,
  };
  const sRest = (['in', 'window', 'dest', 'none', 'retired', 'unwatched'] as ScopeId[]).filter((x) => x !== sKey);
  tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', BI, RI], concept: 'lolbins', rules: ['BN-3', 'BN-5'],
    prompt: `Use Exhibit ${RI}. Which statement about this alert is accurate?`,
    options: cap(sKey, sRest, 4).map((id) => ({ id: `sc-${id}`, text: SCOPE[id], why: sWhy[id] })), correct: `sc-${sKey}`,
    reason: `Exhibit ${RI} is authoritative and complete. ${sKey === 'none' ? `No approved-use row names ${h0.name} with ${fa.bin}, so nothing approves the connection.` : sKey === 'window' ? `The ${u0.entry} row allows ${h0.name} ${winTxt(u0)} UTC; the connection in Exhibit A comes after that window closes.` : sKey === 'dest' ? `The ${u0.entry} row names ${h0.name}, ${fa.bin} and ${u0.domain}; the fetch in Exhibit ${BI} went to ${fa.domain}.` : `The ${u0.entry} row names ${h0.name}, ${fa.bin}, ${u0.domain} and ${winTxt(u0)} UTC, which covers the connection.`}`,
    takeaway: 'An approved use covers one host and binary, in its window, to its destination; check all of them.',
    hints: ['Read the host, the binary and the time in Exhibit A, and the URL in the proxy log.', `Find the host among the approved uses in Exhibit ${RI}.`],
    evidence: [ev('A', fireA), ...(gapK ? [] : [ev(BI, fetchB)]), ev(RI, [...new Set([...(sKey === 'none' ? useRef : entryRef), ...watchRef])].sort((a, b) => a - b))], plausible: [sKey === 'in' ? 'sc-dest' : sKey === 'none' ? 'sc-retired' : 'sc-in'] }, o));

  // 5. trace
  if (!gapK) {
    const urls = [...new Set(bRows.filter((x) => x.tag === 'noise').map((x) => x.url))].filter((x) => x !== url);
    const h0urls = n.shuffle([...new Set(bRows.filter((x) => x.tag === 'noise' && x.h === 0).map((x) => x.url))]);
    const isFile = (x: string) => /\.[a-z0-9]{2,4}$/.test(x) && !/\.(html|js)$/.test(x);
    const files = n.shuffle(urls.filter(isFile));
    const pool = [...new Set([...files.slice(0, 2), ...h0urls.slice(0, 1), ...n.shuffle([...files.slice(2), ...urls])])].filter((x) => x !== url);
    const tWhy = (t: string) => t === url ? `Correct: the Exhibit ${BI} row from ${h0.ip} at the time of the connection fetched ${t}.`
      : !urls.includes(t) ? `No Exhibit ${BI} row fetched ${t}.`
        : bRows.some((x) => x.h === 0 && x.url === t) ? `${h0.ip} fetched ${t} at another time, from the browser.` : `Other hosts fetched ${t}.`;
    tasks.push(single({ ...tag, id: 'trace', exhibitRefs: ['A', BI], concept: 'log-correlation',
      prompt: `Join Exhibit A to Exhibit ${BI}. Which URL did the watched binary fetch?`,
      options: cap(url, pool, 4).map((t, i) => ({ id: i === 0 ? 't-key' : `t-${i}`, text: t, why: tWhy(t) })), correct: 't-key',
      reason: `Exhibit A gives the host address and the time of the connection; the Exhibit ${BI} row from ${h0.ip} at that time${fa.offset ? ' (after converting to UTC)' : ''} fetched ${url}.`,
      takeaway: 'Join on the client address and the time together; what the host fetched at another time is not this connection.',
      hints: ['Note the host address and the time of the connection in Exhibit A.', `Find the request from that address at that time in Exhibit ${BI}.`],
      evidence: [ev('A', fireA), ev(BI, fetchB)], plausible: ['t-1'] }, o));
  }

  // 6. follow
  const fKey: FollowId = gapK ? 'gap' : kind === 'plain' || kind === 'dest' ? 'unlisted' : 'listed';
  const listedDoms = fa.uses.map((u) => u.domain).join(' and ');
  const fWhy: Record<FollowId, string> = {
    listed: fKey === 'listed' ? `Correct: Exhibit ${BI} shows the fetch from ${u0.domain}, which the ${u0.entry} use lists.` : fKey === 'gap' ? `Exhibit ${BI} paused during the connection, so it cannot show the destination.` : `Exhibit ${BI} shows ${fa.domain}; the approved uses list ${listedDoms}.`,
    unlisted: fKey === 'unlisted' ? `Correct: Exhibit ${BI} shows ${fa.domain}, and no approved use in Exhibit ${RI} lists it.` : fKey === 'listed' ? `${u0.domain} is the destination its use lists.` : 'The destination is unknown during the pause, not unlisted.',
    gap: fKey === 'gap' ? `Correct (AN-1): the paused and resumed rows in Exhibit ${BI} span the connection.` : `Exhibit ${BI} has no pause around the connection.`,
    none: gapK ? 'No rows is not the same as no request: the log was paused.' : `Exhibit ${BI} has a request from ${h0.ip} at the time of the connection.`,
    blocked: gapK ? 'Nothing during the pause is recorded, allowed or blocked.' : `The request from ${h0.ip} shows status 200.`,
    browse: gapK ? 'The paused period shows nothing at all, browser or not.' : `The request at the time of the connection fetched ${fa.path}, a file, not a page view.`,
  };
  const fRest = (['listed', 'unlisted', 'gap', 'none', 'blocked', 'browse'] as FollowId[]).filter((x) => x !== fKey);
  tasks.push(single({ ...tag, id: 'follow', exhibitRefs: ['A', BI, RI], concept: 'lolbins', rules: gapK ? ['AN-1'] : ['BN-3'],
    prompt: `What does the proxy log show, measured against Exhibit ${RI}?`,
    options: cap(fKey, fRest, 4).map((id) => ({ id: `f-${id}`, text: FOLLOW[id], why: fWhy[id] })), correct: `f-${fKey}`,
    reason: gapK ? `Exhibit ${BI} paused around the connection from ${h0.ip} and resumed only after it, so the destination is a collection gap (AN-1).`
      : fKey === 'listed' ? `The ${BI} row from ${h0.ip} at the time of the connection fetched ${url}, from ${u0.domain}, the destination the ${u0.entry} use lists.`
        : `The ${BI} row from ${h0.ip} at the time of the connection fetched ${url}; Exhibit ${RI} lists only ${listedDoms} as destinations.`,
    takeaway: 'The EDR shows that a watched binary went online; the proxy shows where. Approval depends on both.',
    hints: [`Find the request from the host at the time of the connection in Exhibit ${BI}.`, `Compare its domain with the approved uses in Exhibit ${RI}.`],
    evidence: [ev('A', fireA), ev(BI, gapK ? pauseB : fetchB), ev(RI, useRef)], plausible: [fKey === 'listed' ? 'f-unlisted' : 'f-listed'] }, o));

  // 7. disposition
  if (!gapK) {
    const d = bestDisposition(NEXT.map((x) => x.id), { benign });
    const shown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication',
      prompt: `Use the exhibits and Exhibit ${RI}. What should the analyst do with this alert?`, options: shown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) })), correct: `n-${d.best}`,
      rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
      reason: benign ? `The ${u0.entry} use covers ${h0.name}, ${fa.bin}, the window and ${u0.domain}: close as a false positive with that entry as the reason, and tune the rule for that use only.`
        : `${kind === 'plain' ? notListed : scopeWhy}. Nothing in the register covers the connection, so escalate it: isolate the host and collect the fetched file.`,
      takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'A signed Windows binary fetching from an unapproved place is escalated and contained, not tuned away.',
      hints: [`Decide first whether Exhibit ${RI} covers the connection in its scope.`, 'Which option follows the triage rules for that verdict?'],
      evidence: [ev('A', fireA), ...(kind === 'dest' ? [ev(BI, fetchB)] : []), ev(RI, kind === 'plain' ? useRef : entryRef)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));
  }

  // 8. classify hosts
  const firstLine = (h: number) => aLine((x) => x.h === h && (h === 0 ? x.tag === 'fire' : true))[0];
  const hasUse = (h: number) => fa.uses.some((u) => u.host === fa.hosts[h].name);
  const clHosts = [0, 1, ...n.shuffle(fa.hosts.map((_, i) => i).slice(2))].slice(0, level === 1 ? 4 : level === 2 ? 5 : 6);
  if (kind === 'plain' && fa.hosts.some((h) => h.name === u0.host)) { const ti = fa.hosts.findIndex((h) => h.name === u0.host); if (!clHosts.includes(ti)) clHosts[clHosts.length - 1] = ti; }
  const clWhy = (h: number) => `${fa.hosts[h].name} ${h === 0 ? `ran ${fa.bin} with a network connection` : h === 1 ? 'ran a watched binary without a connection' : 'connected with unwatched processes only'}; ${hasUse(h) ? `Exhibit ${RI} lists an approved use on it` : 'no approved use lists it'}.`;
  const clRef = X.rLine((c) => c[1] === 'approved use' && clHosts.some((h) => fa.hosts[h].name === c[2]));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', RI], concept: 'lolbins',
    prompt: `Classify each host address: did it fire the rule (Exhibit A), and does Exhibit ${RI} list an approved use on that host?`, choices: CLASS_CHOICES(RI),
    rows: clHosts.map((h, i) => ({ id: `row-${i}`, label: fa.hosts[h].ip, correct: h === 0 ? (hasUse(0) ? 'cl-fire-yes' : 'cl-fire-no') : hasUse(h) ? 'cl-quiet-yes' : 'cl-quiet-no', why: clWhy(h) })),
    reason: `Firing is about a watched binary with a connection; an approved use on the host is a separate question, and the binary, window and destination still decide approval. ${hasUse(0) ? 'Here the host has an approved use.' : 'Here the host has no approved use, which is what makes it the finding.'}`,
    takeaway: 'Two separate questions: does it meet the rule, and is there an approved use for it?',
    hints: [`Find watched binaries with network connections in Exhibit A, using the list in Exhibit ${RI}.`, `Look each host up among the approved uses in Exhibit ${RI}.`],
    evidence: [ev('A', clHosts.map(firstLine).filter((x) => x !== undefined)), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-quiet-no'] }, o));

  void startA;
  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%RULE%/g, RULE(RI)).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = benign ? `${h0.name} has the ${u0.entry} use; ${fa.bin} fetched from ${u0.domain} in its window: a false positive.`
    : gapK ? `${h0.name} has the ${u0.entry} use in its window, but the proxy log paused during the connection, so the destination is unknown until another source fills the gap.`
      : kind === 'plain' ? `${h0.name} has no approved use for ${fa.bin}, which fetched ${url}: living-off-the-land abuse.`
        : `${h0.name} has an approved use, but the connection fell outside its ${kind === 'window' ? 'window' : 'listed destination'}: not approved.`;
  return {
    templateId: 'win-lolbin', title: ph.pick(TITLES), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS)),
    variant: `${fa.family}-${kind}`, artifacts: fa.refFirst ? [A, R, B] : [A, B, R], tasks,
    walkthrough: [
      { text: `Use the watched list in Exhibit ${RI} on Exhibit A: only ${fa.bin} on ${h0.ip} opened a network connection.`, evidenceRefs: [ev('A', fireA)] },
      { text: `Look ${h0.name} up among the approved uses in Exhibit ${RI}: ${kind === 'plain' ? 'no entry lists it with that binary' : kind === 'window' ? 'its window ended before the connection' : kind === 'dest' ? 'its window covers the connection, but the destination differs' : 'its entry covers the connection'}.`, evidenceRefs: entryRef.length ? [ev(RI, entryRef)] : undefined },
      { text: gapK ? `Exhibit ${BI} paused during the connection: report the gap and fill it from the DNS resolver log (AN-1, AN-2).` : `Exhibit ${BI} shows where it went: ${url}.`, evidenceRefs: [ev(BI, gapK ? pauseB : fetchB)] },
      { text: 'Common traps: a watched binary run without a connection, browser traffic from the same host, a retired use, a listed use outside its window or to another destination.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined, verdict: verdictLine,
    },
    fingerprint: [`win-lolbin:${fa.family}:${kind}`, h0.name, String(fa.base)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Host or binary'));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('url'));
  const A = seg.artifacts.find((a) => a !== R && a !== B);
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  if (!/fires when a binary on the watched list of Exhibit \w+ opens a network connection/.test(seg.intro)) return { keys, problems: ['intro states no rule'] };
  const watched = rRows.filter((c) => c[1] === 'watched').map((c) => c[2]);
  const uses = rRows.filter((c) => c[1] === 'approved use').map((c) => {
    const w = /^daily (\d\d):(\d\d)-(\d\d):(\d\d)$/.exec(c[4]); const d = /^(\S+) to (\S+)$/.exec(c[3]);
    return { host: c[2], bin: d?.[1] ?? '', domain: d?.[2] ?? '', win: w ? [+w[1] * 60 + +w[2], +w[3] * 60 + +w[4]] : [0, -1] };
  });
  const ah = cells(A.lines[0]);
  const aRows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(`${c[0].replace(' ', 'T')}Z`)!, host: c[ah.indexOf('host')], ip: c[ah.indexOf('ip')], proc: c[ah.indexOf('process')], event: c[ah.indexOf('event')] }));
  const firing = aRows.filter((x) => watched.includes(x.proc) && x.event === 'network connection');
  const hostsFiring = [...new Set(firing.map((x) => x.ip))];
  if (hostsFiring.length !== 1) return { keys, problems: [`expected one host to fire, found ${hostsFiring.length}`] };
  const X = firing[0]; const ip0 = X.ip; const T = X.t;
  const bh = cells(B.lines[0]);
  const bRows = B.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, c }));
  const pauses = bRows.filter((x) => /paused|resumed/.test(x.c[bh.indexOf('url')] ?? ''));
  const ps = pauses.length === 2 ? [pauses[0].t, pauses[1].t] : null;
  const gap = !!ps && ps[0] <= T && ps[1] >= T;
  const reqs = bRows.filter((x) => !pauses.includes(x) && x.c[bh.indexOf('client')] === ip0 && Math.abs(x.t - T) <= 2 * SEC);
  if (!gap && reqs.length !== 1) problems.push(`trace: ${reqs.length} requests at the connection`);
  const url = reqs.length === 1 ? reqs[0].c[bh.indexOf('url')] : '';
  const domain = /^https?:\/\/([^/]+)/.exec(url)?.[1] ?? '';
  const E = uses.find((u) => u.host === X.host && u.bin === X.proc);
  const inWin = !!E && tod(T) >= E.win[0] && tod(T) <= E.win[1];
  const destOk = !!E && E.domain === domain;
  const vId: VerdictId = !E ? 'unlisted' : !inWin ? 'unscoped' : gap ? 'unknown' : destOk ? 'approved' : 'unscoped';
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  byText('source', ip0);
  byText('scope', SCOPE[!E ? 'none' : !inWin ? 'window' : gap || destOk ? 'in' : 'dest']);
  if (seg.tasks.some((x) => x.id === 'trace') && url) byText('trace', url);
  byText('follow', FOLLOW[gap ? 'gap' : uses.some((u) => u.domain === domain) && destOk ? 'listed' : 'unlisted']);
  if (seg.tasks.some((x) => x.id === 'gap')) { if (gap) byText('gap', GAP_FILL); else problems.push('gap: no pause spans the connection'); }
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
    const h = aRows.find((x) => x.ip === ip)?.host;
    if (!h) { problems.push(`class: no host for ${ip}`); return [row.id, '?']; }
    const fire = ip === ip0;
    const has = uses.some((u) => u.host === h);
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[fire ? (has ? 1 : 0) : has ? 2 : 3].text) ?? '?'];
  })) };
  return { keys, problems };
}

export const lolbin: PbqTemplate<Facts> = {
  id: 'win-lolbin', version: 1, topic: 'windows', domain: 'Security Operations', name: 'Watched Windows binaries online: living off the land, use outside scope or approved use',
  concepts: ['lolbins', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'containment-vs-eradication'],
  variants: ['certutil-plain', 'certutil-window', 'certutil-dest', 'certutil-benign', 'certutil-gap', 'bits-plain', 'bits-window', 'bits-dest', 'bits-benign', 'bits-gap', 'mshta-plain', 'mshta-window', 'mshta-dest', 'mshta-benign', 'mshta-gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
