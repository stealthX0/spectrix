/**
 * Intel 4: attribution of a callback pattern (objective 1.4: threat actors (APT, supply chain, unintentional insider),
 * TTPs; review 3, phase 4). One host sends repeated POST requests to one external domain; the question is who is
 * behind it, judged by the team's actor-profile definitions in the register. Three structures:
 *  - apt: an unsigned tool calls back quietly and data is staged in an archive first.
 *  - supply: a listed vendor component, signed by its vendor, calls a host its entry does not document.
 *  - accident: signed consumer sync software the user installed keeps uploading a work folder.
 * Exhibit A is the proxy log (client, method, domain); Exhibit B is the EDR event table with the signer of each
 * process. The reference is the vendor and actor-profile register: vendor components with process, signer and
 * documented update host, a retired component, and the team's profile definitions (stated as team conventions, not
 * CompTIA's). Kinds: the three structures, benign (the vendor component's documented update check: BN-1/BN-3), and at
 * L3 gap (the EDR upload paused during the callbacks, so the process is unknown: AN-1; the host's local Sysmon network
 * events fill it, AN-2). Keys come from the facts; the solver re-derives every key from the exhibit text.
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

type Kind = 'apt' | 'supply' | 'accident' | 'benign' | 'gap';
interface Host { name: string; ip: string; user: string; proc: string }
interface Vendor { entry: string; proc: string; signer: string; host: string }

interface Facts {
  kind: Kind; level: Level; org: string; base: number; span: number; offset: number;
  /** 0 the calling host, 1 a host whose vendor component checks in three times (near miss), then ordinary hosts. */
  hosts: Host[];
  /** 0 the component on host 1 (and on host 0 in supply, benign and gap), 1 another listed component; retired last. */
  vendors: Vendor[];
  retired: Vendor & { date: string };
  /** The process behind the callbacks, its signer and user; the domain it calls; the first call minute and gap. */
  proc: string; signer: string; runAs: string; domain: string; t0: number; every: number; calls: number;
  gap: boolean;
  refFirst: boolean;
}

const p2 = (n: number) => String(n).padStart(2, '0');
const ORGS = ['Calder Freight', 'Brightwater Credit Union', 'Hollis Manufacturing', 'Pinecrest University', 'Meridian Retail Group', 'Arcadia Software'];
const VENDORS = [
  { entry: 'Backup agent', proc: 'BkAgentSvc.exe', signer: 'Larchmont Data Ltd' },
  { entry: 'Asset inventory agent', proc: 'InvCollector.exe', signer: 'Quillon Systems Inc' },
  { entry: 'Print management agent', proc: 'PrintHubSvc.exe', signer: 'Tessaly Software' },
  { entry: 'Remote support agent', proc: 'RSHelper.exe', signer: 'Obrecht Networks' },
];
const RETIRED = [{ entry: 'Old monitoring agent', proc: 'MonAgent.exe', signer: 'Vantor Labs' }, { entry: 'Legacy license agent', proc: 'LicCheck.exe', signer: 'Kestrel Soft' }];
const APT_TOOLS = ['svcupd.exe', 'wmisync.exe', 'netcfg32.exe', 'taskhostx.exe'];
const SYNC = [{ proc: 'CloudDrop.exe', signer: 'Nimbus Personal Cloud Ltd' }, { proc: 'BoxSyncLite.exe', signer: 'Parcelbox Inc' }];
const WS_PROCS = [{ proc: 'msedge.exe', signer: 'Microsoft Corporation' }, { proc: 'outlook.exe', signer: 'Microsoft Corporation' }, { proc: 'teams.exe', signer: 'Microsoft Corporation' }, { proc: 'excel.exe', signer: 'Microsoft Corporation' }];
const BROWSE = BENIGN_DOMAINS.slice(0, 10);

function drawKind(f: Rng, level: Level): Kind {
  if (level === 1) return f.chance(0.5) ? 'apt' : 'supply';
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['apt', 0.3], ['supply', 0.3], ['accident', 0.3]]);
  return f.weighted<Kind>([['benign', 0.16], ['gap', 0.26], ['apt', 0.2], ['supply', 0.19], ['accident', 0.19]]);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn = drawKind(f, level);
  const kind: Kind = core && drawn === 'benign' ? 'apt' : drawn;
  const H = level === 1 ? 5 : level === 2 ? 6 : 7;
  const net = f.pick(['10.20.30', '10.40.12', '172.16.8', '192.168.50']);
  const names = distinct(H, () => (f.chance(0.4) ? `SRV-${f.pick(['APP', 'FS', 'OPS', 'DB'])}-${p2(f.int(1, 20))}` : `WS-${f.pick(['FIN', 'HR', 'OPS', 'ENG', 'SAL'])}-${String(f.int(1, 140)).padStart(3, '0')}`));
  const ips = distinct(H, () => `${net}.${f.int(10, 250)}`);
  const users = distinct(H, () => `${f.pick(FIRST)}.${f.pick(LAST)}`);
  const ws = f.shuffle(WS_PROCS);
  const hosts: Host[] = names.map((name, i) => ({ name, ip: ips[i], user: users[i], proc: ws[i % ws.length].proc }));
  const doms = f.shuffle([...EXT_DOMAINS.filter((_, i) => i % 3 === 1), ...BENIGN_DOMAINS.slice(10).filter((_, i) => i % 3 === 1)]).slice(0, 4);
  const vs = f.shuffle(VENDORS).slice(0, 2);
  const vendors: Vendor[] = vs.map((v, i) => ({ ...v, host: doms[i] }));
  const rt = f.pick(RETIRED);
  const retired = { ...rt, host: doms[3], date: `2024-${p2(f.int(1, 12))}-${p2(f.int(1, 28))}` };
  const sync = f.pick(SYNC);
  const v0 = vendors[0];
  const proc = kind === 'apt' ? f.pick(APT_TOOLS) : kind === 'accident' ? sync.proc : v0.proc;
  const signer = kind === 'apt' ? '(unsigned)' : kind === 'accident' ? sync.signer : v0.signer;
  const domain = kind === 'benign' ? v0.host : doms[2];
  const span = level === 1 ? 30 : level === 2 ? 45 : 60;
  const calls = level === 1 ? 4 : level === 2 ? f.int(4, 5) : 5;
  const every = f.int(4, 6);
  const t0 = f.int(2, Math.max(3, span - calls * every - 2));
  return {
    kind, level, org: f.pick(ORGS), base: drawBaseTime(f), span, offset: level === 3 ? f.pick([60, 120, -300, -240, 330]) : 0,
    hosts, vendors, retired, proc, signer, runAs: kind === 'accident' ? hosts[0].user : 'SYSTEM', domain, t0, every, calls,
    gap: kind === 'gap', refFirst: level >= 2 && f.chance(0.25),
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface ARow { t: number; seq: number; h: number; cols: string[]; tag: 'call' | 'near' | 'noise' }
interface BRow { t: number; seq: number; h: number | null; cols: string[]; tag: 'actor' | 'extra' | 'noise' | 'pause' }
interface Built { A: Artifact; B: Artifact; R: Artifact; aRows: ARow[]; bRows: BRow[]; rLine: (p: (c: string[]) => boolean) => number[] }

function exhibits(fa: Facts, n: Rng): Built {
  const at = (m: number) => fa.base + m * MIN;
  let seq = 0;
  const between = (a: number, b: number) => a + n.int(0, Math.max(0, Math.floor((b - a) / SEC))) * SEC;
  const v0 = fa.vendors[0];
  const aRows: ARow[] = [];
  const aRow = (t: number, h: number, method: string, domain: string, path: string, bytes: number, tag: ARow['tag']) => aRows.push({ t, seq: seq++, h, cols: [fa.hosts[h].ip, method, domain, path, String(bytes)], tag });
  // The callbacks: POSTs at a steady interval.
  const calls: number[] = [];
  for (let i = 0; i < fa.calls; i++) calls.push(at(fa.t0 + i * fa.every) + n.int(0, 50) * SEC);
  const path = fa.kind === 'accident' ? '/sync/upload' : fa.kind === 'apt' ? n.pick(['/api/status', '/cdn/check', '/v2/ping']) : n.pick(['/api/checkin', '/update/check', '/v1/status']);
  for (const t of calls) aRow(t, 0, 'POST', fa.domain, path, fa.kind === 'accident' ? n.int(200, 900) * 1000 + n.int(1, 999) : n.int(2, 9) * 100 + n.int(1, 99), 'call');
  // The near miss: the vendor component on host 1 checks in three times.
  for (let i = 0; i < 3; i++) aRow(between(at(i * 9 + 1), at(i * 9 + 8)), 1, 'POST', v0.host, '/update/check', n.int(2, 9) * 100 + n.int(1, 99), 'near');
  const goalA = fa.level === 1 ? n.int(16, 20) : fa.level === 2 ? n.int(33, 40) : n.int(57, 65);
  const browse = (h: number) => {
    const post = n.chance(0.12);
    aRow(between(at(0), at(fa.span)), h, post ? 'POST' : 'GET', n.pick(BROWSE), post ? '/login' : n.pick(['/', '/index.html', '/news', '/static/app.js', '/api/v1/feed']), n.int(4, 120) * 100 + n.int(1, 99), 'noise');
  };
  for (let h = 0; h < fa.hosts.length; h++) for (let i = 0; i < (h === 0 ? 1 : h === 1 ? 2 : Math.min(fa.calls + 1, Math.floor((goalA - fa.calls - 6) / (fa.hosts.length - 2)))); i++) browse(h);
  while (aRows.length < goalA) browse(n.int(0, fa.hosts.length - 1));
  aRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table', title: 'Web proxy log (times UTC)', source: 'Proxy log export',
    lines: table(['time', 'client', 'method', 'domain', 'path', 'bytes_out'], aRows.map((x) => [dt(x.t), ...x.cols])) };

  // Exhibit B: EDR events with the signer of each process.
  const goalB = fa.level === 1 ? n.int(11, 13) : fa.level === 2 ? n.int(22, 27) : n.int(36, 42);
  const B0: BRow[] = [];
  const bRow = (t: number, h: number, user: string, proc: string, signer: string, event: string, tag: BRow['tag']) => B0.push({ t, seq: seq++, h, cols: [fa.hosts[h].name, fa.hosts[h].ip, user, proc, signer, event], tag });
  const nAct = fa.level === 1 ? 2 : 3;
  for (let i = 0; i < nAct; i++) bRow(calls[Math.min(i, calls.length - 1)] + n.int(0, 2) * SEC, 0, fa.runAs, fa.proc, fa.signer, 'network connection', 'actor');
  if (fa.kind === 'apt') bRow(calls[0] - n.int(60, 200) * SEC, 0, fa.runAs, fa.proc, fa.signer, 'archive write (.7z)', 'extra');
  if (fa.kind === 'accident') { bRow(calls[0] - n.int(60, 200) * SEC, 0, fa.runAs, fa.proc, fa.signer, 'process start (user)', 'extra'); bRow(calls[1] - n.int(10, 60) * SEC, 0, fa.runAs, fa.proc, fa.signer, 'folder sync (Documents)', 'extra'); }
  // The vendor component on host 1, and on host 0 too when it is not the caller.
  bRow(between(at(0), at(fa.span)), 1, 'SYSTEM', v0.proc, v0.signer, 'network connection', 'noise');
  // The retired component still runs on one ordinary host.
  bRow(between(at(0), at(fa.span)), 2, 'SYSTEM', fa.retired.proc, fa.retired.signer, 'process start', 'noise');
  const v1 = fa.vendors[1];
  bRow(between(at(0), at(fa.span)), fa.hosts.length - 1, 'SYSTEM', v1.proc, v1.signer, 'network connection', 'noise');
  const quiet = (h: number) => h === 0 ? [calls[0] - 4 * MIN, calls[calls.length - 1] + 4 * MIN] : null;
  const addB = (h: number) => {
    let t = between(at(-2), at(fa.span + 2));
    const q = quiet(h);
    if (q && t > q[0] && t < q[1]) t = n.chance(0.5) ? between(at(-2), Math.max(at(-2), q[0])) : between(q[1], Math.max(q[1], at(fa.span + 2)));
    const host = fa.hosts[h];
    const w = n.chance(0.7) ? WS_PROCS.find((x) => x.proc === host.proc)! : n.pick(WS_PROCS);
    bRow(t, h, host.user, w.proc, w.signer, n.pick(['process start', 'network connection', 'file write']), 'noise');
  };
  const perB = Math.max(1, Math.floor(goalB / fa.hosts.length));
  for (let h = 0; h < fa.hosts.length; h++) for (let i = B0.filter((x) => x.h === h).length; i < perB + (h === 0 ? 0 : n.int(0, 1)); i++) addB(h);
  while (B0.length < goalB) addB(n.int(1, fa.hosts.length - 1));
  let bRows = B0;
  if (fa.gap) {
    const ps = calls[0] - n.int(45, 140) * SEC; const pe = calls[calls.length - 1] + n.int(30, 120) * SEC;
    bRows = B0.filter((x) => x.t < ps || x.t > pe);
    while (bRows.length < goalB - 2) { const h = n.int(1, fa.hosts.length - 1); const host = fa.hosts[h]; const w = WS_PROCS.find((x) => x.proc === host.proc)!; const t = n.chance(0.5) ? between(at(-2), Math.max(at(-2), ps - MIN)) : between(pe + MIN, Math.max(pe + MIN, at(fa.span + 2))); bRows.push({ t, seq: seq++, h, cols: [host.name, host.ip, host.user, w.proc, w.signer, 'process start'], tag: 'noise' }); }
    const mk = (t: number, text: string): BRow => ({ t, seq: seq++, h: null, cols: ['-', '-', '-', '-', '-', text], tag: 'pause' });
    bRows.push(mk(ps, '[agent] event upload paused'), mk(pe, '[agent] event upload resumed'));
  }
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmt = (t: number) => (off ? iso(t, off) : dt(t));
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const B: Artifact = { id: logId, kind: 'table', title: `EDR events with process signer (${zone})`, source: 'EDR console export',
    lines: table(['time', 'host', 'ip', 'user', 'process', 'signer', 'event'], bRows.map((x) => [fmt(x.t), ...x.cols])) };

  const rows = [
    ...fa.vendors.map((v) => [v.entry, 'vendor component', v.proc, v.signer, `update host ${v.host}`]),
    [fa.retired.entry, `retired ${fa.retired.date}`, fa.retired.proc, fa.retired.signer, 'decommissioned'],
    ['APT', 'actor profile', 'unsigned custom tool', '-', 'quiet callbacks; data staged first'],
    ['Supply chain', 'actor profile', 'listed vendor component', 'its vendor', 'calls a host its entry does not list'],
    ['Unintentional insider', 'actor profile', 'signed software, not listed', 'a third party', 'the user’s own action, no concealment'],
  ];
  const R = referenceExhibit({ id: refId, title: 'Vendor components and actor profiles', source: 'Threat intelligence team register', columns: ['Entry', 'Type', 'Process or tooling', 'Signer', 'Detail'], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, B, R, aRows, bRows, rLine };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  apt: 'APT: an unsigned tool calling back quietly, with data staged first',
  supply: 'Supply chain: a listed vendor component calling an unlisted host',
  accident: 'Unintentional insider: an app the user installed, syncing work files',
  benign: 'No threat: the vendor component’s documented update check-in only',
  unknown: 'Not attributable yet: the process behind the calls is unknown',
  hacktivist: 'Hacktivist: a loud public campaign that defaces websites for a cause',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  doc: 'A listed vendor component, calling the update host its entry lists',
  off: 'A listed vendor component, calling a host its entry does not list',
  other: 'Signed by a third party, and not listed as a vendor component',
  unsigned: 'An unsigned program that no vendor entry in the register lists',
  retired: 'The very component that the register lists as retired and decommissioned',
  user: 'The user’s own web browser, posting to a site that everyone here visits',
  unknown: 'The EDR log paused at those times, so no running program can be named',
} as const;
type ScopeId = keyof typeof SCOPE;

const FOLLOW = {
  staging: 'An archive written by the same process just before the first call',
  usersync: 'The user started the app, and it synced a documents folder out',
  nothing: 'Nothing else from the process besides its network connections',
  gap: 'The EDR upload paused during the calls, so the process is unknown',
  install: 'A new service installed by the process just before the first call',
  logon: 'A remote logon to the host from another host just before the calls',
} as const;
type FollowId = keyof typeof FOLLOW;

const GAP_FILL = 'Pull the host’s local Sysmon network events covering that window';
const GAP_OTHER = {
  close: 'Close it as benign: no EDR rows during the pause means nothing ran',
  contain: 'Treat it as an APT now: a paused agent proves an intruder tampered',
  wait: 'Wait for the next run of calls from that host before deciding',
  tune: 'Add the domain to a vendor entry so that the alert stops firing',
  reread: 'Read the process from Exhibit A, which records it for each call',
} as const;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the vendor entry, and tune the rule' },
  { id: 'escalate-contain', text: 'Escalate as an incident: contain the host and preserve the evidence' },
  { id: 'close-no-note', text: 'Close the alert without a note: the calls carry very little data out' },
  { id: 'disable-rule', text: 'Disable the detection rule: agents check in like this every single day' },
  { id: 'suppress-host', text: 'Suppress all alerts from that host for the next thirty days or more' },
  { id: 'keep-open', text: 'Keep the alert open and wait for a few more calls before taking action' },
];
const NEXT_WHY: Record<string, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the vendor entry covers the process, its signer and the update host; record it and tune the rule for that component only.' : 'Violates BN-3: nothing approves these calls, so closing would dismiss a live finding.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: the listed component calling its documented update host is not an incident; containing the host fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): the calls fit an actor profile, not an approved use, so contain the host and preserve the evidence for the investigation.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the register entry recorded.' : 'Violates BN-3: small requests are exactly what a quiet callback looks like.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the listed component; disabling the rule hides the next callback.' : 'Violates BN-5: this pattern is a true finding; disabling the rule would hide it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every alert for the host hides unrelated activity; exclude only the listed component.' : 'Violates BN-5: suppressing the host hides calls that are still going out.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains the calls; waiting adds nothing.' : 'Violates BN-3: each call may carry data out; waiting gives it time.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-listed', text: `A listed vendor component in Exhibit ${r}` },
  { id: 'cl-retired', text: `A retired component in Exhibit ${r}` },
  { id: 'cl-signed', text: `Signed, but not a component in Exhibit ${r}` },
  { id: 'cl-unsigned', text: 'Unsigned' },
];

const RULE = 'rule INT-4 fires when one client sends 4 or more POST requests to the same external domain within 30 minutes';
const INTROS = [
  `The SIEM raised an alert: ${RULE}. It fired once in the last hour.`,
  `A callback alert needs triage and attribution: ${RULE}; it fired on one client.`,
  `Your shift starts with one open alert to attribute: ${RULE}.`,
  `The intelligence lead asks who is behind an alert: ${RULE}.`,
];
const CONTEXTS = [
  '%ORG% attributes activity with the team’s actor profiles in Exhibit %R%, which also lists every approved vendor component and its documented update host. Exhibit %R% is authoritative and complete.',
  'At %ORG%, the threat intelligence team keeps the vendor components and the actor-profile definitions in Exhibit %R%; it is authoritative and complete, and attribution follows its profiles.',
  '%ORG% approves outbound check-ins only for the vendor components in Exhibit %R%, the authoritative and complete register that also holds the team’s profile definitions.',
];
const TITLES = ['Callback alert: who is behind it?', 'INT-4 alert: repeated POST requests', 'Attribute a callback pattern', 'APT, supply chain or a mistake?'];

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
  const v0 = fa.vendors[0];
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const aLine = (pred: (x: ARow) => boolean) => aRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const callA = aLine((x) => x.tag === 'call');
  const callEv = [callA[0], callA[callA.length - 1]];
  const nearA = aLine((x) => x.tag === 'near').slice(0, 2);
  const actB = bLine((x) => x.tag === 'actor');
  const extraB = bLine((x) => x.tag === 'extra');
  const pauseB = bLine((x) => x.tag === 'pause');
  const v0Ref = X.rLine((c) => c[1] === 'vendor component' && c[2] === v0.proc);
  const vendRef = X.rLine((c) => c[1] === 'vendor component');
  const profRef = (name: string) => X.rLine((c) => c[1] === 'actor profile' && c[0] === name);
  const tag = { topic: 'intel' as const };
  const tasks: Task[] = [];
  const procTxt = `${fa.proc} (${fa.signer === '(unsigned)' ? 'unsigned' : `signed by ${fa.signer}`})`;
  const profile = kind === 'apt' ? 'APT' : kind === 'supply' ? 'Supply chain' : kind === 'accident' ? 'Unintentional insider' : '';

  // 1. verdict (anchor)
  const vKey: VerdictId = kind === 'gap' ? 'unknown' : kind;
  const vWhy: Record<VerdictId, string> = {
    apt: vKey === 'apt' ? `Correct: ${procTxt} matches the APT profile: no vendor entry lists it, and Exhibit ${BI} shows an archive written before the first call.` : gapK ? 'Nothing shows an unsigned tool: the process is unknown during the pause.' : `${fa.proc} is ${fa.signer === '(unsigned)' ? 'unsigned' : `signed by ${fa.signer}`}, so the APT profile (unsigned custom tool) does not fit.`,
    supply: vKey === 'supply' ? `Correct: ${fa.proc} is the listed ${v0.entry}, signed by ${v0.signer}, and it calls ${fa.domain}; its entry documents ${v0.host}.` : gapK ? 'A vendor component may be behind it, but the process is unknown during the pause.' : benign ? `${fa.domain} is the update host the ${v0.entry} entry documents.` : `${fa.proc} is not a vendor component in Exhibit ${RI}.`,
    accident: vKey === 'accident' ? `Correct: ${procTxt} is signed but in no vendor entry, and Exhibit ${BI} shows the user started it and it synced a documents folder: the unintentional insider profile.` : gapK ? 'Nothing shows a user-installed app: the process is unknown during the pause.' : kind === 'apt' ? `${fa.proc} is unsigned; the insider profile needs signed third-party software.` : `${fa.proc} is a listed vendor component, not software the user installed.`,
    benign: vKey === 'benign' ? `Correct (BN-1, BN-3): ${fa.proc} is the listed ${v0.entry}, signed by ${v0.signer}, calling ${v0.host}, the update host its entry documents.` : kind === 'supply' ? `The ${v0.entry} entry documents ${v0.host}, not ${fa.domain}.` : gapK ? 'The calls cannot be matched to a documented update check while the process is unknown.' : `No vendor entry lists ${fa.proc}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): Exhibit ${BI} paused before the first call and resumed after the last, so the process, and with it the profile, is unknown.` : `Exhibit ${BI} has no pause around the calls; its rows name the process.`,
    hacktivist: 'Nothing here is public or defacing; the calls are quiet, regular POST requests.',
  };
  const vPl: VerdictId = benign ? 'supply' : kind === 'supply' ? 'benign' : kind === 'apt' ? 'accident' : kind === 'accident' ? 'apt' : 'supply';
  const vRest: VerdictId[] = [vPl, ...n.shuffle((Object.keys(VERDICT) as VerdictId[]).filter((x) => x !== vKey && x !== vPl))];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'threat-actors',
    prompt: 'Correlate the exhibits and apply the profiles in the register. Which attribution is best supported?',
    options: cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] })), correct: `v-${vKey}`,
    rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-3'] : ['BN-3', 'AN-3'],
    reason: gapK ? `${h0.ip} sent ${fa.calls} POST requests to ${fa.domain}, but Exhibit ${BI} paused around them, so nothing names the process. Every profile in Exhibit ${RI} turns on the process and its signer: report a gap instead of guessing.`
      : benign ? `${h0.ip} sent ${fa.calls} POST requests to ${v0.host}. Exhibit ${BI} shows ${procTxt}, the listed ${v0.entry}, and its entry documents that update host: a false positive.`
        : `${h0.ip} sent ${fa.calls} POST requests to ${fa.domain}. Exhibit ${BI} shows ${procTxt}${kind === 'apt' ? ' and an archive written before the first call' : kind === 'accident' ? ', started by the user, syncing a documents folder' : `, the listed ${v0.entry}, whose entry documents ${v0.host} only`}: the ${profile} profile in Exhibit ${RI}.`,
    takeaway: 'Attribute by evidence against stated criteria: who signed the process, whether the register lists it, and what else it did.',
    hints: ['Find the client that fired the rule in Exhibit A.', `Read the process and its signer in Exhibit ${BI}, then compare with the vendor entries and profiles in Exhibit ${RI}.`],
    evidence: [ev('A', callA.slice(0, 1)), ev(BI, gapK ? pauseB : [...new Set([...actB.slice(0, 1), ...extraB])].sort((a, b) => a - b)), ev(RI, [...new Set([...(kind === 'supply' || benign ? v0Ref : vendRef), ...(profile ? profRef(profile) : [])])].sort((a, b) => a - b))],
    plausible: [`v-${vPl}`] }, o));

  // 2. gap (L3 gap anchor 2)
  if (gapK) {
    const opts: Opt[] = [
      { id: 'g-fill', text: GAP_FILL, why: 'Correct (AN-2): Sysmon network events on the host name the process of each connection, independently of the paused EDR upload.' },
      { id: 'g-close', text: GAP_OTHER.close, why: 'Violates AN-1: no rows while the agent was paused means nothing was collected, not that nothing ran.' },
      { id: 'g-contain', text: GAP_OTHER.contain, why: 'Violates AN-3: the most alarming explanation is not evidence; the profiles need the process.' },
      { id: 'g-wait', text: GAP_OTHER.wait, why: 'Violates AN-2: the gap can be filled now from an independent source; waiting leaves it open.' },
      { id: 'g-tune', text: GAP_OTHER.tune, why: 'Violates BN-2: nothing shows which component, if any, made the calls; listing the domain approves an unknown caller.' },
      { id: 'g-reread', text: GAP_OTHER.reread, why: 'Exhibit A records the client address, method, domain and path, not the process.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `Exhibit ${BI} paused around the calls. What should the analyst do before attributing them?`,
      options: cap(opts[0], opts.slice(1), 4), correct: 'g-fill',
      reason: `The rows where Exhibit ${BI} paused and resumed${fa.offset ? ' (convert its local times to UTC)' : ''} span the calls from ${h0.ip} in Exhibit A. The profiles in Exhibit ${RI} turn on the process and its signer, so fill the gap from a source that names the process for the same period.`,
      takeaway: 'Missing events during an outage are unknown, not absent; fill the gap from an independent source.',
      hints: [`Find the paused and resumed rows in Exhibit ${BI} and convert them to UTC.`, 'Which other source on the host names the process of each connection?'],
      evidence: [ev('A', callA.slice(0, 1)), ev(BI, pauseB), ev(RI, X.rLine((c) => c[1] === 'actor profile'))], plausible: ['g-close', 'g-contain'] }, o));
  }

  // 3. source
  {
    const pool = [0, 1, ...n.shuffle(fa.hosts.map((_, i) => i).slice(2))];
    const why = (i: number) => i === 0 ? `Correct: ${h0.ip} sent ${fa.calls} POST requests to ${fa.domain} within 30 minutes.`
      : i === 1 ? `${h1.ip} sent three POST requests to ${v0.host}: one short of the rule.`
        : `${fa.hosts[i].ip} browsed; it never sent 4 POST requests to one domain.`;
    tasks.push(single({ ...tag, id: 'source', exhibitRefs: ['A'], concept: 'log-correlation',
      prompt: 'Apply the rule in the scenario to Exhibit A. Which client address fired it?',
      options: pool.slice(0, nOpts(4)).map((i) => ({ id: i === 0 ? 's-key' : `s-${i}`, text: fa.hosts[i].ip, why: why(i) })), correct: 's-key',
      reason: `Only ${h0.ip} sent ${fa.calls} POST requests to one domain, ${fa.domain}, within 30 minutes; ${h1.ip} sent three to ${v0.host}.`,
      takeaway: 'Count POST requests per client and domain within the window; GET requests and other domains do not count.',
      hints: ['Filter Exhibit A on POST.', 'Count per client and domain within 30 minutes.'],
      evidence: [ev('A', [...callEv, ...nearA].sort((a, b) => a - b))], plausible: ['s-1'] }, o));
  }

  // 4. scope (register)
  const sKey: ScopeId = gapK ? 'unknown' : kind === 'apt' ? 'unsigned' : kind === 'accident' ? 'other' : kind === 'supply' ? 'off' : 'doc';
  {
    const sWhy: Record<ScopeId, string> = {
      doc: sKey === 'doc' ? `Correct: the ${v0.entry} entry lists ${fa.proc}, signed by ${v0.signer}, with update host ${v0.host}.` : sKey === 'off' ? `The ${v0.entry} entry documents ${v0.host}, not ${fa.domain}.` : gapK ? 'No process can be read during the pause, listed or not.' : `${fa.proc} is in no vendor entry, so no documented host applies.`,
      off: sKey === 'off' ? `Correct: the ${v0.entry} entry lists ${fa.proc} with update host ${v0.host}; the calls go to ${fa.domain}.` : sKey === 'doc' ? `${fa.domain} is the documented update host.` : gapK ? 'A vendor component may be behind it, but the process is unknown.' : `There is no vendor entry for ${fa.proc} to stray from.`,
      other: sKey === 'other' ? `Correct: ${fa.proc} is signed by ${fa.signer}, and no vendor entry in Exhibit ${RI} lists it.` : sKey === 'unsigned' ? `${fa.proc} is unsigned in Exhibit ${BI}.` : gapK ? 'The signer is unknown while the process is unknown.' : `${fa.proc} is a listed vendor component.`,
      unsigned: sKey === 'unsigned' ? `Correct: Exhibit ${BI} shows ${fa.proc} unsigned, and no vendor entry lists it.` : gapK ? 'Nothing during the pause shows an unsigned process.' : `Exhibit ${BI} shows ${fa.proc} signed by ${fa.signer}.`,
      retired: gapK ? `The retired component ${fa.retired.proc} runs on another host, not at the call times.` : `The retired entry is ${fa.retired.proc}, not ${fa.proc}.`,
      user: `The calls in Exhibit A are POST requests to ${fa.domain}, which only ${h0.ip} contacts.`,
      unknown: sKey === 'unknown' ? `Correct (AN-1): the paused and resumed rows in Exhibit ${BI} span the calls, so no process can be read.` : `Exhibit ${BI} names the process at the call times.`,
    };
    const sRest = ([...(gapK ? ['off', 'unsigned'] : []), 'doc', 'off', 'other', 'unsigned', 'retired', 'user', ...(gapK ? [] : ['unknown'])] as ScopeId[]).filter((x, i, a) => x !== sKey && a.indexOf(x) === i);
    tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', BI, RI], concept: 'threat-actors', rules: ['BN-3', 'BN-5'],
      prompt: `Use Exhibit ${RI}. Which statement about the process behind the calls is accurate?`,
      options: cap(sKey, sRest, 4).map((id) => ({ id: `sc-${id}`, text: SCOPE[id], why: sWhy[id] })), correct: `sc-${sKey}`,
      reason: gapK ? `Exhibit ${BI} paused before the first call and resumed after the last, so it names no process for the calls, and Exhibit ${RI} cannot be applied yet.` : `Exhibit ${BI} names ${procTxt} on ${h0.name} at the call times. ${sKey === 'doc' || sKey === 'off' ? `The ${v0.entry} row lists that process and signer with update host ${v0.host}; the calls go to ${fa.domain}.` : `No vendor row in Exhibit ${RI} lists ${fa.proc}.`}`,
      takeaway: 'A vendor approval covers one component, its signer and its documented host; anything else is outside it.',
      hints: [`Join the call times to Exhibit ${BI} for the process and signer.`, `Look the process up among the vendor components in Exhibit ${RI}.`],
      evidence: [ev('A', callA.slice(0, 1)), ev(BI, gapK ? pauseB : actB.slice(0, 1)), ev(RI, sKey === 'doc' || sKey === 'off' ? v0Ref : vendRef)], plausible: [sKey === 'unknown' ? 'sc-off' : sKey === 'doc' ? 'sc-off' : sKey === 'off' ? 'sc-doc' : sKey === 'other' ? 'sc-unsigned' : 'sc-other'] }, o));
  }

  // 5. trace
  if (!gapK) {
    const procs = [...new Set(bRows.filter((x) => x.tag !== 'pause').map((x) => x.cols[3]))].filter((p) => p !== fa.proc);
    const onH0 = (p: string) => bRows.some((x) => x.h === 0 && x.cols[3] === p);
    const long = (p: string) => p.length >= fa.proc.length;
    const mixed = n.shuffle(procs);
    const pool = [...new Set([...n.shuffle(procs.filter(onH0)).slice(0, 1), ...mixed.filter(long).slice(0, 1), v0.proc, ...mixed])].filter((p) => p !== fa.proc);
    const tWhy = (p: string) => p === fa.proc ? `Correct: the Exhibit ${BI} rows for ${h0.name} at the call times show ${p}.`
      : onH0(p) ? `${p} ran on ${h0.name}, but not at the call times.` : `${p} ran on other hosts only.`;
    tasks.push(single({ ...tag, id: 'trace', exhibitRefs: ['A', BI], concept: 'log-correlation',
      prompt: `Join Exhibit A to Exhibit ${BI}. Which process made the calls?`,
      options: cap(fa.proc, pool, 4).map((t, i) => ({ id: i === 0 ? 't-key' : `t-${i}`, text: t, why: tWhy(t) })), correct: 't-key',
      reason: `Exhibit A gives the client and the call times; the Exhibit ${BI} rows for ${h0.ip} at those times${fa.offset ? ' (after converting to UTC)' : ''} show ${fa.proc}.`,
      takeaway: 'Join on the host and the time together; what ran on the host at another time is not the caller.',
      hints: ['Note the client and the call times in Exhibit A.', `Filter Exhibit ${BI} on that address at those times.`],
      evidence: [ev('A', callA.slice(0, 1)), ev(BI, actB)], plausible: ['t-1'] }, o));
  }

  // 6. follow
  const fKey: FollowId = gapK ? 'gap' : kind === 'apt' ? 'staging' : kind === 'accident' ? 'usersync' : 'nothing';
  const fWhy: Record<FollowId, string> = {
    staging: fKey === 'staging' ? `Correct: Exhibit ${BI} shows ${fa.proc} writing a .7z archive before the first call.` : gapK ? 'Nothing is recorded during the pause, archive or not.' : `Exhibit ${BI} shows no archive write by ${fa.proc}.`,
    usersync: fKey === 'usersync' ? `Correct: Exhibit ${BI} shows ${fa.proc} started by ${fa.runAs} and a documents folder sync.` : gapK ? 'Nothing is recorded during the pause.' : `${fa.proc} runs as ${fa.runAs}${kind === 'apt' ? ' and syncs no folder' : ', a service account, not a user'}.`,
    nothing: fKey === 'nothing' ? `Correct: Exhibit ${BI} shows only the network connections of ${fa.proc}.` : gapK ? 'Nothing is not the same as unknown: the agent was paused.' : `Exhibit ${BI} shows ${kind === 'apt' ? 'an archive write' : 'a user start and a folder sync'} by ${fa.proc}.`,
    gap: fKey === 'gap' ? `Correct (AN-1): the paused and resumed rows in Exhibit ${BI} span the calls.` : `Exhibit ${BI} has no pause around the calls.`,
    install: `No service installation appears in Exhibit ${BI}.`,
    logon: `No logon appears in Exhibit ${BI}; it records process events only.`,
  };
  const fRest = (['staging', 'usersync', 'nothing', 'gap', 'install', 'logon'] as FollowId[]).filter((x) => x !== fKey);
  tasks.push(single({ ...tag, id: 'follow', exhibitRefs: ['A', BI], concept: 'threat-actors', rules: gapK ? ['AN-1'] : ['AN-3'],
    prompt: `Besides the calls, what does Exhibit ${BI} show for that process on the host?`,
    options: cap(fKey, fRest, 4).map((id) => ({ id: `f-${id}`, text: FOLLOW[id], why: fWhy[id] })), correct: `f-${fKey}`,
    reason: gapK ? `Exhibit ${BI} paused around the calls from ${h0.ip} and resumed only after them, so the process and anything it did are a collection gap (AN-1).`
      : kind === 'apt' ? `Exhibit ${BI} shows ${fa.proc} writing a .7z archive before the first call: data staged before it goes out.`
        : kind === 'accident' ? `Exhibit ${BI} shows ${fa.runAs} starting ${fa.proc} and a documents folder sync: the user’s own action.`
          : `Exhibit ${BI} shows only the network connections of ${fa.proc}: no staging, no user action.`,
    takeaway: 'What the process did besides calling out separates the profiles: staging, a user’s own action, or nothing.',
    hints: [`Filter Exhibit ${BI} on the host and the process.`, 'Look at the events just before the first call.'],
    evidence: [ev('A', callA.slice(0, 1)), ev(BI, gapK ? pauseB : extraB.length ? extraB : actB.slice(0, 1))], plausible: [fKey === 'staging' ? 'f-usersync' : fKey === 'usersync' ? 'f-staging' : 'f-staging'] }, o));

  // 7. disposition
  if (!gapK) {
    const d = bestDisposition(NEXT.map((x) => x.id), { benign });
    const shown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication',
      prompt: `Use the exhibits and Exhibit ${RI}. What should the analyst do with this alert?`, options: shown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) })), correct: `n-${d.best}`,
      rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
      reason: benign ? `The ${v0.entry} entry covers ${fa.proc}, its signer and ${v0.host}: close as a false positive with that entry as the reason, and tune the rule for that component only.`
        : `The calls fit the ${profile} profile, not an approved component: escalate, contain ${h0.name} and preserve the evidence.`,
      takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'Whoever is behind it, unapproved data leaving the host is contained and investigated.',
      hints: [`Decide first whether Exhibit ${RI} approves the calls.`, 'Which option follows the triage rules for that verdict?'],
      evidence: [ev('A', callA.slice(0, 1)), ev(BI, actB.slice(0, 1)), ev(RI, benign || kind === 'supply' ? v0Ref : vendRef)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));
  }

  // 8. classify processes
  const seenProcs = [...new Map(bRows.filter((x) => x.tag !== 'pause').map((x) => [x.cols[3], x.cols[4]])).entries()];
  const statusOf = (p: string, s: string) => fa.vendors.some((v) => v.proc === p) ? 'cl-listed' : fa.retired.proc === p ? 'cl-retired' : s === '(unsigned)' ? 'cl-unsigned' : 'cl-signed';
  const want = level === 1 ? 4 : level === 2 ? 5 : 6;
  const ordered = [...seenProcs.filter(([p]) => p === fa.proc), ...seenProcs.filter(([p]) => p === fa.retired.proc || fa.vendors.some((v) => v.proc === p)), ...n.shuffle(seenProcs.filter(([p]) => p !== fa.proc && p !== fa.retired.proc && !fa.vendors.some((v) => v.proc === p)))];
  const clRows = [...new Map(ordered).entries()].slice(0, want);
  const clWhy = (p: string, s: string) => `${p} is ${s === '(unsigned)' ? 'unsigned' : `signed by ${s}`}; ${fa.vendors.some((v) => v.proc === p) ? `Exhibit ${RI} lists it as a vendor component` : fa.retired.proc === p ? `Exhibit ${RI} lists it as retired` : 'no entry lists it'}.`;
  const clRef = X.rLine((c) => clRows.some(([p]) => p === c[2]));
  const firstB = (p: string) => bLine((x) => x.cols[3] === p)[0];
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: [BI, RI], concept: 'threat-actors',
    prompt: `Classify each process in Exhibit ${BI} by its signer and Exhibit ${RI}.`, choices: CLASS_CHOICES(RI),
    rows: clRows.map(([p, s], i) => ({ id: `row-${i}`, label: p, correct: statusOf(p, s), why: clWhy(p, s) })),
    reason: 'A signature says who built the software, not whether the organization approved it; the register says which components are approved, and which are retired.',
    takeaway: 'Signed is not the same as approved, and unsigned is not the same as malicious: check both.',
    hints: [`Read the signer column in Exhibit ${BI}.`, `Look each process up in Exhibit ${RI}.`],
    evidence: [ev(BI, clRows.map(([p]) => firstB(p)).filter((x) => x !== undefined).sort((a, b) => a - b)), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-signed'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = benign ? `${fa.proc} is the listed ${v0.entry} calling its documented update host: a false positive.`
    : gapK ? `${h0.name} called ${fa.domain} ${fa.calls} times, but the EDR paused around the calls, so the process and the profile are unknown until another source fills the gap.`
      : `${fa.proc} on ${h0.name} called ${fa.domain} ${fa.calls} times: the ${profile} profile.`;
  return {
    templateId: 'intel-attrib', title: ph.pick(TITLES), intro: ph.pick(INTROS), context: sub(ph.pick(CONTEXTS)),
    variant: kind, artifacts: fa.refFirst ? [A, R, B] : [A, B, R], tasks,
    walkthrough: [
      { text: `Apply the rule to Exhibit A: only ${h0.ip} sent ${fa.calls} POST requests to one domain (${fa.domain}) within 30 minutes.`, evidenceRefs: [ev('A', callA.slice(0, 1))] },
      { text: gapK ? `Exhibit ${BI} paused around the calls: report the gap and fill it from the host's Sysmon network events (AN-1, AN-2).` : `Join to Exhibit ${BI}: ${procTxt}${extraB.length ? `, with ${kind === 'apt' ? 'an archive written first' : 'a user start and a folder sync'}` : ''}.`, evidenceRefs: [ev(BI, gapK ? pauseB : actB.slice(0, 1))] },
      { text: gapK ? 'Every profile turns on the process, so do not attribute until the gap is filled.' : `Compare with Exhibit ${RI}: ${benign ? 'the listed component calling its documented host' : `the ${profile} profile`}.`, evidenceRefs: [ev(RI, vendRef)] },
      { text: 'Common traps: a vendor component that checks in three times, signed software that is not approved, a retired component still running, and an alarming guess during a gap.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined, verdict: verdictLine,
    },
    fingerprint: [`intel-attrib:${kind}`, h0.name, String(fa.base)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Process or tooling'));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('signer'));
  const A = seg.artifacts.find((a) => a !== R && a !== B);
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const rm = /sends (\d+) or more POST requests to the same external domain within (\d+) minutes/.exec(seg.intro);
  if (!rm) return { keys, problems: ['intro states no rule'] };
  const need = Number(rm[1]); const winMin = Number(rm[2]);
  const vendors = rRows.filter((c) => c[1] === 'vendor component').map((c) => ({ proc: c[2], signer: c[3], host: c[4].replace(/^update host /, '') }));
  const retired = rRows.filter((c) => /^retired/.test(c[1])).map((c) => c[2]);
  const ah = cells(A.lines[0]);
  const aRows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(`${c[0].replace(' ', 'T')}Z`)!, ip: c[ah.indexOf('client')], method: c[ah.indexOf('method')], domain: c[ah.indexOf('domain')] }));
  const posts = aRows.filter((x) => x.method === 'POST');
  const fire = new Map<string, { domain: string; from: number; to: number; n: number }>();
  for (const x of posts) {
    const w = posts.filter((y) => y.ip === x.ip && y.domain === x.domain && y.t >= x.t && y.t < x.t + winMin * MIN);
    if (w.length >= need && w.length > (fire.get(x.ip)?.n ?? 0)) fire.set(x.ip, { domain: x.domain, from: x.t, to: Math.max(...w.map((y) => y.t)), n: w.length });
  }
  if (fire.size !== 1) return { keys, problems: [`expected one client to fire, found ${fire.size}`] };
  const [ip0, run] = [...fire.entries()][0];
  const bh = cells(B.lines[0]);
  const bRows = B.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, c }));
  const col = (x: { c: string[] }, k: string) => x.c[bh.indexOf(k)];
  const pauses = bRows.filter((x) => /paused|resumed/.test(col(x, 'event') ?? ''));
  const ps = pauses.length === 2 ? [pauses[0].t, pauses[1].t] : null;
  const gap = !!ps && ps[0] <= run.from && ps[1] >= run.to;
  const around = bRows.filter((x) => !pauses.includes(x) && col(x, 'ip') === ip0 && col(x, 'event') === 'network connection' && x.t >= run.from - MIN && x.t <= run.to + MIN);
  const procs = [...new Set(around.map((x) => col(x, 'process')))];
  if (!gap && procs.length !== 1) problems.push(`trace: ${procs.length} processes at the call times`);
  const proc = procs[0] ?? ''; const signer = around[0] ? col(around[0], 'signer') : '';
  const V = vendors.find((v) => v.proc === proc && v.signer === signer);
  const extra = bRows.filter((x) => col(x, 'ip') === ip0 && col(x, 'process') === proc && col(x, 'event') !== 'network connection');
  const staged = extra.some((x) => /^archive write/.test(col(x, 'event')));
  const userSync = extra.some((x) => /^process start \(user\)/.test(col(x, 'event'))) && extra.some((x) => /^folder sync/.test(col(x, 'event')));
  const vId: VerdictId = gap ? 'unknown' : V ? (V.host === run.domain ? 'benign' : 'supply') : signer === '(unsigned)' ? (staged ? 'apt' : 'unknown') : userSync ? 'accident' : 'unknown';
  if (vId === 'unknown' && !gap) problems.push('verdict: no profile fits');
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  byText('source', ip0);
  byText('scope', SCOPE[gap ? 'unknown' : V ? (V.host === run.domain ? 'doc' : 'off') : signer === '(unsigned)' ? 'unsigned' : 'other']);
  if (seg.tasks.some((x) => x.id === 'trace') && proc) byText('trace', proc);
  byText('follow', FOLLOW[gap ? 'gap' : staged ? 'staging' : userSync ? 'usersync' : 'nothing']);
  if (seg.tasks.some((x) => x.id === 'gap')) { if (gap) byText('gap', GAP_FILL); else problems.push('gap: no pause spans the calls'); }
  const next = seg.tasks.find((x) => x.id === 'next');
  if (next) {
    const acts = next.options.map((x) => ({ id: x.id, a: classifyTriage(x.text) }));
    if (acts.some((x) => !x.a)) problems.push('next: an option does not read as a disposition');
    const dd = bestDisposition(acts.flatMap((x) => (x.a ? [x.a] : [])), { benign: vId === 'benign' });
    const hit = acts.filter((x) => x.a === dd.best);
    if (hit.length === 1) keys.next = { ids: [hit[0].id] }; else problems.push('next: rules do not give exactly one answer');
  }
  const cls = seg.tasks.find((x) => x.id === 'class');
  if (cls) keys.class = { rows: Object.fromEntries((cls.rows ?? []).map((row) => {
    const p = row.label;
    const s = bRows.find((x) => col(x, 'process') === p);
    if (!s) { problems.push(`class: ${p} not in Exhibit B`); return [row.id, '?']; }
    const i = vendors.some((v) => v.proc === p) ? 0 : retired.includes(p) ? 1 : col(s, 'signer') === '(unsigned)' ? 3 : 2;
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[i].text) ?? '?'];
  })) };
  return { keys, problems };
}

export const attribution: PbqTemplate<Facts> = {
  id: 'intel-attrib', version: 1, topic: 'intel', domain: 'Security Operations', name: 'Attribution of a callback: APT, supply chain, unintentional insider or vendor check-in',
  concepts: ['threat-actors', 'supply-chain', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'containment-vs-eradication'],
  variants: ['apt', 'supply', 'accident', 'benign', 'gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
