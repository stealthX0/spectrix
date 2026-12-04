/**
 * Windows 4: Kerberos service ticket requests (objective 1.2/1.3: Kerberoasting, ATT&CK T1558.003; event 4769 on the
 * domain controllers), three structures (review 3, phase 4):
 *  - burst: the RC4 requests come seconds apart.
 *  - paced: the RC4 requests are spread over several minutes, still inside the rule's window.
 *  - mixed: the same client also asks for AES tickets in between, which the rule does not count.
 * Exhibit A is the domain controllers' event 4769 log (account, client address, service, ticket encryption type);
 * Exhibit B is the EDR process event table on the workstations (which tool ran). The reference is the service account
 * and audit register: service groups with their accounts and whether audits may touch them, the approved audits with
 * host, account, tool and window, and a retired audit. The rule counts services in the register's groups.
 * Facts (B-ledger): 4769 records Ticket Encryption Type, 0x17 = RC4-HMAC, 0x12 = AES256-CTS-HMAC-SHA1-96 (Microsoft
 * event 4769 reference); ATT&CK T1558.003 names many 4769 RC4 requests as the detection.
 * Kinds: plain (the client is no approved audit host), window (the approved audit outside its window), tier (the
 * approved audit in its window, but the group it reached is excluded from audits), benign (BN-1/BN-3), and at L3 gap
 * (the EDR upload paused during the requests: AN-1; the host's local Sysmon log fills it, AN-2).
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

type Family = 'burst' | 'paced' | 'mixed';
type Kind = 'plain' | 'window' | 'tier' | 'benign' | 'gap';
interface Host { name: string; ip: string; user: string; proc: string }
interface Group { entry: string; members: string[]; inScope: boolean }
interface Audit { entry: string; host: string; user: string; proc: string; win: [number, number] }

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; span: number; offset: number;
  /** 0 the requesting client, 1 a workstation whose legacy app asks RC4 tickets for two services (near miss), then ordinary hosts. */
  hosts: Host[];
  /** 0 the group the requests reach, 1 the file and print services everyone uses, 2 another group. */
  groups: Group[];
  /** 0 the audit entry the kinds turn on (lists host 0 except in plain), 1 an audit for another host. */
  audits: Audit[];
  retired: { host: string; date: string };
  /** Services of group 0 asked for with RC4; the minute the requests start. */
  hit: string[]; t0: number;
  actor: { user: string; proc: string };
  gap: boolean;
  refFirst: boolean;
}

const p2 = (n: number) => String(n).padStart(2, '0');
const mod = (m: number) => `${p2(Math.floor(m / 60))}:${p2(m % 60)}`;
const tod = (t: number) => Math.floor((t % 86_400_000) / 60_000);
const RC4 = '0x17';
const AES = '0x12';
const ORGS = ['Calder Freight', 'Brightwater Credit Union', 'Hollis Manufacturing', 'Pinecrest University', 'Meridian Retail Group', 'Arcadia Software'];
const SVC = ['svc_crm', 'svc_web', 'svc_hr', 'svc_sql', 'svc_erp', 'svc_bi', 'svc_wsus', 'svc_sccm', 'svc_backup', 'svc_jira', 'svc_wiki', 'svc_pay', 'svc_vault', 'svc_iis', 'svc_etl', 'svc_docs', 'svc_ldap', 'svc_mdm'];
const FILE_SVC = ['svc_files', 'svc_print', 'svc_dfs'];
const G0 = ['Application services', 'Data platform services', 'Business system services', 'Line-of-business services'];
const G2 = ['Infrastructure services', 'Management services', 'Reporting services'];
const ROGUE = ['tgsreq.exe', 'spnlist.exe', 'kreq.exe', 'ticketgrab.exe'];
const WS_PROCS = ['msedge.exe', 'outlook.exe', 'excel.exe', 'teams.exe', 'winword.exe'];

function drawKind(f: Rng, level: Level): Kind {
  if (level === 1) return f.chance(0.5) ? 'plain' : 'window';
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['plain', 0.35], ['window', 0.25], ['tier', 0.3]]);
  return f.weighted<Kind>([['benign', 0.16], ['gap', 0.26], ['plain', 0.22], ['window', 0.16], ['tier', 0.2]]);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const family = f.pick<Family>(['burst', 'paced', 'mixed']);
  const drawn = drawKind(f, level);
  // A Mixed chain passes core facts: a benign segment cannot hand on a compromised host, so it is never drawn then.
  const kind: Kind = core && drawn === 'benign' ? 'plain' : drawn;
  const H = level === 1 ? 5 : level === 2 ? 6 : 7;
  const net = f.pick(['10.20.30', '10.40.12', '172.16.8', '192.168.50']);
  const names = distinct(H + 3, () => (f.chance(0.4) ? `IT-WS-${p2(f.int(1, 30))}` : `WS-${f.pick(['FIN', 'HR', 'OPS', 'ENG', 'SAL'])}-${String(f.int(1, 140)).padStart(3, '0')}`));
  const ips = distinct(H, () => `${net}.${f.int(10, 250)}`);
  const users = distinct(H, () => `${f.pick(FIRST)}.${f.pick(LAST)}`);
  const wsProcs = f.shuffle(WS_PROCS);
  const hosts: Host[] = names.slice(0, H).map((name, i) => ({ name, ip: ips[i], user: users[i], proc: wsProcs[i % wsProcs.length] }));
  const elsewhere = names.slice(H, H + 3);
  const svc = f.shuffle(SVC);
  const groups: Group[] = [
    { entry: f.pick(G0), members: svc.slice(0, 6), inScope: kind === 'tier' ? false : kind === 'plain' ? f.chance(0.5) : true },
    { entry: 'File and print services', members: f.shuffle(FILE_SVC).slice(0, 2), inScope: true },
    { entry: f.pick(G2), members: svc.slice(6, 10), inScope: f.chance(0.5) },
  ];
  const span = level === 1 ? 30 : level === 2 ? 45 : 60;
  const base = drawBaseTime(f);
  const t0 = Math.round(span * (0.35 + f.next() * 0.25));
  const hit = f.sample(groups[0].members.slice(2), level === 1 ? 3 : level === 2 ? f.int(3, 4) : 4);
  const aS = tod(base + t0 * MIN); const aE = tod(base + (t0 + 9) * MIN);
  const fl = (m: number) => Math.floor(m / 15) * 15;
  const ce = (m: number) => Math.ceil(m / 15) * 15;
  const win: [number, number] = kind === 'window' ? (() => { const e = fl(aS - f.int(10, 40)); return [e - f.int(4, 8) * 15, e] as [number, number]; })() : [fl(aS - f.int(20, 70)), ce(aE + f.int(20, 80))];
  const auditUser = f.pick(['svc_adaudit', 'svc_secaudit', 'svc_pwaudit']);
  const audits: Audit[] = [
    { entry: 'AD security assessment', host: kind === 'plain' ? f.pick([...elsewhere.slice(0, 2), hosts[2].name]) : hosts[0].name, user: auditUser, proc: 'ADAssess.exe', win },
    { entry: 'Password policy audit', host: elsewhere[2], user: 'svc_pwcheck', proc: 'PwPolicy.exe', win: [f.pick([60, 120, 1260]), 0] },
  ];
  audits[1].win = [audits[1].win[0], audits[1].win[0] + f.pick([90, 120, 150])];
  const actor = kind === 'plain' ? { user: hosts[0].user, proc: f.pick(ROGUE) } : { user: auditUser, proc: 'ADAssess.exe' };
  return {
    family, kind, level, org: f.pick(ORGS), base, span, offset: level === 3 ? f.pick([60, 120, -300, -240, 330]) : 0,
    hosts, groups, audits, retired: { host: elsewhere[1], date: `2024-${p2(f.int(1, 12))}-${p2(f.int(1, 28))}` }, hit, t0, actor,
    gap: kind === 'gap', refFirst: level >= 2 && f.chance(0.25),
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface ARow { t: number; seq: number; h: number; cols: string[]; tag: 'scan' | 'scan-aes' | 'near' | 'noise' }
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
  const aRow = (t: number, h: number, account: string, service: string, enc: string, tag: ARow['tag']): ARow =>
    ({ t, seq: seq++, h, cols: [account, fa.hosts[h].ip, service, enc, '0x0'], tag });
  // The requests: one RC4 ticket per service account; the mixed structure adds AES requests in between.
  let tc = T0 + n.int(1, 20) * SEC;
  for (const s of fa.hit) {
    aRows.push(aRow(tc, 0, fa.actor.user, s, RC4, 'scan'));
    if (fa.family === 'mixed') aRows.push(aRow(tc + n.int(3, 9) * SEC, 0, fa.actor.user, n.pick(g1.members), AES, 'scan-aes'));
    tc += (fa.family === 'paced' ? n.int(70, 130) : n.int(10, 40)) * SEC;
  }
  const TE = tc;
  // The near miss: a legacy application that asks RC4 tickets for the same two services all day.
  const pair = n.sample(g0.members.slice(0, 2), 2);
  const nearN = fa.level === 1 ? 2 : 3;
  for (let i = 0; i < nearN; i++) aRows.push(aRow(between(at(1), at(fa.span - 1)), 1, fa.hosts[1].user, pair[i % 2], RC4, 'near'));
  const goalA = fa.level === 1 ? n.int(16, 20) : fa.level === 2 ? n.int(33, 40) : n.int(50, 58);
  const per = Math.floor(goalA / fa.hosts.length);
  // Everyone else asks AES tickets for file and print; the requesting host's own requests stay clear of the burst.
  const addA = (h: number) => {
    const t = h === 0 ? awayFrom(at(0), at(fa.span), T0 - 12 * MIN, TE + 12 * MIN) : between(at(0), at(fa.span));
    const host = fa.hosts[h];
    if (h === 1) aRows.push(aRow(t, 1, host.user, n.pick(pair), RC4, 'near'));
    else aRows.push(aRow(t, h, host.user, n.chance(0.75) ? n.pick(g1.members) : n.pick(fa.groups[2].members), AES, 'noise'));
  };
  for (let h = 0; h < fa.hosts.length; h++) for (let i = aRows.filter((x) => x.h === h).length; i < per + (h <= 1 ? 0 : n.int(0, 1)); i++) addA(h);
  while (aRows.length < goalA) addA(n.int(2, fa.hosts.length - 1));
  aRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table', title: 'Domain controllers, event 4769 Kerberos service ticket requests (times UTC)', source: 'SIEM export',
    lines: table(['time', 'account', 'client', 'service', 'enctype', 'result'], aRows.map((x) => [dt(x.t), ...x.cols])) };

  // Exhibit B: EDR process events on the workstations.
  const goalB = fa.level === 1 ? n.int(11, 13) : fa.level === 2 ? n.int(22, 27) : n.int(30, 36);
  const perB = Math.max(1, Math.floor(goalB / fa.hosts.length));
  const B0: BRow[] = [];
  const bRow = (t: number, h: number, user: string, proc: string, event: string, tag: BRow['tag']): BRow => ({ t, seq: seq++, h, cols: [fa.hosts[h].name, fa.hosts[h].ip, user, proc, event], tag });
  const nAct = fa.level === 1 ? 1 : 2;
  for (let i = 0; i < nAct; i++) B0.push(bRow(i === 0 ? T0 - n.int(5, 40) * SEC : between(T0 + 20 * SEC, TE), 0, fa.actor.user, fa.actor.proc, i === 0 ? 'process start' : 'network connection', 'actor'));
  const other = n.int(2, fa.hosts.length - 1);
  B0.push(bRow(between(at(0), at(fa.span)), other, fa.hosts[other].user, fa.hosts[other].proc, 'network connection', 'noise'));
  // The near-miss host runs its legacy application.
  B0.push(bRow(between(at(0), at(fa.span)), 1, fa.hosts[1].user, 'LegacyERP.exe', 'network connection', 'noise'));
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
    // Top up outside the pause so the log keeps its size.
    while (bRows.length < goalB - 2) { const h = n.int(1, fa.hosts.length - 1); const host = fa.hosts[h]; const t = awayFrom(at(-4), at(fa.span + 2), ps - MIN, pe + MIN); bRows.push(bRow(t, h, host.user, n.chance(0.6) ? host.proc : 'explorer.exe', n.pick(['process start', 'file write']), 'noise')); }
    const mk = (t: number, text: string): BRow => ({ t, seq: seq++, h: null, cols: ['-', '-', '-', '-', text], tag: 'pause' });
    bRows.push(mk(ps, '[agent] event upload paused'), mk(pe, '[agent] event upload resumed'));
  }
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmt = (t: number) => (off ? iso(t, off) : dt(t));
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const B: Artifact = { id: logId, kind: 'table', title: `EDR process events, workstations (${zone})`, source: 'EDR console export',
    lines: table(['time', 'host', 'ip', 'user', 'process', 'event'], bRows.map((x) => [fmt(x.t), ...x.cols])) };

  const rows = [
    ...fa.groups.map((g) => [g.entry, 'service group', g.members.join(', '), g.inScope ? 'in audit scope' : 'excluded from audits (tier 0)', '-']),
    ...fa.audits.map((s) => [s.entry, 'approved audit', s.host, `${s.proc} as ${s.user}`, `daily ${mod(s.win[0])}-${mod(s.win[1])}`]),
    ['Legacy SPN review', `retired ${fa.retired.date}`, fa.retired.host, 'decommissioned', '-'],
  ];
  const R = referenceExhibit({ id: refId, title: 'Service account and audit register (windows UTC)', source: 'Identity team register', columns: ['Entry', 'Type', 'Host or accounts', 'Detail', 'Window'], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, B, R, aRows, bRows, rLine };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  unlisted: 'No audit entry covers the client host: treat the requests as hostile',
  unscoped: 'A listed audit host, but outside its window or on an excluded group',
  approved: 'The approved audit in its window, on a group that is in audit scope',
  unknown: 'The audit host and group match, but who made the requests is unknown',
  noise: 'Routine application traffic: the client asked for its usual services',
  retired: 'A retired audit: the register shows that the source no longer audits',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  in: 'A listed audit host, inside its window, on a group in audit scope',
  none: 'No approved audit entry in the register lists this client host',
  window: 'An audit entry lists this host, but its window had already closed',
  group: 'The host and window match, but that group is excluded from audits',
  retired: 'The client host is the one host the register lists as a retired audit',
  enc: 'The requests asked for AES tickets, which this rule does not count',
} as const;
type ScopeId = keyof typeof SCOPE;

const FOLLOW = {
  listed: 'The requests ran as the account and tool that its entry lists',
  unlisted: 'The requests ran as an account and tool that no audit entry lists',
  gap: 'The EDR upload paused during the requests, so the tool is unknown',
  none: 'The EDR events show no activity at all on that host around the requests',
  other: 'The EDR events show the requests came from some other host',
  normal: 'The EDR events show only routine processes that every host runs',
} as const;
type FollowId = keyof typeof FOLLOW;

const GAP_FILL = 'Pull the host’s local Sysmon process events for the paused period';
const GAP_OTHER = {
  close: 'Close it as benign: no rows during the pause means nothing ran then',
  contain: 'Isolate the host now: a paused agent proves an intruder tampered',
  wait: 'Wait for the next burst of requests from that host before deciding',
  tune: 'Add the host to the audit entry again so that the alert stops firing',
  reread: 'Rebuild the paused rows from Exhibit A, which records the tool',
} as const;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the audit entry, and tune the rule' },
  { id: 'escalate-contain', text: 'Escalate as an incident: isolate the host, reset service passwords' },
  { id: 'close-no-note', text: 'Close the alert without a note: the ticket requests all succeeded' },
  { id: 'disable-rule', text: 'Disable the detection rule: RC4 requests mostly come from old applications' },
  { id: 'suppress-host', text: 'Suppress all alerts from the client host for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for a second burst of requests first' },
];
const NEXT_WHY: Record<string, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the audit entry covers the host, the window, the tool and a group in audit scope; record it and tune the rule for that audit only.' : 'Violates BN-3: nothing approves these requests within their scope, so closing would dismiss a live finding.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: the approved audit on its listed host and group in its window is not an incident; isolating it and resetting passwords fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): nothing approves these RC4 ticket requests, so isolate the client and reset the passwords of the service accounts it asked for, which may be cracked offline.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the register entry recorded.' : 'Violates BN-3: a granted ticket is exactly what offline cracking needs; success is the problem, not the all-clear.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the approved audit; disabling the rule hides the next unapproved burst.' : 'Violates BN-5: this burst is a true finding; disabling the rule would hide it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every alert for the host hides unrelated activity; exclude only the approved audit.' : 'Violates BN-5: suppressing the host hides a client that is still requesting tickets.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains the requests; waiting adds nothing.' : 'Violates BN-3: the tickets are already issued and can be cracked offline; waiting gives that time.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-fire-no', text: `Fired the rule; not a listed audit host in Exhibit ${r}` },
  { id: 'cl-fire-yes', text: `Fired the rule; a listed audit host in Exhibit ${r}` },
  { id: 'cl-quiet-yes', text: `Did not fire the rule; a listed audit host in Exhibit ${r}` },
  { id: 'cl-quiet-no', text: `Did not fire the rule; not a listed audit host in Exhibit ${r}` },
];

const RULE = (r: string) => `rule KRB-3 fires when one client address requests RC4 (${RC4}) service tickets for 3 or more different service accounts in the groups of Exhibit ${r} within 10 minutes`;
const INTROS = [
  'The SIEM raised an alert: %RULE%. It fired once in the last hour.',
  'A Kerberos alert needs triage: %RULE%; it fired on one client.',
  'Your shift starts with one open identity alert: %RULE%.',
  'The identity team asks for a second opinion on an alert: %RULE%.',
];
const CONTEXTS = [
  '%ORG% allows ticket-request audits only through the register. Exhibit %R% is authoritative and complete: an audit host, tool, group or window not listed is not approved.',
  '%ORG% protects its service accounts closely. Exhibit %R% is the authoritative, complete register of service groups, which of them audits may touch, and the approved audits.',
  'At %ORG%, the identity team keeps the service account and audit register (Exhibit %R%) authoritative and complete; anything outside an entry’s scope is not approved.',
];
const TITLES = ['Kerberos ticket alert', 'KRB-3 alert: RC4 service tickets', 'Service ticket burst from a workstation', 'RC4 tickets: approved audit or not?'];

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
  const s0 = fa.audits[0]; const g0 = fa.groups[0];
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
  const auditRef = X.rLine((c) => c[1] === 'approved audit');
  const entryRef = X.rLine((c) => c[1] === 'approved audit' && c[2] === h0.name);
  const winTxt = (s: { win: [number, number] }) => `daily ${mod(s.win[0])}-${mod(s.win[1])}`;
  const actorTxt = `${fa.actor.user} via ${fa.actor.proc}`;
  const listedActor = `${s0.user} via ${s0.proc}`;
  const auditHosts = fa.audits.map((s) => s.host);
  const notListed = `Exhibit ${RI} lists ${auditHosts.join(' and ')} as approved audit hosts; ${h0.name} is not one of them`;
  const scopeWhy = kind === 'window' ? `${h0.name} is the listed audit host, but only ${winTxt(s0)} UTC, and the requests came after that window`
    : kind === 'tier' ? `${h0.name} is the listed audit host in its window, but ${g0.entry} is excluded from audits (tier 0)` : '';
  const tag = { topic: 'windows' as const };
  const tasks: Task[] = [];

  // 1. verdict (anchor)
  const vKey: VerdictId = kind === 'plain' ? 'unlisted' : kind === 'window' || kind === 'tier' ? 'unscoped' : benign ? 'approved' : 'unknown';
  const vWhy: Record<VerdictId, string> = {
    unlisted: vKey === 'unlisted' ? `Correct (BN-3): ${notListed}.` : `${h0.name} is the listed audit host in Exhibit ${RI}; the question is whether these requests fit its entry.`,
    unscoped: vKey === 'unscoped' ? `Correct (BN-5): ${scopeWhy}.` : vKey === 'unlisted' ? 'No audit entry lists the client host, so there is no entry whose scope the requests could fall outside.' : `The requests fall in the ${winTxt(s0)} UTC window, and ${g0.entry} is in audit scope.`,
    approved: vKey === 'approved' ? `Correct (BN-1, BN-3): ${h0.name} is the listed audit host, the requests fall in its window, ${g0.entry} is in audit scope, and Exhibit ${BI} shows ${listedActor}.` : vKey === 'unknown' ? `The host, window and group match, but Exhibit ${BI} paused during the requests, so the tool cannot be checked.` : vKey === 'unlisted' ? `${h0.name} is in no audit entry, so nothing approves the requests.` : `The approval does not cover these requests: ${scopeWhy}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${h0.name} is the listed audit host in its window on a group in audit scope, but Exhibit ${BI} paused during the requests and resumed after them, so the tool is unknown.` : `Exhibit ${BI} has no pause during the requests; its rows already show the tool.`,
    noise: `${h0.ip} asked RC4 tickets for ${fa.hit.length} different ${g0.entry} accounts within minutes; the legacy client ${h1.ip} is the one that asks for the same two all day.`,
    retired: `The retired entry is ${fa.retired.host}, not ${h0.name}.`,
  };
  const vPl: VerdictId = benign ? 'unscoped' : vKey === 'unscoped' || vKey === 'unknown' ? 'approved' : 'noise';
  const vRest: VerdictId[] = [vPl, ...n.shuffle((['unscoped', 'approved', 'unlisted', 'unknown', 'retired', 'noise'] as VerdictId[]).filter((x) => x !== vKey && x !== vPl))];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'kerberoasting',
    prompt: 'Correlate the exhibits. What is the best-supported verdict for this alert?',
    options: cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] })), correct: `v-${vKey}`,
    rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    reason: vKey === 'unlisted' ? `${h0.ip} (${h0.name}) asked RC4 tickets for ${fa.hit.length} ${g0.entry} accounts within minutes. ${notListed}; under the complete-register statement the requests are not approved.`
      : vKey === 'unscoped' ? `${h0.ip} (${h0.name}) asked RC4 tickets for ${fa.hit.length} ${g0.entry} accounts. ${scopeWhy[0].toUpperCase()}${scopeWhy.slice(1)}. An approval covers only its stated scope (BN-5).`
        : vKey === 'approved' ? `${h0.ip} (${h0.name}) asked tickets for ${g0.entry} inside the ${winTxt(s0)} UTC window of its audit entry, the group is in audit scope, and Exhibit ${BI} shows ${listedActor} behind it. An approved audit inside its scope is a false positive for this rule.`
          : `${h0.name} is the listed audit host, in its window, on a group in audit scope, but the Exhibit ${BI} agent paused during the requests and resumed after. Without that period the tool cannot be checked: report it as a gap.`,
    takeaway: 'A burst of RC4 service tickets is benign only when the register covers the host, the window, the tool and a group in audit scope.',
    hints: [`Use the groups in Exhibit ${RI} to count the RC4 requests per client in Exhibit A.`, `Look the client host up among the audits in Exhibit ${RI}, then check the tool in Exhibit ${BI}.`],
    evidence: [ev('A', scanEv.slice(0, 1)), ev(BI, [...new Set([nameLine, ...(gapK ? pauseB : actB.slice(-1))])].sort((a, b) => a - b)), ev(RI, [...new Set([...(vKey === 'unlisted' ? auditRef : entryRef), ...groupRef])].sort((a, b) => a - b))],
    plausible: [`v-${vPl}`] }, o));

  // 2. gap (L3 gap anchor 2)
  if (gapK) {
    const opts: Opt[] = [
      { id: 'g-fill', text: GAP_FILL, why: 'Correct (AN-2): Sysmon writes process creation events to the host’s own event log, independently of the paused EDR upload.' },
      { id: 'g-close', text: GAP_OTHER.close, why: 'Violates AN-1: no rows while the agent was paused means nothing was collected, not that nothing ran.' },
      { id: 'g-contain', text: GAP_OTHER.contain, why: 'Violates AN-3: nothing shows who or what paused the agent; the most alarming explanation is not evidence, and BN-4 warns against containing the approved audit.' },
      { id: 'g-wait', text: GAP_OTHER.wait, why: 'Violates AN-2: the gap can be filled now from an independent source; waiting leaves it open.' },
      { id: 'g-tune', text: GAP_OTHER.tune, why: `Violates BN-2: ${h0.name} is already the listed audit host; editing the register does not fill the gap.` },
      { id: 'g-reread', text: GAP_OTHER.reread, why: 'Exhibit A records the account, client, service and encryption type only; it names no process.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `Exhibit ${BI} paused around the requests. What should the analyst do before deciding the alert?`,
      options: cap(opts[0], opts.slice(1), 4), correct: 'g-fill',
      reason: `The rows where Exhibit ${BI} paused and resumed${fa.offset ? ' (convert its local times to UTC)' : ''} span the requests from ${h0.ip} in Exhibit A. ${h0.name} is the listed audit host in its window in Exhibit ${RI}, so only the tool is unknown; fill it from a source that recorded the same period.`,
      takeaway: 'Missing events during an outage are unknown, not absent; fill the gap from an independent source.',
      hints: [`Find the paused and resumed rows in Exhibit ${BI} and convert them to UTC.`, 'Which other source on the host records process starts for that period?'],
      evidence: [ev('A', scanEv.slice(0, 1)), ev(BI, pauseB), ev(RI, entryRef)], plausible: ['g-close', 'g-contain'] }, o));
  }

  // 3. source
  {
    const pool = [0, 1, ...n.shuffle(fa.hosts.map((_, i) => i).slice(2))];
    const why = (i: number) => i === 0 ? `Correct: ${h0.ip} asked RC4 tickets for ${fa.hit.length} different ${g0.entry} accounts within minutes.`
      : i === 1 ? `${h1.ip} asks RC4 tickets for the same two ${g0.entry} accounts all day: two accounts, one short of the rule.`
        : `${fa.hosts[i].ip} asked AES tickets only, which the rule does not count.`;
    tasks.push(single({ ...tag, id: 'source', exhibitRefs: ['A', RI], concept: 'kerberoasting',
      prompt: 'Apply the rule in the scenario to Exhibit A. Which client address fired it?',
      options: pool.slice(0, nOpts(4)).map((i) => ({ id: i === 0 ? 's-key' : `s-${i}`, text: fa.hosts[i].ip, why: why(i) })), correct: 's-key',
      reason: `Only ${h0.ip} asked RC4 (${RC4}) tickets for ${fa.hit.length} different ${g0.entry} accounts within 10 minutes; ${h1.ip} asks RC4 tickets for the same group, but only two accounts.`,
      takeaway: 'Count distinct service accounts with RC4 tickets per client and time window, not rows; AES requests do not count.',
      hints: [`Note the accounts in the groups of Exhibit ${RI}.`, `For each client in Exhibit A, count the different accounts it asked ${RC4} tickets for within 10 minutes.`],
      evidence: [ev('A', [...scanEv, ...nearEv].sort((a, b) => a - b)), ev(RI, groupRef)], plausible: ['s-1'] }, o));
  }

  // 4. scope
  const sKey: ScopeId = kind === 'plain' ? 'none' : kind === 'window' ? 'window' : kind === 'tier' ? 'group' : 'in';
  const sWhy: Record<ScopeId, string> = {
    in: sKey === 'in' ? `Correct: ${h0.name} is the listed audit host, the requests fall in its ${winTxt(s0)} UTC window, and ${g0.entry} is in audit scope.` : sKey === 'none' ? `No audit entry lists ${h0.name}.` : `${scopeWhy}.`,
    none: sKey === 'none' ? `Correct: ${notListed}.` : `Exhibit ${RI} lists ${h0.name} as the host of the ${s0.entry} entry.`,
    window: sKey === 'window' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? `${h0.name} is not a listed audit host, so there is no window to check.` : `The requests fall inside the ${winTxt(s0)} UTC window.`,
    group: sKey === 'group' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? `${h0.name} is not a listed audit host, so the group question does not arise.` : g0.inScope ? `${g0.entry} is in audit scope.` : `${g0.entry} is excluded, but the window is the first thing that fails.`,
    retired: `The retired entry is ${fa.retired.host}, not ${h0.name}.`,
    enc: `Exhibit A shows ${RC4} (RC4-HMAC) on the requests that fired the rule, not ${AES} (AES256).`,
  };
  const sRest = (['window', 'in', 'none', 'group', 'retired', 'enc'] as ScopeId[]).filter((x) => x !== sKey);
  tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', BI, RI], concept: 'kerberoasting', rules: ['BN-3', 'BN-5'],
    prompt: `Use Exhibit ${RI}. Which statement about this alert is accurate?`,
    options: cap(sKey, sRest, 4).map((id) => ({ id: `sc-${id}`, text: SCOPE[id], why: sWhy[id] })), correct: `sc-${sKey}`,
    reason: `Exhibit ${RI} is authoritative and complete. ${sKey === 'none' ? `${h0.name} appears in no audit row of it, so nothing approves its requests.` : sKey === 'window' ? `The ${s0.entry} row allows ${h0.name} ${winTxt(s0)} UTC; the requests in Exhibit A start after that window closes.` : sKey === 'group' ? `The ${s0.entry} row names ${h0.name} and its window spans the requests, but the ${g0.entry} row says excluded from audits.` : `The ${s0.entry} row names ${h0.name}, its ${winTxt(s0)} UTC window spans the requests, and the ${g0.entry} row is in audit scope.`}`,
    takeaway: 'An approval covers one audit host, in its window, on groups in audit scope; check all three.',
    hints: ['Read the client host, the request times and the group it reached.', `Find the host among the audits in Exhibit ${RI}, then read the group’s row.`],
    evidence: [ev('A', scanEv), ev(BI, [nameLine]), ev(RI, [...new Set([...(sKey === 'none' ? auditRef : entryRef), ...groupRef])].sort((a, b) => a - b))], plausible: [sKey === 'in' ? 'sc-group' : sKey === 'none' ? 'sc-retired' : 'sc-in'] }, o));

  // 5. trace
  if (!gapK) {
    const procs = [...new Set(bRows.filter((x) => x.tag !== 'pause').map((x) => x.cols[3]))];
    const extra = [s0.proc, fa.actor.proc, h0.proc, ...fa.audits.map((x) => x.proc), 'LegacyERP.exe'];
    const inB = n.shuffle(procs.filter((x) => x !== fa.actor.proc));
    const pool = [...new Set([...inB.slice(0, 2), ...n.shuffle([...extra, ...inB.slice(2)])])].filter((x) => x !== fa.actor.proc);
    const onH0 = (p: string) => bRows.some((x) => x.h === 0 && x.cols[3] === p);
    const tWhy = (p: string) => p === fa.actor.proc ? `Correct: the Exhibit ${BI} rows for ${h0.name} around the requests show ${p}.`
      : !procs.includes(p) ? `No Exhibit ${BI} row shows ${p}.`
        : onH0(p) ? `${p} ran on ${h0.name}, but not around the requests.` : `${p} appears only on other hosts.`;
    tasks.push(single({ ...tag, id: 'trace', exhibitRefs: ['A', BI], concept: 'log-correlation',
      prompt: `Join Exhibit A to Exhibit ${BI}. Which process on the client host made the ticket requests?`,
      options: cap(fa.actor.proc, pool, 4).map((t, i) => ({ id: i === 0 ? 't-key' : `t-${i}`, text: t, why: tWhy(t) })), correct: 't-key',
      reason: `Exhibit A gives the client address and the request times; the Exhibit ${BI} rows for ${h0.ip} around those times${fa.offset ? ' (after converting to UTC)' : ''} show ${actorTxt}.`,
      takeaway: 'Join on the host and the time together; what ran on the host at another time is not the cause.',
      hints: ['Note the client address and the request times in Exhibit A.', `Filter Exhibit ${BI} on that address around those times.`],
      evidence: [ev('A', scanEv.slice(0, 1)), ev(BI, actB)], plausible: ['t-1'] }, o));
  }

  // 6. follow
  const fKey: FollowId = gapK ? 'gap' : kind === 'plain' ? 'unlisted' : 'listed';
  const auditPairs = fa.audits.map((s) => `${s.user} via ${s.proc}`).join(' and ');
  const fWhy: Record<FollowId, string> = {
    listed: fKey === 'listed' ? `Correct: Exhibit ${BI} shows ${listedActor}, which the ${s0.entry} entry lists.` : fKey === 'gap' ? `Exhibit ${BI} paused during the requests, so it cannot show the listed tool.` : `Exhibit ${BI} shows ${actorTxt}; the audit entries list ${auditPairs}.`,
    unlisted: fKey === 'unlisted' ? `Correct: Exhibit ${BI} shows ${actorTxt}, and no audit entry in Exhibit ${RI} lists that pair.` : fKey === 'listed' ? `${listedActor} is the pair its entry lists.` : 'The tool is unknown during the pause, not unlisted.',
    gap: fKey === 'gap' ? `Correct (AN-1): the paused and resumed rows in Exhibit ${BI} span the requests.` : `Exhibit ${BI} has no pause around the requests.`,
    none: `Exhibit ${BI} has rows for ${h0.name} around the requests${gapK ? ' before the pause' : ''}.`,
    other: `The rows around the requests carry ${h0.ip}, the client address in Exhibit A.`,
    normal: gapK ? 'The paused period shows nothing at all, routine or not.' : `${fa.actor.proc} runs on no other host in Exhibit ${BI}.`,
  };
  const fRest = (['listed', 'unlisted', 'gap', 'none', 'other', 'normal'] as FollowId[]).filter((x) => x !== fKey);
  tasks.push(single({ ...tag, id: 'follow', exhibitRefs: ['A', BI, RI], concept: 'kerberoasting', rules: gapK ? ['AN-1'] : ['BN-3'],
    prompt: `What does Exhibit ${BI} show about the requests, measured against Exhibit ${RI}?`,
    options: cap(fKey, fRest, 4).map((id) => ({ id: `f-${id}`, text: FOLLOW[id], why: fWhy[id] })), correct: `f-${fKey}`,
    reason: gapK ? `Exhibit ${BI} paused around the requests from ${h0.ip} and resumed only after them, so the tool is a collection gap (AN-1).`
      : fKey === 'listed' ? `The ${BI} rows for ${h0.name} around the requests show ${actorTxt}, the account and tool the ${s0.entry} entry lists.`
        : `The ${BI} rows for ${h0.name} around the requests show ${actorTxt}; Exhibit ${RI} lists only ${auditPairs} for its audits.`,
    takeaway: 'A listed audit tool on its listed host is one thing; an unknown tool requesting RC4 tickets is the start of offline cracking.',
    hints: [`Filter Exhibit ${BI} on the client host around the request times.`, `Compare the account and tool with the audit entries in Exhibit ${RI}.`],
    evidence: [ev('A', scanEv.slice(0, 1)), ev(BI, gapK ? pauseB : actB.slice(-1)), ev(RI, auditRef)], plausible: [fKey === 'listed' ? 'f-unlisted' : 'f-listed'] }, o));

  // 7. disposition
  if (!gapK) {
    const d = bestDisposition(NEXT.map((x) => x.id), { benign });
    const shown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication',
      prompt: `Use the exhibits and Exhibit ${RI}. What should the analyst do with this alert?`, options: shown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) })), correct: `n-${d.best}`,
      rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
      reason: benign ? `The ${s0.entry} entry covers ${h0.name} in its window with ${listedActor}, on a group in audit scope: close as a false positive with that entry as the reason, and tune the rule for that audit only.`
        : `${kind === 'plain' ? notListed : scopeWhy}. Nothing in the register covers the requests, so escalate: isolate the client and reset the passwords of the service accounts it asked tickets for.`,
      takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'Issued RC4 tickets can be cracked offline: contain the client and reset the service account passwords.',
      hints: [`Decide first whether Exhibit ${RI} covers the requests in their scope.`, 'Which option follows the triage rules for that verdict?'],
      evidence: [ev('A', scanEv.slice(0, 1)), ev(BI, [nameLine]), ev(RI, kind === 'plain' ? auditRef : kind === 'tier' ? [...new Set([...entryRef, ...groupRef])].sort((a, b) => a - b) : entryRef)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));
  }

  // 8. classify clients
  const firstLine = (h: number) => aLine((x) => x.h === h && (h === 0 ? x.tag === 'scan' : true))[0];
  const isAudit = (h: number) => auditHosts.includes(fa.hosts[h].name);
  const clHosts = [0, 1, ...n.shuffle(fa.hosts.map((_, i) => i).slice(2))].slice(0, level === 1 ? 4 : level === 2 ? 5 : 6);
  if (kind === 'plain' && fa.hosts.some((h) => h.name === s0.host)) { const ti = fa.hosts.findIndex((h) => h.name === s0.host); if (!clHosts.includes(ti)) clHosts[clHosts.length - 1] = ti; }
  const clWhy = (h: number) => `${fa.hosts[h].name} ${h === 0 ? `asked RC4 tickets for ${fa.hit.length} accounts within minutes` : h === 1 ? 'asked RC4 tickets for two accounts, one short of the rule' : 'asked AES tickets only'}; ${isAudit(h) ? `Exhibit ${RI} lists it as an audit host` : 'no audit entry lists it'}.`;
  const clRef = X.rLine((c) => c[1] === 'approved audit' && clHosts.some((h) => fa.hosts[h].name === c[2]));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', BI, RI], concept: 'kerberoasting',
    prompt: `Classify each client address: did it fire the rule (Exhibit A), and is its host (Exhibit ${BI}) an audit host in Exhibit ${RI}?`, choices: CLASS_CHOICES(RI),
    rows: clHosts.map((h, i) => ({ id: `row-${i}`, label: fa.hosts[h].ip, correct: h === 0 ? (isAudit(0) ? 'cl-fire-yes' : 'cl-fire-no') : isAudit(h) ? 'cl-quiet-yes' : 'cl-quiet-no', why: clWhy(h) })),
    reason: `Firing is about distinct accounts with RC4 tickets within 10 minutes; being a listed audit host is a separate question, and the window, group and tool still decide approval. ${isAudit(0) ? 'Here the client is a listed audit host.' : 'Here the client is no listed audit host, which is what makes it the finding.'}`,
    takeaway: 'Two separate questions: does it meet the rule, and is it an approved audit?',
    hints: [`Count the accounts each client asked ${RC4} tickets for in Exhibit A, using the groups in Exhibit ${RI}.`, `Look each host up among the audits in Exhibit ${RI}.`],
    evidence: [ev('A', clHosts.map(firstLine).filter((x) => x !== undefined)), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-quiet-no'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%RULE%/g, RULE(RI)).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = benign ? `${h0.name} is the approved audit host; it asked tickets for ${g0.entry} in its window as ${listedActor}, and the group is in audit scope: a false positive.`
    : gapK ? `${h0.name} is the approved audit host in its window, but Exhibit ${BI} paused during the requests, so the tool is unknown until another source fills the gap.`
      : kind === 'plain' ? `${h0.name} is no approved audit host and asked RC4 tickets for ${fa.hit.length} ${g0.entry} accounts as ${actorTxt}: Kerberoasting.`
        : `${h0.name} is the approved audit host, but the requests fell outside its ${kind === 'window' ? 'window' : 'scope (the group is excluded from audits)'}: not approved.`;
  return {
    templateId: 'win-kerberoast', title: ph.pick(TITLES), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS)),
    variant: `${fa.family}-${kind}`, artifacts: fa.refFirst ? [A, R, B] : [A, B, R], tasks,
    walkthrough: [
      { text: `Use the groups in Exhibit ${RI} on Exhibit A: only ${h0.ip} asked RC4 tickets for ${fa.hit.length} different ${g0.entry} accounts within 10 minutes.`, evidenceRefs: [ev('A', scanEv.slice(0, 1))] },
      { text: `Look ${h0.name} up among the audits in Exhibit ${RI}: ${kind === 'plain' ? 'no entry lists it' : kind === 'window' ? 'its window ended before the requests' : kind === 'tier' ? 'its window covers the requests, but the group is excluded from audits' : 'its entry covers the requests and the group is in audit scope'}.`, evidenceRefs: entryRef.length ? [ev(RI, entryRef)] : undefined },
      { text: gapK ? `Exhibit ${BI} paused during the requests: report the gap and fill it from the host's Sysmon log (AN-1, AN-2).` : `Exhibit ${BI} shows who ran them: ${actorTxt}${kind === 'plain' ? ', which no entry lists' : ', the listed tool'}.`, evidenceRefs: [ev(BI, gapK ? pauseB : actB.slice(-1))] },
      { text: 'Common traps: a legacy client that asks RC4 tickets for two accounts all day, AES requests in the same burst, a retired audit, an excluded group, and an audit outside its window.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined, verdict: verdictLine,
    },
    fingerprint: [`win-kerberoast:${fa.family}:${kind}`, h0.name, String(fa.base)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Host or accounts'));
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('enctype'));
  const B = seg.artifacts.find((a) => a !== R && a !== A);
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const rm = /requests RC4 \((0x[0-9a-f]+)\) service tickets for (\d+) or more different service accounts .* within (\d+) minutes/.exec(seg.intro);
  if (!rm) return { keys, problems: ['intro states no rule'] };
  const enc = rm[1]; const need = Number(rm[2]); const winMin = Number(rm[3]);
  const groups = rRows.filter((c) => c[1] === 'service group').map((c) => ({ entry: c[0], members: c[2].split(/,\s*/), inScope: /^in audit scope/.test(c[3]) }));
  const audits = rRows.filter((c) => c[1] === 'approved audit').map((c) => {
    const w = /^daily (\d\d):(\d\d)-(\d\d):(\d\d)$/.exec(c[4]); const a = /^(\S+) as (\S+)$/.exec(c[3]);
    return { host: c[2], proc: a?.[1] ?? '', user: a?.[2] ?? '', win: w ? [+w[1] * 60 + +w[2], +w[3] * 60 + +w[4]] : [0, -1] };
  });
  const ah = cells(A.lines[0]);
  const aRows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(`${c[0].replace(' ', 'T')}Z`)!, src: c[ah.indexOf('client')], svc: c[ah.indexOf('service')], enc: c[ah.indexOf('enctype')] }));
  const groupOf = (s: string) => groups.find((g) => g.members.includes(s));
  const counted = aRows.filter((x) => x.enc === enc && groupOf(x.svc));
  const best = new Map<string, { n: number; from: number; to: number }>();
  for (const x of counted) {
    const w = counted.filter((y) => y.src === x.src && y.t >= x.t && y.t < x.t + winMin * MIN);
    const d = new Set(w.map((y) => y.svc)).size;
    if (d > (best.get(x.src)?.n ?? 0)) best.set(x.src, { n: d, from: x.t, to: Math.max(...w.map((y) => y.t)) });
  }
  const firing = [...best.entries()].filter(([, v]) => v.n >= need);
  if (firing.length !== 1) return { keys, problems: [`expected one client to fire, found ${firing.length}`] };
  const [ip0, run] = firing[0];
  const T0 = run.from; const T1 = run.to;
  const reached = [...new Set(counted.filter((x) => x.src === ip0 && x.t >= T0 && x.t <= T1).map((x) => groupOf(x.svc)!.entry))];
  if (reached.length !== 1) problems.push(`requests reached ${reached.length} groups`);
  const G = groups.find((g) => g.entry === reached[0])!;
  const bh = cells(B.lines[0]);
  const bRows = B.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, c }));
  const pauses = bRows.filter((x) => /paused|resumed/.test(x.c[bh.indexOf('event')] ?? ''));
  const ps = pauses.length === 2 ? [pauses[0].t, pauses[1].t] : null;
  const gap = !!ps && ps[0] <= T1 && ps[1] >= T0;
  const name0 = bRows.find((x) => x.c[bh.indexOf('ip')] === ip0)?.c[bh.indexOf('host')];
  if (!name0) return { keys, problems: ['client host not in Exhibit B'] };
  const around = bRows.filter((x) => !pauses.includes(x) && x.c[bh.indexOf('ip')] === ip0 && x.t >= T0 - 5 * MIN && x.t <= T1 + 3 * MIN);
  const actors = [...new Set(around.map((x) => `${x.c[bh.indexOf('user')]} via ${x.c[bh.indexOf('process')]}`))];
  const E = audits.find((s) => s.host === name0);
  const inWin = !!E && [T0, T1].every((t) => tod(t) >= E.win[0] && tod(t) <= E.win[1]);
  const listedActor = !!E && actors.length === 1 && actors[0] === `${E.user} via ${E.proc}`;
  if (!gap && actors.length !== 1) problems.push(`trace: ${actors.length} actors around the requests`);
  const vId: VerdictId = !E ? 'unlisted' : !inWin || !G.inScope ? 'unscoped' : gap ? 'unknown' : listedActor ? 'approved' : 'unscoped';
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  byText('source', ip0);
  byText('scope', SCOPE[!E ? 'none' : !inWin ? 'window' : !G.inScope ? 'group' : 'in']);
  if (seg.tasks.some((x) => x.id === 'trace') && actors.length === 1) byText('trace', actors[0].split(' via ')[1]);
  byText('follow', FOLLOW[gap ? 'gap' : listedActor ? 'listed' : 'unlisted']);
  if (seg.tasks.some((x) => x.id === 'gap')) { if (gap) byText('gap', GAP_FILL); else problems.push('gap: no pause overlaps the requests'); }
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
    const au = audits.some((s) => s.host === h);
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[fire ? (au ? 1 : 0) : au ? 2 : 3].text) ?? '?'];
  })) };
  return { keys, problems };
}

export const kerberoast: PbqTemplate<Facts> = {
  id: 'win-kerberoast', version: 1, topic: 'windows', domain: 'Security Operations', name: 'RC4 service ticket bursts: Kerberoasting, audit outside scope or approved audit',
  concepts: ['kerberoasting', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'containment-vs-eradication'],
  variants: ['burst-plain', 'burst-window', 'burst-tier', 'burst-benign', 'burst-gap', 'paced-plain', 'paced-window', 'paced-tier', 'paced-benign', 'paced-gap', 'mixed-plain', 'mixed-window', 'mixed-tier', 'mixed-benign', 'mixed-gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
