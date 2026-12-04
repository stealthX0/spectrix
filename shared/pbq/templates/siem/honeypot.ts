/**
 * SIEM 5: a deception alert (objective 1.4, active defense: honeypots and honeytokens), three structures (review 3,
 * phase 4):
 *  - sweep: Exhibit A is the internal firewall log; one internal host reaches decoy addresses among real servers on
 *    one port.
 *  - token: Exhibit A is the directory authentication log; one internal host tries a honeytoken account.
 *  - share: Exhibit A is the file server audit log; one internal host lists real shares, then opens a decoy share.
 * Exhibit B is the EDR process event table: which account and process on the source host made the contacts. The
 * reference is the deception register (active decoys, a retired decoy now in production use, and the approved
 * testers with their host, account, process and daily window). Decoys are known only from the register, so the
 * rule in the intro cannot be applied without it.
 * Kinds: plain (the source is no approved tester), window (the listed tester host, outside its window), actor (the
 * listed tester host in its window, but an account and process its entry does not list: BN-5), benign (the listed
 * tester in its window with its listed account and process: BN-1/BN-3), and at L3 gap (the tester host matches, but
 * Exhibit B paused during the contacts: AN-1; an independent source fills it, AN-2).
 * Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { FIRST, LAST, PRIVATE_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, dt, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Family = 'sweep' | 'token' | 'share';
type Kind = 'plain' | 'window' | 'actor' | 'benign' | 'gap';
interface Host { name: string; ip: string; user: string; proc: string }
interface Decoy { entry: string; value: string; detail: string }
interface Tester { entry: string; host: string; user: string; proc: string; win: [number, number] }

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; span: number; offset: number;
  /** 0 the source host, 1 the near miss (a retired decoy or a lookalike account), then ordinary hosts. */
  hosts: Host[];
  decoys: Decoy[]; retired: Decoy & { date: string };
  /** 0 the tester entry the kinds turn on (lists host 0 except in plain), 1 a tester for another host. */
  testers: Tester[];
  /** The contacts: the minute offsets of the first and last, and the decoy indexes reached. */
  touch: [number, number]; hit: number[];
  /** sweep: the port; token: the real account that looks like a honeytoken (near miss). */
  port: number; lookalike: string;
  /** Real servers or shares (sweep: address:port; token: unused; share: share paths). */
  real: string[];
  /** The account and process behind the contacts. */
  actor: { user: string; proc: string };
  pause?: [number, number];
  refFirst: boolean;
}

const p2 = (n: number) => String(n).padStart(2, '0');
const mod = (m: number) => `${p2(Math.floor(m / 60))}:${p2(m % 60)}`;
const tod = (t: number) => Math.floor((t % 86_400_000) / 60_000);
const ORGS = ['Calder Freight', 'Hollis Manufacturing', 'Pinecrest University', 'Meridian Retail Group', 'Northwind Health', 'Arcadia Software', 'Larkspur County Services'];
const TOKENS: [string, string][] = [['svc_backup_old', 'svc_backup'], ['sql_admin_old', 'sql_admin'], ['adm_deploy2', 'adm_deploy'], ['svc_report_old', 'svc_report'], ['helpdesk_adm2', 'helpdesk_adm'], ['svc_etl_legacy', 'svc_etl']];
const TOKEN_SEEDS = ['an old deployment script on the build share', 'a cached credential on a decoy admin session', 'a password notes file on the IT share', 'a scheduled task on a decoy server', 'a connection string in a retired web.config'];
const DECOY_HOSTS = ['Decoy file server', 'Decoy database server', 'Decoy jump host', 'Decoy backup server'];
const DECOY_SHARES = ['Payroll-2019', 'IT-Credentials', 'Board-Archive', 'HR-Restricted', 'Mergers-Draft'];
const REAL_SHARES = ['Finance', 'Projects', 'Marketing', 'Engineering', 'Public', 'Templates', 'Sales'];
const ROGUE = ['hostsync.exe', 'netcfgsvc.exe', 'taskhelper.exe', 'syncmgr32.exe', 'wincfgsvc.exe'];
const WS_PROCS = ['msedge.exe', 'outlook.exe', 'excel.exe', 'teams.exe', 'winword.exe'];
const SRV_PROCS = ['sqlservr.exe', 'w3wp.exe', 'java.exe'];

function drawKind(f: Rng, level: Level): Kind {
  if (level === 1) return f.chance(0.5) ? 'plain' : 'window';
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['plain', 0.35], ['window', 0.25], ['actor', 0.3]]);
  return f.weighted<Kind>([['benign', 0.16], ['gap', 0.26], ['plain', 0.22], ['window', 0.16], ['actor', 0.2]]);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const family = f.pick<Family>(['sweep', 'token', 'share']);
  // A Mixed chain passes core facts: a benign segment cannot hand on a compromised host, so it is never drawn then.
  const drawn = drawKind(f, level);
  const kind: Kind = core && drawn === 'benign' ? 'plain' : drawn;
  const H = level === 1 ? 5 : level === 2 ? 6 : 7;
  const net = f.pick(PRIVATE_NETS);
  const depts = ['FIN', 'HR', 'OPS', 'ENG', 'LEG', 'MKT', 'SAL', 'PAY'];
  const names = distinct(H + 3, () => (f.chance(0.3) ? `SRV-${f.pick(['APP', 'RPT', 'ETL', 'WEB'])}-${p2(f.int(1, 12))}` : `WS-${f.pick(depts)}-${String(f.int(1, 140)).padStart(3, '0')}`));
  const ips = distinct(H + 12, () => `${net}.${f.int(10, 250)}`);
  const users = distinct(H, () => `${f.pick(FIRST)}.${f.pick(LAST)}`);
  const wsProcs = f.shuffle(WS_PROCS);
  const hosts: Host[] = names.slice(0, H).map((name, i) => ({ name, ip: ips[i], user: users[i], proc: name.startsWith('SRV-') ? f.pick(SRV_PROCS) : wsProcs[i % wsProcs.length] }));
  const elsewhere = names.slice(H, H + 3);
  const span = level === 1 ? 24 : level === 2 ? 36 : 50;
  const base = drawBaseTime(f);
  const t0 = Math.round(span * (0.35 + f.next() * 0.3));
  const touch: [number, number] = [t0, t0 + f.int(2, 5)];
  // Decoys: three active, one retired and now in production use.
  let decoys: Decoy[]; let retired: Decoy & { date: string }; let real: string[] = []; let lookalike = ''; let port = 0;
  const date = `2024-${p2(f.int(1, 12))}-${p2(f.int(1, 28))}`;
  if (family === 'sweep') {
    const dIps = ips.slice(H, H + 4);
    real = ips.slice(H + 4, H + 10).map((ip, i) => `${ip}:${[445, 1433, 3389, 22, 5985, 443][i]}`);
    port = f.pick([445, 3389, 22, 5985, 1433]);
    const ent = f.shuffle(DECOY_HOSTS);
    decoys = dIps.slice(0, 3).map((ip, i) => ({ entry: ent[i], value: ip, detail: 'no production use' }));
    retired = { entry: ent[3], value: dIps[3], detail: `reassigned to ${f.pick(['the print service', 'the reporting team', 'the build farm'])}`, date };
  } else if (family === 'token') {
    const tk = f.shuffle(TOKENS); const seeds = f.shuffle(TOKEN_SEEDS);
    decoys = tk.slice(0, 3).map(([t], i) => ({ entry: `Honeytoken ${i + 1}`, value: t, detail: `seeded in ${seeds[i]}` }));
    retired = { entry: 'Honeytoken 0', value: tk[3][0], detail: 'account deleted', date };
    lookalike = tk[f.int(0, 2)][1];
  } else {
    const ds = f.shuffle(DECOY_SHARES); const fs = `FS-${p2(f.int(1, 9))}`; const dfs = `FS-${p2(f.int(10, 19))}`;
    decoys = ds.slice(0, 3).map((s) => ({ entry: `Decoy share ${s.split('-')[0]}`, value: `\\\\${dfs}\\${s}`, detail: 'no production use' }));
    retired = { entry: `Decoy share ${ds[3].split('-')[0]}`, value: `\\\\${dfs}\\${ds[3]}`, detail: `reassigned to ${f.pick(['the legal team', 'the audit team', 'the records office'])}`, date };
    real = f.sample(REAL_SHARES, 6).map((s) => `\\\\${fs}\\${s}`);
  }
  const hit = f.sample([0, 1, 2], family === 'sweep' ? (level === 1 ? 2 : 3) : family === 'token' ? (level === 1 ? 1 : 2) : level === 1 ? 1 : 2).sort();
  // Tester 0 lists host 0 in every kind but plain; its window covers the contacts, or ends before them (window kind).
  const aS = tod(base + touch[0] * MIN); const aE = tod(base + touch[1] * MIN);
  const fl = (m: number) => Math.floor(m / 15) * 15;
  const ce = (m: number) => Math.ceil(m / 15) * 15;
  const win: [number, number] = kind === 'window' ? (() => { const e = fl(aS - f.int(10, 40)); return [e - f.int(4, 8) * 15, e] as [number, number]; })() : [fl(aS - f.int(20, 70)), ce(aE + f.int(20, 80))];
  const dectest = f.pick(['svc_dectest', 'svc_decoycheck', 'svc_deceive']);
  const testers: Tester[] = [
    { entry: 'Deception health check', host: kind === 'plain' ? f.pick([...elsewhere.slice(0, 2), hosts[2].name]) : hosts[0].name, user: dectest, proc: 'DecoyCheck.exe', win },
    { entry: 'Vulnerability scanner', host: elsewhere[2], user: 'svc_scan', proc: 'ScanAgent.exe', win: [f.pick([60, 120, 1260]), 0] },
  ];
  testers[1].win = [testers[1].win[0], testers[1].win[0] + f.pick([90, 120, 150])];
  const actProc = family === 'sweep' ? f.pick(ROGUE) : f.pick(['powershell.exe', 'cmd.exe']);
  const actor = kind === 'window' || kind === 'benign' || kind === 'gap' ? { user: dectest, proc: 'DecoyCheck.exe' } : { user: hosts[0].user, proc: actProc };
  const pause: [number, number] | undefined = kind === 'gap' ? [touch[0] - 0.5 - f.next(), touch[1] + 0.5 + f.next() * 1.5] : undefined;
  return {
    family, kind, level, org: f.pick(ORGS), base, span, offset: level === 3 ? f.pick([60, 120, -300, -240, 330]) : 0,
    hosts, decoys, retired, testers, touch, hit, port, lookalike, real, actor, pause, refFirst: level >= 2 && f.chance(0.25),
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface ARow { t: number; seq: number; h: number; cols: string[]; tag: 'touch' | 'probe' | 'near' | 'noise' }
interface BRow { t: number; seq: number; h: number | null; cols: string[]; tag: 'actor' | 'noise' | 'pause' }
interface Built { A: Artifact; B: Artifact; R: Artifact; aRows: ARow[]; bRows: BRow[]; rLine: (p: (c: string[]) => boolean) => number[] }

const A_HEAD: Record<Family, string[]> = {
  sweep: ['time', 'src', 'dst', 'dport', 'action', 'bytes'],
  token: ['time', 'src_ip', 'account', 'result', 'method'],
  share: ['time', 'client', 'account', 'share', 'action'],
};
const A_TITLE: Record<Family, string> = { sweep: 'Internal firewall log', token: 'Directory authentication log', share: 'File server audit log' };
const EVENT: Record<Family, string> = { sweep: 'network connections', token: 'logon attempt', share: 'share access' };

function exhibits(fa: Facts, n: Rng): Built {
  const fam = fa.family;
  const at = (m: number) => fa.base + m * MIN;
  const T0 = at(fa.touch[0]);
  let seq = 0;
  const goalA = fa.level === 1 ? n.int(16, 20) : fa.level === 2 ? n.int(33, 40) : n.int(48, 56);
  const per = Math.floor(goalA / fa.hosts.length);
  const between = (a: number, b: number) => a + n.int(0, Math.max(0, Math.floor((b - a) / SEC))) * SEC;
  const realAccounts = ['svc_backup', 'svc_sql', 'svc_web', 'svc_print'];
  const aRows: ARow[] = [];
  const aRow = (t: number, h: number, tag: ARow['tag'], what: string, extra?: string): ARow => {
    const host = fa.hosts[h];
    let cols: string[];
    if (fam === 'sweep') {
      const [ip, port] = what.split(':');
      cols = [host.ip, ip, port, extra ?? 'allow', String(tag === 'touch' || tag === 'probe' ? n.int(60, 400) : n.int(800, 90_000))];
    } else if (fam === 'token') {
      cols = [host.ip, what, extra ?? 'success', n.pick(['Kerberos', 'NTLM', 'Kerberos'])];
    } else {
      cols = [host.ip, extra ?? host.user, what, tag === 'touch' ? 'open' : tag === 'probe' ? 'list' : n.pick(['list', 'open', 'read'])];
    }
    return { t, seq: seq++, h, cols, tag };
  };
  // The source host's contacts, in order: decoys among real servers (sweep), honeytoken tries (token), a listing of
  // real shares and then the decoy share (share). Real targets are tagged 'probe', decoys 'touch'.
  const contacts: { what: string; extra?: string; tag: ARow['tag'] }[] = [];
  if (fam === 'sweep') {
    const reals = n.sample(fa.real.map((x) => x.split(':')[0]), fa.level === 1 ? 1 : 2);
    for (const x of n.shuffle([...fa.hit.map((i) => fa.decoys[i].value), ...reals])) contacts.push({ what: `${x}:${fa.port}`, extra: reals.includes(x) ? 'deny' : 'allow', tag: reals.includes(x) ? 'probe' : 'touch' });
  } else if (fam === 'token') {
    for (const i of fa.hit) contacts.push({ what: fa.decoys[i].value, extra: 'failure', tag: 'touch' });
  } else {
    // The audit log names the account the source used: the actor's.
    for (const sh of n.sample(fa.real, fa.level === 1 ? 1 : 2)) contacts.push({ what: sh, extra: fa.actor.user, tag: 'probe' });
    for (const i of fa.hit) contacts.push({ what: fa.decoys[i].value, extra: fa.actor.user, tag: 'touch' });
  }
  let tc = T0 + n.int(1, 20) * SEC;
  for (const c of contacts) { aRows.push(aRow(tc, 0, c.tag, c.what, c.extra)); tc += n.int(15, 70) * SEC; }
  const TE = tc;
  /** A time in [lo, hi] that keeps clear of [a, b] around the source host's contacts. */
  const awayFrom = (lo: number, hi: number, a: number, b: number) => {
    const before = a - lo; const after = hi - b;
    return after > 0 && (before <= 0 || n.chance(after / (before + after))) ? between(b, hi) : between(lo, Math.max(lo, a));
  };
  // The near miss: a retired decoy now in production use (sweep, share) or a real account that looks like a token.
  const nearN = fa.level === 1 ? 1 : 2;
  for (let i = 0; i < nearN; i++) {
    const t = between(at(1), at(fa.span - 1));
    if (fam === 'sweep') aRows.push(aRow(t, 1, 'near', `${fa.retired.value}:${n.pick([445, 443])}`));
    else if (fam === 'token') aRows.push(aRow(t, 1, 'near', fa.lookalike, 'success'));
    else aRows.push(aRow(t, 1, 'near', fa.retired.value));
  }
  const ordinary = (h: number): [string, string | undefined] => {
    if (fam === 'sweep') return [n.pick(fa.real), undefined];
    if (fam === 'token') return [h === 0 || n.chance(0.75) ? fa.hosts[h].user : n.pick(realAccounts.filter((x) => x !== fa.lookalike)), undefined];
    return [n.pick(fa.real), undefined];
  };
  const addA = (h: number) => {
    const t = h === 0 ? awayFrom(at(0), at(fa.span), T0 - 3 * MIN, TE + 2 * MIN) : between(at(0), at(fa.span));
    const [w, x] = ordinary(h);
    aRows.push(aRow(t, h, 'noise', w, x));
  };
  // Rows spread evenly: the source host is not the busiest address.
  for (let h = 0; h < fa.hosts.length; h++) for (let i = aRows.filter((x) => x.h === h).length; i < per + (h <= 1 ? 0 : n.int(0, 1)); i++) addA(h);
  while (aRows.length < goalA) addA(n.int(2, fa.hosts.length - 1));
  aRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table', title: `${A_TITLE[fam]} (times UTC)`, source: fam === 'sweep' ? 'Firewall export' : fam === 'token' ? 'Directory service export' : 'File server audit export',
    lines: table(A_HEAD[fam], aRows.map((x) => [dt(x.t), ...x.cols])) };

  // Exhibit B: EDR process events, spread over the hosts; the source host's other rows stay well clear of its contacts.
  const goalB = fa.level === 1 ? n.int(11, 13) : fa.level === 2 ? n.int(22, 27) : n.int(30, 36);
  const perB = Math.max(1, Math.floor(goalB / fa.hosts.length));
  const B0: BRow[] = [];
  const bRow = (t: number, h: number, user: string, proc: string, event: string, tag: BRow['tag']): BRow => {
    const host = fa.hosts[h];
    return { t, seq: seq++, h, cols: [host.name, host.ip, user, proc, event], tag };
  };
  const nAct = fa.level === 1 ? 1 : 2;
  for (let i = 0; i < nAct; i++) B0.push(bRow(i === 0 ? T0 - n.int(5, 40) * SEC : between(T0 + 20 * SEC, TE), 0, fa.actor.user, fa.actor.proc, i === 0 ? 'process start' : EVENT[fam], 'actor'));
  // The same event type on another host, from an ordinary process, so it is not the source host's alone.
  const other = n.int(2, fa.hosts.length - 1);
  B0.push(bRow(between(at(0), at(fa.span)), other, fa.hosts[other].user, fa.hosts[other].proc, EVENT[fam], 'noise'));
  const addB = (h: number) => {
    const t = h === 0 ? awayFrom(at(-4), at(fa.span + 2), T0 - 6 * MIN, TE + 4 * MIN) : between(at(-4), at(fa.span + 2));
    const host = fa.hosts[h];
    const svc = host.name.startsWith('SRV-');
    B0.push(bRow(t, h, svc && n.chance(0.5) ? 'SYSTEM' : host.user, n.chance(0.6) ? host.proc : n.pick(svc ? ['svchost.exe', 'sqlservr.exe', 'w3wp.exe'] : ['msedge.exe', 'explorer.exe', 'onedrive.exe', 'svchost.exe']), n.pick(['process start', 'process start', 'file write', 'network connection']), 'noise'));
  };
  for (let h = 0; h < fa.hosts.length; h++) for (let i = B0.filter((x) => x.h === h).length; i < perB + (h === 0 ? 0 : n.int(0, 1)); i++) addB(h);
  while (B0.length < goalB) addB(n.int(1, fa.hosts.length - 1));
  let bRows = B0;
  if (fa.pause) {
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
  const B: Artifact = { id: logId, kind: 'table', title: `EDR process events (${zone})`, source: 'EDR console export',
    lines: table(['time', 'host', 'ip', 'user', 'process', 'event'], bRows.map((x) => [fmt(x.t), ...x.cols])) };

  const type = fam === 'sweep' ? 'decoy host' : fam === 'token' ? 'honeytoken account' : 'decoy share';
  const rows = [
    ...fa.decoys.map((d) => [d.entry, type, d.value, d.detail, '-']),
    [fa.retired.entry, `retired ${fa.retired.date}`, fa.retired.value, fa.retired.detail, '-'],
    ...fa.testers.map((t) => [t.entry, 'approved tester', t.host, `${t.user} via ${t.proc}`, `daily ${mod(t.win[0])}-${mod(t.win[1])}`]),
  ];
  const R = referenceExhibit({ id: refId, title: 'Deception register: decoys and approved testers (windows UTC)', source: 'Security engineering register', columns: ['Entry', 'Type', 'Host, address or name', 'Detail', 'Window'], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, B, R, aRows, bRows, rLine };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  unlisted: 'No tester entry covers the source host: treat the contact as hostile',
  unscoped: 'A listed tester host, but outside its window or actor: not approved',
  approved: 'The approved tester in its window, with its actor: a false positive',
  unknown: 'The tester host matches, but who made the contacts is still unknown',
  noise: 'Routine traffic: the source only reached ordinary production servers',
  retired: 'A retired decoy: the contact was with a reassigned production asset',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  in: 'A tester entry lists this host, and every contact is in its window',
  none: 'No entry among the approved testers in the register lists this host',
  window: 'A tester entry lists this host, but the contacts are past its window',
  retired: 'The decoys it contacted are ones that the register has marked retired',
  other: 'The tester entry with a matching account lists another host instead',
  external: 'The source is outside the network, so the tester entries do not apply',
} as const;
type ScopeId = keyof typeof SCOPE;

const FOLLOW = {
  listed: 'The contacts came from the account and process its tester entry lists',
  unlisted: 'The contacts came from an account and process no tester entry lists',
  gap: 'The EDR upload paused during the contacts, so who made them is unknown',
  none: 'The EDR events show no activity on that host around the contacts',
  other: 'The EDR events show the contacts came from a host other than the source',
  normal: 'The EDR events show only the routine processes that every host runs',
} as const;
type FollowId = keyof typeof FOLLOW;

const GAP_FILL = 'Collect the host’s own logon and process history for the paused period';
const GAP_OTHER = {
  close: 'Close it as benign: no rows during the pause means nothing else ran there',
  contain: 'Isolate the host now: a paused agent proves an intruder tampered with it',
  wait: 'Wait for the next decoy contact from that host before deciding anything',
  tune: 'Add the host to the tester entry once more so that the alert stops firing',
  reread: 'Rebuild the paused rows from Exhibit A, which already records the actor',
} as const;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the tester entry, and tune the rule for it' },
  { id: 'escalate-contain', text: 'Escalate as an incident: isolate the source host and reset its accounts' },
  { id: 'close-no-note', text: 'Close the alert without a note, because decoys hold no real data' },
  { id: 'disable-rule', text: 'Disable the detection rule, because decoy contacts are mostly testers' },
  { id: 'suppress-host', text: 'Suppress all alerts from the source host for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for a second contact before taking action' },
];
const NEXT_WHY: Record<string, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the tester entry covers the host, the window, the account and the process; record it and tune the rule for that tester only.' : 'Violates BN-3: no tester entry covers the contacts within its scope, so closing it would dismiss a live finding.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: the approved tester on its listed host in its window is not an incident; isolating the host breaks the check and fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): nothing approves the decoy contacts in their scope, so isolate the source host and reset the accounts used.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the register entry recorded.' : 'Violates BN-3: the decoy holds no data, but whoever reached it is looking for real data elsewhere.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the approved tester; disabling the rule blinds the SOC to the next intruder who reaches a decoy.' : 'Violates BN-5: this contact is a true finding; disabling the rule would hide it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every alert for the host hides unrelated activity; exclude only the tester’s own check.' : 'Violates BN-5: suppressing the host hides an intruder who is still active on it.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains every contact; waiting adds nothing.' : 'Violates BN-3: any decoy contact without approval is a high-fidelity signal; waiting gives the intruder more time.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-hit-no', text: `Contacted an active decoy; not a listed tester in Exhibit ${r}` },
  { id: 'cl-hit-yes', text: `Contacted an active decoy; a listed tester in Exhibit ${r}` },
  { id: 'cl-quiet-yes', text: `No active decoy contacted; a listed tester in Exhibit ${r}` },
  { id: 'cl-quiet-no', text: `No active decoy contacted; not a listed tester in Exhibit ${r}` },
];

const WHAT: Record<Family, string> = { sweep: 'connects to a decoy host address', token: 'tries to log on with a honeytoken account', share: 'opens a decoy share' };
const RULE = (fam: Family, r: string) => `rule DEC-10 fires when an internal host ${WHAT[fam]} listed as active in the deception register (Exhibit ${r})`;
const INTROS = [
  'The SOC received a deception alert: %RULE%. It fired once in the last hour.',
  'A deception detection needs triage: %RULE%; it fired on one source.',
  'Your shift starts with one open alert: %RULE%.',
  'An analyst asks for a second opinion on an alert: %RULE%.',
];
const CONTEXTS = [
  '%ORG% runs decoys with no production use. Exhibit %R% is authoritative and complete: a tester, account, process or window not listed for an entry is not approved.',
  '%ORG% approves deception testing only under change control. Exhibit %R% is the authoritative, complete register of decoys and approved testers.',
  'At %ORG%, security engineering keeps the deception register (Exhibit %R%) authoritative and complete; anything outside an entry’s scope is not approved.',
];
const TITLES = ['Deception alert', 'DEC-10 alert: decoy contact', 'Decoy contact from an internal host', 'Honeypot alert: tester or intruder?'];

/* ------------------------------------------------------------------------------------------------------------------ */
/* Build                                                                                                              */
/* ------------------------------------------------------------------------------------------------------------------ */

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const X = exhibits(fa, n);
  const { A, B, R, aRows, bRows } = X;
  const fam = fa.family; const kind = fa.kind;
  const benign = kind === 'benign'; const gapK = kind === 'gap';
  const RI = R.id; const BI = B.id;
  const [h0, h1] = fa.hosts;
  const t0 = fa.testers[0];
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const aLine = (pred: (x: ARow) => boolean) => aRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const touchLines = aLine((x) => x.tag === 'touch');
  const touchEv = [touchLines[0], touchLines[touchLines.length - 1]].filter((x, i, a) => a.indexOf(x) === i);
  const nearEv = aLine((x) => x.tag === 'near').slice(0, 1);
  const actB = bLine((x) => x.tag === 'actor');
  const pauseB = bLine((x) => x.tag === 'pause');
  /** A row that names the source host next to its address (the actor row, or another row when the agent paused). */
  const nameLine = actB[0] ?? bLine((x) => x.h === 0)[0];
  const firstHit = aRows.find((x) => x.tag === 'touch')!.cols[fam === 'sweep' ? 1 : fam === 'token' ? 1 : 2];
  const hitDecoys = fa.hit.map((i) => fa.decoys[i]);
  const decoyRef = X.rLine((c) => hitDecoys.some((d) => d.value === c[2]));
  const testerRef = X.rLine((c) => c[1] === 'approved tester');
  const entryRef = X.rLine((c) => c[1] === 'approved tester' && c[2] === h0.name);
  const winTxt = (t: { win: [number, number] }) => `daily ${mod(t.win[0])}-${mod(t.win[1])}`;
  const actorTxt = `${fa.actor.user} via ${fa.actor.proc}`;
  const listedActor = `${t0.user} via ${t0.proc}`;
  const testerHosts = fa.testers.map((t) => t.host);
  const notListed = `Exhibit ${RI} lists ${testerHosts.join(' and ')} as approved testers; ${h0.name} is not one of them`;
  const hitTxt = hitDecoys.map((d) => d.value).join(' and ');
  const scopeWhy = kind === 'window' ? `${h0.name} is the listed tester, but only ${winTxt(t0)} UTC, and the contacts came after that window`
    : kind === 'actor' ? `${h0.name} is the listed tester in its window, but Exhibit ${BI} shows ${actorTxt}, while its entry lists ${listedActor}` : '';
  const tag = { topic: 'siem' as const };
  const tasks: Task[] = [];

  // 1. verdict (anchor)
  const vKey: VerdictId = kind === 'plain' ? 'unlisted' : kind === 'window' || kind === 'actor' ? 'unscoped' : benign ? 'approved' : 'unknown';
  const vWhy: Record<VerdictId, string> = {
    unlisted: vKey === 'unlisted' ? `Correct (BN-3): ${notListed}, and the contacts reached active decoys.` : `${h0.name} is the listed tester host in Exhibit ${RI}; the question is whether this contact fits its entry.`,
    unscoped: vKey === 'unscoped' ? `Correct (BN-5): ${scopeWhy}; an approval covers only its listed window and actor.` : vKey === 'unlisted' ? 'No tester entry lists the source host, so there is no entry whose scope the contact could fall outside.' : `The contacts fall in the ${winTxt(t0)} UTC window of the tester entry for ${h0.name}.`,
    approved: vKey === 'approved' ? `Correct (BN-1, BN-3): ${h0.name} is the listed tester, the contacts fall in its ${winTxt(t0)} UTC window, and Exhibit ${BI} shows ${listedActor}, the actor its entry lists.` : vKey === 'unknown' ? `The host and window match, but Exhibit ${BI} paused during the contacts, so the actor cannot be checked against the entry.` : vKey === 'unlisted' ? `${h0.name} is in no tester entry, so nothing approves the contacts.` : `The approval does not cover these contacts: ${scopeWhy}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${h0.name} is the listed tester in its window, but Exhibit ${BI} paused during the contacts and resumed only after them, so the actor is unknown.` : `Exhibit ${BI} has no pause during the contacts; its rows already show the actor.`,
    noise: `${hitTxt} ${hitDecoys.length > 1 ? 'are' : 'is'} listed as active ${fam === 'token' ? 'honeytokens' : 'decoys'} in Exhibit ${RI}, not production assets.`,
    retired: `The retired entry is ${fa.retired.value}; the source reached ${hitTxt}, which ${hitDecoys.length > 1 ? 'are' : 'is'} active.`,
  };
  const vPlaus: VerdictId = benign ? 'unscoped' : vKey === 'unscoped' || vKey === 'unknown' ? 'approved' : 'retired';
  const vRest: VerdictId[] = [vPlaus, ...n.shuffle((['unscoped', 'approved', 'unlisted', 'unknown', 'retired', 'noise'] as VerdictId[]).filter((x) => x !== vKey && x !== vPlaus))];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'deception',
    prompt: 'Correlate the exhibits. What is the best-supported verdict for this alert?',
    options: cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] })), correct: `v-${vKey}`,
    rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    reason: vKey === 'unlisted' ? `${h0.ip} (${h0.name}) reached ${firstHit}, an active ${fam === 'token' ? 'honeytoken' : 'decoy'} in Exhibit ${RI}. ${notListed}; under the complete-register statement the contacts are not approved.`
      : vKey === 'unscoped' ? `${h0.ip} (${h0.name}) reached ${firstHit}, an active ${fam === 'token' ? 'honeytoken' : 'decoy'}. ${scopeWhy[0].toUpperCase()}${scopeWhy.slice(1)}. An approval covers only its stated scope (BN-5).`
        : vKey === 'approved' ? `${h0.ip} (${h0.name}) reached ${firstHit} inside the ${winTxt(t0)} UTC window of its tester entry, and Exhibit ${BI} shows ${listedActor} behind it. Approved testing inside its scope is a false positive for this rule.`
          : `${h0.name} is the listed tester and the contacts fall in its window, but the Exhibit ${BI} agent paused during them and resumed after. Without that period the actor cannot be checked: report it as a gap.`,
    takeaway: 'A decoy contact is benign only when a tester entry covers the host, the window, the account and the process.',
    hints: [`Use Exhibit ${RI} to tell active decoys from retired ones, then find who reached them in Exhibit A.`, `Look the source host up as a tester in Exhibit ${RI}, then check the actor in Exhibit ${BI}.`],
    evidence: [ev('A', touchEv.slice(0, 1)), ev(BI, [...new Set([nameLine, ...(gapK ? pauseB : actB.slice(-1))])].sort((a, b) => a - b)), ev(RI, [...new Set([...(vKey === 'unlisted' ? testerRef : entryRef), ...decoyRef.slice(0, 1)])].sort((a, b) => a - b))],
    plausible: [`v-${vPlaus}`] }, o));

  // 2. gap (L3 gap anchor 2) or the source host.
  if (gapK) {
    const opts: Opt[] = [
      { id: 'g-fill', text: GAP_FILL, why: 'Correct (AN-2): the host’s own logon and process records cover the same period, independently of the paused EDR upload.' },
      { id: 'g-close', text: GAP_OTHER.close, why: 'Violates AN-1: no rows while the agent was paused means nothing was collected, not that nothing ran.' },
      { id: 'g-contain', text: GAP_OTHER.contain, why: 'Violates AN-3: nothing shows who or what paused the agent; the most alarming explanation is not evidence, and BN-4 warns against containing an approved tester.' },
      { id: 'g-wait', text: GAP_OTHER.wait, why: 'Violates AN-2: the gap can be filled now from an independent source; waiting leaves it open.' },
      { id: 'g-tune', text: GAP_OTHER.tune, why: `Violates BN-2: ${h0.name} is already the listed tester; editing the register does not fill the gap.` },
      { id: 'g-reread', text: GAP_OTHER.reread, why: `Exhibit A records the ${fam === 'sweep' ? 'connections' : fam === 'token' ? 'logon attempts' : 'share access'} by address${fam === 'share' ? ' and account' : ''} only; it names no process.` },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `Exhibit ${BI} paused around the decoy contacts. What should the analyst do before deciding the alert?`,
      options: cap(opts[0], opts.slice(1), 4), correct: 'g-fill',
      reason: `The rows where Exhibit ${BI} paused and resumed${fa.offset ? ' (convert its local times to UTC)' : ''} span the contacts from ${h0.ip} in Exhibit A. ${h0.name} is the listed tester in its window in Exhibit ${RI}, so only the actor is unknown; fill it from a source that recorded the same period.`,
      takeaway: 'Missing events during an outage are unknown, not absent; fill the gap from an independent source.',
      hints: [`Find the paused and resumed rows in Exhibit ${BI} and convert them to UTC.`, 'Which other source records the same host for that period?'],
      evidence: [ev('A', touchEv.slice(0, 1)), ev(BI, pauseB), ev(RI, entryRef)], plausible: ['g-close', 'g-contain'] }, o));
  }
  {
    const pool = [0, 1, ...n.shuffle(fa.hosts.map((_, i) => i).slice(2))];
    const why = (i: number) => i === 0 ? `Correct: ${h0.ip} reached ${hitTxt}, listed as active in Exhibit ${RI}.`
      : i === 1 ? (fam === 'token' ? `${h1.ip} used ${fa.lookalike}, a real account; the honeytoken in Exhibit ${RI} has a different name.` : `${h1.ip} reached ${fa.retired.value}, which Exhibit ${RI} marks as retired and reassigned.`)
        : `${fa.hosts[i].ip} reached only ordinary ${fam === 'sweep' ? 'servers' : fam === 'token' ? 'accounts' : 'shares'}.`;
    tasks.push(single({ ...tag, id: 'source', exhibitRefs: ['A', RI], concept: 'deception',
      prompt: `Apply the rule in the scenario to Exhibit A. Which source address fired it?`,
      options: pool.slice(0, nOpts(4)).map((i) => ({ id: i === 0 ? 's-key' : `s-${i}`, text: fa.hosts[i].ip, why: why(i) })), correct: 's-key',
      reason: `Only ${h0.ip} reached an entry that Exhibit ${RI} lists as active (${hitTxt}); ${h1.ip} ${fam === 'token' ? `used ${fa.lookalike}, a real account with a similar name` : `reached ${fa.retired.value}, a retired decoy`}.`,
      takeaway: 'Decoys are known only from the register; check active against retired, and exact names against lookalikes.',
      hints: [`List the active decoys in Exhibit ${RI}.`, 'Filter Exhibit A on those values and read the source address.'],
      evidence: [ev('A', [...touchLines, ...nearEv].sort((a, b) => a - b)), ev(RI, [...decoyRef, ...X.rLine((c) => c[2] === fa.retired.value)].sort((a, b) => a - b))], plausible: ['s-1'] }, o));
  }

  // 3. scope statement
  const sKey: ScopeId = kind === 'plain' ? 'none' : kind === 'window' ? 'window' : 'in';
  const sWhy: Record<ScopeId, string> = {
    in: sKey === 'in' ? `Correct: ${h0.name} is the listed tester, and every contact falls in its ${winTxt(t0)} UTC window.` : sKey === 'none' ? `No tester entry lists ${h0.name}.` : `The contacts came after the ${winTxt(t0)} UTC window.`,
    none: sKey === 'none' ? `Correct: ${notListed}.` : `Exhibit ${RI} lists ${h0.name} as the host of the ${t0.entry} entry.`,
    window: sKey === 'window' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? `${h0.name} is not a listed tester, so there is no window to check.` : `Every contact falls inside the ${winTxt(t0)} UTC window.`,
    retired: `The retired entry is ${fa.retired.value}; the contacts reached ${hitTxt}, which ${hitDecoys.length > 1 ? 'are' : 'is'} active.`,
    other: sKey === 'none' ? `The tester entries list ${testerHosts.join(' and ')}; none of them matches the source on any account either.` : `The entry for ${t0.user} lists ${h0.name} itself.`,
    external: `${h0.ip} is an internal address, so the register applies.`,
  };
  const sRest = (['window', 'in', 'none', 'retired', 'other', 'external'] as ScopeId[]).filter((x) => x !== sKey);
  tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', BI, RI], concept: 'false-positive-triage', rules: ['BN-3', 'BN-5'],
    prompt: `Use Exhibit ${RI}. Which statement about this alert is accurate?`,
    options: cap(sKey, sRest, 4).map((id) => ({ id: `sc-${id}`, text: SCOPE[id], why: sWhy[id] })), correct: `sc-${sKey}`,
    reason: `Exhibit ${RI} is authoritative and complete. ${sKey === 'none' ? `${h0.name} appears in no tester row of it, so nothing approves its decoy contacts.` : sKey === 'window' ? `The ${t0.entry} row allows ${h0.name} ${winTxt(t0)} UTC; the contacts in Exhibit A start after that window closes.` : `The ${t0.entry} row names ${h0.name}, and its ${winTxt(t0)} UTC window spans every contact in Exhibit A.`}`,
    takeaway: 'An approval covers one tester host in its listed window; check both before looking at the actor.',
    hints: ['Read the source host and the times of its decoy contacts.', `Find that host among the testers in Exhibit ${RI} and compare the window.`],
    evidence: [ev('A', touchEv), ev(BI, [nameLine]), ev(RI, sKey === 'none' ? testerRef : entryRef)], plausible: [sKey === 'in' ? 'sc-window' : sKey === 'none' ? 'sc-other' : 'sc-in'] }, o));

  // 4. trace: the account and process behind the contacts (Exhibit B)
  if (!gapK) {
    const pairs = [...new Set(bRows.filter((x) => x.tag !== 'pause').map((x) => `${x.cols[2]} via ${x.cols[3]}`))];
    const extra = [listedActor, `${t0.user} via ${fa.actor.proc}`, `${h0.user} via ${t0.proc}`, `${h0.user} via ${fa.actor.proc}`, `${h0.user} via ${h0.proc}`];
    // Only pairs whose account and process both appear somewhere in the exhibits, so none is eliminable on sight.
    const seen = new Set([...bRows.flatMap((x) => [x.cols[2], x.cols[3]]), ...fa.testers.flatMap((x) => [x.user, x.proc])]);
    const tPool = [actorTxt, ...n.shuffle([...new Set(extra)].filter((x) => x !== actorTxt && x.split(' via ').every((v) => seen.has(v)))), ...n.shuffle(pairs.filter((x) => x !== actorTxt))];
    const uniq = [...new Set(tPool)];
    const tWhy = (t: string) => t === actorTxt ? `Correct: the Exhibit ${BI} rows for ${h0.name} around the contacts show ${t}.`
      : !pairs.includes(t) ? `No Exhibit ${BI} row shows ${t}.`
        : bRows.some((x) => x.h === 0 && `${x.cols[2]} via ${x.cols[3]}` === t) ? `${t} ran on ${h0.name}, but not around the contacts.` : `${t} appears only on other hosts.`;
    tasks.push(single({ ...tag, id: 'trace', exhibitRefs: ['A', BI], concept: 'log-correlation',
      prompt: `Join Exhibit A to Exhibit ${BI}. Which account and process on the source host made the decoy contacts?`,
      options: cap(actorTxt, uniq.slice(1), 4).map((t, i) => ({ id: i === 0 ? 't-key' : `t-${i}`, text: t, why: tWhy(t) })), correct: 't-key',
      reason: `Exhibit A gives the source address and the contact times; the Exhibit ${BI} rows for ${h0.ip} around those times${fa.offset ? ' (after converting to UTC)' : ''} show ${actorTxt}.`,
      takeaway: 'Join on the host and the time together; what ran on the host at another time is not the actor.',
      hints: ['Note the source address and the contact times in Exhibit A.', `Filter Exhibit ${BI} on that address around those times.`],
      evidence: [ev('A', touchEv.slice(0, 1)), ev(BI, actB)], plausible: ['t-1'] }, o));
  }

  // 5. follow: the actor against the register
  const fKey: FollowId = gapK ? 'gap' : kind === 'plain' || kind === 'actor' ? 'unlisted' : 'listed';
  const fWhy: Record<FollowId, string> = {
    listed: fKey === 'listed' ? `Correct: Exhibit ${BI} shows ${listedActor}, which the ${t0.entry} entry lists.` : fKey === 'gap' ? `Exhibit ${BI} paused during the contacts, so it cannot show the listed actor.` : `Exhibit ${BI} shows ${actorTxt}; the tester entries list ${fa.testers.map((t) => `${t.user} via ${t.proc}`).join(' and ')}.`,
    unlisted: fKey === 'unlisted' ? `Correct: Exhibit ${BI} shows ${actorTxt}, and no tester entry in Exhibit ${RI} lists that pair.` : fKey === 'listed' ? `${listedActor} is the pair its entry lists.` : 'The actor is unknown during the pause, not unlisted.',
    gap: fKey === 'gap' ? `Correct (AN-1): the paused and resumed rows in Exhibit ${BI} span the contacts.` : `Exhibit ${BI} has no pause around the contacts.`,
    none: `Exhibit ${BI} has rows for ${h0.name} around the contacts${gapK ? ' before the pause' : ''}.`,
    other: `The rows around the contacts carry ${h0.ip}, the source address in Exhibit A.`,
    normal: `${gapK ? 'The paused period shows nothing at all, routine or not.' : `${actorTxt} runs on no other host in Exhibit ${BI}.`}`,
  };
  const fRest = (['listed', 'unlisted', 'gap', 'none', 'other', 'normal'] as FollowId[]).filter((x) => x !== fKey);
  tasks.push(single({ ...tag, id: 'follow', exhibitRefs: ['A', BI, RI], concept: 'deception', rules: gapK ? ['AN-1'] : ['BN-3', 'BN-5'],
    prompt: `What does Exhibit ${BI} show about the decoy contacts, measured against Exhibit ${RI}?`,
    options: cap(fKey, fRest, 4).map((id) => ({ id: `f-${id}`, text: FOLLOW[id], why: fWhy[id] })), correct: `f-${fKey}`,
    reason: gapK ? `Exhibit ${BI} paused around the contacts from ${h0.ip} and resumed only after them, so the actor is a collection gap (AN-1).`
      : fKey === 'listed' ? `The ${BI} rows for ${h0.name} around the contacts show ${actorTxt}, the account and process the ${t0.entry} entry lists.`
        : `The ${BI} rows for ${h0.name} around the contacts show ${actorTxt}; Exhibit ${RI} lists only ${fa.testers.map((t) => `${t.user} via ${t.proc}`).join(' and ')} for its testers.`,
    takeaway: 'An approved tester host is not enough: the account and process must be the ones its entry lists.',
    hints: [`Filter Exhibit ${BI} on the source host around the contact times.`, `Compare the account and process with the tester entries in Exhibit ${RI}.`],
    evidence: [ev('A', touchEv.slice(0, 1)), ev(BI, gapK ? pauseB : actB.slice(-1)), ev(RI, testerRef)], plausible: [fKey === 'listed' ? 'f-unlisted' : 'f-listed'] }, o));

  // 6. disposition (not in the gap kind: the gap task replaces it)
  if (!gapK) {
    const d = bestDisposition(NEXT.map((x) => x.id), { benign });
    const shown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication',
      prompt: `Use the exhibits and Exhibit ${RI}. What should the analyst do with this alert?`, options: shown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) })), correct: `n-${d.best}`,
      rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
      reason: benign ? `The ${t0.entry} entry covers ${h0.name} in its window with ${listedActor}: close as a false positive with that entry as the reason, and tune the rule for that tester only.`
        : `${kind === 'plain' ? notListed : scopeWhy}. Nothing in the register covers the contacts, so escalate them: isolate the host and reset the accounts used.`,
      takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'An unapproved decoy contact is escalated and contained, not tuned away.',
      hints: [`Decide first whether Exhibit ${RI} covers the contacts in their scope.`, 'Which option follows the triage rules for that verdict?'],
      evidence: [ev('A', touchEv.slice(0, 1)), ev(BI, [nameLine]), ev(RI, kind === 'plain' ? testerRef : entryRef)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));
  }

  // 7. classify hosts (dropdown; more rows than distinct answers)
  const firstLine = (h: number) => aLine((x) => x.h === h && (h === 0 ? x.tag === 'touch' : h === 1 ? x.tag === 'near' : true))[0];
  const isTester = (h: number) => testerHosts.includes(fa.hosts[h].name);
  const clHosts = [0, 1, ...n.shuffle(fa.hosts.map((_, i) => i).slice(2))].slice(0, level === 1 ? 4 : level === 2 ? 5 : 6);
  if (kind === 'plain' && fa.hosts.some((h) => h.name === t0.host)) { const ti = fa.hosts.findIndex((h) => h.name === t0.host); if (!clHosts.includes(ti)) clHosts[clHosts.length - 1] = ti; }
  const clWhy = (h: number) => {
    const host = fa.hosts[h];
    const hit = h === 0 ? `reached ${hitTxt}` : h === 1 ? (fam === 'token' ? `used ${fa.lookalike}, a real account` : `reached ${fa.retired.value}, a retired decoy`) : 'reached no decoy';
    return `${host.name} ${hit}; ${isTester(h) ? `Exhibit ${RI} lists it as a tester` : 'no tester entry lists it'}.`;
  };
  const clRef = X.rLine((c) => c[1] === 'approved tester' && clHosts.some((h) => fa.hosts[h].name === c[2]));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', BI, RI], concept: 'deception',
    prompt: `Classify each source address: did it contact an active decoy (Exhibit A), and is its host (Exhibit ${BI}) a tester in Exhibit ${RI}?`, choices: CLASS_CHOICES(RI),
    rows: clHosts.map((h, i) => ({ id: `row-${i}`, label: fa.hosts[h].ip, correct: h === 0 ? (isTester(0) ? 'cl-hit-yes' : 'cl-hit-no') : isTester(h) ? 'cl-quiet-yes' : 'cl-quiet-no', why: clWhy(h) })),
    reason: `A contact counts only for a decoy that Exhibit ${RI} lists as active; being a listed tester is a separate question, and the window and actor still decide approval. ${isTester(0) ? 'Here the source is a listed tester host.' : 'Here the source is no listed tester, which is what makes it the finding.'}`,
    takeaway: 'Two separate questions: did it touch a live decoy, and is it a listed tester?',
    hints: [`Mark the active decoys from Exhibit ${RI} in Exhibit A.`, `Look each host up among the testers in Exhibit ${RI}.`],
    evidence: [ev('A', clHosts.map(firstLine).filter((x) => x !== undefined)), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-quiet-no'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%RULE%/g, RULE(fam, RI)).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = benign ? `${h0.name} is the listed tester; it reached the decoys in its window as ${listedActor}: a false positive.`
    : gapK ? `${h0.name} is the listed tester in its window, but Exhibit ${BI} paused during the contacts, so the actor is unknown until another source fills the gap.`
      : kind === 'plain' ? `${h0.name} is no approved tester and reached active decoys (${hitTxt}) as ${actorTxt}: targeted access.`
        : `${h0.name} is the listed tester, but the contacts fell outside its ${kind === 'window' ? 'window' : 'listed account and process'}: not approved.`;
  return {
    templateId: 'siem-honeypot', title: ph.pick(TITLES), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS)),
    variant: `${fam}-${kind}`, artifacts: fa.refFirst ? [A, R, B] : [A, B, R], tasks,
    walkthrough: [
      { text: `List the active decoys in Exhibit ${RI}, then find them in Exhibit A: only ${h0.ip} (${h0.name}) reached them.`, evidenceRefs: [ev('A', touchEv.slice(0, 1))] },
      { text: `Look ${h0.name} up among the testers in Exhibit ${RI}: ${kind === 'plain' ? 'no entry lists it' : kind === 'window' ? 'its window ended before the contacts' : 'its entry covers the contacts’ times'}.`, evidenceRefs: entryRef.length ? [ev(RI, entryRef)] : undefined },
      { text: gapK ? `Exhibit ${BI} paused during the contacts: report the gap and fill it from another source (AN-1, AN-2).` : `Exhibit ${BI} shows who made the contacts: ${actorTxt}${fa.actor.user === t0.user && fa.actor.proc === t0.proc ? ', the listed actor' : ', which no entry lists'}.`, evidenceRefs: [ev(BI, gapK ? pauseB : actB.slice(-1))] },
      { text: 'Common traps: a retired decoy or a lookalike account, the busiest source in the log, and a listed tester outside its window or actor.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined, verdict: verdictLine,
    },
    fingerprint: [`siem-honeypot:${fam}:${kind}`, h0.name, String(fa.base)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver: reads the rule in the intro, the exhibit text and the public task text only                   */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Detail'));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('process'));
  const A = seg.artifacts.find((a) => a !== R && a !== B);
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const ah = cells(A.lines[0]);
  const fam: Family = ah.includes('dport') ? 'sweep' : ah.includes('result') ? 'token' : 'share';
  const active = new Set(rRows.filter((c) => /^(decoy host|honeytoken account|decoy share)$/.test(c[1])).map((c) => c[2]));
  const testers = rRows.filter((c) => c[1] === 'approved tester').map((c) => {
    const w = /^daily (\d\d):(\d\d)-(\d\d):(\d\d)$/.exec(c[4]); const a = /^(\S+) via (\S+)$/.exec(c[3]);
    return { entry: c[0], host: c[2], user: a?.[1] ?? '', proc: a?.[2] ?? '', win: w ? [+w[1] * 60 + +w[2], +w[3] * 60 + +w[4]] : [0, -1] };
  });
  const aRows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(`${c[0].replace(' ', 'T')}Z`)!, c }));
  const target = (c: string[]) => (fam === 'sweep' ? c[ah.indexOf('dst')] : fam === 'token' ? c[ah.indexOf('account')] : c[ah.indexOf('share')]);
  const src = (c: string[]) => c[1];
  const hits = aRows.filter((x) => active.has(target(x.c)));
  const sources = [...new Set(hits.map((x) => src(x.c)))];
  if (sources.length !== 1) return { keys, problems: [`expected one source to reach a decoy, found ${sources.length}`] };
  const ip0 = sources[0];
  const T0 = Math.min(...hits.map((x) => x.t)); const T1 = Math.max(...hits.map((x) => x.t));
  // Exhibit B: map the address to a host name; find the actor around the contacts.
  const bh = cells(B.lines[0]);
  const bRows = B.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, c }));
  const pauses = bRows.filter((x) => /paused|resumed/.test(x.c[bh.indexOf('event')] ?? ''));
  const ps = pauses.length === 2 ? [pauses[0].t, pauses[1].t] : null;
  const gap = !!ps && ps[0] <= T1 && ps[1] >= T0;
  const name0 = bRows.find((x) => x.c[bh.indexOf('ip')] === ip0)?.c[bh.indexOf('host')];
  if (!name0) return { keys, problems: ['source host not in Exhibit B'] };
  const around = bRows.filter((x) => !pauses.includes(x) && x.c[bh.indexOf('ip')] === ip0 && x.t >= T0 - 5 * MIN && x.t <= T1 + 3 * MIN);
  const actors = [...new Set(around.map((x) => `${x.c[bh.indexOf('user')]} via ${x.c[bh.indexOf('process')]}`))];
  const E = testers.find((t) => t.host === name0);
  const inWin = !!E && [T0, T1].every((t) => tod(t) >= E.win[0] && tod(t) <= E.win[1]);
  const listedActor = !!E && actors.length === 1 && actors[0] === `${E.user} via ${E.proc}`;
  if (!gap && actors.length !== 1) problems.push(`trace: ${actors.length} actors around the contacts`);
  const vId: VerdictId = !E ? 'unlisted' : !inWin ? 'unscoped' : gap ? 'unknown' : listedActor ? 'approved' : 'unscoped';
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  byText('source', ip0);
  byText('scope', SCOPE[!E ? 'none' : !inWin ? 'window' : 'in']);
  if (seg.tasks.some((x) => x.id === 'trace') && actors.length === 1) byText('trace', actors[0]);
  byText('follow', FOLLOW[gap ? 'gap' : listedActor ? 'listed' : 'unlisted']);
  if (seg.tasks.some((x) => x.id === 'gap')) { if (gap) byText('gap', GAP_FILL); else problems.push('gap: no pause overlaps the contacts'); }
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
    const hit = hits.some((x) => src(x.c) === ip);
    const tst = testers.some((t) => t.host === h);
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[hit ? (tst ? 1 : 0) : tst ? 2 : 3].text) ?? '?'];
  })) };
  return { keys, problems };
}

export const honeypot: PbqTemplate<Facts> = {
  id: 'siem-honeypot', version: 1, topic: 'siem', domain: 'Security Operations', name: 'Deception alerts: intruder, approved tester or retired decoy',
  concepts: ['deception', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'containment-vs-eradication'],
  variants: ['sweep-plain', 'sweep-window', 'sweep-actor', 'sweep-benign', 'sweep-gap', 'token-plain', 'token-window', 'token-actor', 'token-benign', 'token-gap', 'share-plain', 'share-window', 'share-actor', 'share-benign', 'share-gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
