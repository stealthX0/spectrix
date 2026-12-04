/**
 * SIEM 2: a periodic-outbound (beaconing) alert, two structures (review 3):
 *  - edr: firewall session log, EDR network events with the process behind each connection, and an egress register.
 *    Benign twin: the approved telemetry agent checking in from a host the register lists for it.
 *    L3 messy: an EDR collection gap during the session, or two explanations (an agent missing from the register, or an
 *    implant posing as the agent) settled by the stated assumption that the register is complete.
 *  - dns: firewall session log, DNS resolver log mapping addresses to names, and an egress register by name.
 *    Near-miss at L2+: the flagged name only resembles the approved telemetry name (another suffix).
 *    Benign twin: the approved telemetry name from a listed host.
 * The rule is stated in the intro; exactly one source and destination meet it. The reference exhibit decides the verdict,
 * the scope statement, the upload statement, the disposition and the flow classification. Keys come from the facts; the
 * solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, DOC_NETS, EXT_DOMAINS, FIRST, PRIVATE_NETS, distinct } from '../../engines/pools';
import { day, drawBaseTime, dt, hms, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Family = 'edr' | 'dns';
type Kind = 'plain' | 'look' | 'benign' | 'gap' | 'twoexp';
interface Host { name: string; ip: string }
interface Ext { ip: string; name: string }

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; offset: number; net: string;
  /** 0 the source that fires the rule, 1 the listed telemetry host, 2 near-miss, 3 NTP and monitoring client, 4-5 browsing. */
  hosts: Host[];
  threshold: number; interval: number; count: number;
  flag: Ext; tele: Ext & { vendor: string; agent: string; iv: number; lo: number; hi: number };
  ntp: Ext; bkp: Ext; upd: Ext; sftp: string; exfil: Ext; near: Ext; cdn: Ext[]; mon: { ip: string; iv: number };
  /** Minutes of the day of the backup window (UTC). */
  bkpWin: [number, number];
  /** Seconds after base: first flagged session and the upload. */
  flagStart: number; uploadAt: number;
  beaconPath: string;
  gap?: { start: number; end: number; listed: boolean; inGap: boolean };
  /** The reference exhibit comes second (Exhibit B) instead of last. */
  refFirst: boolean;
}

const p2 = (n: number) => String(n).padStart(2, '0');
const hm = (t: number) => hms(t).slice(0, 5);
const mod = (m: number) => `${p2(Math.floor(m / 60))}:${p2(m % 60)}`;
const ORGS = ['Calder Freight', 'Hollis Manufacturing', 'Pinecrest University', 'Meridian Retail Group', 'Northwind Health', 'Arcadia Software'];
const VENDORS: [string, string][] = [['Vantor', 'TelemetrySvc.exe'], ['Kestrel', 'InsightAgent.exe'], ['Orbisoft', 'HealthSvc.exe'], ['Tallis', 'SensorHost.exe']];
const IV_TEXT: Record<number, string> = { 60: 'About every 1 minute', 120: 'About every 2 minutes', 180: 'About every 3 minutes', 300: 'About every 5 minutes', 600: 'About every 10 minutes', 900: 'About every 15 minutes' };
const MAX_GAP = 600;
const PCT = 15;
const WINDOW = 75 * 60;
const isPrivate = (ip: string) => /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(ip);
const NAME_OF_PROC = (p: string) => p.split('\\').pop()!;

function drawKind(f: Rng, family: Family, level: Level, core?: CoreFacts): Kind {
  if (core || level === 1) return 'plain';
  if (family === 'dns') return level === 3 ? f.weighted<Kind>([['benign', 0.17], ['look', 0.5], ['plain', 0.33]]) : f.weighted<Kind>([['benign', 0.1], ['look', 0.45], ['plain', 0.45]]);
  return level === 3 ? f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['twoexp', 0.28], ['plain', 0.25]]) : f.chance(0.1) ? 'benign' : 'plain';
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const family: Family = core ? 'edr' : f.pick<Family>(['edr', 'dns']);
  const kind = drawKind(f, family, level, core);
  const net = core ? core.internalNet.replace(/\.0\/24$/, '') : f.pick(PRIVATE_NETS);
  const taken = core ? [Number(core.users[0].ip.split('.').pop()), Number(/(\d+)$/.exec(core.users[0].host)?.[1] ?? -1)] : [];
  // The telemetry agent is approved for one block of hosts; the flagged host is inside it (benign) or outside (twoexp).
  const lo = f.int(30, 160);
  const hi = lo + f.int(25, 45);
  const inside = () => f.int(lo, hi);
  const outside = () => (f.chance(0.5) ? f.int(20, lo - 1) : f.int(hi + 1, 240));
  const nums: number[] = [];
  const add = (g: () => number) => { let x = g(); while (nums.includes(x) || taken.includes(x)) x = g(); nums.push(x); };
  add(kind === 'benign' ? inside : kind === 'twoexp' ? outside : () => f.int(20, 240));
  add(inside);
  for (let i = 0; i < 5; i++) add(() => f.int(20, 240));
  const depts = ['FIN', 'HR', 'OPS', 'ENG', 'LEG', 'MKT'];
  const hosts = nums.slice(0, 6).map((x, i) => ({ name: i === 0 && core ? core.users[0].host : `WS-${f.pick(depts)}-${String(x).padStart(3, '0')}`, ip: i === 0 && core ? core.users[0].ip : `${net}.${x}` }));
  const extIps = distinct(12, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}`).filter((x) => x !== core?.actorIp);
  const [teleIp, ntpIp, bkpIp, updIp, exfilIp, nearIp, cdn1, cdn2, c2Ip, sftpIp, cdn3] = extIps;
  const [vendor, agent] = f.pick(VENDORS);
  const benignNames = f.sample(BENIGN_DOMAINS.filter((d) => d.includes('-')), 3);
  const extNames = f.sample(EXT_DOMAINS, 3);
  const teleName = benignNames[0];
  const suffix = teleName.split('.').pop()!;
  const lookName = `${teleName.slice(0, -suffix.length)}${f.pick(['test', 'invalid', 'example'].filter((s) => s !== suffix))}`;
  const threshold = level === 1 ? 5 : 6;
  // Gap and two-explanation cases use the longer intervals, so the session spans enough time for an outage.
  const interval = kind === 'gap' || kind === 'twoexp' ? f.pick([300, 600]) : f.pick([120, 180, 300, 600]);
  const count = Math.min(threshold + f.int(0, 3), Math.floor((WINDOW - 300) / interval) + 1);
  const span = (count - 1) * interval;
  const flagStart = f.int(60, Math.max(61, WINDOW - span - 240));
  const tele = { ip: teleIp, name: teleName, vendor, agent, iv: kind === 'benign' || kind === 'twoexp' ? interval : 900, lo, hi };
  const flag: Ext = kind === 'benign' || kind === 'twoexp' ? { ip: teleIp, name: teleName } : { ip: core?.actorIp ?? c2Ip, name: kind === 'look' ? lookName : core?.c2Domain ?? extNames[0] };
  const base = core?.baseTime ?? drawBaseTime(f);
  // The upload from the flagged host: inside the session, after the first check-in.
  let uploadAt = flagStart + f.int(Math.round(span * 0.25), Math.round(span * 0.8));
  let gap: Facts['gap'];
  if (kind === 'gap') {
    const len = f.int(12, 20) * 60;
    const start = flagStart + Math.round(span * 0.35) + f.int(0, 120);
    const inGap = f.chance(0.5);
    uploadAt = inGap ? start + f.int(120, len - 120) : start - f.int(120, Math.max(121, Math.round(span * 0.3)));
    gap = { start: base + start * SEC, end: base + (start + len) * SEC, listed: f.chance(0.5), inGap };
  }
  const upMin = Math.floor(((base + uploadAt * SEC) % 86_400_000) / 60_000);
  const bkpWin: [number, number] = kind === 'benign'
    ? [Math.floor((upMin - f.int(20, 50)) / 5) * 5, Math.ceil((upMin + f.int(20, 60)) / 5) * 5]
    : kind === 'twoexp'
      ? (() => { const e = Math.floor((upMin - f.int(25, 60)) / 5) * 5; return [e - f.int(4, 8) * 15, e] as [number, number]; })()
      : (() => { const s = f.pick([60, 90, 120, 1260, 1320]); return [s, s + 120] as [number, number]; })();
  const uName = (n: string) => n.split('.')[0];
  return {
    family, kind, level, net, org: core?.org ?? f.pick(ORGS), base, offset: level === 3 ? f.pick([120, -300, 60, 330, -240]) : 0,
    hosts, threshold, interval, count, flag, tele,
    ntp: { ip: ntpIp, name: 'time.example.com' }, bkp: { ip: bkpIp, name: benignNames[1] }, sftp: sftpIp, upd: { ip: updIp, name: benignNames[2] },
    exfil: { ip: exfilIp, name: extNames[1] }, near: { ip: nearIp, name: extNames[2] }, cdn: [{ ip: cdn1, name: 'cdn.example.org' }, { ip: cdn2, name: 'static.example.com' }, { ip: cdn3, name: 'www.example.com' }],
    mon: { ip: `${net}.${f.int(2, 9)}`, iv: interval === 300 ? 600 : 300 }, bkpWin, flagStart, uploadAt,
    beaconPath: level >= 2 && f.chance(0.5) ? `C:\\ProgramData\\${vendor}\\${agent}` : f.pick([`C:\\Users\\Public\\Libraries\\${uName(extNames[0]).replace(/-/g, '')}.exe`, `C:\\Users\\${f.pick(FIRST)}\\AppData\\Local\\Temp\\${f.pick(['update', 'sync', 'helper'])}.exe`, `C:\\ProgramData\\${uName(extNames[0]).replace(/-/g, '')}\\${f.pick(['update', 'sync', 'helper'])}.exe`]),
    gap, refFirst: level >= 2 && f.chance(0.25),
  };
}

interface Flow { t: number; seq: number; src: string; dst: string; port: number; proto: 'TCP' | 'UDP'; out: number; inn: number; tag: 'flag' | 'tele' | 'ntp' | 'mon' | 'near' | 'upload' | 'browse' | 'upd' }
interface BRow { t: number; seq: number; ip: string; host: string; a: string; b: string; tag: Flow['tag'] | 'sensor' }

const agentPath = (fa: Facts) => `C:\\Program Files\\${fa.tele.vendor}\\${fa.tele.agent}`;
const BROWSER = 'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe';
const MONAGENT = 'C:\\Program Files\\Monitoring\\monagent.exe';
const SVCHOST = 'C:\\Windows\\System32\\svchost.exe';
const UPDATER = 'C:\\Program Files\\Updater\\updater.exe';
const BKPAGENT = 'C:\\Program Files\\CloudBackup\\BackupAgent.exe';

interface Built { A: Artifact; L: Artifact; R: Artifact; flows: Flow[]; bRows: BRow[]; rLine: (p: (c: string[]) => boolean) => number[]; upload: Flow }

function exhibits(fa: Facts, n: Rng): Built {
  const k = DIFFICULTY[fa.level];
  const [lo, hi] = k.targets.logLines;
  const goal = fa.level === 1 ? n.int(lo + 2, hi - 2) : fa.level === 2 ? n.int(lo + 8, hi - 6) : n.int(lo + 14, hi - 6);
  const F: Flow[] = [];
  let seq = 0;
  const at = (s: number) => fa.base + s * SEC;
  const push = (t: number, src: string, dst: string, port: number, proto: Flow['proto'], out: number, inn: number, tag: Flow['tag']) => F.push({ t, seq: seq++, src, dst, port, proto, out, inn, tag });
  const [h0, h1, h2, h3] = fa.hosts;
  // The flagged sessions: steady interval (jitter under 7%), small similar sizes.
  let s = fa.flagStart;
  for (let i = 0; i < fa.count; i++) { push(at(s), h0.ip, fa.flag.ip, 443, 'TCP', n.int(1100, 1400), n.int(380, 620), 'flag'); s += Math.round(fa.interval * (1 - n.next() * 0.08)); }
  // The approved telemetry agent on its listed host, every 900 s: periodic and external, but the gaps exceed the rule.
  if (fa.tele.iv > MAX_GAP) { let x = n.int(30, 400); for (let i = 0; i < (fa.level === 1 ? 3 : fa.level === 2 ? 4 : 5) && x < WINDOW; i++, x += fa.tele.iv + n.int(-20, 20)) push(at(x), h1.ip, fa.tele.ip, 443, 'TCP', n.int(1100, 1400), n.int(380, 620), 'tele'); }
  // NTP (gaps of 1024 s) and the internal monitoring agent (internal destination): periodic, outside the rule.
  { let x = n.int(10, 300); for (let i = 0; i < (fa.level === 1 ? 2 : 3); i++, x += 1024) push(at(x), h3.ip, fa.ntp.ip, 123, 'UDP', 76, 76, 'ntp'); }
  if (fa.level >= 2) { let x = n.int(10, 200); for (let i = 0; i < (fa.level === 2 ? 4 : 6); i++, x += fa.mon.iv + n.int(-3, 3)) push(at(x), h3.ip, fa.mon.ip, 8443, 'TCP', n.int(900, 1300), n.int(900, 1300), 'mon'); }
  // Near-miss: regular sessions to an undocumented address, one or two short of the rule's count.
  if (fa.level >= 2) { let x = n.int(60, 1800); const iv = n.pick([120, 180, 300]); for (let i = 0; i < fa.threshold - n.int(1, 2); i++, x += iv + n.int(-8, 8)) push(at(x), h2.ip, fa.near.ip, 443, 'TCP', n.int(1100, 1500), n.int(300, 700), 'near'); }
  // The upload from the flagged host: exfiltration, the approved backup inside its window, or the backup outside it.
  const upDst = fa.kind === 'benign' || fa.kind === 'twoexp' ? fa.bkp.ip : fa.exfil.ip;
  const upOut = n.int(38_000_000, 95_000_000);
  push(at(fa.uploadAt), h0.ip, upDst, 443, 'TCP', upOut, Math.round(upOut / n.int(25, 40)), 'upload');
  const upload = F[F.length - 1];
  if (fa.level >= 2) push(at(n.int(60, WINDOW - 60)), n.pick(fa.hosts.slice(1)).ip, fa.upd.ip, 443, 'TCP', n.int(3000, 9000), n.int(2_000_000, 9_000_000), 'upd');
  // One big download on the flagged host (the mirror image of the upload), then irregular browsing to fill the exhibit.
  push(at(n.int(60, WINDOW - 60)), h0.ip, fa.cdn[0].ip, 443, 'TCP', n.int(8000, 40000), n.int(30_000_000, 90_000_000), 'browse');
  const pairs = new Map<string, number>();
  for (const h of fa.hosts.slice(1)) { const c = n.pick(fa.cdn); pairs.set(`${h.ip}>${c.ip}`, 1); push(at(n.int(0, WINDOW)), h.ip, c.ip, 443, 'TCP', n.int(2000, 40000), n.int(80_000, 2_500_000), 'browse'); }
  for (let guard = 0; F.length < goal && guard < 5000; guard++) {
    const h = n.int(0, 19) === 0 ? h0 : fa.hosts[n.int(1, fa.hosts.length - 1)];
    const c = n.pick(fa.cdn);
    const key = `${h.ip}>${c.ip}`;
    if ((pairs.get(key) ?? 0) >= fa.threshold - 2) continue;
    pairs.set(key, (pairs.get(key) ?? 0) + 1);
    push(at(n.int(0, WINDOW)), h.ip, c.ip, 443, 'TCP', n.int(2000, 40000), n.int(80_000, 2_500_000), 'browse');
  }
  F.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table', title: 'Firewall session log, egress (times UTC)', source: 'Firewall session export',
    lines: table(['start', 'src', 'dst', 'dport', 'proto', 'bytes_out', 'bytes_in'], F.map((q) => [dt(q.t), q.src, q.dst, String(q.port), q.proto, String(q.out), String(q.inn)])) };

  // The second log: EDR network events (process per connection) or DNS resolver queries (name per address).
  const L0: BRow[] = [];
  const badd = (t: number, h: Host, a: string, b: string, tag: BRow['tag']) => L0.push({ t, seq: seq++, ip: h.ip, host: h.name, a, b, tag });
  const hostOf = (ip: string) => fa.hosts.find((h) => h.ip === ip)!;
  const fam = fa.family;
  const flagProc = fa.kind === 'benign' || fa.kind === 'twoexp' ? agentPath(fa) : fa.beaconPath;
  if (fam === 'edr') {
    // EDR consoles keep the first connection per process, host and destination in each 20 minutes.
    const procOf = (q: Flow) => q.tag === 'flag' ? flagProc : q.tag === 'upload' ? (fa.kind === 'benign' || fa.kind === 'twoexp' ? BKPAGENT : fa.beaconPath) : q.tag === 'tele' ? agentPath(fa) : q.tag === 'mon' ? MONAGENT : q.tag === 'ntp' ? SVCHOST : q.tag === 'upd' ? UPDATER : BROWSER;
    const last = new Map<string, number>();
    let browse = 0;
    for (const q of F) {
      const h = hostOf(q.src);
      const p = procOf(q);
      const key = `${h.ip}|${p}|${q.dst}:${q.port}`;
      const prev = last.get(key);
      if (prev !== undefined && q.t - prev < 20 * MIN) continue;
      if ((q.tag === 'browse' || q.tag === 'near') && browse >= (fa.level === 1 ? 3 : fa.level === 2 ? 6 : 8)) continue;
      if (q.tag === 'browse' || q.tag === 'near') browse++;
      last.set(key, q.t);
      badd(q.t + n.int(0, 2) * SEC, h, p, `${q.dst}:${q.port}`, q.tag);
    }
  } else {
    const q1 = (t: number, h: Host, e: Ext, tag: BRow['tag']) => badd(t - n.int(1, 4) * SEC, h, e.name, e.ip, tag);
    const flags = F.filter((q) => q.tag === 'flag');
    q1(flags[0].t, h0, fa.flag, 'flag');
    q1(flags[Math.floor(flags.length / 2)].t, h0, fa.flag, 'flag');
    q1(upload.t, h0, fa.kind === 'benign' || fa.kind === 'twoexp' ? fa.bkp : fa.exfil, 'upload');
    const tele = F.find((q) => q.tag === 'tele'); if (tele) q1(tele.t, h1, fa.tele, 'tele');
    const near = F.find((q) => q.tag === 'near'); if (near) q1(near.t, h2, fa.near, 'near');
    const ntp = F.find((q) => q.tag === 'ntp'); if (ntp) q1(ntp.t, h3, fa.ntp, 'ntp');
    const upd = F.find((q) => q.tag === 'upd'); if (upd) q1(upd.t, hostOf(upd.src), fa.upd, 'upd');
    // A listed backup name resolved by another host, and CDN lookups.
    if (fa.level >= 2) q1(fa.base + n.int(120, WINDOW) * SEC, fa.hosts[4], fa.bkp, 'browse');
    const seen = new Set<string>();
    for (const q of F.filter((x) => x.tag === 'browse')) { const key = `${q.src}>${q.dst}`; if (seen.has(key) || seen.size >= (fa.level === 1 ? 3 : 7)) continue; seen.add(key); q1(q.t, hostOf(q.src), fa.cdn.find((c) => c.ip === q.dst)!, 'browse'); }
  }
  let bRows = L0;
  if (fa.gap) {
    bRows = L0.filter((x) => x.t < fa.gap!.start || x.t > fa.gap!.end);
    bRows.push({ t: fa.gap.start, seq: seq++, ip: h0.ip, host: h0.name, a: '[sensor] agent disconnected from console', b: '-', tag: 'sensor' }, { t: fa.gap.end, seq: seq++, ip: h0.ip, host: h0.name, a: '[sensor] agent reconnected; backlog not recovered', b: '-', tag: 'sensor' });
  }
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmtB = (x: number) => (off ? iso(x, off) : dt(x));
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const L: Artifact = fam === 'edr'
    ? { id: logId, kind: 'table', title: `EDR network events, first per process and destination every 20 min (${zone})`, source: 'EDR console export', lines: table(['time', 'host', 'local_ip', 'process', 'remote'], bRows.map((x) => [fmtB(x.t), x.host, x.ip, x.a, x.b])) }
    : { id: logId, kind: 'table', title: `DNS resolver query log (${zone})`, source: 'Resolver log export', lines: table(['time', 'client', 'query', 'type', 'answer'], bRows.map((x) => [fmtB(x.t), x.ip, x.a, 'A', x.b])) };

  // The reference: approved periodic services and egress destinations.
  const all = `${fa.net}.10-${fa.net}.250`;
  const dest = (e: Ext) => (fam === 'edr' ? e.ip : e.name);
  const rows: string[][] = [
    [`${fa.tele.vendor} telemetry agent (${agentPath(fa)})`, dest(fa.tele), `${fa.net}.${fa.tele.lo}-${fa.net}.${fa.tele.hi}`, '443/TCP', `every ${fa.tele.iv} s`],
    ['Monitoring agent check-in', fa.mon.ip, all, '8443/TCP', `every ${fa.mon.iv} s`],
    ['Public NTP pool', dest(fa.ntp), all, '123/UDP', 'every 1024 s'],
    [`Cloud backup upload (${BKPAGENT})`, dest(fa.bkp), all, '443/TCP', `daily ${mod(fa.bkpWin[0])}-${mod(fa.bkpWin[1])} UTC`],
    ['Software update service', dest(fa.upd), all, '443/TCP', 'every 3600 s'],
  ];
  if (fa.level >= 2) rows.push(['Partner file transfer (SFTP)', fam === 'edr' ? fa.sftp : 'sftp-partner.example.net', `${fa.net}.200-${fa.net}.210`, '22/TCP', 'daily 02:00-03:00 UTC']);
  // The outage's change is listed for the flagged host, or (near-miss) only for another host in the same window.
  if (fa.gap) { const hh = fa.gap.listed ? h0 : fa.hosts[4]; rows.push([`EDR sensor upgrade (CHG-${7000 + (fa.base % 900)})`, '-', `${hh.name} (${hh.ip})`, '-', `${day(fa.gap.start)} ${hm(fa.gap.start - 2 * MIN)}-${hm(fa.gap.end + 2 * MIN)} UTC`]); }
  const R = referenceExhibit({ id: refId, title: 'Egress register: approved periodic services and destinations', source: 'Network security register', columns: ['Entry', fam === 'edr' ? 'Destination address' : 'Destination name', 'Approved sources', 'Port', 'Schedule'], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, L, R, flows: F, bRows, rLine, upload };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  c2: 'Beaconing to a destination that no register entry covers: likely C2',
  unscoped: 'Periodic sessions outside their register entry\u2019s scope: not approved',
  approved: 'An approved periodic service: source, port and schedule match its entry',
  browse: 'Ordinary browsing: irregular sessions to a content delivery network',
  time: 'Routine time synchronization that the workstations send on a schedule',
  backup: 'A scheduled backup upload that the register approves for every host',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  in: 'The destination, port and source all fall inside one register entry',
  none: 'No register entry lists the flagged destination, by name or address',
  src: 'The destination is listed, but the flagged source is not approved for it',
  port: 'The destination is listed, but only for a different port than was used',
  int: 'The destination is listed, but for a schedule far from the observed one',
  ntp: 'The flagged destination is the approved public time server in the register',
} as const;
type ScopeId = keyof typeof SCOPE;

const UPLOAD = {
  exfil: 'An upload to a destination no register entry covers: likely data theft',
  backup: 'An upload to the approved backup destination, inside its listed window',
  window: 'An upload to the approved backup destination, outside its listed window',
  down: 'A download, not an upload: far more bytes came back in than went out',
  small: 'A routine check-in: its size matches the small periodic sessions shown',
  ntp: 'A time-server exchange: the register lists that same destination for NTP',
} as const;
type UploadId = keyof typeof UPLOAD;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the register entry, and tune the rule for it' },
  { id: 'escalate-contain', text: 'Escalate as an incident: isolate the host and block the flagged destination' },
  { id: 'close-no-note', text: 'Close the alert without a note, because the firewall allowed every session' },
  { id: 'disable-rule', text: 'Disable the detection rule, because periodic traffic is mostly legitimate' },
  { id: 'suppress-host', text: 'Suppress all alerts from the flagged host for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for a larger upload before taking any action' },
];
const NEXT_WHY: Record<string, (benign: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the register entry covers the source, destination, port and schedule; record it and tune the rule for that entry only.' : 'Violates BN-3: the flagged sessions are not covered by any register entry within its scope, so closing would dismiss a live finding.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: approved telemetry from a listed host is not an incident; isolating the host fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): nothing in the register covers these sessions and the host also sent a large upload, so isolate it and block the destination.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the supporting register entry recorded.' : 'Violates BN-3: an allowed session is not an approved one; the firewall log shows what was allowed, not what was safe.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the approved entry; disabling the rule blinds the SOC to real beacons.' : 'Violates BN-5: this alert is a true finding; disabling the rule would hide it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every alert for the host hides unrelated activity; exclude only the approved entry.' : 'Violates BN-5: suppressing the host hides an active, unapproved channel.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains every flagged session; waiting adds nothing.' : 'Violates BN-3: the channel is active and data has already left; waiting gives the attacker more time.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-fire-no', text: `Fired the rule; not covered by Exhibit ${r}` },
  { id: 'cl-fire-yes', text: `Fired the rule; covered by Exhibit ${r}` },
  { id: 'cl-quiet-yes', text: `Did not fire the rule; covered by Exhibit ${r}` },
  { id: 'cl-quiet-no', text: `Did not fire the rule; not covered by Exhibit ${r}` },
];

const GAP_TEXT = {
  'L-in': 'Listed maintenance caused the outage; the upload fell inside it; its process is unknown',
  'L-pre': 'Listed maintenance caused the outage; the upload came before it; its process is known',
  'U-in': 'No listed change explains the outage; the upload fell inside it; its process is unknown',
  'U-pre': 'No listed change explains the outage; the upload came before it; its process is known',
  none: 'No upload happened during the outage, because the EDR log shows no rows for that time',
  alarm: 'The outage proves the intruder stopped the sensor, so its cause needs no further checking',
} as const;

const EXPLAIN_TEXT = {
  unlisted: 'Not approved: under that assumption, an unlisted host is not covered',
  agent: 'Approved: the process path matches the agent, which settles it either way',
  dest: 'Approved: the destination is listed, so any host sending to it is covered',
  lag: 'Unregistered agent: new installs often reach hosts before the register does',
  tie: 'Neither: the exhibits cannot tell these two explanations apart in any way',
  alarm: 'Implant: periodic traffic to an external address is always malicious',
} as const;

const RULE = (threshold: number) => `rule NET-20 fires when one internal source opens ${threshold} or more sessions to one external destination and port, with every gap between them within ${PCT}% of their mean and at most ${MAX_GAP} seconds`;
const INTROS = [
  'The SOC received a network alert: %RULE%. It fired once in the last hour.',
  'A threat-hunting rule needs triage: %RULE%; it fired once on the egress firewall.',
  'Your shift starts with one open alert: %RULE%.',
  'An analyst escalated an alert for a second opinion: %RULE%.',
];
const CONTEXTS = [
  '%ORG% keeps an egress register (Exhibit %R%). It is authoritative and complete: a source, destination, port or schedule not listed for an entry is not approved.',
  '%ORG% approves every periodic agent before deployment. Exhibit %R% is the authoritative, complete register of approved destinations, sources and schedules.',
];
const TITLES = ['Periodic outbound connections alert', 'NET-20 alert on the egress firewall', 'Beaconing alert: regular check-ins', 'Egress alert: steady small sessions'];

/* ------------------------------------------------------------------------------------------------------------------ */
/* Build                                                                                                              */
/* ------------------------------------------------------------------------------------------------------------------ */

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise;
  const o = r.order;
  const k = DIFFICULTY[level];
  const X = exhibits(fa, n);
  const { A, L, R, flows, bRows, upload } = X;
  const fam = fa.family;
  const kind = fa.kind;
  const benign = kind === 'benign';
  const RI = R.id;
  const LI = L.id;
  const [h0, h1, h2, h3] = fa.hosts;
  const aLine = (pred: (q: Flow) => boolean) => flows.flatMap((q, i) => (pred(q) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const flagLines = aLine((q) => q.tag === 'flag');
  const flagEv = [flagLines[0], flagLines[flagLines.length - 1]];
  const upLine = aLine((q) => q.tag === 'upload');
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const destOf = (e: Ext) => (fam === 'edr' ? e.ip : e.name);
  const teleRef = X.rLine((c) => c[1] === destOf(fa.tele));
  const bkpRef = X.rLine((c) => c[1] === destOf(fa.bkp));
  // Every external destination the register lists: what an "is not listed" finding is checked against.
  const extRef = X.rLine((c) => c[1] !== '-' && !isPrivate(c[1]));
  const extList = R.lines.slice(2).map(cells).filter((c) => c[1] !== '-' && !isPrivate(c[1])).map((c) => c[1]);
  const notListed = (what: string) => `Exhibit ${RI} lists only ${extList.slice(0, -1).join(', ')} and ${extList[extList.length - 1]} as external destinations; ${what} is not one of them.`;
  const flagB = bLine((x) => x.tag === 'flag').slice(0, 1);
  const tag = { topic: 'siem' as const };
  const tasks: Task[] = [];
  const msg = fam === 'edr' ? fa.flag.ip : fa.flag.name;

  // 1. verdict (anchor)
  const vKey: VerdictId = benign ? 'approved' : kind === 'twoexp' ? 'unscoped' : 'c2';
  const vWhy: Record<VerdictId, string> = {
    c2: vKey === 'c2' ? `Correct: ${msg} is not in Exhibit ${RI} at all${kind === 'look' ? ` (the listed telemetry name is ${fa.tele.name}, a different domain)` : ''}, and ${h0.ip} reaches it at a steady interval with small, similar sessions.` : `Exhibit ${RI} does list ${msg}; the question is whether the flagged sessions fit that entry.`,
    unscoped: vKey === 'unscoped' ? `Correct (BN-5): ${msg} is the listed telemetry destination, but ${h0.ip} is outside the entry's approved sources, and the register is stated to be complete.` : vKey === 'c2' ? 'No register entry lists the flagged destination, so there is no entry whose scope it could fall outside.' : `${h0.ip} is inside the listed sources, and the port and schedule match the entry.`,
    approved: vKey === 'approved' ? `Correct (BN-1, BN-3): ${msg} is the listed telemetry destination, ${h0.ip} is inside its approved sources, and the port and the ${fa.interval}-second schedule match.` : vKey === 'c2' ? `${msg} is not the listed telemetry destination${kind === 'look' ? `: ${fa.tele.name} is listed, which is a different domain` : ''}.` : `The entry approves the agent only for ${fa.net}.${fa.tele.lo}-${fa.net}.${fa.tele.hi}; ${h0.ip} is outside that range.`,
    browse: 'Browsing is irregular and goes to the CDN with large downloads; the flagged sessions are evenly spaced and small.',
    time: 'NTP uses UDP 123 every 1024 s; the flagged sessions use TCP 443 at a much shorter interval.',
    backup: 'The backup is one large upload in a daily window, not a run of small, evenly spaced sessions.',
  };
  const vRest = (['unscoped', 'approved', 'c2', 'browse', 'time', 'backup'] as VerdictId[]).filter((x) => x !== vKey);
  const vOpts: Opt[] = cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] }));
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', LI, RI], concept: benign ? 'alert-tuning' : 'beaconing',
    prompt: `Correlate the exhibits. What is the best-supported verdict for this alert?`, options: o.shuffle(vOpts), correct: `v-${vKey}`, rules: benign ? ['BN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    reason: benign ? `The sessions that fire the rule go from ${h0.ip} to ${msg}, which Exhibit ${RI} lists as the telemetry agent's destination for that source range, port and schedule. Approved activity that matches its register entry is a false positive for this rule.`
      : kind === 'twoexp' ? `The flagged destination ${msg} is listed for the telemetry agent, but only for ${fa.net}.${fa.tele.lo}-${fa.net}.${fa.tele.hi}; ${h0.ip} is outside that range, and the register is stated to be complete. An approval covers only its listed scope.`
        : `${h0.ip} opens small, evenly spaced sessions to ${msg}. ${notListed(msg)}${kind === 'look' ? ` ${fa.tele.name} only looks similar.` : ''} Regular check-ins to an unapproved external destination are a beacon.`,
    takeaway: 'A periodic alert is benign only when the register covers the exact destination, source, port and schedule.',
    hints: ['Apply the rule to Exhibit A to find the flagged source and destination.', `Look the destination up in Exhibit ${RI}${fam === 'dns' ? ` by the name Exhibit ${LI} resolved for it` : ''}, then check the source range.`],
    evidence: [ev('A', flagEv), ...(fam === 'dns' ? [ev(LI, flagB)] : []), ev(RI, vKey === 'c2' ? extRef : teleRef)].filter((e) => e.lines.length > 0),
    plausible: [benign ? 'v-c2' : kind === 'twoexp' ? 'v-approved' : 'v-approved'] }, o));

  // 2. anchor 2 at L3 messy: the gap or the two explanations.
  if (kind === 'gap') tasks.push(gapTask(fa, X, aLine, bLine, o));
  if (kind === 'twoexp') tasks.push(explainTask(fa, X, bLine, o));

  // 3. scope statement
  const sKey: ScopeId = benign ? 'in' : kind === 'twoexp' ? 'src' : 'none';
  const sWhy: Record<ScopeId, string> = {
    in: sKey === 'in' ? `Correct: ${msg}, port 443, the ${fa.interval}-second schedule and ${h0.ip} all match the telemetry entry.` : sKey === 'src' ? `The destination and port match, but ${h0.ip} is outside ${fa.net}.${fa.tele.lo}-${fa.net}.${fa.tele.hi}.` : `No entry lists ${msg}${kind === 'look' ? `; ${fa.tele.name} is a different name` : ''}.`,
    none: sKey === 'none' ? `Correct: no Exhibit ${RI} entry lists ${msg}${kind === 'look' ? `; the telemetry entry is for ${fa.tele.name}, which only looks similar` : ''}.` : `Exhibit ${RI} lists ${msg} as the telemetry destination.`,
    src: sKey === 'src' ? `Correct (BN-5): the telemetry entry lists ${msg}, but approves only ${fa.net}.${fa.tele.lo}-${fa.net}.${fa.tele.hi}, which does not include ${h0.ip}.` : sKey === 'in' ? `${h0.ip} is inside the approved range of the telemetry entry.` : `${msg} is not listed in Exhibit ${RI}, so no entry's sources apply.`,
    port: sKey === 'none' ? `${msg} is not listed in Exhibit ${RI}, for any port.` : 'The telemetry entry lists 443/TCP, the port the flagged sessions use.',
    int: sKey === 'none' ? `${msg} is not listed in Exhibit ${RI}, with any schedule.` : `The entry's schedule is every ${fa.tele.iv} s, which matches the observed gaps.`,
    ntp: `The NTP entry is ${destOf(fa.ntp)} on 123/UDP; the flagged sessions use 443/TCP to another destination.`,
  };
  const sRest = (['src', 'in', 'none', 'port', 'int', 'ntp'] as ScopeId[]).filter((x) => x !== sKey);
  const sOpts: Opt[] = cap(sKey, sRest, 4).map((id) => ({ id: `s-${id}`, text: SCOPE[id], why: sWhy[id] }));
  tasks.push(single({ ...tag, id: 'scope', exhibitRefs: fam === 'dns' ? ['A', LI, RI] : ['A', RI], concept: 'false-positive-triage',
    prompt: `Compare the sessions that fired the rule with Exhibit ${RI}. Which statement is accurate?`, options: o.shuffle(sOpts), correct: `s-${sKey}`, rules: ['BN-3', 'BN-5'],
    reason: `Exhibit ${RI} is authoritative and complete. ${sKey === 'none' ? notListed(msg) : sWhy[sKey].replace(/^Correct( \(BN-5\))?: /, '')}`,
    takeaway: 'An approval covers one destination, its listed sources, port and schedule; check all of them.',
    hints: [`Find the flagged destination${fam === 'dns' ? `'s name in Exhibit ${LI}` : ''}, then its entry in Exhibit ${RI}.`, 'Compare the flagged source with the entry\u2019s approved range.'],
    evidence: [ev('A', flagEv.slice(0, 1)), ...(fam === 'dns' ? [ev(LI, flagB)] : []), ev(RI, sKey === 'none' ? extRef : teleRef)],
    plausible: [sKey === 'none' ? 's-in' : sKey === 'in' ? 's-src' : 's-in'] }, o));

  // 4. which source fired the rule
  const srcPool: { ip: string; why: string }[] = [
    { ip: h0.ip, why: `Correct: ${h0.ip} opens ${fa.count} sessions to ${fa.flag.ip}:443 about ${fa.interval} s apart, which meets the rule.` },
    { ip: h2.ip, why: level >= 2 ? `${h2.ip} contacts ${fa.near.ip} at a regular interval, but fewer than ${fa.threshold} times.` : `${h2.ip} only shows irregular sessions to the CDN.` },
    { ip: h1.ip, why: fa.tele.iv > MAX_GAP ? `${h1.ip}'s telemetry sessions are regular, but about ${fa.tele.iv} s apart, more than the rule's ${MAX_GAP} s.` : `${h1.ip} only browses irregularly.` },
    { ip: h3.ip, why: `${h3.ip}'s periodic traffic is NTP (gaps over ${MAX_GAP} s)${level >= 2 ? ' and monitoring to an internal address' : ''}.` },
    { ip: fa.hosts[4].ip, why: `${fa.hosts[4].ip} only shows irregular sessions to the CDN.` },
    { ip: fa.hosts[5].ip, why: `${fa.hosts[5].ip} only shows irregular sessions to the CDN.` },
  ].filter((x) => flows.some((q) => q.src === x.ip));
  tasks.push(single({ ...tag, id: 'src', exhibitRefs: ['A'], concept: 'beaconing',
    prompt: 'Apply the rule in the scenario to Exhibit A. Which source address fired it?', options: srcPool.slice(0, nOpts(4)).map((x, i) => ({ id: i === 0 ? 'src-key' : `src-${i}`, text: x.ip, why: x.why })), correct: 'src-key',
    reason: `Only ${h0.ip} to ${fa.flag.ip}:443 has enough sessions, evenly spaced, at most ${MAX_GAP} s apart, to an external address.`,
    takeaway: 'Apply each condition of the rule: count, regularity, maximum gap and an external destination.',
    hints: ['Group Exhibit A by source, destination and port.', 'Check count, spacing and whether the destination is external.'],
    evidence: [ev('A', flagEv)], plausible: ['src-1'] }, o));

  // 5. interval
  const ivs = [120, 180, 300, 600, 900, 60].filter((x) => x !== fa.interval).sort((a, b) => Math.abs(a - fa.interval) - Math.abs(b - fa.interval));
  const ivWhy = (iv: number) => (iv === fa.tele.iv && iv !== fa.interval ? `About ${iv} s is the telemetry agent's spacing on ${h1.ip}, not the flagged sessions'.` : iv === fa.mon.iv && level >= 2 ? `About ${iv} s is the internal monitoring agent's spacing, not the flagged sessions'.` : `The gaps between the flagged sessions are not close to ${iv} s.`);
  tasks.push(single({ ...tag, id: 'interval', exhibitRefs: ['A'], concept: 'beaconing',
    prompt: 'Roughly how far apart are the sessions that fired the rule?', options: cap(fa.interval, ivs, 4).map((iv) => ({ id: `i-${iv}`, text: IV_TEXT[iv], why: iv === fa.interval ? `Correct: consecutive start times for ${h0.ip} to ${fa.flag.ip} are about ${iv} s apart, with a little jitter.` : ivWhy(iv) })),
    correct: `i-${fa.interval}`,
    reason: `Subtracting consecutive start times of the flagged sessions gives gaps close to ${fa.interval} s; implants and agents add a little jitter.`,
    takeaway: 'Measure the gaps; jitter blurs but does not hide the interval.',
    hints: ['Subtract consecutive start times of the flagged rows.', 'Ignore the other periodic flows: they have their own spacing.'],
    evidence: [ev('A', flagEv)], plausible: [`i-${ivs[0]}`] }, o));

  // 6. the process (EDR) or the name (DNS) behind the flagged sessions
  if (fam === 'edr') {
    const flagProc = benign || kind === 'twoexp' ? agentPath(fa) : fa.beaconPath;
    // Options may quote the register as well as the log, so the task lists both (exhibitRefs) and a chain keeps both.
    const shownText = [L.lines.join('\n'), R.lines.join('\n')].join('\n');
    const pool = [flagProc, agentPath(fa), ...o.shuffle([fa.beaconPath, BKPAGENT, MONAGENT, BROWSER, SVCHOST, UPDATER])].filter((x, i, a) => a.indexOf(x) === i && shownText.includes(x));
    const why = (p: string) => p === flagProc ? `Correct: every ${LI} row for ${h0.ip} to ${fa.flag.ip}:443 names this process.`
      : p === agentPath(fa) ? `The telemetry agent's path; in Exhibit ${LI} it connects ${fa.tele.iv > MAX_GAP ? `from ${h1.ip} to the listed destination` : 'from another host'}, not on the flagged sessions.`
        : p === BKPAGENT ? `The backup agent ${benign || kind === 'twoexp' ? 'made the large upload' : 'does not appear on the flagged sessions'}, not the periodic sessions.`
          : p === MONAGENT ? 'The monitoring agent talks to an internal address on 8443.'
            : p === BROWSER ? 'The browser makes the irregular CDN sessions.'
              : p === SVCHOST ? 'svchost.exe hosts the Windows time service here: UDP 123 to the NTP server.'
                : p === UPDATER ? 'The updater makes one download from the listed software update service.'
              : p === fa.beaconPath ? `${NAME_OF_PROC(p)} at this path ${bRows.some((x) => x.a === p) ? 'made the large upload, not the periodic sessions' : 'does not appear in Exhibit ' + LI}.`
                : `No row in Exhibit ${LI} shows this path; it only resembles the agent's install folder.`;
    const opts = cap(flagProc, pool.filter((x) => x !== flagProc), 4);
    tasks.push(single({ ...tag, id: 'proc', exhibitRefs: ['A', LI, RI], concept: 'log-correlation',
      prompt: `Which process on the flagged source opened the sessions that fired the rule (Exhibit ${LI})?`, options: opts.map((p, i) => ({ id: i === 0 ? 'p-key' : `p-${i}`, text: p, why: why(p) })), correct: 'p-key',
      reason: `Exhibit ${LI} records the process behind each connection: the rows for ${h0.ip} to ${fa.flag.ip}:443 name ${flagProc}.`,
      takeaway: 'Join the flow to the endpoint record by host address, destination and port, not by time alone.',
      hints: [`Filter Exhibit ${LI} on the flagged source address.`, 'Match the remote address and port of the flagged sessions.'],
      evidence: [ev('A', flagEv.slice(0, 1)), ev(LI, flagB)], plausible: [`p-${opts.indexOf(agentPath(fa)) > 0 ? opts.indexOf(agentPath(fa)) : 1}`] }, o));
  } else {
    const shownText = [L.lines.join('\n'), R.lines.join('\n')].join('\n');
    const pool = [fa.flag.name, fa.tele.name, ...o.shuffle([fa.near.name, fa.exfil.name, fa.bkp.name, fa.upd.name, ...fa.cdn.map((c) => c.name), fa.ntp.name])].filter((x, i, a) => a.indexOf(x) === i && shownText.includes(x));
    const why = (d: string) => d === fa.flag.name ? `Correct: Exhibit ${LI} shows ${h0.ip} resolving ${d} to ${fa.flag.ip}, the flagged destination.`
      : bRows.some((x) => x.a === d) ? `${d} resolves to ${bRows.find((x) => x.a === d)!.b}, not to the flagged destination.` : `No query for ${d} appears in Exhibit ${LI}.`;
    const opts = cap(fa.flag.name, pool.filter((x) => x !== fa.flag.name), 4);
    tasks.push(single({ ...tag, id: 'proc', exhibitRefs: ['A', LI, RI], concept: 'log-correlation',
      prompt: `Which name did the flagged source resolve to the destination of the sessions that fired the rule (Exhibit ${LI})?`, options: opts.map((d, i) => ({ id: i === 0 ? 'p-key' : `p-${i}`, text: d, why: why(d) })), correct: 'p-key',
      reason: `The resolver log maps names to addresses: ${h0.ip} resolved ${fa.flag.name} to ${fa.flag.ip} just before its sessions to that address.`,
      takeaway: 'Name the destination from the resolver log before you check it against an allow-list kept by name.',
      hints: [`Filter Exhibit ${LI} on the flagged source address.`, 'Match the answer column to the flagged destination address.'],
      evidence: [ev('A', flagEv.slice(0, 1)), ev(LI, flagB)], plausible: [`p-${Math.max(1, opts.indexOf(fa.tele.name))}`] }, o));
  }

  // 7. the large upload
  const uKey: UploadId = benign ? 'backup' : kind === 'twoexp' ? 'window' : 'exfil';
  const upWhen = `${hms(upload.t)} UTC`;
  const uWhy: Record<UploadId, string> = {
    exfil: uKey === 'exfil' ? `Correct: about ${Math.round(upload.out / 1e6)} MB went from ${h0.ip} to ${fam === 'edr' ? upload.dst : fa.exfil.name}, which no Exhibit ${RI} entry lists.` : `It went to ${destOf(fa.bkp)}, which Exhibit ${RI} does list, as the backup destination.`,
    backup: uKey === 'backup' ? `Correct: the upload went to ${destOf(fa.bkp)}, the listed backup destination, at ${upWhen}, inside its daily ${mod(fa.bkpWin[0])}-${mod(fa.bkpWin[1])} UTC window.` : uKey === 'window' ? `The upload at ${upWhen} falls outside the backup window ${mod(fa.bkpWin[0])}-${mod(fa.bkpWin[1])} UTC.` : `The destination of the upload is not ${destOf(fa.bkp)}, the backup entry in Exhibit ${RI}.`,
    window: uKey === 'window' ? `Correct (BN-5): the upload went to ${destOf(fa.bkp)}, the listed backup destination, but at ${upWhen}, outside its daily ${mod(fa.bkpWin[0])}-${mod(fa.bkpWin[1])} UTC window.` : uKey === 'backup' ? `${upWhen} is inside the listed backup window.` : 'No backup entry matches the destination, so there is no window to be outside of.',
    down: `bytes_out (${upload.out}) is far larger than bytes_in (${upload.inn}): data left the host.`,
    small: 'It moved tens of megabytes; the periodic sessions move about a kilobyte each.',
    ntp: 'NTP uses UDP port 123 and 76-byte packets; this was one large session on TCP port 443.',
  };
  const uRest = (['window', 'backup', 'exfil', 'down', 'small', 'ntp'] as UploadId[]).filter((x) => x !== uKey);
  const uOpts: Opt[] = cap(uKey, uRest, 4).map((id) => ({ id: `u-${id}`, text: UPLOAD[id], why: uWhy[id] }));
  tasks.push(single({ ...tag, id: 'upload', exhibitRefs: fam === 'dns' ? ['A', LI, RI] : ['A', RI], concept: 'data-exfiltration',
    prompt: `The flagged source also has one very large outbound session in Exhibit A. Which statement about it is accurate?`, options: o.shuffle(uOpts), correct: `u-${uKey}`, rules: ['BN-3', 'BN-5'],
    reason: `bytes_out is what the internal host sent: about ${Math.round(upload.out / 1e6)} MB. ${uKey === 'exfil' ? notListed(fam === 'edr' ? upload.dst : fa.exfil.name) : uWhy[uKey].replace(/^Correct( \(BN-5\))?: /, '')}`,
    takeaway: 'Compare bytes_out with bytes_in, then check the destination and the time against the register.',
    hints: ['Find the flagged source\u2019s session with the largest bytes_out.', `Look its destination up in Exhibit ${RI}, including the window.`],
    evidence: [ev('A', upLine), ...(fam === 'dns' ? [ev(LI, bLine((x) => x.tag === 'upload'))] : []), ev(RI, uKey === 'exfil' ? extRef : bkpRef)],
    plausible: [uKey === 'exfil' ? 'u-backup' : uKey === 'backup' ? 'u-window' : 'u-backup'] }, o));

  // 8. disposition
  const d = bestDisposition(NEXT.map((x) => x.id), { benign });
  const nShown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
  tasks.push(single({ ...tag, id: 'next', exhibitRefs: fam === 'dns' ? ['A', LI, RI] : ['A', RI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication',
    prompt: `Use Exhibit A and Exhibit ${RI}. What should the analyst do with this alert?`, options: o.shuffle(nShown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) }))), correct: `n-${d.best}`,
    rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
    reason: benign ? 'The register entry covers every flagged session, so the alert is closed as a false positive with that entry as the reason, and the rule is tuned to exclude that entry only.' : `${vKey === 'c2' ? notListed(msg) : `The entry for ${msg} does not approve ${h0.ip}.`} No register entry covers the flagged sessions within its scope, so the alert is an incident: isolate the host and block the destination.`,
    takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'An unapproved periodic channel is escalated and contained, not tuned away.',
    hints: [`Decide first whether Exhibit ${RI} covers the flagged sessions.`, 'Which option follows the triage rules for that verdict?'],
    evidence: [ev('A', flagEv.slice(0, 1)), ...(fam === 'dns' ? [ev(LI, flagB)] : []), ev(RI, vKey === 'c2' ? extRef : teleRef)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));

  // 9. classify flows (dropdown; more rows than distinct answers)
  const pairLabel = (src: string, dst: string, port: number) => `${src} \u2192 ${dst}:${port}`;
  const firstOf = (t: Flow['tag']) => flows.find((q) => q.tag === t);
  const cand: { q?: Flow; fired: boolean; covered: boolean; why: string }[] = [
    { q: firstOf('flag'), fired: true, covered: benign, why: benign ? 'Fires the rule; the telemetry entry covers this source, port and schedule.' : kind === 'twoexp' ? 'Fires the rule; the destination is listed, but this source is outside the entry\u2019s range.' : 'Fires the rule; no register entry lists the destination.' },
    { q: firstOf('tele'), fired: false, covered: true, why: `Gaps of about ${fa.tele.iv} s exceed the rule's ${MAX_GAP} s; the telemetry entry covers this listed host.` },
    { q: firstOf('ntp'), fired: false, covered: true, why: 'Gaps of 1024 s exceed the rule; the NTP entry covers it.' },
    { q: firstOf('mon'), fired: false, covered: true, why: 'The destination is internal, so the rule does not apply; the monitoring entry covers it.' },
    { q: firstOf('near'), fired: false, covered: false, why: `Regular, but fewer than ${fa.threshold} sessions; no entry lists the destination.` },
    { q: firstOf('upd'), fired: false, covered: true, why: 'A single download from the listed software update service.' },
    { q: flows.find((q) => q.tag === 'browse' && q.src !== h0.ip), fired: false, covered: false, why: 'Irregular CDN sessions; the CDN is not in the register.' },
  ].filter((x) => !!x.q);
  const restRows = o.shuffle(cand.slice(1));
  const firstCovered = restRows.find((x) => x.covered)!;
  const clRows = [cand[0], firstCovered, ...restRows.filter((x) => x !== firstCovered)].slice(0, level === 1 ? 4 : level === 2 ? 5 : 6);
  const choiceOf = (x: { fired: boolean; covered: boolean }) => (x.fired ? (x.covered ? 'cl-fire-yes' : 'cl-fire-no') : x.covered ? 'cl-quiet-yes' : 'cl-quiet-no');
  const clRef = X.rLine((c) => clRows.some((x) => x.covered && (c[1] === x.q!.dst || c[1] === nameOfIp(fa, x.q!.dst))));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: fam === 'dns' ? ['A', LI, RI] : ['A', RI], concept: 'false-positive-triage',
    prompt: `Classify each flow: did it fire the rule (Exhibit A), and does Exhibit ${RI} cover it?`, choices: CLASS_CHOICES(RI),
    rows: clRows.map((x, i) => ({ id: `row-${i}`, label: pairLabel(x.q!.src, x.q!.dst, x.q!.port), correct: choiceOf(x), why: x.why })),
    reason: `Firing is about the rule's count, spacing and an external destination; coverage is about the destination, source, port and schedule in Exhibit ${RI}. ${benign ? 'Here even the flow that fired the rule is covered.' : 'The flow that fired the rule is not covered, which is what makes it the finding.'}`,
    takeaway: 'Two separate questions: does it meet the rule, and is it approved? A benign alert is one that meets the rule and is approved.',
    hints: ['Check each flow\u2019s count and spacing in Exhibit A.', `Look each destination up in Exhibit ${RI}, including the source range and schedule.`],
    evidence: [ev('A', clRows.map((x) => flows.indexOf(x.q!) + 3)), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-quiet-yes'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%RULE%/g, RULE(fa.threshold)).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = benign ? `The flagged sessions were the ${fa.tele.vendor} telemetry agent on ${h0.ip}, a host the register lists for it, on its listed port and schedule; the large upload was the approved backup inside its window.`
    : kind === 'twoexp' ? `The flagged sessions went to the listed telemetry destination from ${h0.ip}, which the complete register does not list for that agent, and the upload went to the backup service outside its window: not approved.`
      : kind === 'gap' ? `${h0.ip} beaconed to ${msg}; the EDR sensor was offline for part of the session, so some of what ran then is unknown.`
        : kind === 'look' ? `${h0.ip} beaconed to ${fa.flag.name}, a lookalike of the listed telemetry name ${fa.tele.name}, then uploaded data.` : '';
  return {
    templateId: 'siem-beacon', title: ph.pick(TITLES), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS)),
    variant: `${fam}-${kind === 'plain' ? 'beacon' : kind === 'look' ? 'lookalike' : kind}`,
    artifacts: fa.refFirst ? [A, R, L] : [A, L, R], tasks,
    walkthrough: [
      { text: `Apply the rule to Exhibit A: only ${h0.ip} to ${fa.flag.ip}:443 has ${fa.threshold} or more evenly spaced sessions at most ${MAX_GAP} s apart to an external address.`, evidenceRefs: [ev('A', flagEv)] },
      { text: fam === 'edr' ? `Exhibit ${LI} names the process behind those sessions.` : `Exhibit ${LI} shows the name ${h0.ip} resolved for ${fa.flag.ip}: ${fa.flag.name}.`, evidenceRefs: flagB.length ? [ev(LI, flagB)] : undefined },
      { text: benign ? `Exhibit ${RI} lists that destination for the telemetry agent, for this source range, port and schedule: close as a false positive and tune for that entry (BN-1, BN-2).` : kind === 'twoexp' ? `Exhibit ${RI} lists the destination, but not this source; the register is complete, so the sessions are not approved (BN-5).` : `Exhibit ${RI} does not list the destination${kind === 'look' ? `; ${fa.tele.name} only looks like it` : ''}: treat it as a beacon, isolate the host and block the destination.`, evidenceRefs: teleRef.length ? [ev(RI, teleRef)] : undefined },
      { text: `The large upload at ${upWhen} ${benign ? 'is the approved backup inside its window' : kind === 'twoexp' ? 'went to the backup service outside its window' : 'went to an unlisted destination'}.`, evidenceRefs: [ev('A', upLine)] },
      { text: 'Common traps: periodic is not the same as malicious, a listed destination covers only its listed sources and schedule, and a lookalike name is not the listed one.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : kind === 'gap' ? 'gap' : kind === 'twoexp' ? 'two-explanations' : undefined,
      verdict: verdictLine || undefined,
    },
    fingerprint: [`siem-beacon:${fam}:${kind}`, h0.ip, fa.flag.ip, String(fa.interval)],
  };
}

const nameOfIp = (fa: Facts, ip: string) => [fa.tele, fa.ntp, fa.bkp, fa.upd, fa.exfil, fa.near, ...fa.cdn, fa.flag].find((e) => e.ip === ip)?.name ?? ip;

function gapTask(fa: Facts, X: Built, aLine: (p: (q: Flow) => boolean) => number[], bLine: (p: (x: BRow) => boolean) => number[], o: Rng): Task {
  const g = fa.gap!;
  const LI = X.L.id; const RI = X.R.id;
  const keyId = `${g.listed ? 'L' : 'U'}-${g.inGap ? 'in' : 'pre'}` as keyof typeof GAP_TEXT;
  const why = (id: keyof typeof GAP_TEXT): string => {
    if (id === keyId) return `Correct (AN-1, AN-2): ${g.listed ? `Exhibit ${RI} lists the sensor upgrade that took it offline` : `the only sensor upgrade in Exhibit ${RI} is for another host, so this outage's cause still needs checking`}; Exhibit A, a separate source, shows the upload ${g.inGap ? `inside the outage, so no EDR row names its process` : `before the outage, and Exhibit ${LI} names its process`}.`;
    if (id === 'none') return `Violates AN-1: no EDR rows during an outage means nothing was collected; Exhibit A still shows the flagged host's sessions then.`;
    if (id === 'alarm') return 'Violates AN-3: nothing in the exhibits shows who or what took the sensor offline; the most alarming explanation is not evidence.';
    const wrongCause = id[0] !== keyId[0];
    const wrongTime = id.slice(2) !== keyId.slice(2);
    if (wrongCause && wrongTime) return `Both halves are wrong: Exhibit ${RI} ${g.listed ? 'does' : 'does not'} list the outage, and the upload came ${g.inGap ? 'during' : 'before'} it.`;
    if (wrongCause) return g.listed ? `Exhibit ${RI} does list a sensor upgrade for this host covering the outage.` : `The sensor upgrade in Exhibit ${RI} is for ${fa.hosts[4].ip}, another host; nothing is listed for ${fa.hosts[0].ip}.`;
    return g.inGap ? 'The upload in Exhibit A falls inside the outage, so no EDR row names its process.' : `The upload in Exhibit A comes before the sensor disconnected, and Exhibit ${LI} names its process.`;
  };
  const opts: Opt[] = (Object.keys(GAP_TEXT) as (keyof typeof GAP_TEXT)[]).map((id) => ({ id: `g-${id}`, text: GAP_TEXT[id], why: why(id) }));
  const cRows = X.rLine((c) => /^EDR sensor/.test(c[0]));
  return single({ topic: 'siem', id: 'gap', exhibitRefs: ['A', LI, RI], concept: 'collection-gap', prompt: `Exhibit ${LI} has no rows for the flagged host while its EDR sensor was offline. Which statement about that outage and the upload is best supported?`,
    options: o.shuffle(opts), correct: `g-${keyId}`, rules: ['AN-1', 'AN-2', 'AN-3'],
    reason: `The sensor was offline between its disconnect and reconnect rows in Exhibit ${LI}${fa.offset ? ' (convert its local times to UTC)' : ''}. ${g.listed ? `Exhibit ${RI} lists the upgrade that explains why.` : `No entry in Exhibit ${RI} explains it, so the cause needs checking.`} The firewall log kept recording: the upload came ${g.inGap ? 'during the outage, so which process sent it is unknown and reported as a gap' : 'before the outage, so its process is recorded'}.`,
    takeaway: 'Missing events during an outage are unknown, not absent; fill the gap from an independent source and say what stays unknown.',
    hints: [`Find the sensor's disconnect and reconnect rows in Exhibit ${LI}, then look for a matching change in Exhibit ${RI}.`, 'Convert the outage to UTC and compare it with the upload time in Exhibit A.'],
    evidence: [ev('A', aLine((q) => q.tag === 'upload')), ev(LI, bLine((x) => x.tag === 'sensor')), ...(cRows.length ? [ev(RI, cRows)] : [])],
    plausible: opts.filter((x) => x.id !== `g-${keyId}` && /^g-[LU]/.test(x.id)).slice(0, 2).map((x) => x.id) }, o);
}

function explainTask(fa: Facts, X: Built, bLine: (p: (x: BRow) => boolean) => number[], o: Rng): Task {
  const RI = X.R.id; const LI = X.L.id;
  const range = `${fa.net}.${fa.tele.lo}-${fa.net}.${fa.tele.hi}`;
  const why: Record<keyof typeof EXPLAIN_TEXT, string> = {
    unlisted: `Correct (AN-3, BN-5): the register is stated to be complete, and its telemetry entry approves only ${range}; ${fa.hosts[0].ip} is outside it, so the sessions are not approved whatever the process is called.`,
    agent: `Violates AN-3: a process path is easy to copy; the stated assumption decides, and the host is not listed for the agent.`,
    dest: 'Violates BN-5: an approval covers its listed sources only; the destination alone does not approve a host.',
    lag: 'Violates AN-3: the scenario states the register is complete; a general tendency does not override the stated assumption.',
    tie: 'Violates AN-3: the stated assumption decides between them.',
    alarm: 'Violates AN-3: periodic traffic is often legitimate; the conclusion rests on the assumption and the register, not on alarm.',
  };
  const opts: Opt[] = (Object.keys(EXPLAIN_TEXT) as (keyof typeof EXPLAIN_TEXT)[]).map((id) => ({ id: `x-${id}`, text: EXPLAIN_TEXT[id], why: why[id] }));
  return single({ topic: 'siem', id: 'explain', exhibitRefs: ['A', LI, RI], concept: 'false-positive-triage',
    prompt: `Two explanations fit the flagged sessions: the ${fa.tele.vendor} agent was installed on a host the register has not caught up with, or an implant is posing as that agent. Assume the register in Exhibit ${RI} is complete and current. Which conclusion is best supported?`,
    options: o.shuffle(opts), correct: 'x-unlisted', rules: ['AN-3', 'BN-5'],
    reason: `Under the stated assumption a missing register entry means the host is not approved for the agent: the entry covers ${range}, and ${fa.hosts[0].ip} is outside it. The matching process path in Exhibit ${LI} cannot decide it, because a path is easy to copy.`,
    takeaway: 'When two explanations fit, apply the stated assumption and the evidence that only one of them predicts.',
    hints: [`Which hosts does the telemetry entry in Exhibit ${RI} approve?`, 'What does "complete and current" mean for a host the entry does not list?'],
    evidence: [ev(LI, bLine((x) => x.tag === 'flag').slice(0, 1)), ev(RI, X.rLine((c) => /telemetry agent/.test(c[0])))], plausible: ['x-agent', 'x-lag'] }, o);
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver: reads the exhibit text, the rule stated in the intro and the public task text only            */
/* ------------------------------------------------------------------------------------------------------------------ */

interface SFlow { line: number; t: number; src: string; dst: string; port: number; proto: string; out: number; inn: number }

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const A = seg.artifacts.find((a) => a.id === 'A')!;
  const others = seg.artifacts.filter((a) => a.id !== 'A');
  const R = others.find((a) => cells(a.lines[0]).includes('Approved sources'));
  const L = others.find((a) => a !== R);
  if (!R || !L) return { keys, problems: ['missing exhibits'] };
  const fam: Family = cells(L.lines[0]).includes('process') ? 'edr' : 'dns';
  const m = /opens (\d+) or more sessions .*?within (\d+)% of their mean and at most (\d+) seconds/.exec(seg.intro);
  if (!m) return { keys, problems: ['intro states no rule'] };
  const [thr, pct, maxGap] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const flows: SFlow[] = A.lines.slice(2).map((l, i) => { const c = cells(l); return { line: i + 3, t: parseIso(c[0].replace(' ', 'T') + 'Z')!, src: c[1], dst: c[2], port: Number(c[3]), proto: c[4], out: Number(c[5]), inn: Number(c[6]) }; });
  const groups = new Map<string, SFlow[]>();
  for (const q of flows) groups.set(`${q.src}>${q.dst}:${q.port}`, [...(groups.get(`${q.src}>${q.dst}:${q.port}`) ?? []), q]);
  const fires = (g: SFlow[]) => {
    if (g.length < thr || isPrivate(g[0].dst)) return false;
    const gaps = g.slice(1).map((x, i) => (x.t - g[i].t) / 1000);
    const mean = gaps.reduce((s, x) => s + x, 0) / gaps.length;
    return gaps.every((x) => Math.abs(x - mean) / mean <= pct / 100 && x <= maxGap);
  };
  const fired = [...groups.values()].filter(fires);
  if (fired.length !== 1) return { keys, problems: [`expected one flow that fires the rule, found ${fired.length}`] };
  const F = fired[0];
  const S = F[0].src; const D = F[0].dst; const P = F[0].port;
  const gaps = F.slice(1).map((x, i) => (x.t - F[i].t) / 1000).sort((a, b) => a - b);
  const median = gaps[Math.floor(gaps.length / 2)];

  // Second log rows.
  const lrows = L.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, c }));
  const nameFor = (src: string, ip: string) => (fam === 'dns' ? (lrows.find((x) => x.c[1] === src && x.c[4] === ip) ?? lrows.find((x) => x.c[4] === ip))?.c[2] : undefined);
  // Reference rows.
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const inRange = (ip: string, spec: string) => {
    const mm = /^(\d+\.\d+\.\d+)\.(\d+)-(\d+\.\d+\.\d+)\.(\d+)$/.exec(spec.trim());
    if (!mm) return false;
    const pre = ip.replace(/\.\d+$/, '');
    const last = Number(ip.split('.').pop());
    return pre === mm[1] && last >= Number(mm[2]) && last <= Number(mm[4]);
  };
  const inDaily = (sched: string, t: number) => {
    const w = /daily (\d\d):(\d\d)-(\d\d):(\d\d) UTC/.exec(sched);
    if (!w) return true;
    const d = new Date(t); const tod = d.getUTCHours() * 60 + d.getUTCMinutes();
    return tod >= +w[1] * 60 + +w[2] && tod <= +w[3] * 60 + +w[4];
  };
  const entryFor = (src: string, ip: string) => { const key = isPrivate(ip) || fam === 'edr' ? ip : nameFor(src, ip); return key ? rRows.find((c) => c[1] === key) : undefined; };
  const portOk = (c: string[], port: number) => c[3].startsWith(`${port}/`);
  const covered = (g: SFlow[]) => { const e = entryFor(g[0].src, g[0].dst); return !!e && inRange(g[0].src, e[2]) && portOk(e, g[0].port) && g.every((q) => inDaily(e[4], q.t)); };
  const entry = entryFor(S, D);
  const benign = covered(F);
  const vId: VerdictId = !entry ? 'c2' : benign ? 'approved' : 'unscoped';
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  const sId: ScopeId = !entry ? 'none' : benign ? 'in' : !inRange(S, entry[2]) ? 'src' : !portOk(entry, P) ? 'port' : 'int';
  byText('scope', SCOPE[sId]);
  byText('src', S);
  const ivOpt = seg.tasks.find((x) => x.id === 'interval');
  if (ivOpt) {
    const cands = ivOpt.options.map((x) => ({ id: x.id, s: Number(/(\d+) minutes?/.exec(x.text)?.[1] ?? 0) * 60 }));
    const best = cands.reduce((b, x) => (Math.abs(x.s - median) < Math.abs(b.s - median) ? x : b), cands[0]);
    keys.interval = { ids: [best.id] };
  }
  if (fam === 'edr') {
    const procs = [...new Set(lrows.filter((x) => x.c[2] === S && x.c[4] === `${D}:${P}`).map((x) => x.c[3]))];
    if (procs.length === 1) byText('proc', procs[0]); else if (seg.tasks.some((x) => x.id === 'proc')) problems.push(`proc: ${procs.length} processes`);
  } else {
    const nm = nameFor(S, D);
    if (nm) byText('proc', nm); else if (seg.tasks.some((x) => x.id === 'proc')) problems.push('proc: no name');
  }
  // The flagged source's largest upload.
  const up = flows.filter((q) => q.src === S && q.out > 10 * q.inn).sort((a, b) => b.out - a.out)[0];
  if (seg.tasks.some((x) => x.id === 'upload')) {
    if (!up) problems.push('upload: none');
    else {
      const e = entryFor(S, up.dst);
      byText('upload', UPLOAD[!e ? 'exfil' : inDaily(e[4], up.t) ? 'backup' : 'window']);
    }
  }
  const next = seg.tasks.find((x) => x.id === 'next');
  if (next) {
    const acts = next.options.map((x) => ({ id: x.id, a: classifyTriage(x.text) }));
    if (acts.some((x) => !x.a)) problems.push('next: an option does not read as a disposition');
    const dd = bestDisposition(acts.flatMap((x) => (x.a ? [x.a] : [])), { benign });
    const hit = acts.filter((x) => x.a === dd.best);
    if (hit.length === 1) keys.next = { ids: [hit[0].id] }; else problems.push('next: rules do not give exactly one answer');
  }
  const cls = seg.tasks.find((x) => x.id === 'class');
  if (cls) keys.class = { rows: Object.fromEntries((cls.rows ?? []).map((row) => {
    const mm = /^(\S+) \u2192 (\S+):(\d+)$/.exec(row.label);
    const g = mm ? groups.get(`${mm[1]}>${mm[2]}:${mm[3]}`) : undefined;
    if (!g) { problems.push(`class: no flow ${row.label}`); return [row.id, '?']; }
    const f = fires(g); const cov = covered(g);
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[f ? (cov ? 1 : 0) : cov ? 2 : 3].text) ?? '?'];
  })) };
  const gap = seg.tasks.find((x) => x.id === 'gap');
  if (gap) {
    const sensor = lrows.filter((x) => /^\[sensor\]/.test(x.c[3] ?? '')).map((x) => x.t);
    if (sensor.length !== 2 || !up) problems.push('gap: expected one sensor outage and an upload');
    else {
      const inGap = up.t >= sensor[0] && up.t <= sensor[1];
      const listed = rRows.some((c) => /^EDR sensor/.test(c[0]) && c[2].includes(`(${S})`) && [...c[4].matchAll(/(\d{4}-\d\d-\d\d) (\d\d:\d\d)-(\d\d:\d\d) UTC/g)].some((w) => sensor.every((t) => t >= parseIso(`${w[1]}T${w[2]}:00Z`)! && t <= parseIso(`${w[1]}T${w[3]}:00Z`)! + 59_000)));
      byText('gap', GAP_TEXT[`${listed ? 'L' : 'U'}-${inGap ? 'in' : 'pre'}` as keyof typeof GAP_TEXT]);
    }
  }
  if (seg.tasks.some((x) => x.id === 'explain')) {
    // Under the stated complete-register assumption, a listed destination from an unlisted source is not approved.
    if (/complete and current/.test(seg.tasks.find((x) => x.id === 'explain')!.prompt) && entry && !inRange(S, entry[2])) byText('explain', EXPLAIN_TEXT.unlisted);
    else problems.push('explain: no assumption decides');
  }
  return { keys, problems };
}

export const beacon: PbqTemplate<Facts> = {
  id: 'siem-beacon', version: 9, topic: 'siem', domain: 'Security Operations', name: 'Beaconing alerts: C2, lookalike or approved telemetry',
  concepts: ['beaconing', 'data-exfiltration', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'containment-vs-eradication'],
  variants: ['edr-beacon', 'edr-benign', 'edr-gap', 'edr-twoexp', 'dns-beacon', 'dns-lookalike', 'dns-benign'],
  provides: ['compromised-host', 'attacker-ip'], accepts: ['compromised-host'],
  review3: true,
  drawFacts, build, solve,
};
