/**
 * SIEM 4: a host resource alert (objective 1.2, processor, memory and drive capacity consumption), three structures
 * (review 3, phase 4):
 *  - cpu: CPU use stays high on one host. Exhibit B is the egress firewall session log: does the busy process call out
 *    to an address no register entry lists (a cryptominer's pattern) or only to its job's listed server?
 *  - disk: disk writes stay high. Exhibit B is the EDR file-event log: does the busy process rename many files to one
 *    new extension (an encryption burst) or write only into its job's listed folder?
 *  - drive: drive use stays high. Exhibit B is the web proxy log: does the busy process upload to a site no entry lists
 *    (staging and exfiltration) or only to its job's listed collector?
 * Exhibit A is a generic EDR performance table (5-minute samples, one top process per row); the reference is the job
 * and maintenance register (approved jobs, their processes, hosts, daily windows and targets, with a retired job and a
 * job for other hosts as decoys). The rule is stated in the intro; exactly one host meets it.
 * Kinds: plain (the busy process is in no entry), host or window (a listed job's process outside the entry's hosts or
 * window, BN-5), benign (the listed job inside its scope, Exhibit B shows only its listed target: BN-1/BN-3), and at L3
 * gap (the job matches, but Exhibit B's export paused during the spike: AN-1; an independent source fills it, AN-2).
 * Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, DOC_NETS, EXT_DOMAINS, FIRST, LAST, PRIVATE_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, dt, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Family = 'cpu' | 'disk' | 'drive';
type Kind = 'plain' | 'host' | 'window' | 'benign' | 'gap';
interface Host { name: string; ip: string; user: string; proc: string }
interface Job { name: string; proc: string; hosts: string[]; win: [number, number] | null; retired?: string; target: string }

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; offset: number;
  /** Samples per host and the run length the rule needs. */
  S: number; K: number;
  /** 0 the host that fires the rule, 1 near miss (one sample short), 2 a listed job on another metric, then ordinary hosts. */
  hosts: Host[];
  /** First and last sample index of the flagged host's busy process (for drive, one ramp sample before the run). */
  act: [number, number]; run: [number, number];
  /** Sample index range of the near-miss run on host 1. */
  near: [number, number];
  /** 0 the job whose process the flagged host runs (except plain), 1 host 2's job, 2 retired, 3 a job for other hosts. */
  jobs: Job[];
  /** The target the busy process uses when it is not its job's listed target. */
  rogue: string;
  /** Sample index range (fractional) during which Exhibit B's export paused (gap kind). */
  pause?: [number, number];
  refFirst: boolean;
}

const p2 = (n: number) => String(n).padStart(2, '0');
const mod = (m: number) => `${p2(Math.floor(m / 60))}:${p2(m % 60)}`;
const ORGS = ['Calder Freight', 'Hollis Manufacturing', 'Pinecrest University', 'Meridian Retail Group', 'Northwind Health', 'Arcadia Software', 'Larkspur County Services'];
const METRIC: Record<Family, { col: string; thr: number; text: string; unit: string }> = {
  cpu: { col: 'cpu_pct', thr: 90, text: 'CPU use', unit: '%' },
  disk: { col: 'write_MBps', thr: 120, text: 'disk writes', unit: ' MB/s' },
  drive: { col: 'disk_used_pct', thr: 92, text: 'system drive use', unit: '%' },
};
/** Fictional job products: each family's own jobs load its metric. */
const JOBS: Record<Family, { name: string; proc: string }[]> = {
  cpu: [{ name: 'Antivirus full scan', proc: 'ScanEngine.exe' }, { name: 'Nightly build', proc: 'BuildRunner.exe' }, { name: 'Video transcode batch', proc: 'Transcoder.exe' }],
  disk: [{ name: 'File archive run', proc: 'ArchiveSvc.exe' }, { name: 'Search index rebuild', proc: 'IndexBuilder.exe' }, { name: 'Image restore test', proc: 'RestoreCheck.exe' }],
  drive: [{ name: 'Log export staging', proc: 'LogShipper.exe' }, { name: 'Database dump to local disk', proc: 'DbDump.exe' }, { name: 'Report cache refresh', proc: 'CacheSync.exe' }],
};
const RETIRED = [{ name: 'Legacy inventory scan', proc: 'InvScan.exe' }, { name: 'Old patch staging', proc: 'PatchStage.exe' }, { name: 'Legacy log collector', proc: 'LogCollect.exe' }];
const ROGUE_PROCS = ['wsappx32.exe', 'hostsync.exe', 'perfsvc.exe', 'netcfgsvc.exe', 'taskhelper.exe', 'dllcache.exe', 'wincfgsvc.exe', 'syncmgr32.exe'];
const WS_PROCS = ['msedge.exe', 'outlook.exe', 'excel.exe', 'teams.exe', 'winword.exe', 'acrobat.exe'];
const otherFamily = (f: Family): Family => (f === 'cpu' ? 'disk' : f === 'disk' ? 'cpu' : 'disk');
/** Minutes of the UTC day. */
const tod = (t: number) => Math.floor((t % 86_400_000) / 60_000);

function drawKind(f: Rng, level: Level): Kind {
  if (level === 1) return f.chance(0.5) ? 'plain' : f.pick<Kind>(['host', 'window']);
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['plain', 0.4], ['host', 0.25], ['window', 0.25]]);
  return f.weighted<Kind>([['benign', 0.16], ['gap', 0.28], ['plain', 0.24], ['host', 0.16], ['window', 0.16]]);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const family = f.pick<Family>(['cpu', 'disk', 'drive']);
  // A Mixed chain passes core facts: a benign segment cannot hand on a compromised host, so it is never drawn then.
  const drawn = drawKind(f, level);
  const kind: Kind = core && drawn === 'benign' ? 'plain' : drawn;
  const S = level === 1 ? 5 : level === 2 ? 7 : 8;
  const H = level === 1 ? 4 : level === 2 ? 6 : 8;
  const K = level === 1 ? 3 : level === 2 ? f.int(3, 4) : 4;
  const net = f.pick(PRIVATE_NETS);
  const depts = ['FIN', 'HR', 'OPS', 'ENG', 'LEG', 'MKT', 'SAL', 'PAY'];
  const roles = ['APP', 'BLD', 'DB', 'WEB', 'RPT', 'ETL'];
  const names = distinct(H + 4, () => (f.chance(0.45) ? `SRV-${f.pick(roles)}-${p2(f.int(1, 12))}` : `WS-${f.pick(depts)}-${String(f.int(1, 140)).padStart(3, '0')}`));
  const ips = distinct(H, () => `${net}.${f.int(10, 250)}`);
  const users = distinct(H, () => `${f.pick(FIRST)}.${f.pick(LAST)}`);
  const jobPool = f.shuffle(JOBS[family]);
  const otherPool = f.shuffle(JOBS[otherFamily(family)]);
  const retired = f.pick(RETIRED);
  const rogues = f.shuffle(ROGUE_PROCS);
  // Runs: the flagged host's busy process and its run of high samples; the near miss is one sample short.
  const runStart = f.int(family === 'drive' ? 2 : 1, S - K);
  const runEnd = family === 'drive' ? S - 1 : Math.min(S - 1, runStart + K - 1 + f.int(0, 1));
  const act: [number, number] = [family === 'drive' ? runStart - 1 : runStart, runEnd];
  const nStart = f.int(0, S - (K - 1));
  const near: [number, number] = [nStart, nStart + K - 2];
  // Performance samples are 5-minute averages, stamped on whole 5-minute marks.
  const base = Math.floor(drawBaseTime(f) / (5 * MIN)) * 5 * MIN;
  const sampleT = (i: number) => base + i * 5 * MIN;
  const [aS, aE] = [tod(sampleT(act[0])), tod(sampleT(act[1]))];
  const j0 = jobPool[0];
  const hostNames = names.slice(0, H);
  const elsewhere = names.slice(H, H + 3);
  // Job 0: its window covers the flagged run (benign, gap, host) or ends before it (window); in plain it lists other hosts.
  const fl5 = (m: number) => Math.floor(m / 15) * 15;
  const ce5 = (m: number) => Math.ceil(m / 15) * 15;
  const winCover: [number, number] = [Math.max(0, fl5(aS - f.int(20, 70))), Math.min(1439, ce5(aE + f.int(20, 90)))];
  const winBefore: [number, number] = (() => { const e = fl5(aS - f.int(10, 40)); return [Math.max(0, e - f.int(4, 8) * 15), e]; })();
  const j0Hosts = kind === 'plain' || kind === 'host' ? f.sample(elsewhere, f.int(1, 2)) : [hostNames[0], ...f.sample(elsewhere, f.int(0, 1))];
  // Four distinct targets in Exhibit B's own form (address:port, folder or site), one per register entry.
  const targets: string[] = family === 'cpu' ? distinct(4, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}:443`)
    : family === 'disk' ? f.sample(['E:\\Archive\\', 'D:\\IndexData\\', 'E:\\RestoreTest\\', 'F:\\Staging\\', 'D:\\Exports\\'], 4)
      : f.sample(BENIGN_DOMAINS.filter((d) => d.includes('-')), 4);
  const tgt = (_fam: Family, i: number) => targets[i];
  const jobs: Job[] = [
    { name: j0.name, proc: j0.proc, hosts: j0Hosts, win: kind === 'window' ? winBefore : winCover, target: tgt(family, 0) },
    { name: otherPool[0].name, proc: otherPool[0].proc, hosts: [hostNames[2], ...f.sample(elsewhere, f.int(0, 1))], win: [fl5(tod(base)) - 60, Math.min(1439, ce5(tod(sampleT(S - 1))) + 60)], target: tgt(family, 1) },
    { name: retired.name, proc: retired.proc, hosts: [f.pick(hostNames.slice(1)), f.pick(elsewhere)], win: null, retired: `2024-${p2(f.int(1, 12))}-${p2(f.int(1, 28))}`, target: tgt(family, 2) },
    { name: jobPool[1].name, proc: jobPool[1].proc, hosts: f.sample(elsewhere, 2), win: [f.pick([60, 120, 1200, 1260]), 0], target: tgt(family, 3) },
  ];
  jobs[3].win = [jobs[3].win![0], jobs[3].win![0] + 120];
  const busy = kind === 'plain' ? rogues[0] : j0.proc;
  const nearProc = f.chance(0.5) ? retired.proc : rogues[1];
  const wsProcs = f.shuffle(WS_PROCS);
  const hosts: Host[] = hostNames.map((name, i) => ({ name, ip: ips[i], user: users[i], proc: i === 0 ? busy : i === 1 ? nearProc : i === 2 ? otherPool[0].proc : name.startsWith('SRV-') ? f.pick(['sqlservr.exe', 'w3wp.exe', 'java.exe']) : wsProcs[i % wsProcs.length] }));
  const rogue = family === 'cpu' ? `${distinct(5, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}`).find((ip) => !targets.some((x) => x.startsWith(`${ip}:`)))}:${f.pick([443, 8443, 9443])}` : family === 'disk' ? `C:\\Users\\${users[0]}\\Documents\\` : f.pick(EXT_DOMAINS);
  let pause: [number, number] | undefined;
  if (kind === 'gap') pause = [act[0] + 0.3 + f.next() * 0.3, act[1] + 0.4 + f.next() * 0.4];
  return {
    family, kind, level, org: f.pick(ORGS), base, offset: level === 3 ? f.pick([60, 120, -300, -240, 330]) : 0,
    S, K, hosts, act, run: [runStart, runEnd], near, jobs, rogue, pause, refFirst: level >= 2 && f.chance(0.25),
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface Sample { t: number; seq: number; h: number; vals: [number, number, number]; proc: string }
interface BRow { t: number; seq: number; h: number | null; cols: string[]; tag: 'busy' | 'job2' | 'noise' | 'pause'; target: string }
interface Built { A: Artifact; B: Artifact; R: Artifact; samples: Sample[]; bRows: BRow[]; rLine: (p: (c: string[]) => boolean) => number[] }

const B_TITLE: Record<Family, string> = { cpu: 'Firewall session log, egress', disk: 'EDR file events', drive: 'Web proxy log, uploads and downloads' };
const TARGET_HEAD: Record<Family, string> = { cpu: 'Connects to', disk: 'Writes to', drive: 'Uploads to' };
const BG_FOLDERS = (u: string) => [`C:\\Users\\${u}\\AppData\\Local\\Temp\\`, `C:\\Users\\${u}\\Downloads\\`, 'C:\\Windows\\SoftwareDistribution\\Download\\', `C:\\Users\\${u}\\AppData\\Roaming\\Microsoft\\Teams\\`];
const EXTS = ['kq7', 'lck9', 'zx3', 'enc4', 'vrt2'];

function exhibits(fa: Facts, n: Rng): Built {
  const fam = fa.family;
  const m = METRIC[fam];
  const at = (i: number) => fa.base + i * 5 * MIN;
  const inAct = (h: number, i: number) => h === 0 && i >= fa.act[0] && i <= fa.act[1];
  let seq = 0;
  // Exhibit A: one row per host and sample, hosts shuffled within each timestamp.
  const samples: Sample[] = [];
  const used = fa.hosts.map(() => n.int(41, 78));
  for (let i = 0; i < fa.S; i++) {
    for (const h of n.shuffle(fa.hosts.map((_, k) => k))) {
      let cpu = n.int(4, 58); let wr = n.int(1, 38); let du = used[h] + n.int(-1, 1);
      const hot = (lo: number, hi: number) => n.int(lo, hi);
      const runHi = (h === 0 && i >= fa.run[0] && i <= fa.run[1]) || (h === 1 && i >= fa.near[0] && i <= fa.near[1]);
      if (fam === 'cpu' && runHi) cpu = hot(91, 99);
      if (fam === 'disk' && runHi) wr = hot(126, 260);
      if (fam === 'drive') {
        if (h === 0) du = i < fa.act[0] ? used[0] : i === fa.act[0] ? n.int(86, 90) : 92 + Math.min(6, i - fa.run[0] + n.int(0, 1));
        if (h === 1) du = i < fa.near[0] ? used[1] : i > fa.near[1] ? n.int(85, 90) : n.int(92, 95);
      }
      // The listed job on host 2 loads the other metric (writes for cpu and drive, CPU for disk).
      if (h === 2) { if (fam === 'disk') cpu = n.int(70, 86); else wr = n.int(135, 240); }
      // Keep near-threshold noise under the rule on every other host and sample.
      if (fam === 'cpu' && !runHi) cpu = Math.min(cpu, h === 2 ? 72 : 84);
      if (fam === 'disk' && !runHi) wr = Math.min(wr, h === 2 ? 110 : wr);
      if (fam === 'drive' && h > 1) du = Math.min(du, 84);
      const proc = h === 0 ? (inAct(0, i) ? fa.hosts[0].proc : fa.hosts[0].name.startsWith('SRV-') ? 'w3wp.exe' : 'msedge.exe') : h === 1 ? (i >= fa.near[0] && i <= fa.near[1] ? fa.hosts[1].proc : fa.hosts[1].name.startsWith('SRV-') ? 'sqlservr.exe' : 'outlook.exe') : fa.hosts[h].proc;
      samples.push({ t: at(i), seq: seq++, h, vals: [cpu, wr, du], proc });
    }
  }
  const A: Artifact = { id: 'A', kind: 'table', title: 'EDR performance samples, 5-minute averages (times UTC)', source: 'EDR console export',
    lines: table(['time', 'host', 'ip', 'cpu_pct', 'write_MBps', 'disk_used_pct', 'top_process'], samples.map((s) => [dt(s.t), fa.hosts[s.h].name, fa.hosts[s.h].ip, String(s.vals[0]), String(s.vals[1]), String(s.vals[2]), s.proc])) };

  // Exhibit B: rows spread evenly over the hosts (the flagged host is not the busiest), the busy process's rows inside
  // its active samples, the flagged host's other rows before them.
  const goal = fa.level === 1 ? n.int(15, 19) : fa.level === 2 ? n.int(32, 40) : n.int(46, 58);
  const per = Math.floor(goal / fa.hosts.length);
  const B0: BRow[] = [];
  const t0 = fa.base - 5 * MIN; const t1 = at(fa.S - 1) + 4 * MIN;
  const actT: [number, number] = [at(fa.act[0]), at(fa.act[1]) + 4 * MIN];
  const j0 = fa.jobs[0]; const j1 = fa.jobs[1];
  const busyTarget = fa.kind === 'benign' || fa.kind === 'gap' ? j0.target : fa.rogue;
  const ext = distinct(6, () => `${n.pick(DOC_NETS)}.${n.int(2, 254)}`).filter((x) => !fa.jobs.some((j) => j.target.startsWith(`${x}:`)) && !fa.rogue.startsWith(`${x}:`));
  const sites = n.sample(BENIGN_DOMAINS.filter((d) => !fa.jobs.some((j) => j.target === d) && d !== fa.rogue), 5);
  const row = (t: number, h: number, target: string, tag: BRow['tag'], big = false): BRow => {
    const host = fa.hosts[h];
    let cols: string[];
    if (fam === 'cpu') {
      const [ip, port] = target.split(':');
      cols = [host.ip, ip, port, String(big ? n.int(3_000, 9_000) : n.int(900, 40_000)), String(big ? n.int(2_000, 6_000) : n.int(20_000, 2_400_000))];
    } else if (fam === 'disk') {
      const file = `${n.pick(['report', 'budget', 'notes', 'scan', 'invoice', 'plan'])}-${n.int(100, 999)}.${n.pick(['xlsx', 'docx', 'pdf', 'csv'])}`;
      const proc = tag === 'busy' ? host.proc : tag === 'job2' ? host.proc : n.pick(['explorer.exe', 'msedge.exe', 'outlook.exe', 'svchost.exe']);
      const rename = tag === 'busy' && busyTarget === fa.rogue;
      cols = [host.name, proc, rename ? 'rename' : 'write', rename ? `${target}${file}.${EXTS[fa.base % EXTS.length]}` : `${target}${file}`];
    } else {
      const method = tag === 'busy' || tag === 'job2' ? n.pick(['POST', 'PUT']) : 'GET';
      cols = [host.ip, method, target, `/${n.pick(['api', 'upload', 'v2', 'static', 'content'])}/${n.int(100, 9999)}`, String(big ? n.int(20_000_000, 90_000_000) : n.int(400, 9_000)), String(big ? n.int(300, 900) : n.int(9_000, 900_000))];
    }
    return { t, seq: seq++, h, cols, tag, target };
  };
  const between = (a: number, b: number) => a + n.int(0, Math.max(0, Math.floor((b - a) / SEC))) * SEC;
  // Busy rows on the flagged host: two to four inside its active samples.
  const nBusy = Math.min(per, fa.level === 1 ? 2 : n.int(3, 4));
  for (let i = 0; i < nBusy; i++) B0.push(row(i === 0 ? actT[0] + n.int(5, 50) * SEC : between(actT[0] + 2 * MIN, actT[1]), 0, busyTarget, 'busy', true));
  // Host 2's job writes or connects to its own listed target.
  const bgTarget = (h: number): string => {
    if (fam === 'cpu') return `${n.pick(ext)}:443`;
    if (fam === 'disk') return n.pick(BG_FOLDERS(fa.hosts[h].user));
    return n.pick(sites);
  };
  for (let h = 0; h < fa.hosts.length; h++) {
    const have = B0.filter((x) => x.h === h).length;
    const want = per + (h === 0 ? -n.int(0, 1) : n.int(0, 1));
    for (let i = have; i < want; i++) {
      const lo = h === 0 ? t0 : t0; const hi = h === 0 ? actT[0] - 6 * MIN : t1;
      if (hi <= lo) break;
      const t = between(lo, hi);
      if (h === 2 && i % 2 === 0) B0.push(row(t, h, j1.target, 'job2'));
      else B0.push(row(t, h, bgTarget(h), 'noise'));
    }
  }
  let bRows = B0;
  if (fa.pause) {
    const ps = at(0) + Math.round(fa.pause[0] * 5 * MIN / SEC) * SEC + n.int(1, 40) * SEC;
    const pe = at(0) + Math.round(fa.pause[1] * 5 * MIN / SEC) * SEC + n.int(1, 40) * SEC;
    bRows = B0.filter((x) => x.t < ps || x.t > pe);
    const mk = (t: number, text: string): BRow => ({ t, seq: seq++, h: null, cols: fam === 'cpu' ? ['-', '-', '-', '-', text] : fam === 'disk' ? ['-', '-', text, '-'] : ['-', '-', '-', text, '-', '-'], tag: 'pause', target: '' });
    bRows.push(mk(ps, fam === 'disk' ? '[agent] event upload paused' : '[export] forwarding paused'), mk(pe, fam === 'disk' ? '[agent] event upload resumed' : '[export] forwarding resumed'));
  }
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmt = (t: number) => (off ? iso(t, off) : dt(t));
  const head: Record<Family, string[]> = {
    cpu: ['time', 'src', 'dst', 'dport', 'bytes_out', 'bytes_in'],
    disk: ['time', 'host', 'process', 'action', 'path'],
    drive: ['time', 'client', 'method', 'host', 'path', 'bytes_out', 'bytes_in'],
  };
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const B: Artifact = { id: logId, kind: 'table', title: `${B_TITLE[fam]} (${zone})`, source: fam === 'cpu' ? 'Firewall session export' : fam === 'disk' ? 'EDR console export' : 'Proxy log export',
    lines: table(head[fam], bRows.map((x) => [fmt(x.t), ...x.cols])) };

  // The reference: the job and maintenance register.
  const rows = fa.jobs.map((j) => [j.name, j.proc, j.hosts.join(', '), j.retired ? `retired ${j.retired}` : `daily ${mod(j.win![0])}-${mod(j.win![1])}`, j.target]);
  rows.push(['Patch reboot window', '-', 'all workstations', 'Sunday 02:00-04:00', '-']);
  const R = referenceExhibit({ id: refId, title: 'Job and maintenance register: approved scheduled workloads (windows UTC)', source: 'IT operations register', columns: ['Job', 'Process', 'Hosts', 'Window', TARGET_HEAD[fam]], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, B, R, samples, bRows, rLine };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  unlisted: 'No register entry lists the busy process: treat the spike as hostile',
  unscoped: 'A listed task, but outside its entry\u2019s hosts or window: not approved',
  approved: 'An approved job inside its listed hosts and window: a false positive',
  unknown: 'The job matches its entry, but its follow-on activity is unknown yet',
  normal: 'Normal user load: every host in Exhibit A shows the same daily curve',
  hardware: 'A hardware fault: a long sustained spike on one host means bad parts',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  in: 'An entry lists the process for this host; the spike is in its window',
  none: 'No register entry lists the process that was on top during the spike',
  host: 'The process is listed, but not for the host where the spike happened',
  window: 'The process is listed for the host, but the spike is past its window',
  retired: 'The process belongs to an entry that the register has marked retired',
  top: 'The top process changed during the spike, so no single entry applies',
} as const;
type ScopeId = keyof typeof SCOPE;

const FOLLOW: Record<Family, { listed: string; unlisted: string; gap: string }> = {
  cpu: { listed: 'Its sessions in the spike go only to the address its entry lists', unlisted: 'It opened repeated sessions to an external address no entry lists', gap: 'The firewall export paused in the spike, so its sessions are unknown' },
  disk: { listed: 'It wrote only into the folder that its register entry lists', unlisted: 'It renamed many files to one new extension outside listed folders', gap: 'The EDR event upload paused in the burst, so its file activity is unknown' },
  drive: { listed: 'It uploaded only to the collector site that its entry lists', unlisted: 'It uploaded a large amount to a site that no register entry lists', gap: 'The proxy export paused in the spike, so its uploads are unknown' },
};
const FOLLOW_COMMON = {
  none: 'Exhibit B shows no activity at all from that host during the spike',
  other: 'Exhibit B shows the activity came from a host other than the busy one',
  normal: 'Exhibit B shows only the routine activity that every host shares',
} as const;
type FollowId = 'listed' | 'unlisted' | 'gap' | keyof typeof FOLLOW_COMMON;

const GAP_FILL: Record<Family, string> = {
  cpu: 'Pull the host\u2019s own EDR network events for the paused period',
  disk: 'Collect the host\u2019s file system timeline for the paused period',
  drive: 'Pull the egress firewall session log for the paused period',
};
const GAP_OTHER = {
  close: 'Close it as benign: no rows during the pause means nothing else ran',
  contain: 'Isolate the host now: a paused export proves someone tampered with it',
  wait: 'Wait for the next spike on that host before deciding anything at all',
  tune: 'Add the host to the job\u2019s register entry so that the alert stops',
  reread: 'Rebuild the paused rows from Exhibit A, which already records them',
} as const;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the register entry, and tune the rule for it' },
  { id: 'escalate-contain', text: 'Escalate as an incident: isolate the host and stop the busy process' },
  { id: 'close-no-note', text: 'Close the alert without a note, because the load has already dropped' },
  { id: 'disable-rule', text: 'Disable the detection rule, because load spikes are mostly legitimate' },
  { id: 'suppress-host', text: 'Suppress all alerts from the busy host for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for a second spike before taking action' },
];
const NEXT_WHY: Record<string, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the register entry covers the process, the host and the window, and Exhibit B shows only its listed target; record it and tune the rule for that job only.' : 'Violates BN-3: no register entry covers the spike within its scope, so closing it would dismiss a live finding.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: an approved job on its listed host in its window is not an incident; isolating the host disrupts the job and fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): no entry covers the spike in its scope and Exhibit B shows activity to an unlisted target, so isolate the host and stop the process.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the register entry recorded.' : 'Violates BN-3: a drop in load does not explain what ran; the activity is still unexplained.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the approved job; disabling the rule blinds the SOC to the next miner or encryption burst.' : 'Violates BN-5: this alert is a true finding; disabling the rule would hide it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every alert for the host hides unrelated activity; exclude only the approved job.' : 'Violates BN-5: suppressing the host hides an unapproved process that is still running.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains every busy sample; waiting adds nothing.' : 'Violates BN-3: the activity is unapproved and Exhibit B shows it acting; waiting gives it more time.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-fire-no', text: `Fired the rule; not covered by Exhibit ${r}` },
  { id: 'cl-fire-yes', text: `Fired the rule; covered by Exhibit ${r}` },
  { id: 'cl-quiet-yes', text: `Did not fire the rule; covered by Exhibit ${r}` },
  { id: 'cl-quiet-no', text: `Did not fire the rule; not covered by Exhibit ${r}` },
];

const RULE = (fam: Family, k: number) => `rule HOST-30 fires when one host\u2019s ${METRIC[fam].text} (${METRIC[fam].col}) stays at or above ${METRIC[fam].thr}${METRIC[fam].unit} for ${k} or more consecutive 5-minute samples`;
const INTROS = [
  'The SOC received a host performance alert: %RULE%. It fired once in the last hour.',
  'A resource-consumption detection needs triage: %RULE%; it fired on one host.',
  'Your shift starts with one open alert: %RULE%.',
  'An analyst asks for a second opinion on an alert: %RULE%.',
];
const CONTEXTS = [
  '%ORG% approves every scheduled workload. Exhibit %R% is authoritative and complete: a process, host, window or target not listed for an entry is not approved.',
  '%ORG% runs heavy jobs only under change control. Exhibit %R% is the authoritative, complete register of approved jobs, their hosts, windows and targets.',
  'At %ORG%, the operations team keeps the job register (Exhibit %R%) authoritative and complete; anything outside an entry\u2019s scope is not approved.',
];
const TITLES = ['Host resource consumption alert', 'HOST-30 alert: sustained load', 'Performance alert on one host', 'Resource spike: approved job or not?'];

/* ------------------------------------------------------------------------------------------------------------------ */
/* Build                                                                                                              */
/* ------------------------------------------------------------------------------------------------------------------ */

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const X = exhibits(fa, n);
  const { A, B, R, samples, bRows } = X;
  const fam = fa.family; const kind = fa.kind;
  const benign = kind === 'benign'; const gapK = kind === 'gap';
  const RI = R.id; const BI = B.id;
  const [h0, h1, h2] = fa.hosts;
  const j0 = fa.jobs[0];
  const m = METRIC[fam];
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const aLine = (pred: (s: Sample) => boolean) => samples.flatMap((s, i) => (pred(s) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const at = (i: number) => fa.base + i * 5 * MIN;
  const runLines = aLine((s) => s.h === 0 && s.t >= at(fa.run[0]) && s.t <= at(fa.run[1]));
  const runEv = [runLines[0], runLines[runLines.length - 1]];
  const nearLines = aLine((s) => s.h === 1 && s.t >= at(fa.near[0]) && s.t <= at(fa.near[1]));
  const nearEv = [nearLines[0], nearLines[nearLines.length - 1]].filter((x, i, a) => a.indexOf(x) === i);
  const busyB = bLine((x) => x.tag === 'busy');
  const pauseB = bLine((x) => x.tag === 'pause');
  const entryLine = X.rLine((c) => c[1] === h0.proc);
  const validJobs = fa.jobs.filter((j) => !j.retired);
  const jobRefs = X.rLine((c) => validJobs.some((j) => j.proc === c[1]));
  const listedProcs = validJobs.map((j) => j.proc);
  const lt = validJobs.map((j) => (fam === 'cpu' ? j.target.split(':')[0] : j.target));
  const listedTargets = `${lt.slice(0, -1).join(', ')} and ${lt[lt.length - 1]}`;
  const notListed = `Exhibit ${RI} lists ${listedProcs.slice(0, -1).join(', ')} and ${listedProcs[listedProcs.length - 1]} as active jobs; ${h0.proc} is not one of them`;
  const winTxt = (j: Job) => `daily ${mod(j.win![0])}-${mod(j.win![1])}`;
  const busyTarget = benign || gapK ? j0.target : fa.rogue;
  const showTarget = (t: string) => (fam === 'cpu' ? t.split(':')[0] : t);
  const tag = { topic: 'siem' as const };
  const tasks: Task[] = [];
  const scopeWhy = kind === 'host' ? `${j0.proc} is listed for ${j0.hosts.join(' and ')}, not for ${h0.name}` : kind === 'window' ? `${j0.proc} is listed for ${h0.name} only ${winTxt(j0)} UTC, and the spike came after that window` : '';

  // 1. verdict (anchor)
  const vKey: VerdictId = kind === 'plain' ? 'unlisted' : kind === 'host' || kind === 'window' ? 'unscoped' : benign ? 'approved' : 'unknown';
  const vWhy: Record<VerdictId, string> = {
    unlisted: vKey === 'unlisted' ? `Correct (BN-3): ${notListed}, and Exhibit ${BI} shows it acting on a target no entry lists.` : `Exhibit ${RI} does list ${h0.proc}; the question is whether this spike fits its entry.`,
    unscoped: vKey === 'unscoped' ? `Correct (BN-5): ${scopeWhy}; an approval covers only its listed hosts and window.` : vKey === 'unlisted' ? 'No entry lists the busy process, so there is no entry whose scope the spike could fall outside.' : `${h0.name} is a listed host for ${j0.proc}, and every busy sample falls in its ${winTxt(j0)} UTC window.`,
    approved: vKey === 'approved' ? `Correct (BN-1, BN-3): ${j0.proc} is the ${j0.name} job, listed for ${h0.name} ${winTxt(j0)} UTC, and Exhibit ${BI} shows it using only its listed target.` : vKey === 'unknown' ? `The job matches its entry, but Exhibit ${BI} paused during the spike, so BN-3's last condition (nothing after it indicates compromise) cannot be checked.` : vKey === 'unlisted' ? `${h0.proc} is not in Exhibit ${RI}, so nothing approves it.` : `The approval does not cover this spike: ${scopeWhy}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${j0.proc} matches its entry for ${h0.name} and the window, but Exhibit ${BI} paused during the spike and resumed only after it, so what else it did then is unknown.` : `Exhibit ${BI} has no pause during the spike; its rows already settle the activity.`,
    normal: `Only ${h0.name} keeps ${m.col} at or above ${m.thr}${m.unit} for ${fa.K} samples; the other hosts stay below it.`,
    hardware: 'Nothing in the exhibits shows a fault; the spike lines up with one process on top and with its activity in Exhibit ' + BI + '.',
  };
  const vRest = (['unscoped', 'approved', 'unlisted', 'unknown', 'normal', 'hardware'] as VerdictId[]).filter((x) => x !== vKey);
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'resource-consumption',
    prompt: 'Correlate the exhibits. What is the best-supported verdict for this alert?',
    options: o.shuffle(cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] }))), correct: `v-${vKey}`,
    rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    reason: vKey === 'unlisted' ? `${h0.name} meets the rule with ${h0.proc} on top. ${notListed}; under the complete-register statement it is not approved, and Exhibit ${BI} shows it using ${showTarget(fa.rogue)}.`
      : vKey === 'unscoped' ? `${h0.name} meets the rule with ${h0.proc} on top. ${scopeWhy}, and Exhibit ${BI} shows it using ${showTarget(fa.rogue)}. An approval covers only its stated scope (BN-5).`
        : vKey === 'approved' ? `${h0.name} meets the rule with ${h0.proc} on top: the ${j0.name} job, listed for ${h0.name} ${winTxt(j0)} UTC, and Exhibit ${BI} shows it using only ${showTarget(j0.target)}. Approved activity inside its scope is a false positive for this rule.`
          : `${h0.proc} on ${h0.name} matches the ${j0.name} entry, but the Exhibit ${BI} export paused during the spike and resumed after it. Without that period, BN-3's last condition cannot be checked: report it as a gap.`,
    takeaway: 'A resource spike is benign only when a register entry covers the process, the host, the window and what the process touched.',
    hints: ['Apply the rule to Exhibit A to find the host and the process on top.', `Look the process up in Exhibit ${RI}, then check what it did in Exhibit ${BI}.`],
    evidence: [ev('A', runEv), ev(BI, gapK ? pauseB : busyB.slice(0, 1)), ev(RI, vKey === 'unlisted' ? jobRefs : entryLine)],
    plausible: [benign ? 'v-unlisted' : vKey === 'unscoped' ? 'v-approved' : vKey === 'unknown' ? 'v-approved' : 'v-unscoped'] }, o));

  // 2. gap (L3 gap anchor 2) or the host that fired the rule.
  if (gapK) {
    const opts: Opt[] = [
      { id: 'g-fill', text: GAP_FILL[fam], why: `Correct (AN-2): ${fam === 'cpu' ? 'the endpoint agent records its own connections' : fam === 'disk' ? 'file system times on the host record the same writes and renames' : 'the firewall records every outbound session'}, independently of the paused export.` },
      { id: 'g-close', text: GAP_OTHER.close, why: 'Violates AN-1: no rows while the export was paused means nothing was collected, not that nothing ran.' },
      { id: 'g-contain', text: GAP_OTHER.contain, why: 'Violates AN-3: nothing shows who or what paused the export; the most alarming explanation is not evidence, and BN-4 warns against containing an approved job.' },
      { id: 'g-wait', text: GAP_OTHER.wait, why: 'Violates AN-2: the gap can be filled now from an independent source; waiting leaves it open.' },
      { id: 'g-tune', text: GAP_OTHER.tune, why: `Violates BN-2: ${h0.name} is already listed for the job; editing the register does not fill the gap.` },
      { id: 'g-reread', text: GAP_OTHER.reread, why: 'Exhibit A records load and the top process only; it holds none of the paused activity.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `Exhibit ${BI} paused while the busy process was on top. What should the analyst do before deciding the alert?`,
      options: o.shuffle(cap(opts[0], opts.slice(1), 4)), correct: 'g-fill',
      reason: `The rows where Exhibit ${BI} paused and resumed${fa.offset ? ' (convert its local times to UTC)' : ''} overlap the busy samples of ${h0.name} in Exhibit A. ${j0.proc} matches its entry in Exhibit ${RI}, so only the paused activity is unknown; fill it from a source that recorded the same period.`,
      takeaway: 'Missing events during an outage are unknown, not absent; fill the gap from an independent source.',
      hints: [`Find the pause and resume rows in Exhibit ${BI} and convert them to UTC.`, 'Which other source records the same activity for that period?'],
      evidence: [ev('A', runEv.slice(0, 1)), ev(BI, pauseB), ev(RI, entryLine)], plausible: ['g-close', 'g-contain'] }, o));
  } else {
    const pool = [0, 1, 2, ...n.shuffle(fa.hosts.map((_, i) => i).slice(3))];
    const why = (i: number) => i === 0 ? `Correct: ${h0.name} keeps ${m.col} at or above ${m.thr}${m.unit} for ${fa.run[1] - fa.run[0] + 1} consecutive samples.`
      : i === 1 ? `${h1.name} reaches ${m.thr}${m.unit} too, but only for ${fa.K - 1} consecutive samples, one short of the rule.`
        : i === 2 ? `${h2.name} is busy on ${fam === 'disk' ? 'CPU' : 'disk writes'}, not on ${m.col}.`
          : `${fa.hosts[i].name} stays below ${m.thr}${m.unit} in every sample.`;
    const opts = pool.slice(0, nOpts(4)).map((i) => ({ id: i === 0 ? 'h-key' : `h-${i}`, text: fa.hosts[i].name, why: why(i) }));
    tasks.push(single({ ...tag, id: 'host', exhibitRefs: ['A'], concept: 'resource-consumption',
      prompt: 'Apply the rule in the scenario to Exhibit A. Which host fired it?', options: opts, correct: 'h-key',
      reason: `Only ${h0.name} has ${fa.K} or more consecutive samples with ${m.col} at or above ${m.thr}${m.unit}; ${h1.name} peaks too but for one sample fewer.`,
      takeaway: 'Apply every condition of the rule: the metric, the threshold and the run length.',
      hints: [`Sort or filter Exhibit A on ${m.col}.`, 'Count consecutive samples per host, not samples in total.'],
      evidence: [ev('A', [...runEv, ...nearEv].sort((a, b) => a - b))], plausible: ['h-1'] }, o));
  }

  // 3. scope statement
  const sKey: ScopeId = kind === 'plain' ? 'none' : kind === 'host' ? 'host' : kind === 'window' ? 'window' : 'in';
  const sWhy: Record<ScopeId, string> = {
    in: sKey === 'in' ? `Correct: ${j0.proc} is listed for ${h0.name}, and every busy sample falls in its ${winTxt(j0)} UTC window.` : sKey === 'none' ? `No entry lists ${h0.proc}.` : `${scopeWhy}.`,
    none: sKey === 'none' ? `Correct: ${notListed}.` : `Exhibit ${RI} lists ${h0.proc} for the ${j0.name} job.`,
    host: sKey === 'host' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? `${h0.proc} is not listed at all, for any host.` : `${h0.name} is one of the listed hosts for ${j0.proc}.`,
    window: sKey === 'window' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? `${h0.proc} is not listed, so there is no window to check.` : sKey === 'host' ? `The window is not the problem: the busy samples fall inside ${winTxt(j0)} UTC; the host is.` : `Every busy sample falls in the ${winTxt(j0)} UTC window.`,
    retired: `The retired entry is for ${fa.jobs[2].proc}, not ${h0.proc}.`,
    top: `${h0.proc} is the top process in every busy sample of ${h0.name}.`,
  };
  const sRest = (['host', 'in', 'none', 'window', 'retired', 'top'] as ScopeId[]).filter((x) => x !== sKey);
  tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', RI], concept: 'false-positive-triage', rules: ['BN-3', 'BN-5'],
    prompt: `Use Exhibit ${RI}. Which statement about this alert is accurate?`,
    options: o.shuffle(cap(sKey, sRest, 4).map((id) => ({ id: `s-${id}`, text: SCOPE[id], why: sWhy[id] }))), correct: `s-${sKey}`,
    reason: `Exhibit ${RI} is authoritative and complete. ${sKey === 'none' ? `${h0.proc} appears in no row of it, so nothing approves it on ${h0.name}.` : sKey === 'host' ? `The ${j0.name} row names ${j0.hosts.join(' and ')} as its hosts; ${h0.name} is not among them, so the approval does not reach it.` : sKey === 'window' ? `The ${j0.name} row allows ${j0.proc} on ${h0.name} ${winTxt(j0)} UTC; the busy samples start after that window closes.` : `The ${j0.name} row names ${h0.name} among the hosts for ${j0.proc}, and its ${winTxt(j0)} UTC window spans every busy sample.`}`,
    takeaway: 'An approval covers one process on its listed hosts in its listed window; check all three.',
    hints: ['Read the top process and the times of the busy samples in Exhibit A.', `Find that process in Exhibit ${RI} and compare its hosts and window.`],
    evidence: [ev('A', runEv), ev(RI, sKey === 'none' ? jobRefs : entryLine)], plausible: [sKey === 'in' ? 's-window' : sKey === 'none' ? 's-retired' : 's-in'] }, o));

  // 4. trace: the target the busy process used (Exhibit B)
  const tWord: Record<Family, string> = { cpu: 'destination address', disk: 'folder', drive: 'site' };
  const targetsShown = [...new Set(bRows.filter((x) => x.tag !== 'pause').map((x) => showTarget(x.target)))];
  const tKey = showTarget(busyTarget);
  const regTargets = fa.jobs.map((j) => showTarget(j.target)).filter((x) => x !== tKey && !targetsShown.includes(x));
  const tPool = [tKey, ...n.shuffle(targetsShown.filter((x) => x !== tKey)), ...n.shuffle(regTargets)];
  const busyRows = bRows.filter((x) => x.tag === 'busy');
  const tWhy = (t: string) => t === tKey ? `Correct: every Exhibit ${BI} row from ${fam === 'cpu' || fam === 'drive' ? h0.ip : h0.name} during the busy samples names ${t}.`
    : !targetsShown.includes(t) ? `${t} is a target in Exhibit ${RI}, but no Exhibit ${BI} row names it.`
    : bRows.some((x) => x.h === 0 && showTarget(x.target) === t) ? `${h0.name} used ${t} before the spike, not while the busy process was on top.` : `${t} appears only for other hosts in Exhibit ${BI}.`;
  const tOpts = cap(tKey, tPool.slice(1), 4).map((t, i) => ({ id: i === 0 ? 't-key' : `t-${i}`, text: t, why: tWhy(t) }));
  tasks.push(single({ ...tag, id: 'trace', exhibitRefs: ['A', BI], concept: 'log-correlation',
    prompt: `Join Exhibit A to Exhibit ${BI}. Which ${tWord[fam]} did the busy host use while the busy process was on top?`, options: o.shuffle(tOpts), correct: 't-key',
    reason: `Exhibit A gives the host ${fam === 'disk' ? 'name' : 'address'} and the busy samples; the Exhibit ${BI} rows for ${fam === 'disk' ? h0.name : h0.ip} inside those samples${fa.offset ? ' (after converting to UTC)' : ''} name ${tKey}.`,
    takeaway: 'Join on the host and the time window together; a host\u2019s activity before the spike is not the spike.',
    hints: [`Note the ${fam === 'disk' ? 'host name' : 'address'} and busy samples of the flagged host in Exhibit A.`, `Filter Exhibit ${BI} on that host and time window.`],
    evidence: [ev('A', runEv.slice(0, 1)), ev(BI, busyRows.length ? bLine((x) => x === busyRows[0]) : [])].filter((e) => e.lines.length), plausible: ['t-1'] }, o));

  // 5. follow-on activity (Exhibit B against the register)
  const fKey: FollowId = gapK ? 'gap' : benign ? 'listed' : 'unlisted';
  const fText = (id: FollowId) => (id === 'listed' || id === 'unlisted' || id === 'gap' ? FOLLOW[fam][id] : FOLLOW_COMMON[id]);
  const fWhy: Record<FollowId, string> = {
    listed: fKey === 'listed' ? `Correct (BN-3): its rows name only ${showTarget(j0.target)}, the target its entry lists.` : fKey === 'gap' ? `Exhibit ${BI} paused during the spike, so it cannot show that the process touched only its listed target.` : `It used ${showTarget(fa.rogue)}, which no entry in Exhibit ${RI} lists.`,
    unlisted: fKey === 'unlisted' ? `Correct: it used ${showTarget(fa.rogue)}, and no entry in Exhibit ${RI} lists that target.` : fKey === 'listed' ? `Its only target is ${showTarget(j0.target)}, which its entry lists.` : `The rows before the pause name ${showTarget(j0.target)}, its listed target; the rest is unknown, not unlisted.`,
    gap: fKey === 'gap' ? `Correct (AN-1): the pause and resume rows in Exhibit ${BI} overlap the busy samples.` : `Exhibit ${BI} has no pause during the spike.`,
    none: `Exhibit ${BI} has rows from ${fam === 'disk' ? h0.name : h0.ip} inside the busy samples.`,
    other: `The rows inside the busy samples carry ${fam === 'disk' ? 'the busy host\u2019s name' : 'the busy host\u2019s address'} from Exhibit A.`,
    normal: `The target it used during the spike appears for no other host in Exhibit ${BI}.`,
  };
  const fRest = (['listed', 'unlisted', 'gap', 'none', 'other', 'normal'] as FollowId[]).filter((x) => x !== fKey);
  tasks.push(single({ ...tag, id: 'follow', exhibitRefs: ['A', BI, RI], concept: 'resource-consumption', rules: gapK ? ['AN-1'] : ['BN-3'],
    prompt: `What does Exhibit ${BI} show about the busy process while it was on top, measured against Exhibit ${RI}?`,
    options: o.shuffle(cap(fKey, fRest, 4).map((id) => ({ id: `f-${id}`, text: fText(id), why: fWhy[id] }))), correct: `f-${fKey}`,
    reason: gapK ? `Exhibit ${BI} paused during the busy samples of ${j0.proc} and resumed only after them, so its activity then is a collection gap (AN-1), whatever the earlier rows show.` : benign ? `The ${BI} rows inside the busy samples name only ${showTarget(j0.target)}, the target listed for ${j0.proc} in Exhibit ${RI}.` : `The ${BI} rows inside the busy samples name ${showTarget(fa.rogue)}; Exhibit ${RI} lists only ${listedTargets} as targets, for ${listedProcs.join(', ')}.`,
    takeaway: 'Load alone rarely proves intent; what the process touched decides it.',
    hints: [`Filter Exhibit ${BI} on the busy host inside the busy samples.`, `Compare each target with the targets listed in Exhibit ${RI}.`],
    evidence: [ev('A', runEv.slice(0, 1)), ev(BI, gapK ? pauseB : busyB.slice(0, 2)), ev(RI, benign || gapK ? entryLine : jobRefs)].filter((e) => e.lines.length),
    plausible: [fKey === 'listed' ? 'f-normal' : fKey === 'gap' ? 'f-listed' : 'f-listed'] }, o));

  // 6. disposition (not in the gap kind: the gap task replaces it)
  if (!gapK) {
    const d = bestDisposition(NEXT.map((x) => x.id), { benign });
    const shown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication',
      prompt: `Use the exhibits and Exhibit ${RI}. What should the analyst do with this alert?`, options: o.shuffle(shown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) }))), correct: `n-${d.best}`,
      rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
      reason: benign ? `The ${j0.name} entry covers ${h0.proc} on ${h0.name} in its window, and its activity stays on its listed target: close as a false positive with that entry as the reason, and tune the rule for that job only.`
        : `${kind === 'plain' ? notListed : scopeWhy}. Nothing in the register covers the spike, so escalate it: isolate the host and stop the process.`,
      takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'An unapproved busy process is escalated and contained, not tuned away.',
      hints: [`Decide first whether Exhibit ${RI} covers the busy process in its scope.`, 'Which option follows the triage rules for that verdict?'],
      evidence: [ev('A', runEv.slice(0, 1)), ev(RI, kind === 'plain' ? jobRefs : entryLine)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));
  }

  // 7. classify hosts (dropdown; more rows than distinct answers)
  const firstLine = (h: number) => aLine((s) => s.h === h && s.proc === (h === 0 ? h0.proc : h === 1 ? h1.proc : fa.hosts[h].proc))[0];
  const covered = (h: number) => {
    const host = fa.hosts[h];
    const j = validJobs.find((x) => x.proc === host.proc);
    if (!j || !j.hosts.includes(host.name)) return false;
    return samples.filter((s) => s.h === h && s.proc === host.proc).every((s) => tod(s.t) >= j.win![0] && tod(s.t) <= j.win![1]);
  };
  const clHosts = [0, 1, 2, ...n.shuffle(fa.hosts.map((_, i) => i).slice(3))].slice(0, level === 1 ? 4 : level === 2 ? 5 : 6);
  const clWhy = (h: number) => {
    const host = fa.hosts[h]; const cov = covered(h);
    const fire = h === 0 ? 'meets the rule' : h === 1 ? `peaks for one sample fewer than the rule needs` : 'stays under the rule';
    const j = validJobs.find((x) => x.proc === host.proc);
    const cv = cov ? `Exhibit ${RI} lists ${host.proc} for this host in its window` : !j ? (fa.jobs[2].proc === host.proc ? `${host.proc} belongs to a retired entry` : `no active entry lists ${host.proc}`) : !j.hosts.includes(host.name) ? `${host.proc} is listed for other hosts only` : `${host.proc} ran outside its listed window`;
    return `${host.name} ${fire}; ${cv}.`;
  };
  const clRef = X.rLine((c) => clHosts.some((h) => covered(h) && c[1] === fa.hosts[h].proc));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', RI], concept: 'false-positive-triage',
    prompt: `Classify each host and its top process: did it fire the rule (Exhibit A), and does Exhibit ${RI} cover it?`, choices: CLASS_CHOICES(RI),
    rows: clHosts.map((h, i) => ({ id: `row-${i}`, label: `${fa.hosts[h].name} (${h === 0 ? h0.proc : h === 1 ? h1.proc : fa.hosts[h].proc})`, correct: (h === 0 ? (covered(0) ? 'cl-fire-yes' : 'cl-fire-no') : covered(h) ? 'cl-quiet-yes' : 'cl-quiet-no'), why: clWhy(h) })),
    reason: `Firing is about the metric, the threshold and the run length; coverage is about the process, the host and the window in Exhibit ${RI}. ${covered(0) ? 'Here even the host that fired is covered.' : 'The host that fired is not covered, which is what makes it the finding.'}`,
    takeaway: 'Two separate questions: does it meet the rule, and is it approved?',
    hints: [`Count each host\u2019s consecutive samples at or above ${m.thr}${m.unit}.`, `Look each process up in Exhibit ${RI}, with its hosts and window.`],
    evidence: [ev('A', clHosts.map(firstLine)), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-quiet-yes'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%RULE%/g, RULE(fam, fa.K)).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = benign ? `${h0.proc} on ${h0.name} was the ${j0.name} job, listed for that host and window, and it used only its listed target: a false positive.`
    : gapK ? `${h0.proc} on ${h0.name} matched the ${j0.name} entry, but Exhibit ${BI} paused during the spike, so its follow-on activity is unknown until another source fills the gap.`
      : kind === 'plain' ? `${h0.proc} on ${h0.name} is in no register entry and used ${showTarget(fa.rogue)}: an unapproved process behind the spike.`
        : `${h0.proc} is a listed job, but the spike on ${h0.name} was outside its entry\u2019s ${kind === 'host' ? 'hosts' : 'window'}, and it used ${showTarget(fa.rogue)}: not approved.`;
  return {
    templateId: 'siem-resource', title: ph.pick(TITLES), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS)),
    variant: `${fam}-${kind}`, artifacts: fa.refFirst ? [A, R, B] : [A, B, R], tasks,
    walkthrough: [
      { text: `Apply the rule to Exhibit A: only ${h0.name} keeps ${m.col} at or above ${m.thr}${m.unit} for ${fa.K} or more samples, with ${h0.proc} on top.`, evidenceRefs: [ev('A', runEv)] },
      { text: `Look ${h0.proc} up in Exhibit ${RI}: ${kind === 'plain' ? 'no active entry lists it' : kind === 'host' ? 'its entry lists other hosts' : kind === 'window' ? 'its window ended before the spike' : 'its entry covers this host and window'}.`, evidenceRefs: entryLine.length ? [ev(RI, entryLine)] : undefined },
      { text: gapK ? `Exhibit ${BI} paused during the spike: report the gap and fill it from another source (AN-1, AN-2).` : `Exhibit ${BI} shows what the process touched: ${benign ? 'only its listed target' : 'a target no entry lists'}.`, evidenceRefs: [ev(BI, gapK ? pauseB : busyB.slice(0, 1))] },
      { text: 'Common traps: a near miss one sample short, a busy job on a different metric, a retired entry, and a listed process outside its hosts or window.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined, verdict: verdictLine,
    },
    fingerprint: [`siem-resource:${fam}:${kind}`, h0.name, h0.proc, String(fa.base)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver: reads the rule in the intro, the exhibit text and the public task text only                   */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('top_process'));
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Process') && cells(a.lines[0] ?? '').includes('Window'));
  const B = seg.artifacts.find((a) => a !== A && a !== R);
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const rm = /\(([a-zA-Z_]+)\) stays at or above (\d+)(?:%| MB\/s) for (\d+) or more consecutive/.exec(seg.intro);
  if (!rm) return { keys, problems: ['intro states no rule'] };
  const col = rm[1]; const thr = Number(rm[2]); const K = Number(rm[3]);
  const head = cells(A.lines[0]);
  const ci = head.indexOf(col);
  if (ci < 0) return { keys, problems: [`no column ${col}`] };
  const fam: Family = col === 'cpu_pct' ? 'cpu' : col === 'write_MBps' ? 'disk' : 'drive';
  const rows = A.lines.slice(2).map((l, i) => { const c = cells(l); return { line: i + 3, t: parseIso(`${c[0].replace(' ', 'T')}Z`)!, host: c[1], ip: c[2], v: Number(c[ci]), proc: c[6] }; });
  const hostsA = [...new Set(rows.map((x) => x.host))];
  const runOf = (h: string) => { let best = 0; let cur = 0; let s = -1; let bs = -1; rows.filter((x) => x.host === h).forEach((x, i) => { if (x.v >= thr) { if (!cur) s = i; cur++; if (cur > best) { best = cur; bs = s; } } else cur = 0; }); return { len: best, start: bs }; };
  const firing = hostsA.filter((h) => runOf(h).len >= K);
  if (firing.length !== 1) return { keys, problems: [`expected one host to fire, found ${firing.length}`] };
  const H0 = firing[0];
  const hRows = rows.filter((x) => x.host === H0);
  const { len, start } = runOf(H0);
  const runRows = hRows.slice(start, start + len);
  const procs = [...new Set(runRows.map((x) => x.proc))];
  if (procs.length !== 1) problems.push('top process changes during the run');
  const P = procs[0];
  const active = hRows.filter((x) => x.proc === P);
  const ip0 = hRows[0].ip;
  const actT: [number, number] = [Math.min(...active.map((x) => x.t)), Math.max(...active.map((x) => x.t)) + 4 * MIN + 59 * SEC];
  // Register
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const win = (c: string[]) => { const w = /^daily (\d\d):(\d\d)-(\d\d):(\d\d)$/.exec(c[3]); return w ? [+w[1] * 60 + +w[2], +w[3] * 60 + +w[4]] as [number, number] : null; };
  const entries = rRows.filter((c) => win(c) && c[1] !== '-');
  const entryOf = (p: string) => entries.find((c) => c[1] === p);
  const inWin = (c: string[], t: number) => { const w = win(c)!; return tod(t) >= w[0] && tod(t) <= w[1]; };
  const hostsOf = (c: string[]) => c[2].split(', ');
  const E = entryOf(P);
  // Exhibit B rows
  const bh = cells(B.lines[0]);
  const bRows = B.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, c }));
  const pauses = bRows.filter((x) => x.c.some((v) => /paused|resumed/.test(v)));
  const ps = pauses.length === 2 ? [pauses[0].t, pauses[1].t] : null;
  const who = (c: string[]) => (fam === 'disk' ? c[bh.indexOf('host')] : c[bh.indexOf(fam === 'cpu' ? 'src' : 'client')]);
  const me = fam === 'disk' ? H0 : ip0;
  const targetOf = (c: string[]) => fam === 'cpu' ? c[bh.indexOf('dst')] : fam === 'disk' ? c[bh.indexOf('path')].replace(/[^\\]+$/, '') : c[bh.indexOf('host')];
  const matches = (c: string[], tgt: string) => fam === 'cpu' ? `${c[bh.indexOf('dst')]}:${c[bh.indexOf('dport')]}` === tgt : fam === 'disk' ? c[bh.indexOf('path')].startsWith(tgt) : c[bh.indexOf('host')] === tgt;
  const mine = bRows.filter((x) => !pauses.includes(x) && who(x.c) === me && x.t >= actT[0] && x.t <= actT[1]);
  const gapOverlaps = !!ps && ps[0] <= actT[1] && ps[1] >= actT[0];
  const inScope = !!E && hostsOf(E).includes(H0) && active.every((x) => inWin(E, x.t));
  const follow: FollowId = gapOverlaps ? 'gap' : E && mine.length && mine.every((x) => matches(x.c, E[4])) ? 'listed' : mine.length && mine.every((x) => !entries.some((c) => matches(x.c, c[4]))) ? 'unlisted' : 'none';
  const vId: VerdictId = !E ? 'unlisted' : !inScope ? 'unscoped' : gapOverlaps ? 'unknown' : follow === 'listed' ? 'approved' : 'unlisted';
  if (E && inScope && !gapOverlaps && follow !== 'listed') problems.push('verdict: in scope but touched an unlisted target');
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  byText('host', H0);
  byText('scope', SCOPE[!E ? 'none' : !hostsOf(E).includes(H0) ? 'host' : !inScope ? 'window' : 'in']);
  const targets = [...new Set(mine.map((x) => targetOf(x.c)))];
  if (seg.tasks.some((x) => x.id === 'trace')) { if (targets.length === 1) byText('trace', targets[0]); else problems.push(`trace: ${targets.length} targets`); }
  byText('follow', follow === 'listed' || follow === 'unlisted' || follow === 'gap' ? FOLLOW[fam][follow] : FOLLOW_COMMON.none);
  if (seg.tasks.some((x) => x.id === 'gap')) { if (gapOverlaps) byText('gap', GAP_FILL[fam]); else problems.push('gap: no pause overlaps the spike'); }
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
    const mm = /^(\S+) \((\S+)\)$/.exec(row.label);
    if (!mm) { problems.push(`class: cannot read ${row.label}`); return [row.id, '?']; }
    const [, h, p] = mm;
    const hr = rows.filter((x) => x.host === h && x.proc === p);
    const e = entryOf(p);
    const cov = !!e && hostsOf(e).includes(h) && hr.length > 0 && hr.every((x) => inWin(e, x.t));
    const fire = h === H0;
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[fire ? (cov ? 1 : 0) : cov ? 2 : 3].text) ?? '?'];
  })) };
  return { keys, problems };
}

export const resource: PbqTemplate<Facts> = {
  id: 'siem-resource', version: 1, topic: 'siem', domain: 'Security Operations', name: 'Host resource spikes: miner, encryption burst or approved job',
  concepts: ['resource-consumption', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'containment-vs-eradication'],
  variants: ['cpu-plain', 'cpu-host', 'cpu-window', 'cpu-benign', 'cpu-gap', 'disk-plain', 'disk-host', 'disk-window', 'disk-benign', 'disk-gap', 'drive-plain', 'drive-host', 'drive-window', 'drive-benign', 'drive-gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
