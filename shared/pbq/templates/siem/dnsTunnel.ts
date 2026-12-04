/**
 * SIEM 3: a long-DNS-label alert (DNS tunneling), two structures (review 3):
 *  - sysmon: resolver query log, Sysmon DNS-query events naming the process, and a register of DNS-heavy services.
 *  - dhcp: resolver query log, DHCP lease log naming the host that held the address, and the same register.
 *    L3 messy: the lease log has a gap while the queries ran, so who held the address is either still covered by the
 *    last lease or unknown (AN-1).
 * Outcomes: an undocumented tunnel domain; a lookalike of the listed reputation domain (L2+); or benign: a burst of
 * file-reputation lookups (hashes as labels) from a listed client. The rule is stated in the intro; exactly one client
 * and parent domain meet it. Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, EXT_DOMAINS, PRIVATE_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, dt, hms, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, terminalTask, type Opt } from '../helpers';

type Family = 'sysmon' | 'dhcp';
type Kind = 'plain' | 'look' | 'benign' | 'gap';
type RType = 'TXT' | 'NULL' | 'CNAME';
interface Host { name: string; ip: string; mac: string }

/** Documented services that put long hashed labels in DNS (drawn per PBQ so the options are not fixed). */
const REP_POOL = ['filerep.secvendor.test', 'lookup.edr-cloud.example', 'hashcheck.av-intel.invalid', 'rep.avscan.example'];
const TELE_POOL = ['telemetry.example.net', 'diag.os-vendor.test', 'metrics.device-mgmt.example.com', 'events.mdm-cloud.example'];
const ORGS = ['Brightwater Credit Union', 'Pinecrest University', 'Calder Freight', 'Northwind Health', 'Meridian Retail Group'];

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; offset: number; net: string;
  /** 0 the client that fires the rule, 1 near-miss reputation client, 2 telemetry, 3 long-window near-miss, 4-5 others. */
  hosts: Host[];
  threshold: number; count: number; rtype: RType; enc: 'hex' | 'b32';
  /** The parent domain that fires the rule (the tunnel, the lookalike, or the reputation service when benign). */
  domain: string; rep: string; tele: string; slow: string;
  /** Approved client range for the reputation service (minutes and hosts as last octets). */
  repLo: number; repHi: number;
  /** Seconds after base of the first firing query. */
  start: number;
  /** DHCP: the previous holder of the address, and the gap (L3) with the lease case. */
  prev: Host; next: Host;
  gap?: { start: number; end: number; held: boolean };
  refFirst: boolean;
}

function drawKind(f: Rng, family: Family, level: Level, core?: CoreFacts): Kind {
  if (core || level === 1) return 'plain';
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['look', 0.4], ['plain', 0.5]]);
  return family === 'dhcp' ? f.weighted<Kind>([['benign', 0.17], ['gap', 0.5], ['look', 0.18], ['plain', 0.15]]) : f.weighted<Kind>([['benign', 0.17], ['look', 0.5], ['plain', 0.33]]);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const family = f.pick<Family>(['sysmon', 'dhcp']);
  const kind = drawKind(f, family, level, core);
  const net = f.pick(PRIVATE_NETS);
  const repLo = f.int(20, 120);
  const repHi = repLo + f.int(60, 110);
  const nums: number[] = [];
  const add = (g: () => number) => { let x = g(); while (nums.includes(x)) x = g(); nums.push(x); };
  add(kind === 'benign' ? () => f.int(repLo, repHi) : () => f.int(20, 240));
  for (let i = 0; i < 7; i++) add(() => f.int(repLo, Math.min(240, repHi)));
  const depts = f.sample(['FIN', 'HR', 'OPS', 'ENG', 'SAL', 'LEG', 'MKT', 'ADM'], 8);
  const macs = distinct(8, () => `00-1a-2b-${[0, 0, 0].map(() => f.int(16, 255).toString(16)).join('-')}`);
  const hosts = nums.map((x, i) => ({ name: `WS-${depts[i]}-${String(x).padStart(3, '0')}`, ip: `${net}.${x}`, mac: macs[i] }));
  const rep = f.pick(REP_POOL);
  const suffix = rep.split('.').pop()!;
  const look = `${rep.slice(0, -suffix.length)}${f.pick(['test', 'invalid', 'example'].filter((s) => s !== suffix))}`;
  const doms = f.sample(EXT_DOMAINS, 2);
  const threshold = level === 1 ? 6 : 8;
  const domain = kind === 'benign' ? rep : kind === 'look' ? look : core?.c2Domain ?? doms[0];
  const base = core?.baseTime ?? drawBaseTime(f);
  const start = f.int(15, 40) * 60;
  let gap: Facts['gap'];
  if (kind === 'gap') gap = { start: base + (start - f.int(5, 12) * 60) * SEC, end: base + (start + f.int(12, 20) * 60) * SEC, held: f.chance(0.5) };
  return {
    family, kind, level, net, org: core?.org ?? f.pick(ORGS), base, offset: level === 3 ? f.pick([60, 120, -300, 330, -240]) : 0,
    hosts: hosts.slice(0, 6), threshold, count: threshold + f.int(1, level === 3 ? 5 : 3), rtype: kind === 'benign' ? 'TXT' : f.pick<RType>(['TXT', 'NULL', 'CNAME']), enc: kind === 'benign' ? 'hex' : f.pick(['hex', 'b32'] as const),
    domain, rep, tele: f.pick(TELE_POOL), slow: doms[1], repLo, repHi, start, prev: hosts[6], next: hosts[7], gap, refFirst: level >= 2 && f.chance(0.25),
  };
}

const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
function label(n: Rng, len: number, enc: 'hex' | 'b32'): string {
  let s = '';
  for (let i = 0; i < len; i++) s += enc === 'hex' ? n.int(0, 15).toString(16) : B32[n.int(0, 31)];
  return /^\d/.test(s) ? `${(enc === 'hex' ? 'abcdef' : 'abcdefghijklmnopqrstuvwxyz')[n.int(0, enc === 'hex' ? 5 : 25)]}${s.slice(1)}` : s;
}

interface Q { t: number; seq: number; ip: string; q: string; type: string; rcode: string; tag: 'fire' | 'rep' | 'tele' | 'slow' | 'probe' | 'web' | 'mdm' }
interface BRow { t: number; seq: number; c: string[]; tag: Q['tag'] | 'lease' | 'prev' | 'next' }

const PROC: Record<string, string> = {
  tunnel: 'C:\\Users\\Public\\Libraries\\dnshelper.exe',
  rep: 'C:\\Program Files\\SecVendor\\avscan.exe',
  tele: 'C:\\Windows\\System32\\CompatTelRunner.exe',
  browser: 'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  mail: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE',
  slow: 'C:\\Program Files\\Teams\\ms-teams.exe',
  mdm: 'C:\\Windows\\System32\\DeviceEnroller.exe',
};

interface Built { A: Artifact; L: Artifact; R: Artifact; Qs: Q[]; bRows: BRow[]; rLine: (p: (c: string[]) => boolean) => number[] }

function exhibits(fa: Facts, n: Rng): Built {
  const k = DIFFICULTY[fa.level];
  const [lo, hi] = k.targets.logLines;
  const goal = fa.level === 1 ? n.int(lo + 2, hi - 2) : fa.level === 2 ? n.int(lo + 8, hi - 6) : n.int(lo + 14, hi - 6);
  const Qs: Q[] = [];
  let seq = 0;
  const at = (s: number) => fa.base + s * SEC;
  const push = (t: number, ip: string, q: string, type: string, rcode: string, tag: Q['tag']) => Qs.push({ t, seq: seq++, ip, q, type, rcode, tag });
  const [h0, h1, h2, h3] = fa.hosts;
  const benign = fa.kind === 'benign';
  // The queries that fire the rule: unique long labels under one parent domain, seconds apart.
  let s = fa.start;
  for (let i = 0; i < fa.count; i++) { push(at(s), h0.ip, `${label(n, benign ? 40 : n.int(36, 52), benign ? 'hex' : fa.enc)}.${fa.domain}`, benign ? 'A' : fa.rtype, 'NOERROR', 'fire'); s += n.int(3, 25); }
  // Near-miss: reputation lookups (hashes as labels) from another client, below the count.
  if (!benign) { let x = n.int(60, 3000); for (let i = 0; i < fa.threshold - n.int(2, 3); i++, x += n.int(5, 40)) push(at(x), h1.ip, `${label(n, 40, 'hex')}.${fa.rep}`, 'A', 'NOERROR', 'rep'); }
  // Telemetry: hashed labels too short for the rule.
  { let x = n.int(60, 3000); for (let i = 0; i < (fa.level === 1 ? 2 : 4); i++, x += n.int(60, 400)) push(at(x), h2.ip, `${label(n, n.int(20, 26), 'hex')}.${fa.tele}`, 'A', 'NOERROR', 'tele'); }
  // Near-miss at L2+: long labels under one domain, enough of them, but spread over far more than 10 minutes.
  if (fa.level >= 2) { let x = n.int(0, 300); for (let i = 0; i < fa.threshold; i++, x += n.int(11, 16) * 60) push(at(x), h3.ip, `${label(n, 32, 'b32')}.${fa.slow}`, 'A', 'NOERROR', 'slow'); }
  // MDM check-ins: short names under a listed domain.
  { let x = n.int(60, 2000); for (let i = 0; i < 2; i++, x += n.int(300, 900)) push(at(x), fa.hosts[5].ip, `${label(n, 8, 'hex')}.events.example.net`, 'A', 'NOERROR', 'mdm'); }
  // Browser start-up probes: random single labels that fail.
  { const x = n.int(60, 3000); for (let i = 0; i < 3; i++) push(at(x + i), fa.hosts[4].ip, label(n, n.int(7, 15), 'b32').replace(/\d/g, 'q'), 'A', 'NXDOMAIN', 'probe'); }
  const webs = n.sample(BENIGN_DOMAINS.filter((d) => !d.includes('-')), 6);
  for (let guard = 0; Qs.length < goal && guard < 2000; guard++) push(at(n.int(0, 3600)), n.pick(fa.hosts).ip, n.pick(webs), n.pick(['A', 'A', 'AAAA']), 'NOERROR', 'web');
  Qs.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table', title: 'Internal resolver query log (times UTC)', source: 'DNS resolver export',
    lines: table(['time', 'client', 'query', 'type', 'rcode'], Qs.map((q) => [dt(q.t), q.ip, q.q, q.type, q.rcode])) };

  const off = fa.offset;
  const p2 = (x: number) => String(x).padStart(2, '0');
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmtB = (x: number) => (off ? iso(x, off) : dt(x));
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const B: BRow[] = [];
  const badd = (t: number, c: string[], tag: BRow['tag']) => B.push({ t: fa.family === 'dhcp' ? t + n.int(0, 59) * SEC : t, seq: seq++, c, tag });
  let L: Artifact;
  if (fa.family === 'sysmon') {
    // Sysmon event 22 (DnsQuery) from the workstations: the first queries of each process to each parent domain.
    // Ordinary queries: the first comes from Outlook and the second from the browser, so both are always in the log and
    // the process task can show six options at L3 (benign PBQs have no tunnel process).
    let oth = 0;
    const procOf = (q: Q) => q.tag === 'fire' ? (benign ? PROC.rep : PROC.tunnel) : q.tag === 'rep' ? PROC.rep : q.tag === 'tele' ? PROC.tele : q.tag === 'slow' ? PROC.slow : q.tag === 'mdm' ? PROC.mdm : ++oth === 1 ? PROC.mail : oth === 2 ? PROC.browser : n.pick([PROC.browser, PROC.browser, PROC.mail]);
    const nameOf = (ip: string) => fa.hosts.find((h) => h.ip === ip)!.name;
    const seen = new Map<string, number>();
    let web = 0;
    for (const q of Qs) {
      if (q.tag === 'probe') continue;
      const parent = q.q.split('.').slice(1).join('.') || q.q;
      const key = `${q.ip}|${parent}`;
      const c = seen.get(key) ?? 0;
      if (c >= (q.tag === 'fire' ? 3 : 1)) continue;
      if (q.tag === 'web' && web >= (fa.level === 1 ? 3 : 7)) continue;
      if (q.tag === 'web') web++;
      seen.set(key, c + 1);
      badd(q.t + n.int(0, 1) * SEC, [nameOf(q.ip), q.ip, procOf(q), q.q], q.tag);
    }
    B.sort((a, b) => a.t - b.t || a.seq - b.seq);
    L = { id: logId, kind: 'table', title: `Sysmon DNS query events (event ID 22), first per process and domain (${zone})`, source: 'Sysmon via SIEM', lines: table(['time', 'host', 'client', 'image', 'query'], B.map((x) => [fmtB(x.t), ...x.c])) };
  } else {
    // DHCP leases: the address of the firing client was held by another host earlier in the day.
    const first = at(fa.start);
    const t0 = first - n.int(200, 260) * MIN;
    badd(t0, [h0.ip, fa.prev.mac, fa.prev.name, 'ASSIGN', 'lease 2h'], 'prev');
    badd(t0 + n.int(90, 110) * MIN, [h0.ip, fa.prev.mac, fa.prev.name, 'RELEASE', '-'], 'prev');
    // Unknown case: a short lease that expires a few minutes into the gap.
    const leaseMin = fa.gap && !fa.gap.held ? n.pick([30, 45]) : 480;
    const assign = fa.gap ? (fa.gap.held ? fa.gap.start - n.int(10, 30) * MIN : fa.gap.start - (leaseMin - n.int(2, 4)) * MIN) : first - n.int(20, 35) * MIN;
    badd(assign, [h0.ip, h0.mac, h0.name, 'ASSIGN', `lease ${leaseMin >= 60 ? `${leaseMin / 60}h` : `${leaseMin}m`}`], 'lease');
    if (fa.gap) {
      // After the gap: the address is assigned to another host. If the earlier lease still covered the queries, the
      // holder released it first; if it had expired inside the gap, nothing shows who held it then.
      const after = fa.gap.end + n.int(3, 10) * MIN;
      if (fa.gap.held) badd(after, [h0.ip, h0.mac, h0.name, 'RELEASE', '-'], 'lease');
      badd(after + n.int(2, 6) * MIN, [h0.ip, fa.next.mac, fa.next.name, 'ASSIGN', 'lease 8h'], 'next');
    }
    for (const h of fa.hosts.slice(1)) badd(first - n.int(20, 300) * MIN, [h.ip, h.mac, h.name, n.pick(['ASSIGN', 'RENEW']), 'lease 8h'], 'lease');
    if (fa.level >= 2) for (const h of n.sample(fa.hosts.slice(1), 3)) badd(first + n.int(5, 60) * MIN, [h.ip, h.mac, h.name, 'RENEW', 'lease 8h'], 'lease');
    const rows = fa.gap ? B.filter((x) => x.t < fa.gap!.start || x.t > fa.gap!.end) : [...B];
    rows.sort((a, b) => a.t - b.t || a.seq - b.seq);
    B.length = 0; B.push(...rows);
    const gapNote = fa.gap ? '; no rows were written during a log rotation' : '';
    L = { id: logId, kind: 'table', title: `DHCP server lease log (${zone}${gapNote})`, source: 'DHCP server export', lines: table(['time', 'ip', 'mac', 'hostname', 'event', 'detail'], B.map((x) => [fmtB(x.t), ...x.c])) };
  }

  // The reference: services approved to send long or hashed DNS names, and resolver policy.
  const all = `${fa.net}.10-${fa.net}.250`;
  const rows: string[][] = [
    [fa.rep, `Endpoint protection file reputation: file hashes as labels${fa.family === 'sysmon' ? ` (${PROC.rep})` : ''}`, `${fa.net}.${fa.repLo}-${fa.net}.${fa.repHi}`, 'A'],
    [fa.tele, `OS telemetry: hashed device IDs in subdomains${fa.family === 'sysmon' ? ` (${PROC.tele})` : ''}`, all, 'A'],
    ['events.example.net', 'Mobile device management check-in', all, 'A, AAAA'],
    ['dns-hq, dns-branch', 'Internal resolvers: the only hosts allowed to send DNS to the internet', '-', 'any'],
  ];
  if (fa.level >= 2) rows.push(['mail.example.org', 'Mail gateway: sender checks with hashed labels', `${fa.net}.5-${fa.net}.9`, 'TXT']);
  const R = referenceExhibit({ id: refId, title: 'DNS service register: approved services that send long or hashed names', source: 'Network security register', columns: ['Domain', 'Service', 'Approved clients', 'Record types'], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, L, R, Qs, bRows: B, rLine };
}

/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  tunnel: 'DNS tunneling to a domain no register entry covers: likely exfiltration',
  approved: 'Approved reputation lookups: domain, client and record type all match',
  tele: 'Approved telemetry: hashed device IDs in short subdomains, as it is registered',
  probe: 'Browser start-up probes: random single-label names that are meant to fail',
  retry: 'A misconfigured client retrying one name: the same query again and again',
  https: 'Data theft over HTTPS: these queries only resolve the upload server first',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  in: 'The domain, the client and the record type all fall inside one register entry',
  none: 'No register entry lists the domain that fired the rule, under any service',
  client: 'The domain is listed, but the client that fired the rule is not approved',
  type: 'The domain is listed, but only for record types other than those requested',
  tele: 'The domain that fired the rule is the registered telemetry domain in the list',
  resolver: 'The client that fired the rule is one of the internal resolvers in the list',
} as const;
type ScopeId = keyof typeof SCOPE;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the register entry, and tune the rule for it' },
  { id: 'escalate-contain', text: 'Escalate as an incident: isolate the client and sinkhole the domain' },
  { id: 'close-no-note', text: 'Close the alert without a note, because every query got an answer' },
  { id: 'disable-rule', text: 'Disable the detection rule, because long names are mostly legitimate' },
  { id: 'suppress-host', text: 'Suppress all alerts from the client for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for more queries before taking any action' },
];
const NEXT_WHY: Record<string, (benign: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the register entry covers the domain, the client and the record type; record it and tune the rule for that entry only.' : 'Violates BN-3: no register entry covers these queries, so closing would dismiss a live channel.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: approved reputation lookups from a listed client are not an incident.' : 'Correct (BN-3, BN-5, IR-1): nothing in the register covers the queries; contain the client and sinkhole the domain for every host.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the supporting entry recorded.' : 'Violates BN-3: an answered query is not an approved one; a tunnel needs answers to work.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the listed service; disabling the rule blinds the SOC to real tunnels.' : 'Violates BN-5: this alert is a true finding; disabling the rule hides it.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every alert for the client hides unrelated activity; exclude only the listed service.' : 'Violates BN-5: suppressing the client hides an active channel.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains every flagged query; waiting adds nothing.' : 'Violates BN-3: data is leaving in every query; waiting gives the attacker more time.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-fire-no', text: `Fired the rule; not covered by Exhibit ${r}` },
  { id: 'cl-fire-yes', text: `Fired the rule; covered by Exhibit ${r}` },
  { id: 'cl-quiet-yes', text: `Did not fire the rule; covered by Exhibit ${r}` },
  { id: 'cl-quiet-no', text: `Did not fire the rule; not covered by Exhibit ${r}` },
];

const GAP_TEXT = {
  held: 'The lease before the gap still covered the queries, so that host sent them',
  unknown: 'The lease expired inside the gap, so who held the address then is unknown',
  none: 'No host held the address then, because the lease log shows no rows for it',
  later: 'The next host to get the address after the gap sent them; it is the closest',
  alarm: 'Someone deleted the lease rows, so the gap itself proves the compromise',
  prev: 'The host that released the address earlier sent them; leases rarely change',
} as const;

const RULE = (thr: number) => `rule DNS-30 fires when one client sends ${thr} or more queries whose first label has 30 or more characters under one parent domain (the name without its first label) within 10 minutes`;
const INTROS = ['The SOC received a DNS alert: %RULE%. It fired once in the last hour.', 'A new detection needs triage: %RULE%; it fired once this morning.', 'Your shift starts with one open alert: %RULE%.', 'An analyst escalated an alert for a second opinion: %RULE%.'];
const CONTEXTS = [
  '%ORG% registers every service that puts long or hashed names in DNS (Exhibit %R%). The register is authoritative and complete: a domain, client or record type not listed is not approved.',
  '%ORG% forces all clients through two internal resolvers. Exhibit %R% is the authoritative, complete register of services approved to send long or hashed names.',
];
const TITLES = ['Long DNS label alert', 'DNS-30 alert on the internal resolvers', 'Suspected DNS tunneling', 'Resolver log anomaly'];

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise;
  const o = r.order;
  const k = DIFFICULTY[level];
  const X = exhibits(fa, n);
  const { A, L, R, Qs, bRows } = X;
  const fam = fa.family;
  const kind = fa.kind;
  const benign = kind === 'benign';
  const RI = R.id; const LI = L.id;
  const [h0, h1, h2, h3] = fa.hosts;
  const aLine = (pred: (q: Q) => boolean) => Qs.flatMap((q, i) => (pred(q) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const fireLines = aLine((q) => q.tag === 'fire');
  const fireEv = [fireLines[0], fireLines[fireLines.length - 1]];
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const repRef = X.rLine((c) => c[0] === fa.rep);
  const domRef = X.rLine((c) => /\./.test(c[0]) && !c[0].includes(','));
  const listed = R.lines.slice(2).map(cells).filter((c) => /\./.test(c[0]) && !c[0].includes(',')).map((c) => c[0]);
  const notListed = `Exhibit ${RI} lists only ${listed.slice(0, -1).join(', ')} and ${listed[listed.length - 1]}; ${fa.domain} is not one of them${kind === 'look' ? ` (${fa.rep} only looks similar)` : ''}.`;
  const tag = { topic: 'siem' as const };
  const tasks: Task[] = [];
  const range = `${fa.net}.${fa.repLo}-${fa.net}.${fa.repHi}`;

  // 1. verdict
  const vKey: VerdictId = benign ? 'approved' : 'tunnel';
  const vWhy: Record<VerdictId, string> = {
    tunnel: benign ? `Exhibit ${RI} lists ${fa.domain} for file-reputation lookups from ${range}, and ${h0.ip} is inside that range.` : `Correct: ${fa.domain} is not in Exhibit ${RI}, and ${h0.ip} sends it a stream of unique, long, encoded labels asking for ${fa.rtype} records.`,
    approved: benign ? `Correct (BN-1, BN-3): ${fa.domain} is the listed reputation service, ${h0.ip} is inside ${range}, and the queries ask for A records as listed.` : `${fa.domain} is not the listed reputation domain${kind === 'look' ? `: ${fa.rep} is, a different domain` : ''}.`,
    tele: `The telemetry labels under ${fa.tele} are 20 to 26 characters, too short for the rule, and come from another client.`,
    probe: 'The single-label probes fail with NXDOMAIN and have no parent domain; the rule counts long labels under one domain.',
    retry: 'Every flagged query has a different first label; a retrying client repeats the same name.',
    https: 'Each query carries a different encoded label and gets an answer; that is data in DNS, not a lookup before an upload.',
  };
  const vRest = (['approved', 'tunnel', 'tele', 'probe', 'retry', 'https'] as VerdictId[]).filter((x) => x !== vKey);
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', RI], concept: benign ? 'alert-tuning' : 'dns-tunneling',
    prompt: 'Correlate the exhibits. What is the best-supported verdict for this alert?', options: o.shuffle(cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] }))), correct: `v-${vKey}`, rules: benign ? ['BN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    reason: benign ? `The queries that fire the rule go from ${h0.ip} to ${fa.domain}, which Exhibit ${RI} lists for file-reputation lookups (hashes as labels) from ${range}, with A records. Approved activity that matches its entry is a false positive for this rule.` : `${h0.ip} sends ${fa.count} unique labels of 36 or more characters under ${fa.domain} within minutes. ${notListed} Encoded labels to an unapproved domain are a tunnel.`,
    takeaway: 'Long hashed labels are benign only when the register covers the exact domain, client and record type.',
    hints: ['Apply the rule to Exhibit A to find the client and the parent domain.', `Look the domain up in Exhibit ${RI}, then check the client range and the record type.`],
    evidence: [ev('A', fireEv), ev(RI, benign ? repRef : domRef)], plausible: [benign ? 'v-tunnel' : 'v-approved'] }, o));

  // 2. at L3 with a lease-log gap: who held the address
  if (fa.gap) tasks.push(gapTask(fa, X, aLine, bLine, o));

  // 3. scope
  const sKey: ScopeId = benign ? 'in' : 'none';
  const sWhy: Record<ScopeId, string> = {
    in: benign ? `Correct: ${fa.domain}, ${h0.ip} (inside ${range}) and A records all match the reputation entry.` : `No entry lists ${fa.domain}${kind === 'look' ? `; ${fa.rep} is a different domain` : ''}.`,
    none: benign ? `Exhibit ${RI} lists ${fa.domain} as the reputation service.` : `Correct: ${notListed}`,
    client: benign ? `${h0.ip} is inside the approved range ${range}.` : `${fa.domain} is not listed at all, so no entry's clients apply.`,
    type: benign ? 'The entry lists A records, and the flagged queries ask for A records.' : `${fa.domain} is not listed at all, for any record type.`,
    tele: `The telemetry domain is ${fa.tele}; the rule fired on ${fa.domain}.`,
    resolver: `The resolvers are dns-hq and dns-branch; ${h0.ip} is a workstation client.`,
  };
  const sRest = (['client', 'in', 'none', 'type', 'tele', 'resolver'] as ScopeId[]).filter((x) => x !== sKey);
  tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', RI], concept: 'false-positive-triage',
    prompt: `Compare the alert with Exhibit ${RI}. Which statement is accurate?`, options: o.shuffle(cap(sKey, sRest, 4).map((id) => ({ id: `s-${id}`, text: SCOPE[id], why: sWhy[id] }))), correct: `s-${sKey}`, rules: ['BN-3', 'BN-5'],
    reason: `Exhibit ${RI} is authoritative and complete. ${benign ? sWhy.in.replace(/^Correct: /, '') : notListed}`,
    takeaway: 'An approval covers one domain, its listed clients and its record types; check all of them.',
    hints: ['Find the parent domain of the flagged queries.', `Look it up in Exhibit ${RI}, with the client range and record types.`],
    evidence: [ev('A', fireEv.slice(0, 1)), ev(RI, benign ? repRef : domRef)], plausible: [benign ? 's-client' : 's-in'] }, o));

  // 4. who sent them: the process (Sysmon) or the host that held the address (DHCP); not asked when the lease log has a gap
  if (!fa.gap) {
    if (fam === 'sysmon') {
      const key = benign ? PROC.rep : PROC.tunnel;
      const why = (p: string) => p === key ? `Correct: the Sysmon rows for ${h0.ip} with the flagged names show ${p}.` : p === PROC.rep ? `The reputation scanner queries ${fa.rep}${benign ? '' : ` from ${h1.ip}`}, not the flagged domain.` : p === PROC.tele ? `The telemetry runner queries ${fa.tele} with short hashed labels.` : p === PROC.slow ? `ms-teams.exe sends the long labels under ${fa.slow}, spread over far more than 10 minutes.` : p === PROC.tunnel ? 'This process does not appear on the flagged queries.' : p === PROC.mail ? 'Outlook only looks up ordinary short names here.' : p === PROC.mdm ? 'The enrolment client checks in under the listed device-management domain.' : 'The browser only looks up ordinary web names.';
      const shown = L.lines.join('\n') + R.lines.join('\n');
      const pool = [key, PROC.rep, ...o.shuffle([PROC.tele, PROC.slow, PROC.browser, PROC.mail, PROC.mdm, PROC.tunnel])].filter((x, i, a) => a.indexOf(x) === i && shown.includes(x));
      const opts = cap(key, pool.filter((x) => x !== key), 4);
      tasks.push(single({ ...tag, id: 'who', exhibitRefs: ['A', LI], concept: 'log-correlation',
        prompt: `Which process sent the queries that fired the rule (Exhibit ${LI})?`, options: opts.map((p, i) => ({ id: i === 0 ? 'w-key' : `w-${i}`, text: p, why: why(p) })), correct: 'w-key',
        reason: `Sysmon event 22 records the process behind each query: the rows with the flagged names from ${h0.ip} show ${key}.`,
        takeaway: 'Join the resolver log to the endpoint record by the exact query name.',
        hints: [`Find a flagged query name in Exhibit ${LI}.`, 'Read the image column of that row.'],
        evidence: [ev('A', fireEv.slice(0, 1)), ev(LI, bLine((x) => x.tag === 'fire').slice(0, 1))], plausible: ['w-1'] }, o));
    } else {
      const pool = [h0, fa.prev, h1, h3, h2, fa.hosts[4], fa.hosts[5]];
      const why = (h: Host) => h === h0 ? `Correct: ${h.name} took ${h0.ip} before the queries and its lease covered them.` : h === fa.prev ? `${h.name} held ${h0.ip} earlier but released it before the queries.` : `${h.name} holds ${h.ip}, a different address.`;
      tasks.push(single({ ...tag, id: 'who', exhibitRefs: ['A', LI], concept: 'log-correlation',
        prompt: `Which host held the client address when the queries that fired the rule were sent (Exhibit ${LI})?`, options: pool.slice(0, nOpts(4)).map((h, i) => ({ id: i === 0 ? 'w-key' : `w-${i}`, text: h.name, why: why(h) })), correct: 'w-key',
        reason: `Addresses move between hosts: ${fa.prev.name} released ${h0.ip} earlier, and ${h0.name} was assigned it before the queries${fa.offset ? ' (convert the lease times to UTC)' : ''}.`,
        takeaway: 'Map an address to a host at the time of the event, not by the latest or the first lease.',
        hints: [`Find every lease row for ${h0.ip} in Exhibit ${LI}.`, 'Which lease covers the time of the flagged queries?'],
        evidence: [ev('A', fireEv.slice(0, 1)), ev(LI, bLine((x) => (x.tag === 'lease' || x.tag === 'prev') && x.c[0] === h0.ip))], plausible: ['w-1'] }, o));
    }
  }

  // 5. count (terminal)
  tasks.push(terminalTask({ ...tag, id: 'count', exhibitRefs: ['A'], concept: 'dns-tunneling',
    prompt: 'Use the terminal: how many queries did the client that fired the rule send under the parent domain that fired it?', answer: String(fa.count), answerHint: 'a number',
    why: `Filtering Exhibit A for ${h0.ip} and ${fa.domain} gives ${fa.count} queries.`,
    reason: `Each of the ${fa.count} lookups from ${h0.ip} under ${fa.domain} has a unique label; the count sizes the activity in this window.`,
    takeaway: 'Quantify what fired before you report it.',
    hints: ["First find the client and the domain, then: grep '<client>' exhibit_a.txt | grep '<domain>' | wc -l", 'Each matching line is one query.'],
    evidence: [ev('A', fireEv)], plausible: [String(fa.count + 1)] }));

  // 6. regex over the query column
  const esc = (s: string) => s.replace(/\./g, '\\.');
  const queries = Qs.map((q) => q.q);
  const fireSet = Qs.map((q) => q.tag === 'fire');
  const exact = (re: string) => { const x = new RegExp(re); return queries.every((q, i) => x.test(q) === fireSet[i]); };
  const tld = fa.domain.split('.').pop()!;
  const keys = [
    { re: `^[a-z0-9]{30,}\\.${esc(fa.domain)}$`, why: `Correct: a first label of 30 or more letters and digits, an escaped dot, then exactly ${fa.domain}.` },
    { re: `\\.${esc(fa.domain)}$`, why: `Correct: every name ending in .${fa.domain}; nothing else in Exhibit A uses that domain, so the short pattern is exact here.` },
    { re: `^[^.]{30,}\\.${esc(fa.domain)}$`, why: `Correct: [^.]{30,} is a first label of 30 or more non-dot characters, followed by exactly ${fa.domain}.` },
  ].filter((x) => exact(x.re));
  const other = benign ? fa.tele : fa.rep;
  const pool = [
    { re: '^[a-z0-9]{20,}\\.', why: 'Any name whose first label has 20 or more characters: it also catches other services that put hashes in labels.' },
    { re: '^[a-z0-9]{30,}$', why: 'With $ straight after the label it only matches single-label names, and every flagged query has a domain after the label.' },
    { re: `^${esc(fa.domain)}$`, why: `Only the bare name ${fa.domain} would match; every flagged query has a long label in front of it.` },
    { re: `\\.${tld}$`, why: `Every name ending in .${tld} matches, not just the flagged domain.` },
    { re: `^[g-z]{30,}\\.${esc(fa.domain)}$`, why: 'Letters g to z only: the flagged labels also contain digits and the letters a to f, so they are missed.' },
    { re: `^[a-z0-9]{30,}\\.${esc(fa.domain)}\\.$`, why: 'The log shows names without a trailing root dot, so the final \\.$ matches nothing.' },
    { re: `^[a-z0-9]{20,}\\.(${esc(fa.domain)}|${esc(other)})$`, why: `The alternation adds ${other}, whose hashed labels would then raise alerts too.` },
    { re: '^[a-z0-9]{7,15}$', why: 'This matches short single-label names such as browser start-up probes, not the flagged queries.' },
  ].filter((x) => !exact(x.re));
  const key = keys.length ? o.pick(keys) : undefined;
  const reOpts = key ? o.sample(pool, nOpts(4) - 1) : [];
  if (key && reOpts.length === nOpts(4) - 1) tasks.push(single({ ...tag, id: 'regex', exhibitRefs: ['A'], concept: 'regex-filtering',
    prompt: 'You are writing a SIEM rule on the query field of Exhibit A. Which regular expression matches every query that fired the rule and nothing else in the log?',
    options: [{ id: 're-ok', text: key.re, why: key.why }, ...reOpts.map((p, i) => ({ id: `re-${i}`, text: p.re, why: p.why }))], correct: 're-ok',
    reason: `Anchor the pattern ($ ties it to the end of the name), escape the dots and name the domain; describe the label when you need it. Then test it against every line: it must match all ${fa.count} flagged queries and none of the others.`,
    takeaway: 'Anchor, escape the dots, and test a pattern against the other lines too.',
    hints: ['^ and $ tie the pattern to the start and end of the whole name.', 'Try each pattern against an unflagged line as well as a flagged one.'],
    evidence: [ev('A', fireEv)], plausible: ['re-0'] }, o));

  // 7. disposition
  const d = bestDisposition(NEXT.map((x) => x.id), { benign });
  const nShown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
  tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', RI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication',
    prompt: `Use Exhibit A and Exhibit ${RI}. What should the analyst do with this alert?`, options: o.shuffle(nShown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) }))), correct: `n-${d.best}`,
    rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
    reason: benign ? 'The register entry covers every flagged query, so the alert is closed as a false positive with that entry as the reason, and the rule is tuned to exclude that entry only.' : `${notListed} The alert is an incident: contain the client and sinkhole the domain so no host can use it.`,
    takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'An unapproved DNS channel is escalated and contained, not tuned away.',
    hints: [`Decide first whether Exhibit ${RI} covers the flagged queries.`, 'Which option follows the triage rules for that verdict?'],
    evidence: [ev('A', fireEv.slice(0, 1)), ev(RI, benign ? repRef : domRef)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));

  // 8. classify client and domain pairs (dropdown)
  const parentOf = (q: string) => q.split('.').slice(1).join('.');
  const firstOf = (t: Q['tag']) => Qs.find((q) => q.tag === t);
  const cand = [
    { q: firstOf('fire'), fired: true, covered: benign, why: benign ? 'Fires the rule; the reputation entry covers this client and record type.' : 'Fires the rule; no register entry lists the domain.' },
    { q: firstOf('rep'), fired: false, covered: true, why: `Fewer than ${fa.threshold} queries; the reputation entry covers this client.` },
    { q: firstOf('tele'), fired: false, covered: true, why: 'Labels under 30 characters; the telemetry entry covers it.' },
    { q: firstOf('mdm'), fired: false, covered: true, why: 'Short labels; the device-management entry covers it.' },
    { q: firstOf('slow'), fired: false, covered: false, why: 'Long labels, but spread over far more than 10 minutes; no entry lists the domain.' },
    { q: Qs.find((q) => q.tag === 'web' && q.ip !== h0.ip), fired: false, covered: false, why: 'An ordinary web name; nothing in the register lists it.' },
  ].filter((x) => !!x.q);
  const rest = o.shuffle(cand.slice(1));
  const cov = rest.find((x) => x.covered)!;
  const clRows = [cand[0], cov, ...rest.filter((x) => x !== cov)].slice(0, level === 1 ? 3 : level === 2 ? 4 : 5);
  const label2 = (q: Q) => `${q.ip} \u2192 ${parentOf(q.q) || q.q}`;
  const choiceOf = (x: { fired: boolean; covered: boolean }) => (x.fired ? (x.covered ? 'cl-fire-yes' : 'cl-fire-no') : x.covered ? 'cl-quiet-yes' : 'cl-quiet-no');
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', RI], concept: 'false-positive-triage',
    prompt: `Classify each client and parent domain: did it fire the rule (Exhibit A), and does Exhibit ${RI} cover it?`, choices: CLASS_CHOICES(RI),
    rows: clRows.map((x, i) => ({ id: `row-${i}`, label: label2(x.q!), correct: choiceOf(x), why: x.why })),
    reason: `Firing is about the count, the label length and the 10-minute window; coverage is about the domain, the client range and the record type in Exhibit ${RI}.`,
    takeaway: 'Two separate questions: does it meet the rule, and is it approved?',
    hints: ['Count long-label queries per client and parent domain inside 10 minutes.', `Look each domain up in Exhibit ${RI}.`],
    evidence: [ev('A', clRows.map((x) => Qs.indexOf(x.q!) + 3)), ev(RI, X.rLine((c) => clRows.some((x) => x.covered && parentOf(x.q!.q) === c[0])))], plausible: ['cl-quiet-yes'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%RULE%/g, RULE(fa.threshold)).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = benign ? `The flagged queries were file-reputation lookups to ${fa.domain} from ${h0.ip}, a client the register lists for that service, with the listed record type.`
    : kind === 'gap' ? `${h0.ip} tunneled data to ${fa.domain}; the lease log has a gap, and ${fa.gap!.held ? `the lease of ${h0.name} still covered the queries` : 'the lease expired inside it, so the host then is unknown'}.`
      : kind === 'look' ? `${h0.ip} tunneled data to ${fa.domain}, a lookalike of the listed reputation domain ${fa.rep}.` : '';
  return {
    templateId: 'siem-dns', title: ph.pick(TITLES), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS)),
    variant: `${fam}-${kind === 'plain' ? 'tunnel' : kind === 'look' ? 'lookalike' : kind}`,
    artifacts: fa.refFirst ? [A, R, L] : [A, L, R], tasks,
    walkthrough: [
      { text: `Apply the rule to Exhibit A: only ${h0.ip} sends ${fa.threshold} or more long-label queries under one parent domain, ${fa.domain}, within 10 minutes.`, evidenceRefs: [ev('A', fireEv)] },
      { text: benign ? `Exhibit ${RI} lists ${fa.domain} for file-reputation lookups from ${range} with A records: close as a false positive and tune for that entry (BN-1, BN-2).` : `${notListed} Treat it as a tunnel: contain the client and sinkhole the domain.`, evidenceRefs: [ev(RI, benign ? repRef : domRef)] },
      { text: fam === 'sysmon' ? `Exhibit ${LI} names the process behind the flagged names.` : `Exhibit ${LI} shows which host held ${h0.ip} at the time${fa.gap ? ', or that the gap leaves it open' : ''}.` },
      { text: `Common traps: ${fa.rep} also uses long hashed labels${level >= 2 ? `, ${h3.ip} sends long labels too slowly to fire` : ''}, and an answered query is not an approved one.` },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : kind === 'gap' ? 'gap' : undefined, verdict: verdictLine || undefined,
    },
    fingerprint: [`siem-dns:${fam}:${kind}`, h0.ip, fa.domain, String(fa.count)],
  };
}

function gapTask(fa: Facts, X: Built, aLine: (p: (q: Q) => boolean) => number[], bLine: (p: (x: BRow) => boolean) => number[], o: Rng): Task {
  const g = fa.gap!;
  const LI = X.L.id;
  const h0 = fa.hosts[0];
  const keyId: keyof typeof GAP_TEXT = g.held ? 'held' : 'unknown';
  const why: Record<keyof typeof GAP_TEXT, string> = {
    held: g.held ? `Correct (AN-1, AN-2): ${h0.name} was assigned ${h0.ip} for 8 hours before the gap and released it only after the gap, so its lease covered every query.` : `The short lease of ${h0.name} expired inside the gap, before the last query; it did not cover them all.`,
    unknown: g.held ? `The 8-hour lease of ${h0.name} did not expire inside the gap, and it released the address only afterwards.` : `Correct (AN-1): the short lease of ${h0.name} expired inside the gap, and the next row is an assignment to another host, so who held ${h0.ip} during the queries is unknown and must be confirmed from another source.`,
    none: 'Violates AN-1: no rows during a log rotation means nothing was written, not that no host held the address.',
    later: `The next assignment to ${fa.next.name} comes after the gap${g.held ? ` and after ${h0.name} released the address` : ''}; being closest in time is not evidence.`,
    alarm: 'Violates AN-3: the lease log notes a log rotation; nothing shows that rows were deleted.',
    prev: `${fa.prev.name} released ${h0.ip} hours before the queries.`,
  };
  const opts: Opt[] = (Object.keys(GAP_TEXT) as (keyof typeof GAP_TEXT)[]).map((id) => ({ id: `g-${id}`, text: GAP_TEXT[id], why: why[id] }));
  return single({ topic: 'siem', id: 'gap', exhibitRefs: ['A', LI], concept: 'collection-gap',
    prompt: `Exhibit ${LI} has no rows while the flagged queries ran (log rotation). Which statement about who held ${h0.ip} then is best supported?`,
    options: o.shuffle(opts), correct: `g-${keyId}`, rules: ['AN-1', 'AN-2', 'AN-3'],
    reason: `Compare the lease rows for ${h0.ip} with the time of the flagged queries${fa.offset ? ' (convert the lease times to UTC)' : ''}. ${g.held ? `${h0.name} held an 8-hour lease from before the gap and released it only after the gap, so it held the address throughout.` : `The short lease of ${h0.name} expired inside the gap and the next row assigns the address to ${fa.next.name}, so the holder during the queries is unknown: report the gap and confirm from another source, such as the switch port or the EDR agent.`}`,
    takeaway: 'A gap in the lease log is unknown time: decide only what the surrounding rows prove, and say what stays open.',
    hints: [`List every row for ${h0.ip} in Exhibit ${LI}, in UTC.`, 'Did the lease before the gap last past the queries?'],
    evidence: [ev('A', aLine((q) => q.tag === 'fire').slice(0, 1)), ev(LI, bLine((x) => x.c[0] === h0.ip && x.tag !== 'prev'))],
    plausible: ['g-later', g.held ? 'g-unknown' : 'g-held'] }, o);
}

/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const A = seg.artifacts.find((a) => a.id === 'A')!;
  const others = seg.artifacts.filter((a) => a.id !== 'A');
  const R = others.find((a) => cells(a.lines[0]).includes('Approved clients'));
  const L = others.find((a) => a !== R);
  if (!R || !L) return { keys, problems: ['missing exhibits'] };
  const fam: Family = cells(L.lines[0]).includes('image') ? 'sysmon' : 'dhcp';
  const m = /sends (\d+) or more queries whose first label has (\d+) or more characters under one parent domain .*? within (\d+) minutes/.exec(seg.intro);
  if (!m) return { keys, problems: ['intro states no rule'] };
  const [thr, minLen, win] = [Number(m[1]), Number(m[2]), Number(m[3]) * MIN];
  const rows = A.lines.slice(2).map(cells).map((c, i) => ({ line: i + 3, t: parseIso(`${c[0].replace(' ', 'T')}Z`)!, ip: c[1], q: c[2], type: c[3], rcode: c[4] }));
  const parent = (q: string) => q.split('.').slice(1).join('.');
  const long = (q: string) => q.includes('.') && q.split('.')[0].length >= minLen;
  const groups = new Map<string, typeof rows>();
  for (const x of rows) { const key = `${x.ip}>${parent(x.q) || x.q}`; groups.set(key, [...(groups.get(key) ?? []), x]); }
  const fires = (g: typeof rows) => { const ls = g.filter((x) => long(x.q)); return ls.some((e) => ls.filter((x) => x.t >= e.t && x.t - e.t <= win).length >= thr); };
  const fired = [...groups.entries()].filter(([, g]) => fires(g));
  if (fired.length !== 1) return { keys, problems: [`expected one client and domain that fire the rule, found ${fired.length}`] };
  const [, F] = fired[0];
  const C0 = F[0].ip; const D = parent(F[0].q);
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 4);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const inRange = (ip: string, spec: string) => { const mm = /^(\d+\.\d+\.\d+)\.(\d+)-(\d+\.\d+\.\d+)\.(\d+)$/.exec(spec.trim()); if (!mm) return false; return ip.replace(/\.\d+$/, '') === mm[1] && Number(ip.split('.').pop()) >= Number(mm[2]) && Number(ip.split('.').pop()) <= Number(mm[4]); };
  const covered = (g: typeof rows) => { const e = rRows.find((c) => c[0] === parent(g[0].q)); return !!e && inRange(g[0].ip, e[2]) && g.every((x) => e[3].split(/,\s*/).includes(x.type)); };
  const entry = rRows.find((c) => c[0] === D);
  const benign = covered(F);
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[benign ? 'approved' : 'tunnel']);
  byText('scope', SCOPE[!entry ? 'none' : benign ? 'in' : !inRange(C0, entry[2]) ? 'client' : 'type']);
  // Second log rows (local time with an offset, or UTC).
  const lrows = L.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, c }));
  if (seg.tasks.some((x) => x.id === 'who')) {
    if (fam === 'sysmon') {
      const imgs = [...new Set(lrows.filter((x) => F.some((f) => f.q === x.c[4])).map((x) => x.c[3]))];
      if (imgs.length === 1) byText('who', imgs[0]); else problems.push(`who: ${imgs.length} images`);
    } else {
      const t0 = F[0].t;
      const lease = lrows.filter((x) => x.c[1] === C0 && x.t <= t0 && /ASSIGN|RENEW/.test(x.c[4])).pop();
      if (lease) byText('who', lease.c[3]); else problems.push('who: no lease');
    }
  }
  if (seg.tasks.some((x) => x.id === 'count')) keys.count = { text: String(F.length) };
  const rx = seg.tasks.find((x) => x.id === 'regex');
  if (rx) { const hit = rx.options.filter((op) => { const re = new RegExp(op.text); return rows.every((x) => re.test(x.q) === F.includes(x)); }); keys.regex = { ids: hit.map((op) => op.id) }; if (hit.length !== 1) problems.push(`regex: ${hit.length} options match exactly`); }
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
    const mm = /^(\S+) \u2192 (\S+)$/.exec(row.label);
    const g = mm ? groups.get(`${mm[1]}>${mm[2]}`) : undefined;
    if (!g) { problems.push(`class: no group ${row.label}`); return [row.id, '?']; }
    const f = fires(g); const cv = covered(g);
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[f ? (cv ? 1 : 0) : cv ? 2 : 3].text) ?? '?'];
  })) };
  const gap = seg.tasks.find((x) => x.id === 'gap');
  if (gap) {
    // The last lease of the address before the queries: does it last past them, and is it released only after them?
    const mine = lrows.filter((x) => x.c[1] === C0);
    const t0 = F[0].t; const t1 = F[F.length - 1].t;
    const before = mine.filter((x) => x.t <= t0 && x.c[4] === 'ASSIGN').pop();
    const dur = before ? /lease (\d+)(h|m)/.exec(before.c[5]) : null;
    if (!before || !dur) problems.push('gap: no lease before the queries');
    else {
      const end = before.t + Number(dur[1]) * (dur[2] === 'h' ? 60 : 1) * MIN;
      const releasedEarly = mine.some((x) => x.c[4] === 'RELEASE' && x.c[3] === before.c[3] && x.t > before.t && x.t < t1);
      byText('gap', GAP_TEXT[end >= t1 && !releasedEarly ? 'held' : 'unknown']);
    }
  }
  return { keys, problems };
}

export const dnsTunnel: PbqTemplate<Facts> = {
  id: 'siem-dns', version: 9, topic: 'siem', domain: 'Security Operations', name: 'DNS alerts: tunneling, lookalike or approved reputation lookups',
  concepts: ['dns-tunneling', 'regex-filtering', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'containment-vs-eradication'],
  variants: ['sysmon-tunnel', 'sysmon-lookalike', 'sysmon-benign', 'dhcp-tunnel', 'dhcp-lookalike', 'dhcp-benign', 'dhcp-gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
