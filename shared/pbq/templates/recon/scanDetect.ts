/**
 * Recon 2 (review 3): a port-scan alert. The rule is stated in the intro; exactly one source meets it in the firewall
 * log. A packet capture on the server segment shows the scanner's exchange with the one service it reached, and the
 * reference exhibit is the register of approved scanning and monitoring sources (with retired and vendor decoy rows).
 *
 * Kinds, with the same title, intro, context and task list:
 *  - plain: an undocumented internal or external source scans (vertical or horizontal);
 *  - scope (L2+): the approved vulnerability scanner scans, but outside its approved window or target range (BN-5);
 *  - benign (L2 about 10%, L3 about 17%): the approved scanner scans inside its window and target range (BN-1);
 *  - gap (L3): the firewall's syslog reports lost messages during the scan, so what else it reached is unknown (AN-1).
 * Keys come from the facts; the solver re-derives every key from the exhibit text and the rule.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells, iptablesLine } from '../../engines/log';
import { DOC_NETS, PRIVATE_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, hms, iso, MIN, SEC, syslog } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Shape = 'vertical' | 'horizontal';
type Kind = 'plain' | 'scope' | 'benign' | 'gap';
/** nmap -sS answers a SYN-ACK with a reset (half-open); nmap -sT completes the handshake through the OS, then resets. */
type ScanType = 'syn' | 'connect';
interface Facts {
  level: Level; org: string; kind: Kind; shape: Shape; origin: 'external' | 'internal'; scanType: ScanType;
  net: string; srvNet: string; servers: string[]; scanner: string; vscanIp: string; monIp: string; bkpIp: string; users: string[];
  oldScanner: string; vendorIp: string; sweepPort: number; target: number; base: number;
  /** Approved scanner window (minutes of the UTC day) and whether the scan's targets fall outside its approved range. */
  win: [number, number]; offTargets: boolean;
  threshold: number; refFirst: boolean;
}

const VPORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5900, 8080];
const SWEEP = [22, 23, 445, 3389, 5900];
const ORGS = ['Hollis Manufacturing', 'Meridian Retail Group', 'Arcadia Software', 'Larkspur County Services', 'Calder Freight', 'Pinecrest University'];
const WINDOW_S = 60;
const p2 = (n: number) => String(n).padStart(2, '0');
const mod = (m: number) => `${p2(Math.floor(m / 60))}:${p2(m % 60)}`;
const tod = (t: number) => Math.floor((t % 86_400_000) / 60_000);

function drawKind(f: Rng, level: Level, core?: CoreFacts): Kind {
  if (core || level === 1) return 'plain';
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['scope', 0.3], ['plain', 0.6]]);
  return f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['scope', 0.23], ['plain', 0.3]]);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const kind = drawKind(f, level, core);
  const net = f.pick(PRIVATE_NETS);
  const srvNet = net.replace(/\.(\d+)$/, (_, c: string) => `.${Number(c) + 100}`);
  const nums = distinct(20, () => f.int(10, 250));
  const origin = kind === 'benign' || kind === 'scope' ? 'internal' : level === 1 ? 'external' : f.pick(['external', 'internal'] as const);
  const vscanIp = `${net}.${nums[11]}`;
  const internalScanner = `${net}.${nums[10]}`;
  const base = core?.baseTime ?? drawBaseTime(f);
  const start = tod(base);
  // The approved window: covers the scan (benign, and scope by targets), or ends before it (scope by window).
  const offTargets = kind === 'scope' && f.chance(0.5);
  // Only the scope-by-window kind places the window away from the scan; elsewhere the scanner's own traffic is in it.
  const inWin = kind !== 'scope' || offTargets;
  const win: [number, number] = inWin
    ? [Math.max(0, Math.floor((start - f.int(20, 90)) / 15) * 15), Math.min(1439, Math.ceil((start + f.int(30, 120)) / 15) * 15)]
    : (() => { const e = Math.floor((start - f.int(40, 300)) / 15) * 15; const s = e - f.int(8, 16) * 15; return [((s % 1440) + 1440) % 1440, ((e % 1440) + 1440) % 1440] as [number, number]; })();
  return {
    level, org: core?.org ?? f.pick(ORGS), kind, shape: f.pick<Shape>(['vertical', 'horizontal']), origin, scanType: f.pick<ScanType>(['syn', 'connect']),
    // Servers sit on their own subnet behind fw-core (clients on net, servers on the third octet + 100), so the probes
    // really cross the firewall between eth1 and eth2.
    net, srvNet, servers: nums.slice(0, 10).map((x) => `${srvNet}.${x}`),
    scanner: kind === 'benign' || kind === 'scope' ? vscanIp : origin === 'external' ? (core?.actorIp ?? `${f.pick(DOC_NETS)}.${f.int(2, 254)}`) : internalScanner,
    vscanIp, monIp: `${net}.${nums[12]}`, bkpIp: `${net}.${nums[13]}`, users: [`${net}.${nums[14]}`, `${net}.${nums[15]}`, `${net}.${nums[16]}`],
    oldScanner: `${net}.${nums[17]}`, vendorIp: `${f.pick(DOC_NETS)}.${f.int(2, 254)}`,
    sweepPort: f.pick(SWEEP), target: f.int(0, 9), base, win, offTargets,
    threshold: level === 1 ? 6 : 8, refFirst: level >= 2 && f.chance(0.25),
  };
}

interface L { t: number; seq: number; src: string; dst: string; port: number; ok: boolean; kind: 'scan' | 'vscan' | 'health' | 'backup' | 'noise' | 'ids' | 'lost' | 'near' }

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  scan: 'An unauthorized scan: no register entry covers the source that fired',
  scope: 'An approved scanner working outside its approved window or targets',
  approved: 'An approved scan: source, targets and time match its register entry',
  health: 'Monitoring health checks to the servers, which the register lists by address',
  backup: 'Backup agent connections that the register lists for the servers',
  browse: 'Ordinary staff traffic: a few HTTPS sessions to the web servers',
} as const;
type VerdictId = keyof typeof VERDICT;
const SCOPE = {
  in: 'The source, its targets and the time all fall inside one register entry',
  none: 'No register entry lists that address, for any purpose or time window',
  window: 'The source is listed, but it scanned outside its approved time window',
  targets: 'The source is listed, but it probed hosts outside its approved targets',
  retired: 'The source matches a register entry that is marked as retired now',
  vendor: 'The source matches the external vendor entry for quarterly attack-surface scans',
} as const;
type ScopeId = keyof typeof SCOPE;
const SHAPE_TEXT = {
  vertical: 'Vertical: many ports on a single host',
  horizontal: 'Horizontal: one port across many hosts',
  ping: 'Ping sweep: ICMP echo across the subnet',
  retry: 'Retries: one blocked connection repeated',
  udp: 'UDP scan: datagrams to the service ports',
  flood: 'SYN flood: one port hit at a high rate',
} as const;
/** What the scanner's exchange in a capture shows; the solver reads the TCP flags and picks the matching text. */
const PC = {
  syn: 'Open port; scanner replied RST to the SYN-ACK: half-open SYN scan (nmap -sS)',
  connect: 'Open port; scanner sent ACK, then RST: full connect scan (nmap -sT)',
  closed: 'Closed port; the host answered the SYN with RST-ACK, so nothing is listening',
  data: 'Full session; the scanner sent application data after completing the handshake',
  filtered: 'Filtered port; no reply came back, so the port state stays unknown to it',
  fin: 'Open port; the scanner closed it with FIN after a short banner exchange',
} as const;
const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the register entry, and tune the rule for that entry' },
  { id: 'escalate-contain', text: 'Escalate as an incident: block or isolate the source and check what it reached' },
  { id: 'close-no-note', text: 'Close without a note, because most of the probes were dropped by the firewall' },
  { id: 'disable-rule', text: 'Disable the detection rule, because scans of this kind are background noise' },
  { id: 'suppress-host', text: 'Suppress all alerts for the flagged source address for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for a second burst of probes from the source before acting' },
];
const NEXT_WHY: Record<string, (benign: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the register entry covers the source, its targets and the time; record it and exclude that scanner for its window only.' : 'Violates BN-3: the source that fired is not covered by a register entry within its scope, so closing dismisses a live finding.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: blocking the approved scanner in its window disrupts vulnerability management and fixes nothing.' : 'Correct (BN-3, BN-5): the scan is not approved within any entry’s scope; contain the source and check the service it reached.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the register entry recorded.' : 'Violates BN-3: dropped probes do not make a scan harmless; one probe was accepted.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the approved scanner and window; disabling the rule blinds the SOC.' : 'Violates BN-5: this alert is a true finding; disabling the rule hides it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every alert for the address also hides misuse outside its window; exclude only the approved window.' : 'Violates BN-5: suppressing the source hides an active, unapproved scan.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the register already explains the alert; waiting adds nothing.' : 'Violates BN-3: the scan already reached a service; waiting gives the source more time.'),
};
const CLASS_CHOICES = (r: string) => [
  { id: 'cl-fire-no', text: `Fired the rule; not covered by Exhibit ${r}` },
  { id: 'cl-fire-yes', text: `Fired the rule; covered by Exhibit ${r}` },
  { id: 'cl-quiet-yes', text: `Did not fire the rule; covered by Exhibit ${r}` },
  { id: 'cl-quiet-no', text: `Did not fire the rule; not covered by Exhibit ${r}` },
];
const GAP_TEXT = {
  unknown: 'It reached the accepted service; what else it reached in the lost span is unknown',
  one: 'It reached exactly one service, because the firewall log shows a single ACCEPT line for it',
  none: 'It reached nothing else, since the firewall drops scan probes by default',
  before: 'Nothing is missing: the messages were lost before the scan had started',
  owned: 'The firewall itself is compromised, since an attacker deleted its log lines',
  pcap: 'The packet capture records every probe that was lost from the firewall log, so nothing is missing',
} as const;
const RULE = (thr: number) => `rule NET-SCAN fires when one source sends probes to ${thr} or more distinct destination and port pairs within ${WINDOW_S} seconds`;
const INTROS = [
  'A scan detection alert needs triage: %RULE%. It fired once in the last hour.',
  'The firewall team saw a burst of dropped SYNs and asked the SOC to look: %RULE%.',
  'Your shift starts with one open alert: %RULE%.',
];
const CONTEXTS = [
  '%ORG% keeps a register of approved scanning and monitoring sources (Exhibit %R%). It is authoritative and complete: a source, target range or time not listed for an entry is not approved.',
  '%ORG% approves every scanner and agent before use. Exhibit %R% is the authoritative, complete register of approved sources, targets and windows.',
];
const TITLES = ['Port scan alert triage', 'Scanning activity in firewall logs', 'NET-SCAN alert on fw-core', 'Reconnaissance detection'];

/* ------------------------------------------------------------------------------------------------------------------ */
/* Build                                                                                                              */
/* ------------------------------------------------------------------------------------------------------------------ */

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const kind = fa.kind;
  const benign = kind === 'benign';
  const [lo, hi] = k.targets.logLines;
  const goal = level === 1 ? n.int(lo + 2, hi - 2) : level === 2 ? n.int(lo + 8, hi - 4) : n.int(lo + 14, hi - 5);
  const E: L[] = [];
  let seq = 0;
  // Targets: the approved range is the server subnet; off-target scope scans probe the client VLAN instead.
  const targets = fa.offTargets ? fa.servers.map((s) => s.replace(fa.srvNet, fa.net)) : fa.servers;
  // A gap removes two probes from the log, so it draws two extra (a horizontal sweep has ten servers at most).
  const gap = kind === 'gap';
  const nProbe = gap ? fa.threshold + 2 + (fa.shape === 'vertical' ? n.int(0, 2) : 0) : fa.threshold + n.int(1, level === 3 ? 4 : 3);
  const probes = fa.shape === 'vertical'
    ? n.sample(VPORTS, nProbe).map((p) => ({ dst: targets[fa.target], port: p }))
    : n.sample(targets, Math.min(nProbe, targets.length)).map((d) => ({ dst: d, port: fa.sweepPort }));
  const scanStart = fa.base + n.int(240, 600) * SEC;
  let t = scanStart;
  const openIdx = n.int(1, probes.length - (gap ? 4 : 2));
  probes.forEach((p, i) => { E.push({ t, seq: seq++, src: fa.scanner, dst: p.dst, port: p.port, ok: i === openIdx, kind: 'scan' }); t += n.int(1, 3) * SEC; });
  const scanEnd = t;
  const span = 20 * MIN;
  const at = () => fa.base + n.int(0, span / SEC) * SEC;
  // The approved scanner's own light activity when it is not the source that fired (under the rule's count).
  if (level >= 2 && fa.scanner !== fa.vscanIp) { const tgt = n.pick(fa.servers); let x = at(); for (const p of n.sample([22, 80, 443, 445], 3)) { E.push({ t: x, seq: seq++, src: fa.vscanIp, dst: tgt, port: p, ok: true, kind: 'vscan' }); x += n.int(20, 40) * SEC; } }
  for (const d of n.sample(fa.servers, level === 1 ? 2 : 3)) E.push({ t: at(), seq: seq++, src: fa.monIp, dst: d, port: 443, ok: true, kind: 'health' });
  // Near-miss at L2+: the backup server reaches its agents on several servers, one short of the rule, spread out.
  const nb = level === 1 ? 2 : fa.threshold - 1;
  { let x = at(); for (const d of n.sample(fa.servers, nb)) { E.push({ t: x, seq: seq++, src: fa.bkpIp, dst: d, port: 9102, ok: true, kind: 'backup' }); x += n.int(4, 9) * SEC; } }
  // Staff traffic: the busiest workstation logs more lines than the scanner, so frequency alone does not point to it.
  const busy = Math.max(nProbe + 2, Math.round(goal * 0.3));
  for (let i = 0; i < busy; i++) E.push({ t: at(), seq: seq++, src: fa.users[0], dst: n.pick(fa.servers.slice(0, 3)), port: n.pick([80, 443]), ok: true, kind: 'noise' });
  const ids = level === 3 ? 3 : 0;
  while (E.length + ids + (gap ? 1 : 0) < goal) E.push({ t: at(), seq: seq++, src: n.pick(fa.users.slice(1)), dst: n.pick(fa.servers.slice(0, 4)), port: n.pick([80, 443, 445]), ok: true, kind: 'noise' });
  if (level === 3) for (let i = 0; i < 3; i++) E.push({ t: scanStart + i * 2 * SEC + 500, seq: seq++, src: fa.scanner, dst: probes[i].dst, port: probes[i].port, ok: false, kind: 'ids' });
  // Gap: syslog lost messages during the scan; the probes after the accepted one fall in the lost span.
  let lostFrom = 0; let lostTo = 0;
  if (gap) {
    const scanLines = E.filter((e) => e.kind === 'scan');
    lostFrom = scanLines[openIdx + 1].t; lostTo = scanLines[openIdx + 2].t;
    for (let i = E.length - 1; i >= 0; i--) if (E[i].t >= lostFrom && E[i].t <= lostTo && E[i].kind !== 'ids') E.splice(i, 1);
    E.push({ t: lostTo + SEC, seq: seq++, src: '', dst: '', port: 0, ok: false, kind: 'lost' });
  }
  E.sort((a, b) => a.t - b.t || a.seq - b.seq);
  // Per source: a SYN scanner reuses one source port; ordinary clients pick a fresh ephemeral port per connection.
  const scanPort = new Map<string, number>();
  const ttlOf = new Map<string, number>();
  const ttl = (src: string) => { if (!ttlOf.has(src)) ttlOf.set(src, src.startsWith(`${fa.net}.`) ? n.pick([64, 128]) : n.int(46, 54)); return ttlOf.get(src)!; };
  const spt = (e: L) => {
    if (e.kind !== 'scan' && e.kind !== 'vscan') return n.int(32768, 60999);
    if (e.kind === 'scan' && fa.scanType === 'connect') return n.int(32768, 60999);
    if (!scanPort.has(e.src)) scanPort.set(e.src, n.int(33000, 61000));
    return scanPort.get(e.src)!;
  };
  const sp = E.map((e) => (e.kind === 'ids' || e.kind === 'lost' ? 0 : spt(e)));
  const inIf = (src: string) => (src.startsWith(`${fa.net}.`) ? 'eth1' : 'eth0');
  const outIf = (dst: string) => (dst.startsWith(`${fa.srvNet}.`) ? 'eth2' : 'eth1');
  const lostN = n.int(18, 60);
  const lines = E.map((e, i) => (e.kind === 'ids'
    ? `${iso(e.t)} ids-01 alert: port probe sequence src=${e.src} dst=${e.dst} dport=${e.port}`
    : e.kind === 'lost' ? `${syslog(e.t)} fw-core rsyslogd: imjournal: ${lostN} messages lost due to rate-limiting`
      : iptablesLine(e.t, 'fw-core', e.ok ? 'ACCEPT:' : 'DROP:', e.src, e.dst, 'TCP', sp[i], e.port, ttl(e.src), inIf(e.src), outIf(e.dst))));
  const A: Artifact = { id: 'A', kind: 'log', title: level === 3 ? 'Firewall kernel log and IDS alerts (both UTC)' : 'Firewall kernel log (UTC)', source: level === 3 ? 'iptables LOG target (some fields trimmed) and IDS' : 'iptables LOG target (some fields trimmed)', lines };

  // Packet capture on the server segment, filtered on the host the accepted probe reached.
  const accI = E.findIndex((e) => e.kind === 'scan' && e.ok);
  const acc = E[accI];
  const usr = fa.users[0];
  const uPort = n.int(49152, 65000);
  const us = n.int(100_000_000, 4_000_000_000); const ss = n.int(100_000_000, 4_000_000_000); const ua = n.int(100_000_000, 4_000_000_000); const ub = n.int(100_000_000, 4_000_000_000);
  const pk = (tt: number, a: string, ap: number, b: string, bp: number, rest: string) => ({ t: tt, line: `${hms(tt)}.${String(tt % 1000).padStart(3, '0')}${String(n.int(0, 999)).padStart(3, '0')} IP ${a}.${ap} > ${b}.${bp}: ${rest}` });
  const scanPk = [
    pk(acc.t, acc.src, sp[accI], acc.dst, acc.port, `Flags [S], seq ${us}, win ${fa.scanType === 'syn' ? 1024 : 64240}, options [mss 1460], length 0`),
    pk(acc.t + 1, acc.dst, acc.port, acc.src, sp[accI], `Flags [S.], seq ${ss}, ack ${us + 1}, win 64240, options [mss 1460], length 0`),
    ...(fa.scanType === 'syn'
      ? [pk(acc.t + 2, acc.src, sp[accI], acc.dst, acc.port, `Flags [R], seq ${us + 1}, win 0, length 0`)]
      : [pk(acc.t + 2, acc.src, sp[accI], acc.dst, acc.port, 'Flags [.], ack 1, win 502, length 0'), pk(acc.t + 3, acc.src, sp[accI], acc.dst, acc.port, 'Flags [R.], seq 1, ack 1, win 502, length 0')]),
  ];
  const ut = acc.t - n.int(20, 50) * SEC;
  const userPk = [
    pk(ut, usr, uPort, acc.dst, 443, `Flags [S], seq ${ua}, win 64240, options [mss 1460], length 0`),
    pk(ut + 1, acc.dst, 443, usr, uPort, `Flags [S.], seq ${ub}, ack ${ua + 1}, win 64240, options [mss 1460], length 0`),
    pk(ut + 2, usr, uPort, acc.dst, 443, 'Flags [.], ack 1, win 1026, length 0'),
    pk(ut + 3, usr, uPort, acc.dst, 443, 'Flags [P.], seq 1:518, ack 1, win 1026, length 517'),
    pk(ut + 5, acc.dst, 443, usr, uPort, 'Flags [P.], seq 1:1449, ack 518, win 501, length 1448'),
    pk(ut + 6, usr, uPort, acc.dst, 443, 'Flags [.], ack 1449, win 1020, length 0'),
  ];
  const caps = [...userPk, ...scanPk].sort((a, b) => a.t - b.t);
  const C: Artifact = { id: '', kind: 'terminal', title: 'Packet capture on the server segment, filtered to one server (tcpdump -nn, UTC)', source: 'tcpdump', lines: caps.map((x) => x.line) };
  const cScan = caps.flatMap((x, i) => (scanPk.includes(x) ? [i + 1] : []));

  // The register of approved scanning and monitoring sources.
  const rows: string[][] = [
    ['Vulnerability scanner (weekly authenticated scans)', fa.vscanIp, `${fa.srvNet}.0/24`, 'any TCP', `daily ${mod(fa.win[0])}-${mod(fa.win[1])} UTC`],
    ['Monitoring: HTTPS health checks', fa.monIp, `${fa.srvNet}.0/24`, '443/TCP', 'continuous'],
    ['Backup server: agent connections', fa.bkpIp, `${fa.srvNet}.0/24`, '9102/TCP', 'continuous'],
    ['Former scanner (retired)', fa.oldScanner, `${fa.srvNet}.0/24`, 'any TCP', 'retired, no activity approved'],
  ];
  if (level >= 2) rows.push(['External attack-surface vendor (quarterly)', fa.vendorIp, 'public addresses only', 'any TCP', 'first Monday of the quarter']);
  const R = referenceExhibit({ id: '', title: 'Register of approved scanning and monitoring sources', source: 'Network operations register', columns: ['Entry', 'Source', 'Approved targets', 'Ports', 'Window'], rows: n.shuffle(rows) });
  const arts = fa.refFirst ? [A, R, C] : [A, C, R];
  arts.forEach((a, i) => { a.id = 'ABC'[i]; });
  const RI = R.id; const CI = C.id;
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  const vsRef = rLine((c) => c[1] === fa.vscanIp);
  const allRef = rLine(() => true);
  const aLine = (pred: (e: L) => boolean) => E.flatMap((e, i) => (pred(e) ? [i + 1] : []));
  const sl = aLine((e) => e.kind === 'scan');
  const scanEv = [sl[0], sl[sl.length - 1]];
  const accLine = aLine((e) => e.kind === 'scan' && e.ok);
  const nOpts = (min: number) => Math.max(min, level >= 2 ? 6 : k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const tag = { topic: 'recon' as const };
  const tasks: Task[] = [];
  const S = fa.scanner;
  const listed = kind === 'benign' || kind === 'scope';
  const why = kind === 'scope' ? (fa.offTargets ? `it probed ${fa.net}.x addresses, outside its approved ${fa.srvNet}.0/24` : `it scanned at ${hms(scanStart).slice(0, 5)} UTC, outside its daily ${mod(fa.win[0])}-${mod(fa.win[1])} UTC window`) : '';
  const notListed = `Exhibit ${RI} lists ${rows.slice(0, -1).map((x) => x[1]).join(', ')} and ${rows[rows.length - 1][1]}; ${S} is not one of them`;

  // 1. verdict (anchor)
  const vKey: VerdictId = benign ? 'approved' : kind === 'scope' ? 'scope' : 'scan';
  const vWhy: Record<VerdictId, string> = {
    scan: vKey === 'scan' ? `Correct: ${S} probes ${fa.shape === 'vertical' ? 'many ports on one host' : `port ${fa.sweepPort} on many hosts`} within seconds, and ${notListed}.` : `Exhibit ${RI} lists ${S} as the vulnerability scanner; the question is whether this scan fits that entry.`,
    scope: vKey === 'scope' ? `Correct (BN-5): ${S} is the listed scanner, but ${why}, and the register is stated to be complete.` : vKey === 'scan' ? 'No register entry lists the source that fired, so there is no entry whose scope it could exceed.' : 'The scan stays inside the scanner’s approved targets and window.',
    approved: vKey === 'approved' ? `Correct (BN-1, BN-3): ${S} is the listed scanner, it probed only ${fa.srvNet}.0/24, and it ran inside its daily ${mod(fa.win[0])}-${mod(fa.win[1])} UTC window.` : vKey === 'scan' ? `${S} is not the listed scanner; ${notListed}.` : `The scanner entry does not cover it: ${why}.`,
    health: 'Health checks use 443 to a few servers, well under the rule; the alert came from another source.',
    backup: `The backup server reached fewer than ${fa.threshold} agents on 9102; the alert came from another source.`,
    browse: 'Staff sessions repeat a few destinations; they never reach the rule’s count of distinct pairs.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', RI], concept: benign ? 'alert-tuning' : 'scan-detection', rules: benign ? ['BN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    prompt: 'Correlate the exhibits. What is the best-supported verdict for this alert?',
    options: o.shuffle(cap(vKey, (['scope', 'approved', 'scan', 'health', 'backup', 'browse'] as VerdictId[]).filter((x) => x !== vKey), 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] }))), correct: `v-${vKey}`,
    reason: benign ? `${S} fired the rule; Exhibit ${RI} lists it as the vulnerability scanner for ${fa.srvNet}.0/24, any TCP port, daily ${mod(fa.win[0])}-${mod(fa.win[1])} UTC, and the scan stayed inside all three. Approved activity inside its entry is a false positive for this rule.`
      : kind === 'scope' ? `${S} fired the rule and is the listed scanner, but ${why}. The register is complete, so a scan outside an entry's scope is not approved.`
        : `${S} fired the rule; ${notListed}. An undocumented source probing many pairs in seconds is a scan.`,
    takeaway: 'A scan alert is benign only when the register covers the exact source, targets and time.',
    hints: ['Apply the rule to Exhibit A to find the source that fired.', `Look that source up in Exhibit ${RI}, then check the targets and the time.`],
    evidence: [ev('A', scanEv), ev(RI, listed ? vsRef : allRef)], plausible: [benign ? 'v-scope' : kind === 'scope' ? 'v-approved' : 'v-approved'] }, o));

  // 2. anchor 2 at L3 gap
  if (gap) {
    const lostLine = aLine((e) => e.kind === 'lost');
    const gWhy: Record<keyof typeof GAP_TEXT, string> = {
      unknown: `Correct (AN-1): rsyslog lost ${lostN} messages while ${S} was still probing; the log shows one ACCEPT before the loss, and nothing can be said about the probes in the lost span.`,
      one: 'Violates AN-1: the single ACCEPT line is all that survived; probes in the lost span are unknown, not absent.',
      none: 'Violates AN-1: the log already shows one accepted probe, and the lost span could hold more.',
      before: `The loss is reported at ${hms(lostTo + SEC)}, after ${S}'s first probes and before its last.`,
      owned: 'Violates AN-3: rate-limiting is a common cause of lost syslog messages; nothing shows tampering.',
      pcap: `Exhibit ${CI} is filtered to one server; it cannot show probes to other ports or hosts.`,
    };
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', CI], concept: 'collection-gap', rules: ['AN-1', 'AN-3'],
      prompt: 'Exhibit A reports dropped syslog messages. Which conclusion about the scanner\u2019s reach is best supported?',
      options: o.shuffle((Object.keys(GAP_TEXT) as (keyof typeof GAP_TEXT)[]).map((id) => ({ id: `g-${id}`, text: GAP_TEXT[id], why: gWhy[id] }))), correct: 'g-unknown',
      reason: `The firewall log lost messages during the scan (rate-limiting). It shows one accepted probe (${acc.dst} port ${acc.port}) before the loss; for the lost span it shows nothing, which is a collection gap, not evidence that every probe was dropped. Exhibit ${CI} shows only the exchange ${S}.${sp[accI]} > ${acc.dst}.${acc.port} on one server, so it cannot fill the gap.`,
      takeaway: 'Lost log lines are unknown, not absent: say what cannot be concluded and look for an independent record.',
      hints: ['Find the rsyslog line and the scanner lines around it.', `What does Exhibit ${CI} cover, and what does it not?`],
      evidence: [ev('A', [...accLine, ...lostLine]), ev(CI, cScan.slice(0, 1))], plausible: ['g-one', 'g-pcap'] }, o));
  }

  // 3. scope statement
  const sKey: ScopeId = benign ? 'in' : kind === 'scope' ? (fa.offTargets ? 'targets' : 'window') : 'none';
  const sWhy: Record<ScopeId, string> = {
    in: sKey === 'in' ? `Correct: ${S}, ${fa.srvNet}.0/24 and the scan time all match the scanner entry.` : sKey === 'none' ? `No entry lists ${S}.` : `The entry lists ${S}, but ${why}.`,
    none: sKey === 'none' ? `Correct: ${notListed}.` : `Exhibit ${RI} lists ${S} as the vulnerability scanner.`,
    window: sKey === 'window' ? `Correct (BN-5): the scanner entry allows daily ${mod(fa.win[0])}-${mod(fa.win[1])} UTC; the scan ran at ${hms(scanStart).slice(0, 5)} UTC.` : sKey === 'none' ? `${S} is not listed, so no window applies.` : `The scan at ${hms(scanStart).slice(0, 5)} UTC is inside the daily ${mod(fa.win[0])}-${mod(fa.win[1])} UTC window.`,
    targets: sKey === 'targets' ? `Correct (BN-5): the entry approves ${fa.srvNet}.0/24; the probes went to ${fa.net}.x addresses.` : sKey === 'none' ? `${S} is not listed, so no target range applies.` : `Every probe went to ${fa.srvNet}.0/24, the approved range.`,
    retired: `The retired entry is ${fa.oldScanner}, not ${S}.`,
    vendor: `The vendor entry is ${fa.vendorIp}${level >= 2 ? '' : ''}, an external address; ${S} is not it.`,
  };
  const sPool = (['none', 'window', 'targets', 'in', 'retired', 'vendor'] as ScopeId[]).filter((x) => x !== sKey && (level >= 2 || x !== 'vendor'));
  tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', RI], concept: 'false-positive-triage', rules: ['BN-3', 'BN-5'],
    prompt: `Compare the source that fired the rule with Exhibit ${RI}. Which statement is accurate?`,
    options: o.shuffle(cap(sKey, sPool, 4).map((id) => ({ id: `s-${id}`, text: SCOPE[id], why: sWhy[id] }))), correct: `s-${sKey}`,
    reason: `Exhibit ${RI} is authoritative and complete. ${sWhy[sKey].replace(/^Correct( \(BN-5\))?: /, '')}`,
    takeaway: 'An approval covers one source, its target range and its window; check all three.',
    hints: [`Find the source in Exhibit ${RI}.`, 'Compare the probe times and destinations with the entry.'],
    evidence: [ev('A', scanEv), ev(RI, listed ? vsRef : allRef)], plausible: [sKey === 'none' ? 's-retired' : sKey === 'in' ? 's-window' : 's-in'] }, o));

  // 4. which source fired the rule (L1/L2; at L3 the verdict, scope and class tasks already turn on it, and dropping
  // the single-exhibit tasks keeps every L3 draw at three correlation tasks and two reference tasks)
  if (level < 3) {
  const srcPool: { ip: string; why: string }[] = [
    { ip: S, why: `Correct: ${S} probes ${probes.length} distinct pairs within ${Math.round((scanEnd - scanStart) / SEC)} seconds.` },
    { ip: fa.users[0], why: `${fa.users[0]} logs the most lines, but only to a few web servers on 80 and 443: few distinct pairs.` },
    { ip: fa.bkpIp, why: `${fa.bkpIp} reaches ${nb} agents on 9102, ${level === 1 ? 'well' : 'one'} short of the rule.` },
    { ip: fa.monIp, why: `${fa.monIp} sends a few health checks on 443.` },
    ...(fa.scanner !== fa.vscanIp ? [{ ip: fa.vscanIp, why: `${fa.vscanIp} touches only three ports on one server.` }] : []),
    { ip: fa.users[1], why: `${fa.users[1]} makes ordinary sessions to a few servers.` },
    { ip: fa.users[2], why: `${fa.users[2]} makes ordinary sessions to a few servers.` },
  ].filter((x) => E.some((e) => e.src === x.ip));
  tasks.push(single({ ...tag, id: 'src', exhibitRefs: ['A'], concept: 'scan-detection',
    prompt: 'Apply the rule in the scenario to Exhibit A. Which source address fired it?', options: o.shuffle(srcPool.slice(0, nOpts(4)).map((x, i) => ({ id: i === 0 ? 'src-key' : `src-${i}`, text: x.ip, why: x.why }))), correct: 'src-key',
    reason: `Only ${S} reaches ${fa.threshold} or more distinct destination and port pairs within ${WINDOW_S} seconds. Volume alone is not the test: the busiest workstation repeats a few destinations.`,
    takeaway: 'Count distinct destination and port pairs per source inside the window, not lines.',
    hints: ['Group Exhibit A by source.', 'Count distinct DST and DPT pairs inside 60 seconds.'],
    evidence: [ev('A', scanEv)], plausible: ['src-1'] }, o));
  }

  // 5. shape (L1/L2)
  if (level < 3) {
  const shKey = fa.shape;
  const shWhy: Record<keyof typeof SHAPE_TEXT, string> = {
    vertical: fa.shape === 'vertical' ? `Correct: every probe goes to ${probes[0].dst}, each on a different port.` : 'The probes all use one port, spread across hosts.',
    horizontal: fa.shape === 'horizontal' ? `Correct: every probe uses port ${fa.sweepPort}, each to a different host.` : 'The probes all go to one host, each on a different port.',
    ping: 'There is no ICMP in the log; every probe is TCP with SYN set.',
    retry: 'Each probe has a different destination or port, so these are not retries.',
    udp: 'Every probe line says PROTO=TCP.',
    flood: 'A flood repeats one destination and port at a high rate; these probes each differ.',
  };
  tasks.push(single({ ...tag, id: 'shape', exhibitRefs: ['A'], concept: 'scan-detection', prompt: 'What kind of scan does Exhibit A show from the source that fired?',
    options: o.shuffle(cap(shKey, (Object.keys(SHAPE_TEXT) as (keyof typeof SHAPE_TEXT)[]).filter((x) => x !== shKey), 4).map((id) => ({ id: `sh-${id}`, text: SHAPE_TEXT[id], why: shWhy[id] }))), correct: `sh-${shKey}`,
    reason: fa.shape === 'vertical' ? `The source tries ${probes.length} different ports on ${probes[0].dst}: a vertical scan that maps one host's services.` : `The source tries port ${fa.sweepPort} on ${probes.length} hosts: a horizontal sweep looking for one service across the network.`,
    takeaway: 'Vertical = many ports on one host; horizontal = one port on many hosts.',
    hints: ['Do the DST values change, or the DPT values?', 'Check the PROTO field too.'],
    evidence: [ev('A', scanEv)], plausible: [fa.shape === 'vertical' ? 'sh-horizontal' : 'sh-vertical'] }, o));
  }

  // 6. the accepted probe
  // Probes in a lost span are not in the log; offering one would be eliminable without analysis.
  const logged = (p: { dst: string; port: number }) => E.some((e) => e.kind === 'scan' && e.dst === p.dst && e.port === p.port);
  const shownProbes = [probes[openIdx], ...o.shuffle(probes.filter((p, i) => i !== openIdx && logged(p)))].slice(0, nOpts(4));
  tasks.push(single({ ...tag, id: 'reached', exhibitRefs: ['A'], concept: 'scan-detection', prompt: 'Which probe from the source that fired did the firewall log as accepted?',
    options: o.shuffle(shownProbes.map((p, i) => ({ id: `p-${p.dst}-${p.port}`, text: `${p.dst} port ${p.port}`, why: i === 0 ? 'Correct: the only probe from that source logged with ACCEPT, so that service is reachable from it.' : `This probe to port ${p.port} on ${p.dst} was dropped.` }))),
    correct: `p-${probes[openIdx].dst}-${probes[openIdx].port}`,
    reason: 'An accepted probe means the source can reach that service, so it is the follow-up priority: check its logs and its patch level.',
    takeaway: 'After a scan, check what was reachable.',
    hints: ['Look at the prefix before IN= on the source’s lines.', 'Only one of its lines has ACCEPT.'],
    evidence: [ev('A', accLine)], plausible: [`p-${shownProbes[1].dst}-${shownProbes[1].port}`] }, o));

  // 7. the capture
  const PCW: Record<keyof typeof PC, string> = {
    syn: fa.scanType === 'syn' ? `Correct: SYN, then SYN-ACK from ${acc.dst} (open), then a bare RST from the scanner. Never completing the handshake is the half-open SYN scan.` : 'The scanner sent the final ACK before resetting, so the handshake was completed: not half-open.',
    connect: fa.scanType === 'connect' ? 'Correct: SYN, SYN-ACK, ACK completes the handshake, then the scanner sends RST-ACK straight away. A connect scan goes through the operating system’s socket call, so the handshake completes.' : 'The scanner never sent the final ACK; it reset the half-open connection.',
    closed: `${acc.dst} answered with SYN-ACK [S.], which means open; a closed port answers with a reset [R.].`,
    data: 'No scanner packet carries data (every one is length 0); only the staff session sends [P.] data.',
    filtered: `${acc.dst} did reply, with SYN-ACK; filtered means no reply at all.`,
    fin: 'No packet has the F flag; the scanner ended with a reset, and no banner was exchanged.',
  };
  tasks.push(single({ ...tag, id: 'pcap', exhibitRefs: ['A', CI], concept: 'packet-analysis', prompt: `Exhibit ${CI} was captured on the server segment during the accepted probe. What does the exchange with that source show?`,
    options: o.shuffle(cap(fa.scanType, (Object.keys(PC) as (keyof typeof PC)[]).filter((x) => x !== fa.scanType), 4).map((x) => ({ id: `pc-${x}`, text: PC[x], why: PCW[x] }))), correct: `pc-${fa.scanType}`,
    reason: `Read the TCP flags in order: [S] is SYN, [S.] SYN-ACK, [.] ACK, [P.] data, [R] reset. ${acc.dst} answered SYN-ACK, so port ${acc.port} is open; ${fa.scanType === 'syn' ? 'the scanner then sent a reset instead of the final ACK, so the connection stayed half-open (a SYN scan)' : 'the scanner completed the handshake with an ACK and reset it at once, which is what a connect scan does'}. The staff session shows a normal handshake followed by data.`,
    takeaway: 'SYN-ACK = open, RST = closed; a scanner that never sends the final ACK is SYN-scanning.',
    hints: ['Follow only the packets to and from the source that fired.', 'What did it send after the SYN-ACK?'],
    evidence: [ev('A', accLine), ev(CI, cScan)], plausible: [fa.scanType === 'syn' ? 'pc-connect' : 'pc-syn'] }, o));

  // 8. disposition
  const d = bestDisposition(NEXT.map((x) => x.id), { benign });
  const nShown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
  tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', RI], concept: benign ? 'alert-tuning' : 'scan-detection', rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
    prompt: `Use Exhibit A and Exhibit ${RI}. What should the analyst do with this alert?`, options: o.shuffle(nShown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) }))), correct: `n-${d.best}`,
    reason: benign ? 'The register entry covers the source, its targets and the time, so the alert is closed as a false positive with that entry recorded, and the rule is tuned to exclude that scanner in its window only.' : `${kind === 'scope' ? `${S} is listed, but ${why}` : notListed}. No entry covers the scan within its scope: escalate, contain the source and check the service it reached.`,
    takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'An unapproved scan is escalated and contained, not tuned away.',
    hints: [`Decide first whether Exhibit ${RI} covers the scan.`, 'Which option follows the triage rules for that verdict?'],
    evidence: [ev('A', scanEv.slice(0, 1)), ev(RI, listed ? vsRef : allRef)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));

  // 9. classify sources (dropdown; more rows than distinct answers)
  const first = (src: string) => aLine((e) => e.src === src && e.kind !== 'ids')[0];
  const clCands = [
    { ip: S, fired: true, covered: benign, why: benign ? 'Fires the rule; the scanner entry covers its targets and window.' : kind === 'scope' ? `Fires the rule; listed, but ${why}.` : 'Fires the rule; no register entry lists it.' },
    { ip: fa.monIp, fired: false, covered: true, why: 'A few health checks on 443; the monitoring entry covers it.' },
    { ip: fa.bkpIp, fired: false, covered: true, why: `Fewer than ${fa.threshold} agents on 9102; the backup entry covers it.` },
    { ip: fa.users[0], fired: false, covered: false, why: 'Many lines, few distinct pairs; workstations are not in the register.' },
    ...(fa.scanner !== fa.vscanIp ? [{ ip: fa.vscanIp, fired: false, covered: true, why: 'Three probes to one server; the scanner entry covers it.' }] : []),
    { ip: fa.users[1], fired: false, covered: false, why: 'Ordinary sessions; workstations are not in the register.' },
  ].filter((x) => first(x.ip) !== undefined);
  const clRows = clCands.slice(0, level === 1 ? 4 : 5);
  const choiceOf = (x: { fired: boolean; covered: boolean }) => (x.fired ? (x.covered ? 'cl-fire-yes' : 'cl-fire-no') : x.covered ? 'cl-quiet-yes' : 'cl-quiet-no');
  const clRef = rLine((c) => clRows.some((x) => x.covered && c[1] === x.ip));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', RI], concept: 'false-positive-triage',
    prompt: `Classify each source: did it fire the rule (Exhibit A), and does Exhibit ${RI} cover its traffic?`, choices: CLASS_CHOICES(RI),
    rows: clRows.map((x, i) => ({ id: `row-${i}`, label: x.ip, correct: choiceOf(x), why: x.why })),
    reason: `Firing is about distinct pairs inside ${WINDOW_S} seconds; coverage is about the source, targets and window in Exhibit ${RI}. ${benign ? 'Here even the source that fired is covered.' : 'The source that fired is not covered, which is what makes it the finding.'}`,
    takeaway: 'Two separate questions: does it meet the rule, and is it approved?',
    hints: ['Count each source’s distinct pairs in Exhibit A.', `Look each source up in Exhibit ${RI}, including its targets and window.`],
    evidence: [ev('A', clRows.map((x) => first(x.ip))), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-quiet-yes'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%RULE%/g, RULE(fa.threshold)).replace(/%R%/g, RI);
  const ph = r.phrase;
  return {
    templateId: 'recon-scan', title: ph.pick(TITLES), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS)),
    variant: `${fa.shape}-${kind === 'plain' || kind === 'gap' ? fa.origin : kind}${kind === 'gap' ? '-gap' : ''}`, artifacts: arts, tasks,
    walkthrough: [
      { text: `Apply the rule: only ${S} reaches ${fa.threshold} or more distinct pairs within ${WINDOW_S} seconds.`, evidenceRefs: [ev('A', scanEv)] },
      { text: benign ? `Exhibit ${RI} lists ${S} as the vulnerability scanner for ${fa.srvNet}.0/24 in this window: close as a false positive and tune for that entry (BN-1, BN-2).` : kind === 'scope' ? `Exhibit ${RI} lists ${S}, but ${why}: not approved (BN-5).` : `${notListed}: an unauthorized scan.`, evidenceRefs: [ev(RI, listed ? vsRef : allRef)] },
      { text: `One probe was accepted (${acc.dst} port ${acc.port}); Exhibit ${CI} shows ${fa.scanType === 'syn' ? 'a half-open SYN scan' : 'a connect scan'}.`, evidenceRefs: [ev('A', accLine), ev(CI, cScan)] },
      ...(gap ? [{ text: 'Messages were lost during the scan: what else it reached is unknown (AN-1).' }] : []),
      { text: 'Common traps: counting lines instead of distinct pairs, treating a listed scanner as approved outside its window or targets, and closing because most probes were dropped.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: level === 3,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gap ? 'gap' : undefined,
      verdict: benign ? `The source that fired, ${S}, is the approved vulnerability scanner probing its approved range inside its daily window.` : undefined,
    },
    fingerprint: [`recon-scan:${kind}`, S, fa.shape, String(fa.sweepPort)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------------ */

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const A = seg.artifacts.find((a) => a.lines.some((l) => / kernel: (ACCEPT|DROP):/.test(l)));
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Approved targets'));
  const C = seg.artifacts.find((a) => a.lines.some((l) => /Flags \[/.test(l)));
  if (!A || !R || !C) return { keys, problems: ['missing exhibits'] };
  const m = /probes to (\d+) or more distinct destination and port pairs within (\d+) seconds/.exec(seg.intro);
  if (!m) return { keys, problems: ['intro states no rule'] };
  const [thr, winS] = [Number(m[1]), Number(m[2])];
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const rows = A.lines.flatMap((l) => {
    const x = /^(\w{3}) +(\d+) (\d\d):(\d\d):(\d\d) .*(ACCEPT|DROP): .*SRC=(\S+) DST=(\S+) .*DPT=(\d+)/.exec(l);
    return x ? [{ t: (Number(x[3]) * 3600 + Number(x[4]) * 60 + Number(x[5])) + (MONTHS.indexOf(x[1]) * 31 + Number(x[2])) * 86400, tod: Number(x[3]) * 60 + Number(x[4]), ok: x[6] === 'ACCEPT', src: x[7], dst: x[8], port: Number(x[9]) }] : [];
  });
  const bySrc = new Map<string, typeof rows>();
  for (const x of rows) bySrc.set(x.src, [...(bySrc.get(x.src) ?? []), x]);
  const fires = (xs: typeof rows) => xs.some((a) => new Set(xs.filter((b) => b.t >= a.t && b.t - a.t <= winS).map((b) => `${b.dst}:${b.port}`)).size >= thr);
  const fired = [...bySrc.entries()].filter(([, xs]) => fires(xs));
  if (fired.length !== 1) return { keys, problems: [`expected one source that fires, found ${fired.length}`] };
  const [S, xs] = fired[0];
  const entry = rRows.find((c) => c[1] === S);
  const inNet = (ip: string, spec: string) => { const mm = /^(\d+\.\d+\.\d+)\.0\/24$/.exec(spec); return !!mm && ip.startsWith(`${mm[1]}.`); };
  const inWin = (spec: string, t: number) => { const w = /daily (\d\d):(\d\d)-(\d\d):(\d\d) UTC/.exec(spec); if (!w) return /continuous/.test(spec); const a = +w[1] * 60 + +w[2]; const b = +w[3] * 60 + +w[4]; return a <= b ? t >= a && t <= b : t >= a || t <= b; };
  const targetsOk = !!entry && xs.every((x) => inNet(x.dst, entry[2]));
  const timeOk = !!entry && xs.every((x) => inWin(entry[4], x.tod));
  const benign = !!entry && targetsOk && timeOk && !/retired/.test(entry[4]);
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[!entry ? 'scan' : benign ? 'approved' : 'scope']);
  byText('scope', SCOPE[!entry ? 'none' : benign ? 'in' : !targetsOk ? 'targets' : !timeOk ? 'window' : 'retired']);
  byText('src', S);
  byText('shape', SHAPE_TEXT[new Set(xs.map((x) => x.dst)).size === 1 ? 'vertical' : 'horizontal']);
  const acc = xs.filter((x) => x.ok);
  if (acc.length !== 1) problems.push('expected one accepted probe'); else byText('reached', `${acc[0].dst} port ${acc[0].port}`);
  const pc = seg.tasks.find((x) => x.id === 'pcap');
  if (pc) {
    const flow = C.lines.flatMap((l) => { const mm = /IP (\S+)\.\d+ > (\S+)\.\d+: Flags \[([^\]]+)\].* length (\d+)/.exec(l); return mm && (mm[1] === S || mm[2] === S) ? [{ fromScanner: mm[1] === S, f: mm[3], len: Number(mm[4]) }] : []; });
    const open = flow.some((x) => !x.fromScanner && x.f === 'S.');
    const scannerAck = flow.some((x) => x.fromScanner && x.f === '.');
    byText('pcap', PC[!flow.some((x) => !x.fromScanner) ? 'filtered' : flow.some((x) => x.len > 0) ? 'data' : !open ? 'closed' : scannerAck ? 'connect' : 'syn']);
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
    const g = bySrc.get(row.label);
    if (!g) { problems.push(`class: no source ${row.label}`); return [row.id, '?']; }
    const e = rRows.find((c) => c[1] === row.label);
    const cov = !!e && !/retired/.test(e[4]) && g.every((x) => inNet(x.dst, e[2]) && inWin(e[4], x.tod) && (e[3] === 'any TCP' || e[3].startsWith(`${x.port}/`)));
    const f = fires(g);
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[f ? (cov ? 1 : 0) : cov ? 2 : 3].text) ?? '?'];
  })) };
  const gt = seg.tasks.find((x) => x.id === 'gap');
  if (gt) {
    // AN-1: lost messages during the scan leave what else it reached unknown.
    const lost = A.lines.find((l) => /messages lost/.test(l));
    const lt = lost ? /^\w{3} +\d+ (\d\d):(\d\d):(\d\d)/.exec(lost) : null;
    const ls = lt ? +lt[1] * 3600 + +lt[2] * 60 + +lt[3] : -1;
    const tods = xs.map((x) => x.t % 86400);
    if (!lost || ls < Math.min(...tods) || ls > Math.max(...tods)) problems.push('gap: no loss during the scan');
    else byText('gap', GAP_TEXT.unknown);
  }
  return { keys, problems };
}

export const scanDetect: PbqTemplate<Facts> = {
  id: 'recon-scan', version: 7, topic: 'recon', domain: 'Security Operations', name: 'Port scan alerts: unauthorized, out of scope or approved',
  concepts: ['scan-detection', 'packet-analysis', 'false-positive-triage', 'alert-tuning', 'collection-gap'],
  variants: ['vertical-external', 'horizontal-external', 'vertical-internal', 'horizontal-internal', 'vertical-scope', 'horizontal-scope', 'vertical-benign', 'horizontal-benign', 'vertical-external-gap', 'horizontal-external-gap', 'vertical-internal-gap', 'horizontal-internal-gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
