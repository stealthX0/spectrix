/**
 * Recon 2: detecting a port scan in firewall logs. A vertical scan (many ports, one host) or a horizontal sweep (one
 * port, many hosts) from an unapproved source, among documented look-alikes: the approved vulnerability scanner,
 * monitoring health checks and backup agent connections. Also active vs passive reconnaissance and the response.
 */
import { DIFFICULTY, LEGACY_LOG_CAP } from '../../difficulty';
import { cells, iptablesLine } from '../../engines/log';
import { DOC_NETS, PRIVATE_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, hms, iso, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import { choiceByLabel, optionByText } from '../../solverView';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView } from '../../types';
import { ev, multi, rowsTask, single } from '../helpers';

type Decoy = 'vscan' | 'health' | 'backup';
type Shape = 'vertical' | 'horizontal';
/** nmap -sS answers a SYN-ACK with a reset (half-open); nmap -sT completes the handshake through the OS, then resets. */
type ScanType = 'syn' | 'connect';
interface Facts { net: string; servers: string[]; shape: Shape; origin: 'external' | 'internal'; scanner: string; sweepPort: number; target: number; decoys: Decoy[]; vscanIp: string; monIp: string; bkpIp: string; users: string[]; open: number; base: number; level: Level; org: string; ap: number[]; scanType: ScanType; isn: number }

const VPORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5900, 8080];
const SWEEP = [22, 23, 445, 3389, 5900];
const AP_ROWS: { label: string; active: boolean }[] = [
  { label: 'The port probes in Exhibit A', active: true },
  { label: 'Searching certificate transparency logs for subdomains', active: false },
  { label: 'Running a WHOIS query on the company domain', active: false },
  { label: 'Grabbing service banners with netcat', active: true },
  { label: 'Reading the company’s job postings for its technology stack', active: false },
  { label: 'Sending ICMP echo requests across a subnet', active: true },
  { label: 'Looking up cached pages in a search engine', active: false },
];

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const net = f.pick(PRIVATE_NETS);
  const nums = distinct(16, () => f.int(10, 250));
  const origin = level === 1 ? 'external' : f.pick(['external', 'internal'] as const);
  const shape = f.pick<Shape>(['vertical', 'horizontal']);
  return {
    // Servers sit on their own subnet behind fw-core (clients on net, servers on the third octet + 100), so the probes
    // really cross the firewall between eth1 and eth2.
    net, servers: nums.slice(0, 10).map((x) => `${net.replace(/\.(\d+)$/, (_, c: string) => `.${Number(c) + 100}`)}.${x}`), shape, origin,
    scanner: origin === 'external' ? (core?.actorIp ?? `${f.pick(DOC_NETS)}.${f.int(2, 254)}`) : `${net}.${nums[10]}`,
    sweepPort: f.pick(SWEEP), target: f.int(0, 9),
    decoys: f.sample<Decoy>(['vscan', 'health', 'backup'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]))),
    vscanIp: `${net}.${nums[11]}`, monIp: `${net}.${nums[12]}`, bkpIp: `${net}.${nums[13]}`, users: [`${net}.${nums[14]}`, `${net}.${nums[15]}`],
    open: f.int(1, 3), base: core?.baseTime ?? drawBaseTime(f), level, org: core?.org ?? f.pick(['Hollis Manufacturing', 'Meridian Retail Group', 'Arcadia Software', 'Larkspur County Services']),
    ap: f.sample([1, 2, 3, 4, 5, 6], 3), scanType: f.pick<ScanType>(['syn', 'connect']), isn: f.int(100_000_000, 4_000_000_000),
  };
}

interface L { t: number; seq: number; src: string; dst: string; port: number; proto: 'TCP' | 'UDP'; ok: boolean; kind: string; ids?: boolean }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const E: L[] = [];
  let seq = 0;
  let t = fa.base;
  const probes = fa.shape === 'vertical'
    ? n.sample(VPORTS, level === 3 ? 12 : 9).map((p) => ({ dst: fa.servers[fa.target], port: p }))
    : n.sample(fa.servers, level === 3 ? 10 : 8).map((d) => ({ dst: d, port: fa.sweepPort }));
  const openIdx = (fa.open + 2) % probes.length;
  probes.forEach((p, i) => { E.push({ t, seq: seq++, src: fa.scanner, dst: p.dst, port: p.port, proto: 'TCP', ok: i === openIdx, kind: 'scan' }); t += n.int(1, 3) * SEC; });
  const end = t;
  const at = (a = 0) => fa.base + (a + n.int(0, Math.max(30, Math.floor((end - fa.base) / SEC)))) * SEC;
  if (fa.decoys.includes('vscan')) { const tgt = n.pick(fa.servers); for (const p of n.sample([22, 80, 443, 445], 3)) E.push({ t: at(), seq: seq++, src: fa.vscanIp, dst: tgt, port: p, proto: 'TCP', ok: true, kind: 'vscan' }); }
  if (fa.decoys.includes('health')) for (const d of n.sample(fa.servers, 3)) E.push({ t: at(), seq: seq++, src: fa.monIp, dst: d, port: 443, proto: 'TCP', ok: true, kind: 'health' });
  if (fa.decoys.includes('backup')) for (const d of n.sample(fa.servers, 2)) E.push({ t: at(), seq: seq++, src: fa.bkpIp, dst: d, port: 9102, proto: 'TCP', ok: true, kind: 'backup' });
  const nNoise = Math.max(2, Math.min(LEGACY_LOG_CAP[level] - 1 - E.length - (level === 3 ? 3 : 0), n.int(k.noise[0], k.noise[1])));
  for (let i = 0; i < nNoise; i++) E.push({ t: at(), seq: seq++, src: n.pick(fa.users), dst: n.pick(fa.servers.slice(0, 3)), port: n.pick([80, 443]), proto: 'TCP', ok: true, kind: 'noise' });
  if (level === 3) for (let i = 0; i < 3; i++) E.push({ t: fa.base + (i * 4 + 2) * SEC, seq: seq++, src: fa.scanner, dst: probes[i].dst, port: probes[i].port, proto: 'TCP', ok: false, kind: 'ids', ids: true });
  E.sort((a, b) => a.t - b.t || a.seq - b.seq);
  // Per source: a SYN scanner reuses one source port for its probes; ordinary clients pick a fresh ephemeral port per
  // connection. TTL reflects the hops: a local Linux or Windows host arrives with 64 or 128, an internet host lower.
  const scanPort = new Map<string, number>();
  const ttlOf = new Map<string, number>();
  const ttl = (src: string) => { if (!ttlOf.has(src)) ttlOf.set(src, src.startsWith(`${fa.net}.`) ? n.pick([64, 128]) : n.int(46, 54)); return ttlOf.get(src)!; };
  // A connect scan goes through the OS socket API, so each probe gets a fresh ephemeral port, like a normal client.
  const spt = (e: (typeof E)[number]) => {
    if (e.kind === 'noise' || e.kind === 'backup' || e.kind === 'health' || (e.kind === 'scan' && fa.scanType === 'connect')) return n.int(32768, 60999);
    if (!scanPort.has(e.src)) scanPort.set(e.src, n.int(33000, 61000));
    return scanPort.get(e.src)!;
  };
  const sp = E.map((e) => (e.ids ? 0 : spt(e)));
  const inIf = (src: string) => (src.startsWith(`${fa.net}.`) ? 'eth1' : 'eth0');
  const lines = E.map((e, i) => (e.ids
    ? `${iso(e.t)} ids-01 alert: port probe sequence src=${e.src} dst=${e.dst} dport=${e.port}`
    : iptablesLine(e.t, 'fw-core', e.ok ? 'ACCEPT:' : 'DROP:', e.src, e.dst, e.proto, sp[i], e.port, ttl(e.src), inIf(e.src), 'eth2')));
  const A = { id: 'A', kind: 'log' as const, title: level === 3 ? 'Firewall kernel log and IDS alerts (both UTC)' : 'Firewall kernel log (UTC)', source: level === 3 ? 'iptables LOG target (some fields trimmed) and IDS' : 'iptables LOG target (some fields trimmed)', lines };
  const B = { id: 'B', kind: 'table' as const, title: 'Documented internal sources', source: 'Network operations notes', lines: table(['Source', 'Purpose'], [
    [fa.vscanIp, 'Approved vulnerability scanner (weekly authenticated scans)'],
    [fa.monIp, 'Monitoring: HTTPS health checks of the servers'],
    [fa.bkpIp, 'Backup server: connects to agents on TCP 9102'],
    [`${fa.users[0]}, ${fa.users[1]}`, 'Staff workstations'],
  ]) };
  // Exhibit C: tcpdump on the server segment, filtered on the host the accepted probe reached: the scanner's exchange
  // plus an ordinary staff HTTPS session to the same host for contrast.
  const accI = E.findIndex((e) => e.kind === 'scan' && e.ok);
  const acc = E[accI];
  const usr = fa.users[0];
  const uPort = n.int(49152, 65000);
  const us = fa.isn; const ss = n.int(100_000_000, 4_000_000_000); const ua = n.int(100_000_000, 4_000_000_000); const ub = n.int(100_000_000, 4_000_000_000);
  const pk = (t: number, a: string, ap: number, b: string, bp: number, rest: string) => ({ t, line: `${hms(t)}.${String(t % 1000).padStart(3, '0')}${String(n.int(0, 999)).padStart(3, '0')} IP ${a}.${ap} > ${b}.${bp}: ${rest}` });
  const scanPk = [
    pk(acc.t, acc.src, sp[accI], acc.dst, acc.port, `Flags [S], seq ${us}, win ${fa.scanType === 'syn' ? 1024 : 64240}, options [mss 1460], length 0`),
    pk(acc.t + 1, acc.dst, acc.port, acc.src, sp[accI], `Flags [S.], seq ${ss}, ack ${us + 1}, win 64240, options [mss 1460], length 0`),
    ...(fa.scanType === 'syn'
      ? [pk(acc.t + 2, acc.src, sp[accI], acc.dst, acc.port, `Flags [R], seq ${us + 1}, win 0, length 0`)]
      : [pk(acc.t + 2, acc.src, sp[accI], acc.dst, acc.port, `Flags [.], ack 1, win 502, length 0`), pk(acc.t + 3, acc.src, sp[accI], acc.dst, acc.port, `Flags [R.], seq 1, ack 1, win 502, length 0`)]),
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
  const C = { id: 'C', kind: 'log' as const, title: 'Packet capture on the server segment, filtered to one server (tcpdump -nn, UTC)', source: 'tcpdump', lines: caps.map((x) => x.line) };
  const cScan = caps.flatMap((x, i) => (scanPk.includes(x) ? [i + 1] : []));
  const at1 = (pred: (e: L) => boolean) => E.flatMap((e, i) => (pred(e) ? [i + 1] : []));
  const sl = at1((e) => e.kind === 'scan');
  const tag = { topic: 'recon' as const };
  const tasks = [];
  const srcOpts = [fa.scanner, ...fa.decoys.map((d) => ({ vscan: fa.vscanIp, health: fa.monIp, backup: fa.bkpIp }[d])), fa.users[0]].slice(0, 4);
  if (srcOpts.length < 4) srcOpts.push(fa.users[1]);
  const srcWhy = (s: string) => s === fa.vscanIp ? 'This is the documented, approved vulnerability scanner.' : s === fa.monIp ? 'These are the monitoring server’s HTTPS health checks, listed in Exhibit B.' : s === fa.bkpIp ? 'The backup server reaching agents on 9102 is documented.' : `${s} is a staff workstation making ordinary web connections.`;
  tasks.push(single({ ...tag, id: 'source', exhibitRefs: ['A', 'B'], concept: 'scan-detection', prompt: 'Which source is performing an unauthorized scan?',
    options: srcOpts.map((s) => ({ id: `s-${s}`, text: s, why: s === fa.scanner ? `Correct: ${s} probes ${fa.shape === 'vertical' ? 'many ports on one host' : `port ${fa.sweepPort} on many hosts`} within seconds and is not documented.` : srcWhy(s) })),
    correct: `s-${fa.scanner}`,
    reason: `${fa.scanner} makes ${probes.length} probes in a few seconds, mostly dropped, and Exhibit B does not list it. The approved scanner and the health checks touch several ports or hosts too, but they are documented.`,
    takeaway: 'Rapid probes from an undocumented source are a scan; rule out approved scanners first.',
    hints: ['Count the destinations and ports per source.', 'Remove every source listed in Exhibit B.'],
    evidence: [ev('A', sl)], plausible: [`s-${fa.decoys.includes('vscan') ? fa.vscanIp : fa.decoys.includes('health') ? fa.monIp : fa.bkpIp}`] }, o));

  tasks.push(single({ ...tag, id: 'shape', exhibitRefs: ['A'], concept: 'scan-detection', prompt: 'What kind of scan does Exhibit A show from that source?',
    options: [
      { id: 'sh-vertical', text: SHAPE_TEXT.vertical, why: fa.shape === 'vertical' ? `Correct: every probe goes to ${probes[0].dst}, each on a different port.` : 'The probes all use one port, spread across hosts.' },
      { id: 'sh-horizontal', text: SHAPE_TEXT.horizontal, why: fa.shape === 'horizontal' ? `Correct: every probe uses port ${fa.sweepPort}, each to a different host.` : 'The probes all go to one host, each on a different port.' },
      { id: 'sh-ping', text: 'Ping sweep: ICMP echo to the subnet', why: 'There is no ICMP in the log; every probe is a TCP SYN.' },
      { id: 'sh-retry', text: 'Retries: one blocked connection repeated', why: 'Each probe has a different destination or port, so these are not retries.' },
    ], correct: `sh-${fa.shape}`,
    reason: fa.shape === 'vertical' ? `The source tries ${probes.length} different ports on ${probes[0].dst}: a vertical scan that maps one host’s services.` : `The source tries port ${fa.sweepPort} on ${probes.length} hosts: a horizontal sweep looking for one service across the network.`,
    takeaway: 'Vertical = many ports on one host; horizontal = one port on many hosts.',
    hints: ['Do the DST values change, or the DPT values?', 'Check the PROTO field too.'],
    evidence: [ev('A', sl)], plausible: [fa.shape === 'vertical' ? 'sh-horizontal' : 'sh-vertical'] }, o));

  const shownProbes = [probes[openIdx], ...probes.filter((_, i) => i !== openIdx).slice(0, 3)];
  tasks.push(single({ ...tag, id: 'reached', exhibitRefs: ['A'], concept: 'scan-detection', prompt: 'Which probe from the scanning source did the firewall accept?',
    options: shownProbes.map((p, i) => ({ id: `p-${p.dst}-${p.port}`, text: `${p.dst} port ${p.port}`, why: i === 0 ? 'Correct: the only probe logged with ACCEPT, so that service is reachable from the scanner and needs a look.' : `This probe to port ${p.port} on ${p.dst} was dropped.` })),
    correct: `p-${probes[openIdx].dst}-${probes[openIdx].port}`,
    reason: 'An accepted probe means the scanner can reach that service, so it is the follow-up priority: check its logs and its patch level.',
    takeaway: 'After a scan, check what was reachable.',
    hints: ['Look at the prefix before IN= on the scanner’s lines.', 'Only one scanner line has ACCEPT.'],
    evidence: [ev('A', at1((e) => e.kind === 'scan' && e.ok))], plausible: [`p-${shownProbes[1].dst}-${shownProbes[1].port}`] }, o));

  const PCW: Record<string, string> = {
    syn: fa.scanType === 'syn' ? `Correct: SYN, then SYN-ACK from ${acc.dst} (open), then a bare RST from the scanner. Never completing the handshake is the half-open SYN scan.` : 'The scanner sent the final ACK before resetting, so the handshake was completed: not half-open.',
    connect: fa.scanType === 'connect' ? `Correct: SYN, SYN-ACK, ACK completes the handshake, then the scanner sends RST-ACK straight away. A connect scan goes through the operating system’s socket call, so the handshake completes.` : 'The scanner never sent the final ACK; it reset the half-open connection.',
    closed: `${acc.dst} answered with SYN-ACK [S.], which means open; a closed port answers with a reset [R.].`,
    data: 'No scanner packet carries data (every one is length 0); only the staff session sends [P.] data.',
  };
  tasks.push(single({ ...tag, id: 'pcap', exhibitRefs: ['A', 'C'], concept: 'packet-analysis', prompt: 'Exhibit C was captured on the server segment during the accepted probe. What does the scanner’s exchange show?',
    options: (['syn', 'connect', 'closed', 'data'] as const).map((x) => ({ id: `pc-${x}`, text: PC[x], why: PCW[x] })), correct: `pc-${fa.scanType}`,
    reason: `Read the TCP flags in order: [S] is SYN, [S.] SYN-ACK, [.] ACK, [P.] data, [R] reset. ${acc.dst} answered SYN-ACK, so port ${acc.port} is open; ${fa.scanType === 'syn' ? 'the scanner then sent a reset instead of the final ACK, so the connection stayed half-open (a SYN scan)' : 'the scanner completed the handshake with an ACK and reset it at once, which is what a connect scan does'}. The staff session shows a normal handshake followed by data.`,
    takeaway: 'SYN-ACK = open, RST = closed; a scanner that never sends the final ACK is SYN-scanning.',
    hints: ['Follow only the packets to and from the scanning source.', 'What did the scanner send after the SYN-ACK?'],
    evidence: [ev('C', cScan)], plausible: [fa.scanType === 'syn' ? 'pc-connect' : 'pc-syn'] }, o));

  const all: Decoy[] = ['vscan', 'health', 'backup'];
  const ip = { vscan: fa.vscanIp, health: fa.monIp, backup: fa.bkpIp };
  const dtxt: Record<Decoy, string> = { vscan: 'connections to several ports on one server', health: 'HTTPS to several servers', backup: 'TCP 9102 to several servers' };
  const present = all.filter((d) => fa.decoys.includes(d));
  const absent = all.filter((d) => !fa.decoys.includes(d));
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', 'B'], concept: 'false-positive-triage', prompt: `A scan rule also fired on other sources. Which appear in Exhibit A and are expected? Select ${present.length}.`,
    options: [
      ...present.map((d) => ({ id: `b-${d}`, text: `${ip[d]}: ${dtxt[d]}`, why: `Correct: Exhibit B documents ${ip[d]}, and its traffic matches that purpose.` })),
      { id: 'b-scan', text: `${fa.scanner}: ${fa.shape === 'vertical' ? 'many ports on one host' : 'one port on many hosts'}`, why: `${fa.scanner} is not documented anywhere; this is the scan.` },
      ...absent.slice(0, 3 - present.length).map((d) => ({ id: `b-${d}`, text: `${ip[d]}: ${dtxt[d]}`, why: `${ip[d]} does not appear in Exhibit A at all.` })),
    ], correct: present.map((d) => `b-${d}`),
    reason: 'Approved scanners, monitoring and backup agents all touch many hosts or ports by design. When they are documented and their traffic matches the documented purpose, the alert is a false positive.',
    takeaway: 'Documented scanners and agents explain many scan-like alerts.',
    hints: ['Match each source to Exhibit B.', 'Confirm the activity is really in Exhibit A.'],
    evidence: [ev('A', at1((e) => present.includes(e.kind as Decoy)))], plausible: ['b-scan'] }, o));

  const apRows = [0, ...fa.ap].map((i) => AP_ROWS[i]);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'activepassive', exhibitRefs: ['A'], concept: 'active-passive', prompt: 'Classify each reconnaissance technique as active or passive.',
    choices: [{ id: 'ap-a', text: 'Active' }, { id: 'ap-p', text: 'Passive' }],
    rows: apRows.map((x, i) => ({ id: `ap-${i}`, label: x.label, correct: x.active ? 'ap-a' : 'ap-p', why: x.active ? `Active: this technique (${x.label.charAt(0).toLowerCase()}${x.label.slice(1)}) sends traffic to the target, so the target can log it.` : `Passive: this technique (${x.label.charAt(0).toLowerCase()}${x.label.slice(1)}) uses third-party or public data and sends nothing to the target.` })),
    reason: 'Active reconnaissance sends packets to the target and can be detected, as Exhibit A shows. Passive reconnaissance uses public or third-party sources and leaves no trace on the target.',
    takeaway: 'Touches the target = active; third-party data = passive.',
    hints: ['Would the target’s logs record it?', 'Certificate logs and WHOIS are run by third parties.'],
    evidence: [ev('A', sl)], plausible: ['ap-a'] }, o));

  const internal = fa.origin === 'internal';
  tasks.push(single({ ...tag, id: 'respond', exhibitRefs: ['A', 'B'], domain: 'Incident Response and Management', concept: 'scan-detection', prompt: 'What is the best next step for the scanning source?',
    options: [
      { id: 'r-block', text: 'Block the scanning source at the edge; check the open service', why: internal ? `${fa.scanner} is inside the network, so an edge block does not affect it.` : 'Correct: stops further probing from outside and checks the one service the scanner reached.' },
      { id: 'r-host', text: 'Investigate and isolate the scanning host', why: internal ? 'Correct: an internal host scanning without approval may be compromised or misused, so investigate it.' : `${fa.scanner} is an external address; there is no internal host to isolate.` },
      { id: 'r-ignore', text: 'Close the alert: scans are routine background noise', why: 'One probe was accepted, so the scan found something; it needs follow-up.' },
      { id: 'r-off', text: 'Shut down the server the scan reached until the review next week', why: 'Taking a production server down is disproportionate before checking whether anything happened.' },
    ], correct: internal ? 'r-host' : 'r-block',
    reason: internal ? `The scanner is an internal address that Exhibit B does not list. Internal scanning without approval suggests a compromised or misused host, so it needs investigation and likely isolation.` : 'The scanner is external: blocking it at the edge stops further probing, and the accepted probe shows which service to check for follow-up activity.',
    takeaway: 'External scanner: block and check exposure. Internal scanner: investigate the host.',
    hints: ['Is the scanning address inside or outside the network?', 'Which service did the scan reach?'],
    evidence: [ev('A', sl)], plausible: [internal ? 'r-block' : 'r-host'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'recon-scan', title: ph.pick(['Port scan alert triage', 'Scanning activity in firewall logs', 'Who is probing the servers?', 'Reconnaissance detection']),
    intro: ph.pick(['A scan detection rule fired several times in a few minutes.', 'The firewall team saw a burst of dropped SYNs and asked the SOC to look.', 'An IDS alert about probing needs confirming against the firewall log.', 'A weekly review of dropped traffic turned up a cluster of probes.']),
    context: ph.pick([`${fa.org} runs an authenticated vulnerability scanner every week.`, `${fa.org} monitors its servers with HTTPS health checks.`, `${fa.org} backs up servers with agents that listen on a fixed port.`]),
    variant: `${fa.shape}-${fa.origin}`, artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: 'Group lines by SRC and count the distinct destinations and ports.', evidenceRefs: [ev('A', sl)] },
      { text: `Remove documented sources using Exhibit B (${fa.decoys.join(', ')}).` },
      { text: `${fa.scanner}: ${fa.shape} scan, one probe accepted.`, evidenceRefs: [ev('A', at1((e) => e.kind === 'scan' && e.ok))] },
      { text: 'Candidates lose points by flagging the approved scanner or blocking an internal address at the edge.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: level === 3 },
    fingerprint: ['recon-scan', fa.scanner, fa.shape, String(fa.sweepPort)],
  };
}

/** What the scanner's exchange in a capture shows; the solver reads the TCP flags and picks the matching text. */
const PC: Record<'syn' | 'connect' | 'closed' | 'data', string> = {
  syn: 'Open port; scanner replied RST to the SYN-ACK: half-open SYN scan (nmap -sS)',
  connect: 'Open port; scanner sent ACK, then RST: full connect scan (nmap -sT)',
  closed: 'Closed port; the host answered the SYN with RST-ACK, so nothing is listening',
  data: 'Full session; the scanner sent application data after completing the handshake',
};
const SHAPE_TEXT = { vertical: 'Vertical: many ports on a single host', horizontal: 'Horizontal: one port across many hosts' } as const;
/** Response wording, read by the solver: which kind of step each option is. */
const RESPOND_WORDING: readonly [RegExp, 'edge-block' | 'investigate' | 'ignore' | 'shutdown'][] = [
  [/^block (\S+|the scanning source) at the edge/i, 'edge-block'],
  [/^investigate and isolate the (host|scanning host)/i, 'investigate'],
  [/^close the alert/i, 'ignore'],
  [/^shut down the server/i, 'shutdown'],
];

const PRIV = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/;

function solve(seg: SolverView): SolverResult {
  const [A, B] = seg.artifacts;
  const rows = A.lines.flatMap((l) => {
    const m = /(ACCEPT|DROP): .*SRC=(\S+) DST=(\S+) .*DPT=(\d+)/.exec(l);
    return m ? [{ ok: m[1] === 'ACCEPT', src: m[2], dst: m[3], port: Number(m[4]) }] : [];
  });
  const docs = new Set(B.lines.slice(2).map(cells).flatMap((c) => c[0].split(', ')));
  const bySrc = new Map<string, typeof rows>();
  for (const x of rows) bySrc.set(x.src, [...(bySrc.get(x.src) ?? []), x]);
  const scanners = [...bySrc.entries()].filter(([s, xs]) => !docs.has(s) && new Set(xs.map((x) => `${x.dst}:${x.port}`)).size >= 6);
  if (scanners.length !== 1) return { keys: {}, problems: [`expected one scanner, found ${scanners.length}`] };
  const [src, xs] = scanners[0];
  const shape = new Set(xs.map((x) => x.dst)).size === 1 ? 'vertical' : 'horizontal';
  const acc = xs.filter((x) => x.ok);
  if (acc.length !== 1) return { keys: {}, problems: ['expected one accepted probe'] };
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const problems: string[] = [];
  const put = (id: string, oid: string | undefined) => { if (!t(id)) return; if (oid) keys[id] = { ids: [oid] }; else problems.push(`${id}: no matching option`); };
  put('shape', optionByText(t('shape'), SHAPE_TEXT[shape]));
  put('reached', optionByText(t('reached'), `${acc[0].dst} port ${acc[0].port}`));
  put('source', optionByText(t('source'), src));
  const be = t('benign');
  if (be) keys.benign = { ids: be.options.filter((op) => { const who = op.text.split(':')[0]; return docs.has(who) && bySrc.has(who); }).map((op) => op.id) };
  const ap = t('activepassive');
  // A technique is active when it sends traffic to the target (probes, banner grabs, ICMP echo); otherwise passive.
  if (ap) keys.activepassive = { rows: Object.fromEntries((ap.rows ?? []).map((row) => [row.id, choiceByLabel(ap, /probes|banners|ICMP echo/.test(row.label) ? 'Active' : 'Passive') ?? '?'])) };
  // An internal unapproved scanner is a possibly compromised host to investigate; an external one is blocked at the edge.
  const rs = t('respond');
  if (rs) {
    const want = PRIV.test(src) ? 'investigate' : 'edge-block';
    const hit = rs.options.filter((op) => RESPOND_WORDING.find(([re]) => re.test(op.text))?.[1] === want);
    if (rs.options.some((op) => !RESPOND_WORDING.some(([re]) => re.test(op.text)))) problems.push('respond: an option does not read as a known step');
    put('respond', hit.length === 1 ? hit[0].id : undefined);
  }
  const pc = t('pcap');
  if (pc) {
    const C = seg.artifacts.find((a) => a.id === 'C')!;
    const flow = C.lines.flatMap((l) => { const m = /IP (\S+)\.\d+ > (\S+)\.\d+: Flags \[([^\]]+)\].* length (\d+)/.exec(l); return m && (m[1] === src || m[2] === src) ? [{ fromScanner: m[1] === src, f: m[3], len: Number(m[4]) }] : []; });
    const open = flow.some((x) => !x.fromScanner && x.f === 'S.');
    const scannerAck = flow.some((x) => x.fromScanner && x.f === '.');
    const kind = flow.some((x) => x.len > 0) ? 'data' : !open ? 'closed' : scannerAck ? 'connect' : 'syn';
    put('pcap', optionByText(pc, PC[kind]));
  }
  return { keys, problems };
}

export const scanDetect: PbqTemplate<Facts> = {
  id: 'recon-scan', version: 6, topic: 'recon', domain: 'Security Operations', name: 'Port scan detection in firewall logs',
  concepts: ['scan-detection', 'packet-analysis', 'false-positive-triage', 'active-passive'],
  variants: ['vertical-external', 'horizontal-external', 'vertical-internal', 'horizontal-internal'], provides: [], accepts: [],
  drawFacts, build, solve,
};
