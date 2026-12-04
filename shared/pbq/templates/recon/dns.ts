/**
 * Recon 5: DNS zone transfers (objective 2.x reconnaissance and 1.x DNS log analysis: a full zone transfer hands a
 * client every name in a zone), three structures (review 3, phase 4):
 *  - corp: the transfer asks for the internal corporate zone.
 *  - lab: the transfer asks for the lab zone.
 *  - public: the transfer asks for the public zone.
 * Exhibit A is the authoritative server's query log (client, transport, name, type); Exhibit B is the firewall log in
 * front of the server (the size of each session tells whether the zone was sent or refused). The reference is the zone
 * and transfer register: the zones, the secondaries with the zones each may pull, the approved external assessment
 * with its window, and a retired secondary. The rule in the intro counts only zones in the register.
 * Facts (B-ledger): AXFR is a full zone transfer and runs over TCP only (RFC 1035 4.2.1, RFC 5936); servers should
 * restrict AXFR to specific clients (RFC 5936); IXFR is the incremental transfer secondaries use for changes (RFC 1995).
 * Kinds: plain (no entry lists the client; the server sent the zone or refused it), zone (a listed secondary pulls a
 * zone it is not listed for), window (the approved assessment outside its window), benign (BN-1/BN-3), and at L3 gap
 * (the firewall upload paused during the transfer: AN-1; the server's transfer log fills it, AN-2).
 * Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { DOC_NETS, ORGS, distinct } from '../../engines/pools';
import { drawBaseTime, dt, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Family = 'corp' | 'lab' | 'public';
type Kind = 'plain' | 'zone' | 'window' | 'benign' | 'gap';
interface Entry { entry: string; type: 'secondary' | 'approved test'; ip: string; zones: string[]; win?: [number, number] }

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; domain: string; base: number; span: number; offset: number;
  server: string;
  /** 0 the corporate zone, 1 the lab zone, 2 the public zone. */
  zones: string[];
  /** The zone the transfer asks for. */
  zone: string;
  /** 0 the client that asks for the transfer, 1 the client that sends ANY over UDP (near miss), then ordinary clients. */
  clients: string[];
  /** 0 the internal secondary (corp, lab), 1 the public secondary (public), 2 the approved external assessment. */
  entries: Entry[];
  retired: { ip: string; date: string };
  /** Minute of the transfer; whether the server sent the zone. */
  t0: number; sent: boolean;
  gap: boolean;
  refFirst: boolean;
}

const p2 = (n: number) => String(n).padStart(2, '0');
const mod = (m: number) => `${p2(Math.floor(m / 60))}:${p2(m % 60)}`;
const tod = (t: number) => Math.floor((t % 86_400_000) / 60_000);
const SENT_MIN = 10_000;
const LABELS = ['www', 'mail', 'vpn', 'portal', 'sso', 'files', 'intranet', 'wiki', 'git', 'build'];
const QTYPES = ['A', 'A', 'A', 'AAAA', 'MX', 'TXT', 'SRV'];

function drawKind(f: Rng, level: Level): Kind {
  if (level === 1) return f.chance(0.5) ? 'plain' : 'zone';
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['plain', 0.35], ['zone', 0.3], ['window', 0.25]]);
  return f.weighted<Kind>([['benign', 0.16], ['gap', 0.26], ['plain', 0.22], ['zone', 0.18], ['window', 0.18]]);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn = drawKind(f, level);
  const kind: Kind = core && drawn === 'benign' ? 'plain' : drawn;
  const [org, , domain] = f.pick(ORGS);
  const zones = [`corp.${domain}`, `lab.${domain}`, domain];
  const benignTest = kind === 'benign' && f.chance(0.4);
  // The zone follows the kind: a test pulls the public zone; the public secondary strays into an internal zone.
  const family: Family = kind === 'window' || benignTest ? 'public' : kind === 'zone' || kind === 'benign' ? f.pick<Family>(['corp', 'lab']) : f.pick<Family>(['corp', 'lab', 'public']);
  const zone = zones[family === 'corp' ? 0 : family === 'lab' ? 1 : 2];
  const H = level === 1 ? 5 : level === 2 ? 7 : 8;
  const inNet = f.pick(['10.20.30', '10.40.12', '172.16.8', '192.168.50']);
  const ext = f.shuffle([...DOC_NETS]);
  const server = `${inNet}.${f.int(2, 9)}`;
  const span = level === 1 ? 30 : level === 2 ? 45 : 60;
  const base = drawBaseTime(f);
  const t0 = Math.round(span * (0.35 + f.next() * 0.3));
  const aT = tod(base + t0 * MIN);
  const fl = (m: number) => Math.floor(m / 15) * 15;
  const ce = (m: number) => Math.ceil(m / 15) * 15;
  const testWin: [number, number] = kind === 'window' ? (() => { const e = fl(aT - f.int(10, 40)); return [e - f.int(4, 8) * 15, e] as [number, number]; })() : benignTest ? [fl(aT - f.int(20, 70)), ce(aT + f.int(20, 80))] : (() => { const s = f.pick([60, 120, 1260]); return [s, s + f.pick([90, 120])] as [number, number]; })();
  const ips = distinct(4, () => `${inNet}.${f.int(10, 250)}`).filter((x) => x !== server);
  const entries: Entry[] = [
    { entry: f.pick(['DR secondary', 'Data centre secondary']), type: 'secondary', ip: `${f.pick(['10.60.5', '172.18.22'])}.${f.int(2, 30)}`, zones: [zones[0], zones[1]] },
    { entry: f.pick(['Public secondary', 'Edge secondary']), type: 'secondary', ip: `${ext[0]}.${f.int(2, 60)}`, zones: [zones[2]] },
    { entry: 'External DNS assessment', type: 'approved test', ip: `${ext[1]}.${f.int(61, 120)}`, zones: [zones[2]], win: testWin },
  ];
  const other = [...distinct(2, () => `${ext[2]}.${f.int(2, 250)}`), ...ips];
  const c0 = kind === 'zone' ? entries[1].ip : kind === 'window' || benignTest ? entries[2].ip : kind === 'benign' ? entries[0].ip : other[0];
  const clients = [c0, other[1], ...ips.slice(0, H - 2)];
  const sent = kind === 'plain' && level >= 2 ? !f.chance(0.4) : true;
  return {
    family, kind, level, org, domain, base, span, offset: level === 3 ? f.pick([60, 120, -300, -240, 330]) : 0,
    server, zones, zone, clients, entries, retired: { ip: `${f.pick(['10.60.5', '172.18.22'])}.${f.int(31, 60)}`, date: `2024-${p2(f.int(1, 12))}-${p2(f.int(1, 28))}` },
    t0, sent, gap: kind === 'gap', refFirst: level >= 2 && f.chance(0.25),
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface ARow { t: number; seq: number; c: number | 's0' | 's1'; ip: string; proto: string; qname: string; qtype: string; tag: 'xfer' | 'soa' | 'near' | 'ixfr' | 'noise' }
interface BRow { t: number; seq: number; ip: string | null; cols: string[]; tag: 'xfer' | 'soa' | 'ixfr' | 'noise' | 'pause' }
interface Built { A: Artifact; B: Artifact; R: Artifact; aRows: ARow[]; bRows: BRow[]; rLine: (p: (c: string[]) => boolean) => number[] }

function exhibits(fa: Facts, n: Rng): Built {
  const at = (m: number) => fa.base + m * MIN;
  const T0 = at(fa.t0) + n.int(1, 50) * SEC;
  let seq = 0;
  const between = (a: number, b: number) => a + n.int(0, Math.max(0, Math.floor((b - a) / SEC))) * SEC;
  const awayFrom = (lo: number, hi: number, a: number, b: number) => {
    const before = a - lo; const after = hi - b;
    return after > 0 && (before <= 0 || n.chance(after / (before + after))) ? between(b, hi) : between(lo, Math.max(lo, a));
  };
  const [s0, s1] = fa.entries;
  const sub = n.shuffle(LABELS);
  const name = (z: string, i: number) => `${sub[i % sub.length]}.${z}`;
  const aRows: ARow[] = [];
  const aRow = (t: number, c: ARow['c'], ip: string, proto: string, qname: string, qtype: string, tag: ARow['tag']) => aRows.push({ t, seq: seq++, c, ip, proto, qname, qtype, tag });
  // The transfer: the client reads the SOA over UDP, then asks for the whole zone over TCP.
  aRow(T0 - n.int(2, 9) * SEC, 0, fa.clients[0], 'UDP', fa.zone, 'SOA', 'soa');
  aRow(T0, 0, fa.clients[0], 'TCP', fa.zone, 'AXFR', 'xfer');
  // The near miss: an outside client that sends ANY for the same zone over UDP (no transfer).
  const nearN = 3;
  for (let i = 0; i < nearN; i++) aRow(between(at(1), at(fa.span - 1)), 1, fa.clients[1], 'UDP', i === 0 ? fa.zone : name(fa.zone, i), 'ANY', 'near');
  // The secondaries keep their zones current with SOA checks and incremental transfers.
  const ixfrN = fa.level === 1 ? 1 : 2;
  for (const [k, s] of [['s0', s0], ['s1', s1]] as const) {
    if (s.ip === fa.clients[0]) continue;
    for (let i = 0; i < ixfrN; i++) {
      const z = s.zones[i % s.zones.length];
      const t = between(at(0), at(fa.span));
      aRow(t, k, s.ip, 'UDP', z, 'SOA', 'ixfr');
      aRow(t + n.int(1, 4) * SEC, k, s.ip, 'TCP', z, 'IXFR', 'ixfr');
    }
  }
  const goalA = fa.level === 1 ? n.int(16, 20) : fa.level === 2 ? n.int(33, 40) : n.int(48, 56);
  const per = Math.max(fa.level === 1 ? 3 : 2, Math.floor((goalA - aRows.length) / (fa.clients.length - 2)));
  const addA = (c: number) => {
    const t = c === 0 ? awayFrom(at(0), at(fa.span), T0 - 10 * MIN, T0 + 6 * MIN) : between(at(0), at(fa.span));
    const z = n.pick(fa.zones.slice(0, c >= 2 ? 3 : 3));
    aRow(t, c, fa.clients[c], 'UDP', name(z, n.int(0, 9)), n.pick(QTYPES), 'noise');
  };
  for (let c = 2; c < fa.clients.length; c++) for (let i = 0; i < per + n.int(0, 1); i++) addA(c);
  if (fa.kind === 'plain' || fa.kind === 'gap') addA(0);
  while (aRows.length < goalA) addA(n.int(2, fa.clients.length - 1));
  aRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table', title: `DNS query log, authoritative server ${fa.server} (times UTC)`, source: 'DNS server export',
    lines: table(['time', 'client', 'proto', 'qname', 'qtype'], aRows.map((x) => [dt(x.t), x.ip, x.proto, x.qname, x.qtype])) };

  // Exhibit B: the firewall in front of the server, one row per session, with the bytes the server returned.
  const B0: BRow[] = [];
  const bRow = (t: number, ip: string, proto: string, bytes: number, tag: BRow['tag']) => B0.push({ t: t + n.int(0, 1) * SEC, seq: seq++, ip, cols: [ip, fa.server, '53', proto, 'allow', String(bytes)], tag });
  for (const x of aRows) {
    if (x.tag === 'xfer') bRow(x.t, x.ip, 'TCP', fa.sent ? n.int(18, 240) * 1000 + n.int(1, 999) : n.int(96, 180), 'xfer');
    else if (x.tag === 'soa' && x.c === 0) bRow(x.t, x.ip, 'UDP', n.int(110, 190), 'soa');
    else if (x.tag === 'ixfr' && x.proto === 'TCP') bRow(x.t, x.ip, 'TCP', n.chance(0.5) ? n.int(1200, 9800) : n.int(12, 60) * 1000 + n.int(1, 999), 'ixfr');
  }
  const goalB = fa.level === 1 ? n.int(11, 13) : fa.level === 2 ? n.int(22, 27) : n.int(30, 36);
  const udp = n.shuffle(aRows.filter((x) => x.proto === 'UDP' && x.tag !== 'soa' && x.tag !== 'ixfr'));
  udp.sort((a, b) => (a.tag === 'near' ? 0 : 1) - (b.tag === 'near' ? 0 : 1));
  for (const x of udp) { if (B0.length >= goalB) break; bRow(x.t, x.ip, 'UDP', n.int(90, 640), 'noise'); }
  let bRows = B0;
  const xfer = B0.find((x) => x.tag === 'xfer')!;
  if (fa.gap) {
    const ps = xfer.t - n.int(60, 200) * SEC; const pe = xfer.t + n.int(30, 150) * SEC;
    bRows = B0.filter((x) => x.t < ps || x.t > pe);
    const mk = (t: number, text: string): BRow => ({ t, seq: seq++, ip: null, cols: ['-', '-', '-', '-', text, '-'], tag: 'pause' });
    bRows.push(mk(ps, '[log] upload paused'), mk(pe, '[log] upload resumed'));
  }
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zoneTxt = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmt = (t: number) => (off ? iso(t, off) : dt(t));
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const B: Artifact = { id: logId, kind: 'table', title: `Firewall sessions to the DNS server (${zoneTxt})`, source: 'Firewall log export',
    lines: table(['time', 'src', 'dst', 'dport', 'proto', 'action', 'bytes'], bRows.map((x) => [fmt(x.t), ...x.cols])) };

  const rows = [
    ...fa.zones.map((z, i) => [['Corporate zone', 'Lab zone', 'Public zone'][i], 'zone', fa.server, z, 'AXFR to listed entries only', '-']),
    ...fa.entries.map((e) => [e.entry, e.type, e.ip, e.zones.join(', '), e.type === 'secondary' ? 'AXFR and IXFR over TCP' : 'one AXFR test per day', e.win ? `daily ${mod(e.win[0])}-${mod(e.win[1])}` : '-']),
    ['Old DR secondary', `retired ${fa.retired.date}`, fa.retired.ip, '-', 'decommissioned', '-'],
  ];
  const R = referenceExhibit({ id: refId, title: 'DNS zone and transfer register (windows UTC)', source: 'DNS team register', columns: ['Entry', 'Type', 'Address', 'Zones', 'Detail', 'Window'], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, B, R, aRows, bRows, rLine };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  leaked: 'No entry approves the client, and the server sent it the whole zone',
  probe: 'No entry approves the client, and the server refused: a failed probe',
  unscoped: 'A listed address, but outside its listed zones or its daily window',
  approved: 'A listed address pulling a listed zone, inside any window it has',
  unknown: 'No entry approves the client; whether the zone left is not known',
  retired: 'A retired secondary: the register says this address no longer serves',
  noise: 'Routine replication: the secondaries pull zone changes all day long',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  in: 'A listed address, asking for one of its zones, inside any window it has',
  none: 'No secondary or approved test entry in the register lists the client',
  zone: 'A listed secondary, but the zone it asked for is not one of its zones',
  window: 'The approved test address, but the request fell outside its window',
  retired: 'The client is the address the register lists as a retired secondary',
  unlisted: 'The client asked for a zone that the register does not list at all',
} as const;
type ScopeId = keyof typeof SCOPE;

const FOLLOW = {
  sent: 'The server returned a large TCP session: it sent the whole zone',
  refused: 'The TCP session carried only a short answer: the server refused',
  gap: 'The firewall log paused around the request, so the result is unknown',
  none: 'The firewall shows no session at all from that client at that time',
  udp: 'The request went over UDP, so the server could not send the zone',
  denied: 'The firewall denied the TCP session before it reached the server',
} as const;
type FollowId = keyof typeof FOLLOW;

const GAP_FILL = 'Pull the DNS server’s own zone transfer log for the paused period';
const GAP_OTHER = {
  close: 'Close it as benign: no session during the pause means none happened',
  contain: 'Block the whole external range now: a paused log proves tampering',
  wait: 'Wait for the next transfer request from that client before deciding',
  tune: 'Add the client to the register as a secondary so that the alert stops',
  reread: 'Read the size of the transfer from Exhibit A, which records it',
} as const;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the register entry, and tune the rule for it' },
  { id: 'escalate-contain', text: 'Escalate as an incident: block the client and restrict zone transfers' },
  { id: 'close-no-note', text: 'Close the alert without a note, because zone data is not a secret' },
  { id: 'disable-rule', text: 'Disable the detection rule, because zone transfers are routine work' },
  { id: 'suppress-host', text: 'Suppress all alerts about the DNS server for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for a second transfer before acting' },
];
const NEXT_WHY: Record<string, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the register entry covers the client, the zone and any window; record it and tune the rule for that entry only.' : 'Violates BN-3: nothing approves this transfer within its scope, so closing it would dismiss a live finding.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: a listed client pulling a listed zone is approved work; blocking it breaks replication or the test and fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): nothing approves this transfer, so block the client and restrict transfers to the listed entries.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the register entry recorded.' : 'Violates BN-3: a zone lists every host name an attacker would want; it is reconnaissance data.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the listed entry; disabling the rule hides the next unapproved transfer.' : 'Violates BN-5: this transfer is a true finding; disabling the rule would hide it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every alert about the server hides unrelated activity; exclude only the approved entry.' : 'Violates BN-5: suppressing the server hides a client that is still pulling zones.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains the transfer; waiting adds nothing.' : 'Violates BN-3: the zone request is already outside any approval; waiting leaves transfers open.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-fire-no', text: `Fired the rule; not a listed client in Exhibit ${r}` },
  { id: 'cl-fire-yes', text: `Fired the rule; a listed client in Exhibit ${r}` },
  { id: 'cl-quiet-yes', text: `Did not fire the rule; a listed client in Exhibit ${r}` },
  { id: 'cl-quiet-no', text: `Did not fire the rule; not a listed client in Exhibit ${r}` },
];

const RULE = (r: string) => `rule DNS-7 fires when a client requests a full zone transfer (AXFR) of a zone in Exhibit ${r}`;
const INTROS = [
  'The DNS server raised an alert: %RULE%. It fired once in the last hour.',
  'A DNS alert needs triage: %RULE%; it fired on one client.',
  'Your shift starts with one open DNS alert: %RULE%.',
  'The DNS team asks for a second opinion on an alert: %RULE%.',
];
const CONTEXTS = [
  '%ORG% allows zone transfers only to the entries in its register. Exhibit %R% is authoritative and complete: a client, zone or window not listed is not approved.',
  '%ORG% treats its zone data as internal. Exhibit %R% is the authoritative, complete register of its zones, the secondaries and what each may pull.',
  'At %ORG%, the DNS team keeps the zone and transfer register (Exhibit %R%) authoritative and complete; anything outside an entry’s scope is not approved.',
];
const TITLES = ['Zone transfer alert', 'DNS-7 alert: AXFR request', 'Full zone transfer from the DNS server', 'AXFR: approved secondary or not?'];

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
  const c0 = fa.clients[0];
  const E = fa.entries.find((e) => e.ip === c0);
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const aLine = (pred: (x: ARow) => boolean) => aRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const xferA = aLine((x) => x.tag === 'xfer');
  const soaA = aLine((x) => x.tag === 'soa');
  const nearA = aLine((x) => x.tag === 'near').slice(0, 2);
  const ixfrA = aLine((x) => x.tag === 'ixfr' && x.proto === 'TCP').slice(0, 2);
  const xferB = bLine((x) => x.tag === 'xfer');
  const pauseB = bLine((x) => x.tag === 'pause');
  const xRow = bRows.find((x) => x.tag === 'xfer');
  const bytes = xRow ? xRow.cols[5] : '';
  const zoneRef = X.rLine((c) => c[1] === 'zone' && c[3] === fa.zone);
  const listRef = X.rLine((c) => c[1] === 'secondary' || c[1] === 'approved test');
  const entryRef = X.rLine((c) => c[2] === c0);
  const winTxt = (e: Entry) => (e.win ? `daily ${mod(e.win[0])}-${mod(e.win[1])}` : '');
  const listedIps = fa.entries.map((e) => e.ip);
  const notListed = `Exhibit ${RI} lists ${listedIps.join(', ')} for transfers; ${c0} is not one of them`;
  const scopeWhy = kind === 'zone' ? `${c0} is the ${E!.entry}, listed for ${E!.zones.join(', ')} only, and it asked for ${fa.zone}`
    : kind === 'window' ? `${c0} is the approved assessment, but only ${winTxt(E!)} UTC, and the request came after that window` : '';
  const sentTxt = fa.sent ? `the TCP session returned ${bytes} bytes, the whole zone` : `the TCP session returned only ${bytes} bytes, a refusal`;
  const tag = { topic: 'recon' as const };
  const tasks: Task[] = [];

  // 1. verdict (anchor)
  const vKey: VerdictId = kind === 'plain' ? (fa.sent ? 'leaked' : 'probe') : kind === 'zone' || kind === 'window' ? 'unscoped' : benign ? 'approved' : 'unknown';
  const vWhy: Record<VerdictId, string> = {
    leaked: vKey === 'leaked' ? `Correct (BN-3): ${notListed}, and ${sentTxt}.` : vKey === 'probe' ? `Exhibit ${BI} shows only ${bytes} bytes back: the server refused the zone.` : vKey === 'unknown' ? `Exhibit ${BI} paused around the request, so nothing shows the zone was sent.` : `${c0} is listed in Exhibit ${RI} as the ${E!.entry}.`,
    probe: vKey === 'probe' ? `Correct (BN-3): ${notListed}, and ${sentTxt}.` : vKey === 'leaked' ? `Exhibit ${BI} shows ${bytes} bytes back: the server sent the zone.` : vKey === 'unknown' ? `Exhibit ${BI} paused around the request, so nothing shows a refusal.` : `Exhibit ${RI} has an entry for ${c0}, so it is not an unlisted client.`,
    unscoped: vKey === 'unscoped' ? `Correct (BN-5): ${scopeWhy}.` : E ? `${fa.zone} is one of the zones the ${E.entry} lists${E.win ? ', and the request falls inside its window' : ''}.` : 'No entry lists the client, so there is no entry whose scope the request could fall outside.',
    approved: vKey === 'approved' ? `Correct (BN-1, BN-3): ${c0} is the ${E!.entry}, ${fa.zone} is one of its zones${E!.win ? `, the request falls in its ${winTxt(E!)} UTC window` : ''}, and nothing else followed.` : E ? `The approval does not cover this request: ${scopeWhy}.` : `${c0} is in no entry, so nothing approves the transfer.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${notListed}, but Exhibit ${BI} paused around the request and resumed after it, so whether the zone was sent is unknown.` : `Exhibit ${BI} has no pause around the request; its session row shows the result.`,
    retired: `The retired entry is ${fa.retired.ip}, not ${c0}.`,
    noise: `The secondaries use SOA checks and IXFR; ${c0} asked for a full AXFR.`,
  };
  const vPl: VerdictId = benign ? 'unscoped' : vKey === 'unscoped' ? 'approved' : vKey === 'leaked' ? 'probe' : vKey === 'probe' ? 'leaked' : 'leaked';
  const vRest: VerdictId[] = [vPl, ...n.shuffle((Object.keys(VERDICT) as VerdictId[]).filter((x) => x !== vKey && x !== vPl))];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'zone-transfer',
    prompt: 'Correlate the exhibits. What is the best-supported verdict for this alert?',
    options: cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] })), correct: `v-${vKey}`,
    rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    reason: vKey === 'leaked' || vKey === 'probe' ? `${c0} asked for an AXFR of ${fa.zone}. ${notListed}; in Exhibit ${BI}, ${sentTxt}.`
      : vKey === 'unscoped' ? `${c0} asked for an AXFR of ${fa.zone}. ${scopeWhy[0].toUpperCase()}${scopeWhy.slice(1)}. An approval covers only its stated scope (BN-5).`
        : vKey === 'approved' ? `${c0} is the ${E!.entry} in Exhibit ${RI}, ${fa.zone} is one of its zones${E!.win ? `, and the request falls in its ${winTxt(E!)} UTC window` : ''}. A listed transfer inside its scope is a false positive for this rule.`
          : `${c0} asked for an AXFR of ${fa.zone}, and ${notListed}. The firewall log paused around the request and resumed after it, so whether the zone left cannot be read from it: report a gap.`,
    takeaway: 'A zone transfer is benign only when the register lists the client, the zone and any window; the session size shows whether the zone left.',
    hints: [`Find the AXFR in Exhibit A and look the client up in Exhibit ${RI}.`, `Then read the matching TCP session in Exhibit ${BI}.`],
    evidence: [ev('A', xferA), ev(BI, gapK ? pauseB : xferB), ev(RI, [...new Set([...(E ? entryRef : listRef), ...zoneRef])].sort((a, b) => a - b))],
    plausible: [`v-${vPl}`] }, o));

  // 2. gap (L3 gap anchor 2)
  if (gapK) {
    const opts: Opt[] = [
      { id: 'g-fill', text: GAP_FILL, why: 'Correct (AN-2): the server’s transfer log records each outgoing transfer and whether it completed, independently of the firewall upload.' },
      { id: 'g-close', text: GAP_OTHER.close, why: 'Violates AN-1: no rows while the log was paused means nothing was collected, not that nothing happened.' },
      { id: 'g-contain', text: GAP_OTHER.contain, why: 'Violates AN-3: nothing shows who or what paused the upload; the most alarming explanation is not evidence.' },
      { id: 'g-wait', text: GAP_OTHER.wait, why: 'Violates AN-2: the gap can be filled now from an independent source; waiting leaves it open.' },
      { id: 'g-tune', text: GAP_OTHER.tune, why: `Violates BN-2: ${c0} is in no entry; listing it to silence the alert approves an unknown client.` },
      { id: 'g-reread', text: GAP_OTHER.reread, why: 'Exhibit A records the request only: client, transport, name and type, with no size or result.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `Exhibit ${BI} paused around the transfer request. What should the analyst do before deciding the alert?`,
      options: cap(opts[0], opts.slice(1), 4), correct: 'g-fill',
      reason: `The rows where Exhibit ${BI} paused and resumed${fa.offset ? ' (convert its local times to UTC)' : ''} span the AXFR from ${c0} in Exhibit A. Whether the server sent the zone is unknown; fill it from a source that recorded the same period.`,
      takeaway: 'Missing events during an outage are unknown, not absent; fill the gap from an independent source.',
      hints: [`Find the paused and resumed rows in Exhibit ${BI} and convert them to UTC.`, 'Which other source records the result of each transfer?'],
      evidence: [ev('A', xferA), ev(BI, pauseB)], plausible: ['g-close', 'g-contain'] }, o));
  }

  // 3. source
  const isListed = (ip: string) => listedIps.includes(ip);
  const secs = fa.entries.slice(0, 2).map((e) => e.ip).filter((ip) => ip !== c0);
  const clIps = [c0, fa.clients[1], ...secs.slice(0, level === 1 ? 1 : 2), ...n.shuffle(fa.clients.slice(2))].slice(0, level === 1 ? 4 : level === 2 ? 5 : 6);
  {
    const pool = [0, 1, ...n.shuffle(fa.clients.map((_, i) => i).slice(2))];
    const why = (i: number) => i === 0 ? `Correct: ${c0} asked for an AXFR of ${fa.zone} over TCP.`
      : i === 1 ? `${fa.clients[1]} sent ANY queries over UDP: noisy, but not a zone transfer.`
        : `${fa.clients[i]} sent ordinary lookups only.`;
    const secIx = secs;
    const ips = [...clIps, ...pool.map((i) => fa.clients[i]).filter((ip) => !clIps.includes(ip))].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'source', exhibitRefs: ['A', RI], concept: 'zone-transfer',
      prompt: 'Apply the rule in the scenario to Exhibit A. Which client address fired it?',
      options: ips.map((ip, i) => ({ id: i === 0 ? 's-key' : `s-${i}`, text: ip, why: i === 0 ? why(0) : ip === fa.clients[1] ? why(1) : secIx.includes(ip) ? `${ip} sent SOA checks and IXFR, the incremental transfer, not AXFR.` : why(pool[i] ?? 2) })), correct: 's-key',
      reason: `Only ${c0} asked for an AXFR of ${fa.zone}, a zone in Exhibit ${RI}; ${fa.clients[1]} sent ANY over UDP and the secondaries asked for IXFR.`,
      takeaway: 'AXFR is the full transfer and runs over TCP; IXFR carries changes only, and ANY is a query, not a transfer.',
      hints: [`Note the zones in Exhibit ${RI}.`, 'In Exhibit A, find the client that asked for AXFR, not IXFR or ANY.'],
      evidence: [ev('A', [...xferA, ...nearA, ...ixfrA].sort((a, b) => a - b)), ev(RI, zoneRef)], plausible: ['s-1'] }, o));
  }

  // 4. scope
  const sKey: ScopeId = kind === 'plain' || gapK ? 'none' : kind === 'zone' ? 'zone' : kind === 'window' ? 'window' : 'in';
  const sWhy: Record<ScopeId, string> = {
    in: sKey === 'in' ? `Correct: ${c0} is the ${E!.entry}, and ${fa.zone} is one of its zones${E!.win ? ', inside its window' : ''}.` : sKey === 'none' ? `No entry lists ${c0}.` : `${scopeWhy}.`,
    none: sKey === 'none' ? `Correct: ${notListed}.` : `Exhibit ${RI} lists ${c0} as the ${E!.entry}.`,
    zone: sKey === 'zone' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? `${c0} is not a listed secondary, so it has no zones to check.` : E!.type === 'secondary' ? `${fa.zone} is one of the ${E!.entry}’s zones.` : `${c0} is the approved test, not a secondary.`,
    window: sKey === 'window' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? `${c0} is not the approved test address, so there is no window to check.` : E!.win ? `The request falls inside the ${winTxt(E!)} UTC window.` : `The ${E!.entry} has no window; only the assessment entry does.`,
    retired: `The retired entry is ${fa.retired.ip}, not ${c0}.`,
    unlisted: `Exhibit ${RI} lists ${fa.zone} as a zone.`,
  };
  const sRest = (['in', 'zone', 'window', 'none', 'retired', 'unlisted'] as ScopeId[]).filter((x) => x !== sKey);
  tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', RI], concept: 'zone-transfer', rules: ['BN-3', 'BN-5'],
    prompt: `Use Exhibit ${RI}. Which statement about this alert is accurate?`,
    options: cap(sKey, sRest, 4).map((id) => ({ id: `sc-${id}`, text: SCOPE[id], why: sWhy[id] })), correct: `sc-${sKey}`,
    reason: `Exhibit ${RI} is authoritative and complete. ${sKey === 'none' ? `${c0} appears in no secondary or test row of it, so nothing approves its transfer.` : sKey === 'zone' ? `The ${E!.entry} row lists ${c0} for ${E!.zones.join(', ')}; the AXFR in Exhibit A asks for ${fa.zone}.` : sKey === 'window' ? `The assessment row allows ${c0} ${winTxt(E!)} UTC; the AXFR in Exhibit A comes after that window closes.` : `The ${E!.entry} row lists ${c0} for ${E!.zones.join(', ')}${E!.win ? ` ${winTxt(E!)} UTC` : ''}, which covers the AXFR in Exhibit A.`}`,
    takeaway: 'An approval covers one client, its listed zones and any window it has; check all three.',
    hints: ['Read the client, the zone and the time of the AXFR.', `Find the client in Exhibit ${RI}, then compare its zones and window.`],
    evidence: [ev('A', xferA), ev(RI, [...new Set([...(sKey === 'none' ? listRef : entryRef), ...zoneRef])].sort((a, b) => a - b))], plausible: [sKey === 'in' ? 'sc-zone' : sKey === 'none' ? 'sc-retired' : 'sc-in'] }, o));

  // 5. trace
  if (!gapK) {
    const tm = (x: BRow) => cells(B.lines[bRows.indexOf(x) + 2])[0];
    const key = tm(xRow!);
    const soaRow = bRows.find((x) => x.tag === 'soa');
    const tcp = n.shuffle(bRows.filter((x) => x.tag === 'ixfr'));
    const near = n.shuffle(bRows.filter((x) => x.ip === fa.clients[1]));
    const others = n.shuffle(bRows.filter((x) => x.tag === 'noise' && x.ip !== fa.clients[1]));
    const pool = [...new Set([...(soaRow ? [soaRow] : []), ...tcp.slice(0, 1), ...near.slice(0, 1), ...n.shuffle([...tcp.slice(1), ...others])].map(tm))].filter((t) => t !== key);
    const tWhy = (t: string) => t === key ? `Correct: the TCP session from ${c0} at the time of the AXFR in Exhibit A${fa.offset ? ', after converting to UTC' : ''}.`
      : soaRow && t === tm(soaRow) ? `That is the UDP session for the SOA query just before the transfer.`
        : (() => { const x = bRows.find((y) => tm(y) === t)!; return x.tag === 'ixfr' ? `The ${t} session is an IXFR from the secondary ${x.ip}.` : `The ${t} session is from ${x.ip}, not the AXFR client.`; })();
    tasks.push(single({ ...tag, id: 'trace', exhibitRefs: ['A', BI], concept: 'log-correlation',
      prompt: `Join Exhibit A to Exhibit ${BI}. At what time does Exhibit ${BI} record the session that carried the AXFR?`,
      options: cap(key, pool, 4).map((t, i) => ({ id: i === 0 ? 't-key' : `t-${i}`, text: t, why: tWhy(t) })), correct: 't-key',
      reason: `Exhibit A gives the client and the time of the AXFR; the TCP row for ${c0} at that time in Exhibit ${BI}${fa.offset ? ' (in local time)' : ''} is at ${key}.`,
      takeaway: 'Join on the client, the transport and the time together; the SOA answer just before it is a different session.',
      hints: ['Note the client and the time of the AXFR in Exhibit A.', `Find the TCP session from that client at that time in Exhibit ${BI}${fa.offset ? ', converting its local time' : ''}.`],
      evidence: [ev('A', xferA), ev(BI, xferB)], plausible: soaRow ? ['t-1'] : [] }, o));
  }

  // 6. follow
  const fKey: FollowId = gapK ? 'gap' : fa.sent ? 'sent' : 'refused';
  const fWhy: Record<FollowId, string> = {
    sent: fKey === 'sent' ? `Correct: ${sentTxt}.` : fKey === 'gap' ? `Exhibit ${BI} paused around the request, so no session size is recorded.` : `The session from ${c0} returned only ${bytes} bytes; a zone is far larger.`,
    refused: fKey === 'refused' ? `Correct: ${sentTxt}.` : fKey === 'gap' ? 'A refusal is not recorded either; the session is missing.' : `The session from ${c0} returned ${bytes} bytes, far more than a refusal.`,
    gap: fKey === 'gap' ? `Correct (AN-1): the paused and resumed rows in Exhibit ${BI} span the AXFR.` : `Exhibit ${BI} has no pause around the request.`,
    none: gapK ? 'No row is not the same as no session: the log was paused.' : `Exhibit ${BI} has a TCP session from ${c0} at that time.`,
    udp: `Exhibit A shows the AXFR over TCP; zone transfers do not run over UDP.`,
    denied: gapK ? 'Nothing during the pause is recorded, allowed or denied.' : `The session from ${c0} shows allow.`,
  };
  const fRest = (['sent', 'refused', 'gap', 'none', 'udp', 'denied'] as FollowId[]).filter((x) => x !== fKey);
  const fPl: FollowId = fKey === 'sent' ? 'refused' : 'sent';
  tasks.push(single({ ...tag, id: 'follow', exhibitRefs: ['A', BI], concept: 'zone-transfer', rules: gapK ? ['AN-1'] : ['BN-3'],
    prompt: `What does Exhibit ${BI} show about the result of the AXFR?`,
    options: cap(fKey, [fPl, ...n.shuffle(fRest.filter((x) => x !== fPl))], 4).map((id) => ({ id: `f-${id}`, text: FOLLOW[id], why: fWhy[id] })), correct: `f-${fKey}`,
    reason: gapK ? `Exhibit ${BI} paused around the AXFR from ${c0} and resumed only after it, so the result is a collection gap (AN-1).`
      : `The TCP row for ${c0} at the time of the AXFR shows ${bytes} bytes back: ${fa.sent ? 'a whole zone, not a short refusal' : 'a short refusal, not a zone'}.`,
    takeaway: 'The query log shows what was asked; the session size shows what the server gave.',
    hints: [`Find the TCP session from the client at the time of the AXFR in Exhibit ${BI}.`, 'Compare its size with the short answers around it.'],
    evidence: [ev('A', xferA), ev(BI, gapK ? pauseB : xferB)], plausible: [`f-${fPl}`] }, o));

  // 7. disposition
  if (!gapK) {
    const d = bestDisposition(NEXT.map((x) => x.id), { benign });
    const shown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication',
      prompt: `Use the exhibits and Exhibit ${RI}. What should the analyst do with this alert?`, options: shown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) })), correct: `n-${d.best}`,
      rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
      reason: benign ? `The ${E!.entry} entry covers ${c0} and ${fa.zone}${E!.win ? ' in its window' : ''}: close as a false positive with that entry as the reason, and tune the rule for that entry only.`
        : `${kind === 'plain' ? notListed : scopeWhy}. Nothing in the register covers the transfer, so escalate it: block the client and restrict transfers to the listed entries.`,
      takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'An unapproved zone transfer is escalated and the server’s transfer list tightened, not tuned away.',
      hints: [`Decide first whether Exhibit ${RI} covers the transfer in its scope.`, 'Which option follows the triage rules for that verdict?'],
      evidence: [ev('A', xferA), ev(RI, [...new Set([...(E ? entryRef : listRef), ...zoneRef])].sort((a, b) => a - b))], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));
  }

  // 8. classify clients
  const firstA = (ip: string) => aLine((x) => x.ip === ip && (ip === c0 ? x.tag === 'xfer' : true))[0];
  const clWhy = (ip: string) => `${ip} ${ip === c0 ? 'asked for an AXFR' : ip === fa.clients[1] ? 'sent ANY over UDP only' : secs.includes(ip) ? 'asked for IXFR only' : 'sent lookups only'}; ${isListed(ip) ? `Exhibit ${RI} lists it` : 'no entry lists it'}.`;
  const clRef = X.rLine((c) => (c[1] === 'secondary' || c[1] === 'approved test') && clIps.includes(c[2]));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', RI], concept: 'zone-transfer',
    prompt: `Classify each client: did it fire the rule (Exhibit A), and is it a listed secondary or test in Exhibit ${RI}?`, choices: CLASS_CHOICES(RI),
    rows: clIps.map((ip, i) => ({ id: `row-${i}`, label: ip, correct: ip === c0 ? (isListed(ip) ? 'cl-fire-yes' : 'cl-fire-no') : isListed(ip) ? 'cl-quiet-yes' : 'cl-quiet-no', why: clWhy(ip) })),
    reason: `Firing is about an AXFR of a listed zone; being listed is a separate question, and the zones and window still decide approval. ${isListed(c0) ? 'Here the client is listed in the register.' : 'Here the client is in no entry, which is what makes it the finding.'}`,
    takeaway: 'Two separate questions: does it meet the rule, and is the client approved for transfers?',
    hints: [`Find the AXFR requests in Exhibit A for zones in Exhibit ${RI}.`, `Look each client up in Exhibit ${RI}.`],
    evidence: [ev('A', clIps.map(firstA).filter((x) => x !== undefined)), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-quiet-no'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%RULE%/g, RULE(RI)).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = benign ? `${c0} is the ${E!.entry} and ${fa.zone} is one of its zones: a false positive.`
    : gapK ? `${c0} is in no entry; the firewall log paused around its AXFR, so whether the zone left is unknown until the transfer log fills the gap.`
      : kind === 'plain' ? `${c0} is in no entry and asked for an AXFR of ${fa.zone}; ${fa.sent ? 'the server sent the zone' : 'the server refused it'}.`
        : `${c0} is listed, but the transfer fell outside its ${kind === 'zone' ? 'zones' : 'window'}: not approved.`;
  return {
    templateId: 'recon-dns', title: ph.pick(TITLES), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS)),
    variant: `${fa.family}-${kind}`, artifacts: fa.refFirst ? [A, R, B] : [A, B, R], tasks,
    walkthrough: [
      { text: `Find the AXFR in Exhibit A: only ${c0} asked for a full transfer of ${fa.zone}; the secondaries asked for IXFR and ${fa.clients[1]} sent ANY over UDP.`, evidenceRefs: [ev('A', xferA)] },
      { text: `Look ${c0} up in Exhibit ${RI}: ${kind === 'plain' || gapK ? 'no entry lists it' : kind === 'zone' ? 'its entry does not list that zone' : kind === 'window' ? 'its window ended before the request' : 'its entry covers the zone'}.`, evidenceRefs: entryRef.length ? [ev(RI, entryRef)] : undefined },
      { text: gapK ? `Exhibit ${BI} paused around the request: report the gap and fill it from the server's transfer log (AN-1, AN-2).` : `Exhibit ${BI} shows the result: ${sentTxt}.`, evidenceRefs: [ev(BI, gapK ? pauseB : xferB)] },
      { text: 'Common traps: an ANY query over UDP, incremental IXFR by the secondaries, a retired secondary, a secondary outside its zones, and the test outside its window.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined, verdict: verdictLine,
    },
    fingerprint: [`recon-dns:${fa.family}:${kind}`, c0, String(fa.base)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Zones'));
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('qtype'));
  const B = seg.artifacts.find((a) => a !== R && a !== A);
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 6);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  if (!/requests a full zone transfer \(AXFR\) of a zone in Exhibit/.test(seg.intro)) return { keys, problems: ['intro states no rule'] };
  const zones = rRows.filter((c) => c[1] === 'zone').map((c) => c[3]);
  const entries = rRows.filter((c) => c[1] === 'secondary' || c[1] === 'approved test').map((c) => {
    const w = /^daily (\d\d):(\d\d)-(\d\d):(\d\d)$/.exec(c[5]);
    return { ip: c[2], zones: c[3].split(/,\s*/), win: w ? [+w[1] * 60 + +w[2], +w[3] * 60 + +w[4]] as [number, number] : null };
  });
  const ah = cells(A.lines[0]);
  const aRows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(`${c[0].replace(' ', 'T')}Z`)!, ip: c[ah.indexOf('client')], proto: c[ah.indexOf('proto')], qname: c[ah.indexOf('qname')], qtype: c[ah.indexOf('qtype')] }));
  const firing = aRows.filter((x) => x.qtype === 'AXFR' && zones.includes(x.qname));
  if (firing.length !== 1) return { keys, problems: [`expected one AXFR of a listed zone, found ${firing.length}`] };
  const X = firing[0]; const ip0 = X.ip; const T = X.t;
  const bh = cells(B.lines[0]);
  const bRows = B.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, c }));
  const pauses = bRows.filter((x) => /paused|resumed/.test(x.c[bh.indexOf('action')] ?? ''));
  const ps = pauses.length === 2 ? [pauses[0].t, pauses[1].t] : null;
  const gap = !!ps && ps[0] <= T && ps[1] >= T;
  const sess = bRows.filter((x) => !pauses.includes(x) && x.c[bh.indexOf('src')] === ip0 && x.c[bh.indexOf('proto')] === 'TCP' && Math.abs(x.t - T) <= 2 * SEC);
  if (!gap && sess.length !== 1) problems.push(`trace: ${sess.length} TCP sessions at the AXFR`);
  const bytes = sess.length === 1 ? sess[0].c[bh.indexOf('bytes')] : '';
  const sent = Number(bytes) >= SENT_MIN;
  const E = entries.find((e) => e.ip === ip0);
  const inZone = !!E && E.zones.includes(X.qname);
  const inWin = !!E && (!E.win || (tod(T) >= E.win[0] && tod(T) <= E.win[1]));
  const vId: VerdictId = !E ? (gap ? 'unknown' : sent ? 'leaked' : 'probe') : !inZone || !inWin ? 'unscoped' : 'approved';
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  byText('source', ip0);
  byText('scope', SCOPE[!E ? 'none' : !inZone ? 'zone' : !inWin ? 'window' : 'in']);
  if (seg.tasks.some((x) => x.id === 'trace') && sess.length === 1) byText('trace', sess[0].c[0]);
  byText('follow', FOLLOW[gap ? 'gap' : sent ? 'sent' : 'refused']);
  if (seg.tasks.some((x) => x.id === 'gap')) { if (gap) byText('gap', GAP_FILL); else problems.push('gap: no pause spans the AXFR'); }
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
    const fire = ip === ip0;
    const listed = entries.some((e) => e.ip === ip);
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[fire ? (listed ? 1 : 0) : listed ? 2 : 3].text) ?? '?'];
  })) };
  return { keys, problems };
}

export const zoneTransfer: PbqTemplate<Facts> = {
  id: 'recon-dns', version: 1, topic: 'recon', domain: 'Security Operations', name: 'DNS zone transfers: listed secondary, wrong zone or open to anyone',
  concepts: ['zone-transfer', 'active-passive', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'containment-vs-eradication'],
  variants: ['corp-plain', 'corp-zone', 'corp-benign', 'corp-gap', 'lab-plain', 'lab-zone', 'lab-benign', 'lab-gap', 'public-plain', 'public-window', 'public-benign', 'public-gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
