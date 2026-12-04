/**
 * Firewall 3: segmentation design. Zones with subnets, the approved inter-zone flows, a week of observed flows and the
 * exception register (reference: approved exceptions with their dates, the jump host, the collectors' clocks and what
 * the flow export does not see). The anchor is a detection on a staff PC querying the database: no exception (plain),
 * an exception in force (benign) or a lapsed one whose renewal decision is not recorded (L3 gap). Also: place a new
 * server, decide what the design allows, find the real violations, order two collectors' records on one clock, and
 * choose admin and east-west controls.
 */
import { inCidr, type Flow } from '../../engines/firewall';
import { cells } from '../../engines/log';
import { DOC_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, iso, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, hotspot, multi, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Zone = 'inet' | 'dmz' | 'app' | 'db' | 'users' | 'mgmt' | 'guest';
const ZNAME: Record<Zone, string> = { inet: 'Internet', dmz: 'DMZ', app: 'App tier', db: 'Database tier', users: 'User LAN', mgmt: 'Management', guest: 'Guest Wi-Fi' };
interface Req { from: Zone; to: Zone; proto: 'TCP' | 'UDP'; ports: string; why: string }
const REQS: Req[] = [
  { from: 'inet', to: 'dmz', proto: 'TCP', ports: '443', why: 'Public website' },
  { from: 'dmz', to: 'app', proto: 'TCP', ports: '8443', why: 'Web tier calls the app API' },
  { from: 'app', to: 'db', proto: 'TCP', ports: '1433', why: 'App reads and writes the database' },
  { from: 'users', to: 'app', proto: 'TCP', ports: '443', why: 'Staff use the internal app' },
  { from: 'mgmt', to: 'dmz', proto: 'TCP', ports: '22,3389', why: 'Admin access via the jump host' },
  { from: 'mgmt', to: 'app', proto: 'TCP', ports: '22,3389', why: 'Admin access via the jump host' },
  { from: 'mgmt', to: 'db', proto: 'TCP', ports: '22,3389', why: 'Admin access via the jump host' },
  { from: 'mgmt', to: 'dmz', proto: 'UDP', ports: '161', why: 'SNMP monitoring' },
  { from: 'guest', to: 'inet', proto: 'TCP', ports: '80,443', why: 'Guest internet access' },
];
type Viol = 'user-db' | 'guest-int' | 'user-rdp' | 'dmz-db' | 'inet-app';
const VIOL: Record<Viol, { from: Zone; to: Zone; port: number; proto: 'TCP' | 'UDP'; what: string }> = {
  'user-db': { from: 'users', to: 'db', port: 1433, proto: 'TCP', what: 'a user PC querying the database directly' },
  'guest-int': { from: 'guest', to: 'users', port: 445, proto: 'TCP', what: 'a guest device reaching file sharing on the user LAN' },
  'user-rdp': { from: 'users', to: 'app', port: 3389, proto: 'TCP', what: 'RDP to a server from a user PC instead of the jump host' },
  'dmz-db': { from: 'dmz', to: 'db', port: 1433, proto: 'TCP', what: 'the web tier skipping the app tier to reach the database' },
  'inet-app': { from: 'inet', to: 'app', port: 8443, proto: 'TCP', what: 'the internet reaching the app API directly' },
};
type Decoy = 'app-db' | 'mgmt-rdp' | 'snmp';
const DECOY: Record<Decoy, { from: Zone; to: Zone; port: number; proto: 'TCP' | 'UDP' }> = {
  'app-db': { from: 'app', to: 'db', port: 1433, proto: 'TCP' },
  'mgmt-rdp': { from: 'mgmt', to: 'db', port: 3389, proto: 'TCP' },
  snmp: { from: 'mgmt', to: 'dmz', port: 161, proto: 'UDP' },
};
const ROW_POOL: { from: Zone; to: Zone; port: number; proto: 'TCP' | 'UDP' }[] = [
  { from: 'inet', to: 'dmz', port: 443, proto: 'TCP' }, { from: 'inet', to: 'db', port: 1433, proto: 'TCP' }, { from: 'users', to: 'mgmt', port: 22, proto: 'TCP' },
  { from: 'app', to: 'db', port: 1433, proto: 'TCP' }, { from: 'guest', to: 'users', port: 445, proto: 'TCP' }, { from: 'dmz', to: 'app', port: 8443, proto: 'TCP' },
  { from: 'users', to: 'app', port: 443, proto: 'TCP' }, { from: 'dmz', to: 'inet', port: 22, proto: 'TCP' },
];

type Kind = 'plain' | 'benign' | 'gap';
interface Facts {
  kind: Kind; cidr: Record<Zone, string>; hosts: Record<Zone, string[]>; viols: Viol[]; decoys: Decoy[]; rows: number[]; role: 'web' | 'app' | 'db';
  flagged: string; report: string; exHost: string; base: number; offset: number; level: Level; org: string;
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const a = f.int(10, 60);
  const oc = distinct(5, () => f.int(10, 99));
  const cidr: Record<Zone, string> = { inet: '0.0.0.0/0', dmz: `172.16.${oc[0]}.0/24`, app: `10.${a}.${oc[1]}.0/24`, db: `10.${a}.${oc[2]}.0/24`, users: `10.${a}.${oc[3]}.0/24`, mgmt: `10.${a}.${oc[4]}.0/24`, guest: `192.168.${f.int(100, 200)}.0/24` };
  const hosts = Object.fromEntries((Object.keys(cidr) as Zone[]).map((z) => [z, z === 'inet' ? distinct(4, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}`) : distinct(z === 'users' ? 6 : 3, () => cidr[z].replace('0/24', String(f.int(5, 250))))])) as Record<Zone, string[]>;
  const rows = f.sample([0, 1, 2, 3, 4, 5, 6, 7], 4);
  const nDecoy = level === 1 ? 1 : level === 2 ? 2 : 3;
  const u = hosts.users;
  return {
    kind, cidr, hosts, viols: f.sample<Viol>(['user-db', 'guest-int', 'user-rdp', 'dmz-db', 'inet-app'], level === 1 ? 2 : 3), decoys: f.sample<Decoy>(['app-db', 'mgmt-rdp', 'snmp'], nDecoy), rows,
    role: f.pick(['web', 'app', 'db'] as const), flagged: u[0], report: u[1], exHost: kind === 'plain' ? u[5] : u[0],
    base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120]) : 0, level,
    org: core?.org ?? f.pick(['Larkspur County Services', 'Northwind Health', 'Calder Freight', 'Pinecrest University']),
  };
}

/** Internet destinations are anything outside the private ranges; model them as "not in any internal zone". */
const zoneOf = (cidr: Record<Zone, string>, ip: string): Zone => (Object.keys(cidr) as Zone[]).find((z) => z !== 'inet' && inCidr(ip, cidr[z])) ?? 'inet';

const VERDICT = {
  escalate: 'Escalate: a staff PC is querying the database with no exception at all',
  close: 'Close: the PC holds an exception in force that covers exactly this flow',
  unknown: 'Cannot tell yet: its exception lapsed and the renewal is still undecided',
  sessions: 'Close: the session count is far too low to be an attack on the database',
  every: 'Escalate: any flow at all from the user LAN to a database is an attack',
  design: 'Close: the design is only guidance, so a flow it omits is not a breach',
} as const;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const zones: Zone[] = ['inet', 'dmz', 'app', 'db', 'users', 'mgmt', 'guest'];
  const zOrder = o.shuffle(zones);
  const A = { id: 'A', kind: 'table' as const, title: 'Network zones', source: 'Network design document', ordered: false, lines: table(['Zone', 'Subnet', 'Contains'], zOrder.map((z) => [ZNAME[z], z === 'inet' ? 'any public address' : fa.cidr[z], { inet: 'Customers, partners, attackers', dmz: 'Public web servers, reverse proxy', app: 'Application servers', db: 'Database servers', users: 'Staff PCs and laptops', mgmt: 'Jump host, monitoring server', guest: 'Visitor devices' }[z]])) };
  const B = { id: 'B', kind: 'table' as const, title: 'Approved inter-zone flows (everything else is denied unless Exhibit D grants an exception)', source: 'Firewall design standard', ordered: false, lines: table(['From', 'To', 'Service', 'Purpose'], REQS.map((q) => [ZNAME[q.from], ZNAME[q.to], `${q.proto} ${q.ports}`, q.why])) };
  interface Ob { t: number; seq: number; src: string; dst: string; port: number; proto: 'TCP' | 'UDP'; count: number; kind: string; site: 'core' | 'wifi' }
  const E: Ob[] = [];
  let seq = 0;
  const H = fa.flagged;
  const U = fa.hosts.users;
  const DAY = 24 * 60;
  const push = (min: number, src: string, dst: string, port: number, proto: 'TCP' | 'UDP', count: number, k: string) =>
    E.push({ t: fa.base + min * MIN + n.int(0, 59) * SEC, seq: seq++, src, dst, port, proto, count, kind: k, site: zoneOf(fa.cidr, src) === 'guest' ? 'wifi' : 'core' });
  const vSrc = (z: Zone) => (z === 'users' ? U[2] : fa.hosts[z][1]);
  for (const v of fa.viols) { const x = VIOL[v]; push(n.int(60, 6 * DAY), vSrc(x.from), fa.hosts[x.to][2], x.port, x.proto, n.int(3, 40), v); }
  for (const d of fa.decoys) { const x = DECOY[d]; push(n.int(60, 6 * DAY), fa.hosts[x.from][0], fa.hosts[x.to][0], x.port, x.proto, n.int(50, 900), d); }
  // The flagged PC and the reporting server (exception EXC-2201) both query the database.
  for (let i = 0; i < 2; i++) push(n.int(60, 6 * DAY), H, fa.hosts.db[i], 1433, 'TCP', n.int(4, 60), 'flagged');
  for (let i = 0; i < 2; i++) push(n.int(60, 6 * DAY), fa.report, fa.hosts.db[i], 1433, 'TCP', n.int(200, 2000), 'report');
  // A guest session at the start of the week and a run of core-firewall flows in the hour after it: the clock question.
  const clockMin = n.int(30, 50);
  push(clockMin, fa.hosts.guest[0], fa.hosts.inet[3], 443, 'TCP', n.int(20, 400), 'clock');
  const normal = [REQS[0], REQS[1], REQS[3]];
  const normalPush = (min: number, k = 'normal') => { const q = n.pick(normal); push(min, q.from === 'users' ? n.pick(U.slice(3, 5)) : fa.hosts[q.from][n.int(0, 2)], fa.hosts[q.to][n.int(0, 2)], Number(q.ports.split(',')[0]), q.proto, n.int(100, 9000), k); };
  for (let i = 0; i < 6; i++) normalPush(clockMin + n.int(3, 55), 'early');
  push(n.int(60, 6 * DAY), fa.hosts.inet[1], fa.hosts.dmz[0], 443, 'TCP', n.int(200, 9000), 'inetweb');
  push(n.int(60, 6 * DAY), fa.hosts.guest[2], fa.hosts.inet[n.int(0, 2)], n.pick([80, 443]), 'TCP', n.int(20, 900), 'guest');
  const lineTarget = level === 1 ? n.int(18, 23) : level === 2 ? n.int(40, 47) : n.int(68, 73);
  while (E.length < lineTarget) {
    if (n.chance(0.2)) push(n.int(60, 6 * DAY), n.pick(fa.hosts.guest), n.pick(fa.hosts.inet.slice(0, 3)), n.pick([80, 443]), 'TCP', n.int(20, 900), 'guest');
    else normalPush(n.int(60, 6 * DAY));
  }
  const local = level === 3;
  const stamp = (e: Ob) => (local ? iso(e.t, e.site === 'wifi' ? fa.offset : 0).slice(0, 19).replace('T', ' ') : iso(e.t));
  E.sort((x, y) => stamp(x).localeCompare(stamp(y)) || x.seq - y.seq);
  const C = { id: 'C', kind: 'table' as const, title: local ? 'Observed flows this week, first seen (as each collector recorded it)' : 'Observed flows this week, first seen (UTC)', source: 'Flow collector',
    lines: table(['first seen', 'collector', 'src', 'dst', 'service', 'sessions'], E.map((e) => [stamp(e), e.site === 'wifi' ? 'wlc-hq' : 'core-fw', e.src, e.dst, `${e.proto} ${e.port}`, String(e.count)])) };
  const day = (d: number) => iso(fa.base + d * 86_400_000).slice(0, 10);
  const exNote = kind === 'benign' ? `Finance PC → Database tier TCP 1433; in force until ${day(30)}`
    : kind === 'gap' ? `Finance PC → Database tier TCP 1433; lapsed ${day(-3)}; renewal requested ${day(-6)}, decision not recorded`
      : `Finance PC → Database tier TCP 1433; withdrawn ${day(-20)} when the PC was reissued`;
  const regRows: string[][] = [
    [fa.hosts.mgmt[0], 'Jump host', 'The only admin entry point to the server zones'],
    [fa.hosts.mgmt[1], 'Monitoring', 'SNMP polling of the DMZ'],
    [fa.report, 'Exception EXC-2201', `Reporting server → Database tier TCP 1433; in force until ${day(45)}`],
    [fa.exHost, 'Exception EXC-2207', exNote],
    [fa.cidr.guest, 'Exception EXC-2150', `Guest Wi-Fi → User LAN TCP 9100 (lobby printer); expired ${day(-40)}`],
    ['core-fw', 'Collector', 'Core firewall flow export; times in UTC'],
    ['wlc-hq', 'Collector', fa.offset ? `Wi-Fi controller; times in office local time (UTC+0${fa.offset / 60}:00)` : 'Wi-Fi controller; times in UTC'],
    ['Flow export', 'Note', 'Inter-zone flows only; traffic inside one zone is not recorded'],
  ];
  const R = referenceExhibit({ id: 'D', title: 'Exception register, admin hosts and flow collectors', source: 'Network change register', columns: ['Item', 'Type', 'Note'], rows: regRows });
  const RI = R.id;
  const rL = (item: string) => { const i = regRows.findIndex((x) => x[0] === item); return i < 0 ? [] : [i + 3]; };
  const cL = (pred: (e: Ob) => boolean) => E.flatMap((e, i) => (pred(e) ? [i + 3] : []));
  const bLine = (from: Zone, to: Zone, proto = 'TCP') => REQS.findIndex((q) => q.from === from && q.to === to && q.proto === proto) + 3;
  const tag = { topic: 'firewall' as const };
  const tasks: Task[] = [];
  const pickOpts = (key: Opt, others: Opt[]) => o.shuffle([key, ...o.shuffle(others)].slice(0, nOpts));

  // 1. the database-access detection (anchor)
  const vKey: keyof typeof VERDICT = benign ? 'close' : gapK ? 'unknown' : 'escalate';
  const vWhy: Record<keyof typeof VERDICT, string> = {
    escalate: vKey === 'escalate' ? `Correct: Exhibit B approves no User LAN to database flow, and Exhibit ${RI} holds no exception for ${H} (EXC-2207 is another PC’s, withdrawn).` : `${H} has exception EXC-2207 in Exhibit ${RI}; whether it applies decides the alert.`,
    close: vKey === 'close' ? `Correct (BN-1, BN-3): EXC-2207 in Exhibit ${RI} grants ${H} this flow until a date after every session.` : gapK ? `Violates BN-3: EXC-2207 lapsed before these sessions; a renewal request is not an approval.` : `Violates BN-3: no exception in Exhibit ${RI} names ${H}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): EXC-2207 lapsed and Exhibit ${RI} records the renewal request but not the decision.` : `Exhibit ${RI} settles it: ${benign ? 'the exception is in force' : 'no exception names this PC'}.`,
    sessions: 'A few sessions are enough to copy a table; the count does not decide whether the flow is allowed.',
    every: 'Exceptions exist for exactly this flow (EXC-2201, EXC-2207); the source decides, not the zone pair alone.',
    design: 'The design is the firewall standard; anything it omits is denied unless an exception grants it.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['C', RI], concept: 'false-positive-triage', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-2'] : ['BN-3'],
    prompt: `A new detection flagged ${H} for connections to SQL servers (Exhibit C). How should the alert be handled?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as (keyof typeof VERDICT)[]).filter((k) => k !== vKey).map((k) => ({ id: `v-${k}`, text: VERDICT[k], why: vWhy[k] }))), correct: `v-${vKey}`,
    reason: benign ? `Exhibit B does not approve User LAN to database flows, but Exhibit ${RI} grants ${H} exception EXC-2207 for exactly this service, in force through the week: close the alert and record the exception.` : gapK ? `EXC-2207 lapsed before these sessions, and Exhibit ${RI} shows a renewal request with no recorded decision. Whether ${H} is still allowed is unknown until the approver confirms it.` : `${H} is a staff PC with no exception in Exhibit ${RI}, and Exhibit B approves no User LAN to database flow: it is a segmentation breach to escalate.`,
    takeaway: 'A flow outside the design is a breach unless a current exception covers it.',
    hints: [`Find ${H} in Exhibit ${RI}.`, 'Compare the exception’s dates with the sessions.'],
    evidence: [ev('C', cL((e) => e.kind === 'flagged').slice(0, 1)), ev(RI, rL(fa.exHost))],
    plausible: benign ? ['v-every', 'v-escalate'] : gapK ? ['v-close', 'v-escalate'] : ['v-sessions', 'v-close'] }, o));

  // 2. the undecided renewal (L3 gap)
  if (gapK) {
    const G: Opt[] = [
      { id: 'g-cab', text: 'Ask the change board, which owns EXC-2207, for its renewal decision', why: 'Correct (AN-2): the approver’s own record is the independent source for whether the exception was renewed.' },
      { id: 'g-close', text: `Close it, since a renewal for ${H} was requested before the lapse`, why: 'Violates BN-3: a request is not an approval; the exception has lapsed.' },
      { id: 'g-breach', text: `Escalate ${H} as a breach, since its exception lapsed days ago`, why: 'Violates AN-1: the decision may exist and simply not be in this export.' },
      { id: 'g-user', text: `Ask the user of ${H} whether the renewal came through`, why: 'The person who benefits from the exception is not an independent source.' },
      { id: 'g-block', text: 'Block the whole User LAN from the database tier until it is settled', why: 'Breaks the reporting server, whose exception EXC-2201 is in force.' },
      { id: 'g-wait', text: 'Leave it until the next quarterly exception review picks it up', why: 'Leaves possibly unapproved database access running for months.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['C', RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the team settle the alert for ${H}?`, options: o.shuffle(G), correct: 'g-cab',
      reason: `Exhibit ${RI} records the renewal request for EXC-2207 but not the decision. The change board that approves exceptions can say whether it was renewed; the PC’s user cannot vouch for it.`,
      takeaway: 'A missing decision is a gap: ask the approver, not the requester.',
      hints: ['What does Exhibit D say about EXC-2207?', 'Who decides exceptions?'],
      evidence: [ev('C', cL((e) => e.kind === 'flagged').slice(0, 1)), ev(RI, rL(fa.exHost))], plausible: ['g-close', 'g-user'] }, o));
  }

  // 3. which flow was first seen earliest, on one clock (L3)
  const keyE = E.find((e) => e.kind === 'clock')!;
  const firstOpts = [keyE, ...n.shuffle(E.filter((e, i, a) => e.kind === 'early' && e.t > keyE.t + 2 * MIN && stamp(e) !== stamp(keyE) && a.findIndex((x) => stamp(x) === stamp(e)) === i)).slice(0, nOpts - 1)];
  const coll = (e: Ob) => (e.site === 'wifi' ? 'wlc-hq' : 'core-fw');
  tasks.push(single({ ...tag, id: 'first', exhibitRefs: ['C', RI], concept: 'time-normalization',
    prompt: 'Exhibit C shows each flow as its collector recorded it. Which of these flows was actually seen first?',
    options: o.shuffle(firstOpts.map((e) => ({ id: `fs-${e.seq}`, text: `${stamp(e)} on ${coll(e)}`, why: e === keyE ? `Correct: wlc-hq records office local time (Exhibit ${RI}); converted to UTC, this ${e.src} flow comes before every other option.` : `core-fw records UTC, so ${stamp(e)} (${e.src}) is already UTC and later than the wlc-hq flow once that is converted (${e.dst}).` }))), correct: `fs-${keyE.seq}`,
    reason: `Exhibit ${RI} says core-fw records UTC and wlc-hq office local time (UTC+0${fa.offset / 60}:00). Subtracting the offset puts the guest flow from ${keyE.src} first.`,
    takeaway: 'Put every collector on one clock before you order events.',
    hints: [`What clock does each collector use, per Exhibit ${RI}?`, 'Convert the wlc-hq times to UTC first.'],
    evidence: [ev('C', cL((e) => e === keyE)), ev(RI, [...rL('core-fw'), ...rL('wlc-hq')])], plausible: firstOpts.slice(1, 2).map((e) => `fs-${e.seq}`) }, o));

  // 4. placement hotspot
  const pos: Record<Zone, [number, number]> = { inet: [90, 60], dmz: [270, 60], app: [450, 60], db: [620, 60], users: [270, 220], mgmt: [450, 220], guest: [90, 220] };
  const diagram = { width: 700, height: 290, nodes: zones.map((z) => ({ id: `z-${z}`, label: ZNAME[z], sub: z === 'inet' ? 'public' : fa.cidr[z], x: pos[z][0], y: pos[z][1] })), links: [['z-inet', 'z-dmz'], ['z-dmz', 'z-app'], ['z-app', 'z-db'], ['z-users', 'z-app'], ['z-mgmt', 'z-app'], ['z-guest', 'z-inet']] as [string, string][] };
  const target: Zone = fa.role === 'web' ? 'dmz' : fa.role === 'app' ? 'app' : 'db';
  const placeWhy: Record<string, string> = {
    dmz: fa.role === 'web' ? 'Correct: public services sit in the DMZ, the only zone Exhibit B lets the internet reach.' : `The DMZ is exposed to the internet; ${fa.role === 'app' ? 'an internal API' : 'a data store'} belongs deeper inside.`,
    app: fa.role === 'app' ? 'Correct: Exhibit B lets the DMZ call the app tier on TCP 8443, and the internet cannot reach the app tier.' : fa.role === 'web' ? 'The internet cannot reach the app tier, so a public website there would not work without opening a new path.' : 'The DMZ can reach the app tier, so data placed there loses the layer that separates it from the web servers.',
    db: fa.role === 'db' ? 'Correct: the database tier accepts only the app tier on TCP 1433 and admin access from Management, so the data sits behind the app tier.' : `The database tier accepts only the app tier on TCP 1433 and admin access from Management; ${fa.role === 'web' ? 'the internet' : 'the web servers'} could not reach it there.`,
    users: 'Production servers do not belong on the user LAN with staff devices; any compromised PC could reach them.',
    mgmt: 'The management zone is for admin tools such as the jump host, not production services.',
  };
  tasks.push(hotspot({ ...tag, id: 'place', exhibitRefs: ['A', 'B'], concept: 'segmentation', prompt: fa.role === 'web' ? 'Click the zone where a new public-facing web server should go.' : fa.role === 'app' ? 'Click the zone where a new internal API server, called only by the public web servers, should go.' : 'Click the zone where a new SQL Server instance, queried only by the application servers, should go.',
    diagram, targets: (['dmz', 'app', 'db', 'users', 'mgmt'] as Zone[]).map((z) => ({ id: `z-${z}`, text: ZNAME[z], why: placeWhy[z] })), correct: [`z-${target}`],
    reason: fa.role === 'web' ? 'Internet-facing servers belong in the DMZ so that a compromise there is still separated from the app and database tiers.' : fa.role === 'app' ? 'A service that only the web tier calls belongs in the app tier: Exhibit B lets the DMZ reach it on TCP 8443 while the internet cannot reach it at all.' : 'Data stores belong in the innermost tier, reachable only from the app servers that use them, so that no exposed system can query them directly.',
    takeaway: 'Exposed services in the DMZ; data in the innermost tier.',
    hints: ['Which zones may the internet reach in Exhibit B?', 'Which zone pair and port in Exhibit B matches who must call the new server?'],
    evidence: [ev('A', [zOrder.indexOf(target) + 3]), ev('B', [fa.role === 'web' ? bLine('inet', 'dmz') : fa.role === 'app' ? bLine('dmz', 'app') : bLine('app', 'db')])], plausible: [fa.role === 'app' ? 'z-dmz' : 'z-app'] }, o));

  // 5. allow or deny by design (more rows than choices)
  const rows = fa.rows.map((i) => ROW_POOL[i]);
  const reqOf = (x: typeof rows[number]) => REQS.find((q) => q.from === x.from && q.to === x.to && q.proto === x.proto && q.ports.split(',').includes(String(x.port)));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'flows', exhibitRefs: ['A', 'B'], concept: 'segmentation', prompt: 'Does the design allow or deny each flow?', choices: [{ id: 'f-allow', text: 'Allow' }, { id: 'f-deny', text: 'Deny' }],
    rows: rows.map((x, i) => { const ok = !!reqOf(x); return { id: `fl-${i}`, label: `${ZNAME[x.from]} → ${ZNAME[x.to]} ${x.proto} ${x.port}`, correct: ok ? 'f-allow' : 'f-deny', why: ok ? `Exhibit B lists ${ZNAME[x.from]} to ${ZNAME[x.to]} on ${x.proto} ${x.port}.` : `No line in Exhibit B covers ${ZNAME[x.from]} to ${ZNAME[x.to]} on ${x.proto} ${x.port}, so the default deny applies.` }; }),
    reason: 'The design is an allow list between zones: a flow is permitted only if Exhibit B names its source zone, destination zone and service.',
    takeaway: 'Inter-zone traffic: allow list, default deny.',
    hints: ['Look for an exact zone pair and service in Exhibit B.', 'If it is not listed, it is denied.'],
    evidence: [ev('B', [...new Set(rows.flatMap((x) => { const q = reqOf(x); return q ? [REQS.indexOf(q) + 3] : []; }))].length ? [...new Set(rows.flatMap((x) => { const q = reqOf(x); return q ? [REQS.indexOf(q) + 3] : []; }))] : [bLine('inet', 'dmz')])], plausible: ['f-allow'] }, o));

  // 6. violations after exceptions (the flagged PC is left out, so the shape never depends on the variant)
  const lab = (e: Ob) => `${e.src} → ${e.dst} ${e.proto} ${e.port}`;
  const vE = fa.viols.map((v) => E.find((e) => e.kind === v)!);
  const dE = fa.decoys.map((d) => E.find((e) => e.kind === d)!);
  const rep = E.find((e) => e.kind === 'report')!;
  const inetE = E.find((e) => e.kind === 'inetweb')!;
  const guestE = E.find((e) => e.kind === 'guest')!;
  const vOpts: Opt[] = [
    ...vE.map((e) => ({ id: `v-${e.kind}`, text: lab(e), why: `Correct: ${VIOL[e.kind as Viol].what}; Exhibit B has no such flow and Exhibit ${RI} grants no exception.` })),
    { id: 'v-report', text: lab(rep), why: `Exhibit B does not list it, but exception EXC-2201 in Exhibit ${RI} grants the reporting server this flow, in force all week.` },
    { id: 'v-inet', text: lab(inetE), why: `Allowed: Exhibit B lists Internet to DMZ on TCP 443, the public website.` },
    { id: 'v-guest', text: lab(guestE), why: 'Allowed: Exhibit B lists Guest Wi-Fi to the Internet on web ports.' },
    ...dE.map((e) => ({ id: `v-${e.kind}`, text: lab(e), why: `Allowed: Exhibit B lists ${ZNAME[DECOY[e.kind as Decoy].from]} to ${ZNAME[DECOY[e.kind as Decoy].to]} on ${e.proto} ${e.port}.` })),
  ];
  tasks.push(multi({ ...tag, id: 'violations', exhibitRefs: ['A', 'B', 'C', RI], concept: 'segmentation', prompt: `Apart from ${H}, which observed flows break the design once Exhibit ${RI}’s exceptions are applied? Select ${vE.length}.`,
    options: vOpts.slice(0, vE.length + (level === 1 ? 3 : 4)), correct: vE.map((e) => `v-${e.kind}`),
    reason: `Map each address to its zone with Exhibit A, then look for the zone pair and service in Exhibit B. A flow with no matching line is a violation unless an exception in force in Exhibit ${RI} covers it, as EXC-2201 does for the reporting server.`,
    takeaway: 'Address → zone → approved flow or current exception? If neither, it is a violation.',
    hints: ['Use the subnets in Exhibit A to name each zone.', `Check unlisted flows against the exceptions in Exhibit ${RI}.`],
    evidence: [ev('C', vE.map((e) => E.indexOf(e) + 3)), ev(RI, rL(fa.report))], plausible: ['v-report', ...dE.slice(0, 1).map((e) => `v-${e.kind}`)] }, o));

  // 7. admin access
  const AD: Opt[] = [
    { id: 'a-jump', text: 'Through the jump host in Management, with MFA', why: 'Correct: one hardened, logged entry point, which is what Exhibit B allows.' },
    { id: 'a-direct', text: 'Directly from their own PCs on the user LAN', why: 'Admin access from ordinary PCs exposes servers to any compromised workstation.' },
    { id: 'a-vpn', text: 'Over the internet with RDP published in the DMZ', why: 'Publishing RDP to the internet invites brute force and exploitation.' },
    { id: 'a-guest', text: 'From the guest Wi-Fi to keep admin traffic apart', why: 'Guest Wi-Fi is the least trusted zone and must not reach servers.' },
    { id: 'a-mon', text: 'From the monitoring server, which reaches the DMZ', why: 'Exhibit B lets Management use SNMP to the DMZ, not interactive admin from a monitoring tool.' },
    { id: 'a-console', text: 'From each server’s console with a shared admin login', why: 'Shared logins remove accountability, and console access does not scale or log centrally.' },
  ];
  tasks.push(single({ ...tag, id: 'admin', exhibitRefs: ['A', 'B'], concept: 'segmentation', prompt: 'How should administrators reach the servers?',
    options: pickOpts(AD[0], AD.slice(1)), correct: 'a-jump',
    reason: 'A jump host in a management zone concentrates admin access in one hardened, monitored place, so servers only accept admin protocols from it.',
    takeaway: 'Admin access via a hardened jump host.',
    hints: ['Which zone may use 22 and 3389 in Exhibit B?', 'Which option keeps admin protocols off user PCs?'],
    evidence: [ev('B', [bLine('mgmt', 'db')])], plausible: ['a-direct'] }, o));

  // 8. east-west control
  const EW: Opt[] = [
    { id: 'e-micro', text: 'Micro-segmentation: host rules inside the zone', why: `Correct: rules on each host (or a private VLAN) control traffic that never crosses the zone firewall, which Exhibit ${RI} says the flow export does not even record.` },
    { id: 'e-perim', text: 'A stricter rule on the perimeter firewall', why: 'Traffic between two hosts in the same DMZ subnet does not pass through the perimeter firewall.' },
    { id: 'e-ids', text: 'An IDS sensor watching the internet link', why: 'An IDS on the internet link does not see traffic inside the DMZ and blocks nothing.' },
    { id: 'e-nat', text: 'Network address translation for the web servers', why: 'NAT changes addresses for outside traffic; it does not separate hosts in one subnet.' },
    { id: 'e-waf', text: 'A web application firewall in front of the site', why: 'A WAF filters requests from clients to the site, not traffic between the servers.' },
    { id: 'e-flow', text: 'A new alert on the core firewall flow export', why: `Exhibit ${RI} says the flow export only sees inter-zone traffic; it never sees this traffic.` },
  ];
  tasks.push(single({ ...tag, id: 'eastwest', exhibitRefs: ['A', RI], concept: 'segmentation', prompt: 'Two web servers in the DMZ should not be able to talk to each other. Which control does that?',
    options: pickOpts(EW[0], EW.slice(1)), correct: 'e-micro',
    reason: 'Zone firewalls only see traffic that crosses zones. East-west traffic within a zone needs host-based rules, private VLANs or software-defined micro-segmentation.',
    takeaway: 'Within a zone, use micro-segmentation.',
    hints: ['Does traffic between two DMZ hosts cross a firewall?', 'Which control works inside one subnet?'],
    evidence: [ev('A', [zOrder.indexOf('dmz') + 3]), ev(RI, rL('Flow export'))], plausible: ['e-perim'] }, o));

  // 9. approved look-alikes
  const allD: Decoy[] = ['app-db', 'mgmt-rdp', 'snmp'];
  const dLab = (d: Decoy) => `${ZNAME[DECOY[d].from]} → ${ZNAME[DECOY[d].to]} ${DECOY[d].proto} ${DECOY[d].port}`;
  const v0 = VIOL[fa.viols[0]];
  const bOpts: Opt[] = [
    ...fa.decoys.map((d) => ({ id: `b-${d}`, text: dLab(d), why: `Correct: Exhibit B approves ${dLab(d)} (purpose: ${REQS.find((q) => q.from === DECOY[d].from && q.to === DECOY[d].to && q.proto === DECOY[d].proto)!.why}).` })),
    { id: 'b-viol', text: `${ZNAME[v0.from]} → ${ZNAME[v0.to]} ${v0.proto} ${v0.port}`, why: 'No line in Exhibit B covers this flow.' },
    { id: 'b-snmpdb', text: 'Management → Database tier UDP 161', why: 'Exhibit B approves SNMP from Management to the DMZ only, and Exhibit C shows none to the database tier.' },
    { id: 'b-print', text: 'Guest Wi-Fi → User LAN TCP 9100', why: 'Exhibit B has no such line; the old lobby-printer exception (EXC-2150) has expired.' },
    ...allD.filter((d) => !fa.decoys.includes(d)).map((d) => ({ id: `b-${d}`, text: dLab(d), why: `Exhibit B would approve it, but Exhibit C shows no ${dLab(d)} flow this week.` })),
  ];
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['B', 'C'], concept: 'false-positive-triage', prompt: `Before tuning a new detection for flows into server zones, you review the zone pairs below. Which appear in Exhibit C and are also approved by Exhibit B? Select ${fa.decoys.length}.`,
    options: bOpts.slice(0, 6), correct: fa.decoys.map((d) => `b-${d}`),
    reason: 'Database connections from the app tier, admin protocols from the jump host and SNMP from monitoring all look like attacks out of context, but the design approves them.',
    takeaway: 'Check the design before calling a flow malicious.',
    hints: ['Map each flagged flow to a line in Exhibit B.', 'Confirm the flow really appears in Exhibit C.'],
    evidence: [ev('C', dE.slice(0, 2).map((e) => E.indexOf(e) + 3)), ev('B', [bLine(DECOY[fa.decoys[0]].from, DECOY[fa.decoys[0]].to, DECOY[fa.decoys[0]].proto)])], plausible: ['b-viol'] }, o));

  const order = level === 1 ? ['verdict', 'violations', 'place', 'flows', 'benign', 'admin']
    : level === 2 ? ['verdict', 'violations', 'benign', 'place', 'flows', 'admin', 'eastwest']
      : gapK ? ['verdict', 'gap', 'first', 'violations', 'benign', 'place', 'admin'] : ['verdict', 'first', 'violations', 'benign', 'place', 'admin', 'eastwest'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'fw-segment', title: ph.pick(['Segmentation design review', 'Is the network built as designed?', 'Zone design and flow audit', 'Three-tier segmentation check']),
    intro: ph.pick([`A new server is being added, and a detection has just flagged ${H}.`, `An auditor compared a week of flows with the segmentation design after an alert for ${H}.`, `A pen test report said the user LAN can reach too much; this week a detection flagged ${H}.`]),
    context: ph.pick([`${fa.org} runs a three-tier customer application behind a DMZ.`, `${fa.org} offers guest Wi-Fi in its offices.`, `${fa.org} requires all server administration to go through a jump host.`]),
    variant: `${fa.role}-${kind}`, artifacts: [A, B, C, R], tasks: ordered,
    walkthrough: [
      { text: `Look up ${H} in Exhibit ${RI}: ${benign ? 'EXC-2207 is in force, so close the alert' : gapK ? 'EXC-2207 lapsed with an undecided renewal, so ask the change board' : 'no exception, so escalate the breach'}.`, evidenceRefs: [ev(RI, rL(fa.exHost))] },
      { text: 'Use Exhibit A to turn every address into a zone.' },
      { text: `A flow is allowed only if Exhibit B names that zone pair and service, or an exception in force covers it. Violations: ${fa.viols.map((v) => VIOL[v].what).join('; ')}.`, evidenceRefs: [ev('C', vE.map((e) => E.indexOf(e) + 3))] },
      { text: 'Candidates lose points by flagging approved app-to-database, jump host or excepted reporting traffic, or by ordering Wi-Fi records without converting their clock.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: fa.offset !== 0, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${H} holds exception EXC-2207, in force all week: the database-access detection is a false positive.` : undefined },
    fingerprint: ['fw-segment', kind, fa.cidr.users, fa.viols.join(','), fa.role],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const head = (a: { lines: readonly string[] }) => cells(a.lines[0] ?? '');
  const A = seg.artifacts.find((a) => head(a).includes('Contains'));
  const B = seg.artifacts.find((a) => head(a).includes('Purpose'));
  const C = seg.artifacts.find((a) => head(a).includes('sessions'));
  const R = seg.artifacts.find((a) => head(a).includes('Type'));
  if (!A || !B || !C || !R) return { keys, problems: ['missing exhibits'] };
  const reg = R.lines.slice(2).map(cells);
  if (!reg.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const byName = Object.fromEntries((Object.keys(ZNAME) as Zone[]).map((z) => [ZNAME[z], z])) as Record<string, Zone>;
  const cidr = Object.fromEntries(A.lines.slice(2).map(cells).map((c) => [byName[c[0]], c[1] === 'any public address' ? '0.0.0.0/0' : c[1]])) as Record<Zone, string>;
  const reqs: Req[] = B.lines.slice(2).map(cells).map((c) => { const [proto, ports] = c[2].split(' '); return { from: byName[c[0]], to: byName[c[1]], proto: proto as 'TCP' | 'UDP', ports, why: c[3] }; });
  const ok = (from: Zone, to: Zone, proto: string, port: number) => reqs.some((q) => q.from === from && q.to === to && q.proto === proto && q.ports.split(',').includes(String(port)));
  const clock = (c: string) => { const row = reg.find((x) => x[0] === c); if (!row) return null; const m = /UTC\+(\d\d):(\d\d)/.exec(row[2]); return m ? Number(m[1]) * 60 + Number(m[2]) : /in UTC/.test(row[2]) ? 0 : null; };
  const utcOf = (stampText: string, coll: string) => { const off = clock(coll); if (off === null) { problems.push(`no clock for ${coll}`); return NaN; } return Date.parse(/Z$/.test(stampText) ? stampText : `${stampText.replace(' ', 'T')}Z`) - off * 60_000; };
  const seen = C.lines.slice(2).map(cells).map((c) => { const [proto, port] = c[4].split(' '); return { at: utcOf(c[0], c[1]), src: c[2], dst: c[3], proto: proto as 'TCP' | 'UDP', port: Number(port) }; });
  // An exception covers a source host for a zone pair and service; "in force until D" must cover the session.
  const excepted = (f: Flow & { at: number }) => reg.some((c) => {
    if (!/^Exception/.test(c[1]) || c[0] !== f.src) return false;
    const m = /→ (.+) (TCP|UDP) (\d+)(?: \(.*?\))?; in force until (\d{4}-\d\d-\d\d)/.exec(c[2]);
    return !!m && byName[m[1]] === zoneOf(cidr, f.dst) && m[2] === f.proto && Number(m[3]) === f.port && f.at <= Date.parse(`${m[4]}T23:59:59Z`);
  });
  const flowOk = (f: Flow & { at: number }) => ok(zoneOf(cidr, f.src), zoneOf(cidr, f.dst), f.proto, f.port) || excepted(f);
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = task.options.find((x) => x.text === text); if (op) keys[id] = { ids: [op.id] }; else problems.push(`${id}: no option "${text}"`); };
  const vt = t('verdict');
  const H = vt ? /flagged (\S+) for connections/.exec(vt.prompt)?.[1] ?? '' : '';
  const hs = seen.filter((s) => s.src === H);
  const row = reg.find((c) => c[0] === H && /^Exception/.test(c[1]));
  const vKind = hs.length && hs.every((s) => excepted(s)) ? 'close' : row && /decision not recorded/.test(row[2]) ? 'unknown' : !row && zoneOf(cidr, H) === 'users' && hs.length && hs.every((s) => !ok(zoneOf(cidr, s.src), zoneOf(cidr, s.dst), s.proto, s.port)) ? 'escalate' : null;
  if (vt) { if (vKind) byText('verdict', VERDICT[vKind]); else problems.push(`verdict: cannot place ${H}`); }
  const gp = t('gap');
  if (gp) { const ops = gp.options.filter((x) => /^Ask the change board/.test(x.text)); if (vKind === 'unknown' && ops.length === 1) keys.gap = { ids: [ops[0].id] }; else problems.push('gap: no undecided exception'); }
  const fs = t('first');
  if (fs) { const ts = fs.options.map((op) => { const m = /^(.+) on (\S+)$/.exec(op.text)!; return { op, u: utcOf(m[1], m[2]) }; }); const min = Math.min(...ts.map((x) => x.u)); keys.first = { ids: ts.filter((x) => x.u === min).map((x) => x.op.id) }; }
  // Place: a public-facing server goes in the zone Exhibit B lets the internet reach; a database server goes in the zone
  // that Exhibit B lets the app tier reach on the database port (1433).
  const pl = t('place');
  if (pl) {
    const zone = /public-facing/.test(pl.prompt) ? reqs.find((q) => q.from === 'inet')?.to
      : /called only by the public web servers/.test(pl.prompt) ? reqs.find((q) => q.from === reqs.find((r) => r.from === 'inet')?.to && q.to !== 'inet')?.to
        : reqs.find((q) => q.from === 'app' && q.ports.split(',').includes('1433'))?.to;
    const id = zone ? optionByText(pl, ZNAME[zone]) : undefined;
    if (id) keys.place = { ids: [id] };
  }
  const fl = t('flows');
  if (fl) { const [allow, deny] = [choiceByLabel(fl, 'Allow')!, choiceByLabel(fl, 'Deny')!]; keys.flows = { rows: Object.fromEntries((fl.rows ?? []).map((rw) => { const m = /^(.+) → (.+) (TCP|UDP) (\d+)$/.exec(rw.label)!; return [rw.id, ok(byName[m[1]], byName[m[2]], m[3], Number(m[4])) ? allow : deny]; })) }; }
  const vi = t('violations');
  if (vi) keys.violations = { ids: vi.options.filter((op) => { const m = /^(\S+) → (\S+) (TCP|UDP) (\d+)$/.exec(op.text)!; const obs = seen.filter((s) => s.src === m[1] && s.dst === m[2] && s.proto === m[3] && s.port === Number(m[4])); return obs.length > 0 && obs.some((s) => !flowOk(s)); }).map((op) => op.id) };
  const ad = t('admin'); if (ad) keys.admin = { ids: ad.options.filter((op) => /jump host/.test(op.text)).map((op) => op.id) };
  const ew = t('eastwest'); if (ew) keys.eastwest = { ids: ew.options.filter((op) => /^Micro-segmentation/.test(op.text)).map((op) => op.id) };
  const be = t('benign'); if (be) keys.benign = { ids: be.options.filter((op) => { const m = /^(.+) → (.+) (TCP|UDP) (\d+)$/.exec(op.text)!; const [fz, tz, pr, p] = [byName[m[1]], byName[m[2]], m[3], Number(m[4])]; return ok(fz, tz, pr, p) && seen.some((s) => zoneOf(cidr, s.src) === fz && zoneOf(cidr, s.dst) === tz && s.proto === pr && s.port === p); }).map((op) => op.id) };
  return { keys, problems };
}

export const segmentDesign: PbqTemplate<Facts> = {
  id: 'fw-segment', version: 7, topic: 'firewall', domain: 'Security Operations', name: 'Segmentation design and flow audit',
  concepts: ['segmentation', 'false-positive-triage', 'collection-gap', 'time-normalization'],
  variants: ['web-plain', 'app-plain', 'db-plain', 'web-benign', 'app-benign', 'db-benign', 'web-gap', 'app-gap', 'db-gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
