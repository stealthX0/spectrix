/**
 * Firewall 3: segmentation design. Zones with subnets, the approved inter-zone flows and a week of observed flows:
 * place a new server on the zone diagram, decide which flows the design allows, find observed flows that break it
 * (documented flows that look odd are the false-positive pool), and choose admin, east-west and guest controls.
 */
import { DIFFICULTY, LEGACY_LOG_CAP } from '../../difficulty';
import { inCidr, type Flow } from '../../engines/firewall';
import { cells } from '../../engines/log';
import { DOC_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, iso, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, hotspot, multi, rowsTask, single } from '../helpers';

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

interface Facts { cidr: Record<Zone, string>; hosts: Record<Zone, string[]>; viols: Viol[]; decoys: Decoy[]; rows: number[]; role: 'web' | 'app' | 'db'; base: number; offset: number; level: Level; org: string }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const a = f.int(10, 60);
  const oc = distinct(5, () => f.int(10, 99));
  const cidr: Record<Zone, string> = { inet: '0.0.0.0/0', dmz: `172.16.${oc[0]}.0/24`, app: `10.${a}.${oc[1]}.0/24`, db: `10.${a}.${oc[2]}.0/24`, users: `10.${a}.${oc[3]}.0/24`, mgmt: `10.${a}.${oc[4]}.0/24`, guest: `192.168.${f.int(100, 200)}.0/24` };
  const hosts = Object.fromEntries((Object.keys(cidr) as Zone[]).map((z) => [z, z === 'inet' ? distinct(3, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}`) : distinct(3, () => cidr[z].replace('0/24', String(f.int(5, 250))))])) as Record<Zone, string[]>;
  const rows = f.sample([0, 1, 2, 3, 4, 5, 6, 7], 4);
  return { cidr, hosts, viols: f.sample<Viol>(['user-db', 'guest-int', 'user-rdp', 'dmz-db', 'inet-app'], level === 1 ? 2 : 3), decoys: f.sample<Decoy>(['app-db', 'mgmt-rdp', 'snmp'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]))), rows, role: f.pick(['web', 'app', 'db'] as const), base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, -300, 120]) : 0, level, org: core?.org ?? f.pick(['Larkspur County Services', 'Northwind Health', 'Calder Freight', 'Pinecrest University']) };
}

/** Internet destinations are anything outside the private ranges; model them as "not in any internal zone". */
const zoneOf = (cidr: Record<Zone, string>, ip: string): Zone => (Object.keys(cidr) as Zone[]).find((z) => z !== 'inet' && inCidr(ip, cidr[z])) ?? 'inet';

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const zones: Zone[] = ['inet', 'dmz', 'app', 'db', 'users', 'mgmt', 'guest'];
  const A = { id: 'A', kind: 'table' as const, title: 'Network zones', source: 'Network design document', ordered: false, lines: table(['Zone', 'Subnet', 'Contains'], zones.map((z) => [ZNAME[z], z === 'inet' ? 'any public address' : fa.cidr[z], { inet: 'Customers, partners, attackers', dmz: 'Public web servers, reverse proxy', app: 'Application servers', db: 'Database servers', users: 'Staff PCs and laptops', mgmt: 'Jump host, monitoring server', guest: 'Visitor devices' }[z]])) };
  const B = { id: 'B', kind: 'table' as const, title: 'Approved inter-zone flows (everything else is denied)', source: 'Firewall design standard', ordered: false, lines: table(['From', 'To', 'Service', 'Purpose'], REQS.map((q) => [ZNAME[q.from], ZNAME[q.to], `${q.proto} ${q.ports}`, q.why])) };
  interface Ob { t: number; seq: number; src: string; dst: string; port: number; proto: 'TCP' | 'UDP'; count: number; kind: string; site: 'core' | 'wifi' }
  const E: Ob[] = [];
  let seq = 0;
  const h = (z: Zone, i = 0) => fa.hosts[z][i % fa.hosts[z].length];
  for (const v of fa.viols) { const x = VIOL[v]; E.push({ t: fa.base + n.int(0, 6 * 24 * 60) * MIN + n.int(0, 59) * SEC, seq: seq++, src: h(x.from, 1), dst: h(x.to, 2), port: x.port, proto: x.proto, count: n.int(3, 40), kind: v, site: x.from === 'guest' ? 'wifi' : 'core' }); }
  for (const d of fa.decoys) { const x = DECOY[d]; E.push({ t: fa.base + n.int(0, 6 * 24 * 60) * MIN + n.int(0, 59) * SEC, seq: seq++, src: h(x.from, 0), dst: h(x.to, 0), port: x.port, proto: x.proto, count: n.int(50, 900), kind: d, site: 'core' }); }
  const normal = [REQS[0], REQS[1], REQS[3], REQS[8]];
  const nNoise = Math.max(3, Math.min(LEGACY_LOG_CAP[level] - E.length - 2, n.int(k.noise[0], k.noise[1])));
  for (let i = 0; i < nNoise; i++) { const q = n.pick(normal); E.push({ t: fa.base + n.int(0, 6 * 24 * 60) * MIN + n.int(0, 59) * SEC, seq: seq++, src: h(q.from, n.int(0, 2)), dst: h(q.to, n.int(0, 2)), port: Number(q.ports.split(',')[0]), proto: q.proto, count: n.int(100, 9000), kind: 'normal', site: q.from === 'guest' ? 'wifi' : 'core' }); }
  E.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const stamp = (e: Ob) => (fa.offset && e.site === 'wifi' ? iso(e.t, fa.offset) : iso(e.t));
  const C = { id: 'C', kind: 'table' as const, title: fa.offset ? 'Observed flows this week, first seen (core firewall in UTC; Wi-Fi controller in local time, offset shown)' : 'Observed flows this week, first seen (UTC)', source: 'Flow collector',
    lines: table(['first seen', 'src', 'dst', 'service', 'sessions'], E.map((e) => [stamp(e), e.src, e.dst, `${e.proto} ${e.port}`, String(e.count)])) };
  const cL = (pred: (e: Ob) => boolean) => E.flatMap((e, i) => (pred(e) ? [i + 3] : []));
  const tag = { topic: 'firewall' as const };
  const tasks = [];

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
    evidence: [ev('B', [3, 4, 5])], plausible: [fa.role === 'app' ? 'z-dmz' : 'z-app'] }, o));

  const rows = fa.rows.map((i) => ROW_POOL[i]);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'flows', exhibitRefs: ['A', 'B'], concept: 'segmentation', prompt: 'Does the design allow or deny each flow?', choices: [{ id: 'f-allow', text: 'Allow' }, { id: 'f-deny', text: 'Deny' }],
    rows: rows.map((x, i) => { const ok = REQS.some((q) => q.from === x.from && q.to === x.to && q.proto === x.proto && q.ports.split(',').includes(String(x.port))); return { id: `fl-${i}`, label: `${ZNAME[x.from]} → ${ZNAME[x.to]} ${x.proto} ${x.port}`, correct: ok ? 'f-allow' : 'f-deny', why: ok ? `Exhibit B lists ${ZNAME[x.from]} to ${ZNAME[x.to]} on ${x.proto} ${x.port}.` : `No line in Exhibit B covers ${ZNAME[x.from]} to ${ZNAME[x.to]} on ${x.proto} ${x.port}, so the default deny applies.` }; }),
    reason: 'The design is an allow list between zones: a flow is permitted only if Exhibit B names its source zone, destination zone and service.',
    takeaway: 'Inter-zone traffic: allow list, default deny.',
    hints: ['Look for an exact zone pair and service in Exhibit B.', 'If it is not listed, it is denied.'],
    evidence: [ev('B', REQS.map((_, i) => i + 3))], plausible: ['f-allow'] }, o));

  const lab = (e: Ob) => `${e.src} → ${e.dst} ${e.proto} ${e.port}`;
  const vE = E.filter((e) => fa.viols.includes(e.kind as Viol));
  const dE = E.filter((e) => fa.decoys.includes(e.kind as Decoy));
  tasks.push(multi({ ...tag, id: 'violations', exhibitRefs: ['A', 'B', 'C'], concept: 'segmentation', prompt: `Which observed flows break the design? Select ${vE.length}.`,
    options: [
      ...vE.map((e) => ({ id: `v-${e.kind}`, text: lab(e), why: `Correct: ${VIOL[e.kind as Viol].what}; Exhibit B has no such flow.` })),
      ...dE.map((e) => ({ id: `v-${e.kind}`, text: lab(e), why: `Allowed: Exhibit B lists ${ZNAME[DECOY[e.kind as Decoy].from]} to ${ZNAME[DECOY[e.kind as Decoy].to]} on ${e.proto} ${e.port}.` })),
      ...(vE.length + dE.length < 4 ? [{ id: 'v-normal', text: lab(E.find((e) => e.kind === 'normal')!), why: 'This is one of the approved flows in Exhibit B.' }] : []),
    ], correct: vE.map((e) => `v-${e.kind}`),
    reason: 'Map each address to its zone with Exhibit A, then look for the zone pair and service in Exhibit B. Flows with no matching line mean the firewall does not enforce the design.',
    takeaway: 'Address → zone → approved flow? If not, it is a violation.',
    hints: ['Use the subnets in Exhibit A to name each zone.', 'Database access on 1433 is allowed from one zone only.'],
    evidence: [ev('C', cL((e) => fa.viols.includes(e.kind as Viol)))], plausible: dE.slice(0, 1).map((e) => `v-${e.kind}`) }, o));

  tasks.push(single({ ...tag, id: 'admin', exhibitRefs: ['A', 'B'], concept: 'segmentation', prompt: 'How should administrators reach the servers?',
    options: [
      { id: 'a-jump', text: 'Through the jump host in Management, with MFA', why: 'Correct: one hardened, logged entry point, which is what Exhibit B allows.' },
      { id: 'a-direct', text: 'Directly from their own PCs on the user LAN', why: 'Admin access from ordinary PCs exposes servers to any compromised workstation.' },
      { id: 'a-vpn', text: 'Over the internet with RDP published in the DMZ', why: 'Publishing RDP to the internet invites brute force and exploitation.' },
      { id: 'a-guest', text: 'From the guest Wi-Fi to keep admin traffic separate', why: 'Guest Wi-Fi is the least trusted zone and must not reach servers.' },
    ], correct: 'a-jump',
    reason: 'A jump host in a management zone concentrates admin access in one hardened, monitored place, so servers only accept admin protocols from it.',
    takeaway: 'Admin access via a hardened jump host.',
    hints: ['Which zone may use 22 and 3389 in Exhibit B?', 'Which option keeps admin protocols off user PCs?'],
    evidence: [ev('B', [7, 8, 9])], plausible: ['a-direct'] }, o));

  tasks.push(single({ ...tag, id: 'eastwest', exhibitRefs: ['A'], concept: 'segmentation', prompt: 'Two web servers in the DMZ should not be able to talk to each other. Which control does that?',
    options: [
      { id: 'e-micro', text: 'Micro-segmentation: host rules inside the zone', why: 'Correct: rules on each host (or a private VLAN) control traffic that never crosses the zone firewall.' },
      { id: 'e-perim', text: 'A stricter rule on the perimeter firewall', why: 'Traffic between two hosts in the same DMZ subnet does not pass through the perimeter firewall.' },
      { id: 'e-ids', text: 'An IDS sensor watching the internet link', why: 'An IDS on the internet link does not see traffic inside the DMZ and blocks nothing.' },
      { id: 'e-nat', text: 'Network address translation for the web servers', why: 'NAT changes addresses for outside traffic; it does not separate hosts in one subnet.' },
    ], correct: 'e-micro',
    reason: 'Zone firewalls only see traffic that crosses zones. East-west traffic within a zone needs host-based rules, private VLANs or software-defined micro-segmentation.',
    takeaway: 'Within a zone, use micro-segmentation.',
    hints: ['Does traffic between two DMZ hosts cross a firewall?', 'Which control works inside one subnet?'],
    evidence: [ev('A', [4])], plausible: ['e-perim'] }, o));

  const allD: Decoy[] = ['app-db', 'mgmt-rdp', 'snmp'];
  const dLab = (d: Decoy) => `${ZNAME[DECOY[d].from]} → ${ZNAME[DECOY[d].to]} ${DECOY[d].proto} ${DECOY[d].port}`;
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['B', 'C'], concept: 'false-positive-triage', prompt: `Before tuning a new detection for flows into server zones, you review the zone pairs below. Which items appear in Exhibit C and are also approved by Exhibit B? Select ${fa.decoys.length}.`,
    options: [
      ...fa.decoys.map((d) => ({ id: `b-${d}`, text: dLab(d), why: `Correct: Exhibit B approves ${dLab(d)} (purpose: ${REQS.find((q) => q.from === DECOY[d].from && q.to === DECOY[d].to && q.proto === DECOY[d].proto)!.why}).` })),
      { id: 'b-viol', text: `${ZNAME[VIOL[fa.viols[0]].from]} → ${ZNAME[VIOL[fa.viols[0]].to]} ${VIOL[fa.viols[0]].proto} ${VIOL[fa.viols[0]].port}`, why: 'No line in Exhibit B covers this flow.' },
      ...allD.filter((d) => !fa.decoys.includes(d)).slice(0, 3 - fa.decoys.length).map((d) => ({ id: `b-${d}`, text: dLab(d), why: `Exhibit B would approve it, but Exhibit C shows no ${dLab(d)} flow this week.` })),
    ], correct: fa.decoys.map((d) => `b-${d}`),
    reason: 'Database connections from the app tier, admin protocols from the jump host and SNMP from monitoring all look like attacks out of context, but the design approves them.',
    takeaway: 'Check the design before calling a flow malicious.',
    hints: ['Map each flagged flow to a line in Exhibit B.', 'Confirm the flow really appears in Exhibit C.'],
    evidence: [ev('C', cL((e) => fa.decoys.includes(e.kind as Decoy)))], plausible: ['b-viol'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'fw-segment', title: ph.pick(['Segmentation design review', 'Is the network built as designed?', 'Zone design and flow audit', 'Three-tier segmentation check']),
    intro: ph.pick(['A new server is being added and the design review is due.', 'An auditor compared a week of flows with the segmentation design.', 'A pen test report said the user LAN can reach too much.', 'The network team wants a second opinion on the zone design.']),
    context: ph.pick([`${fa.org} runs a three-tier customer application behind a DMZ.`, `${fa.org} offers guest Wi-Fi in its offices.`, `${fa.org} requires all server administration to go through a jump host.`]),
    variant: `place-${fa.role}`, artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: 'Use Exhibit A to turn every address into a zone.' },
      { text: 'A flow is allowed only if Exhibit B names that zone pair and service.', evidenceRefs: [ev('B', REQS.map((_, i) => i + 3))] },
      { text: `Violations: ${fa.viols.map((v) => VIOL[v].what).join('; ')}.`, evidenceRefs: [ev('C', cL((e) => fa.viols.includes(e.kind as Viol)))] },
      { text: 'Candidates lose points by flagging approved app-to-database or jump host traffic.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: fa.offset !== 0 },
    fingerprint: ['fw-segment', fa.cidr.users, fa.viols.join(','), fa.role],
  };
}

function solve(seg: SolverView): SolverResult {
  const [A, B, C] = seg.artifacts;
  const byName = Object.fromEntries((Object.keys(ZNAME) as Zone[]).map((z) => [ZNAME[z], z])) as Record<string, Zone>;
  const cidr = Object.fromEntries(A.lines.slice(2).map(cells).map((c) => [byName[c[0]], c[1] === 'any public address' ? '0.0.0.0/0' : c[1]])) as Record<Zone, string>;
  const reqs: Req[] = B.lines.slice(2).map(cells).map((c) => { const [proto, ports] = c[2].split(' '); return { from: byName[c[0]], to: byName[c[1]], proto: proto as 'TCP' | 'UDP', ports, why: c[3] }; });
  const ok = (from: Zone, to: Zone, proto: string, port: number) => reqs.some((q) => q.from === from && q.to === to && q.proto === proto && q.ports.split(',').includes(String(port)));
  const flowOk = (f: Flow) => ok(zoneOf(cidr, f.src), zoneOf(cidr, f.dst), f.proto, f.port);
  const seen = C.lines.slice(2).map(cells).map((c) => { const [proto, port] = c[3].split(' '); return { src: c[1], dst: c[2], proto: proto as 'TCP' | 'UDP', port: Number(port) }; });
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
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
  if (fl) { const [allow, deny] = [choiceByLabel(fl, 'Allow')!, choiceByLabel(fl, 'Deny')!]; keys.flows = { rows: Object.fromEntries((fl.rows ?? []).map((row) => { const m = /^(.+) → (.+) (TCP|UDP) (\d+)$/.exec(row.label)!; return [row.id, ok(byName[m[1]], byName[m[2]], m[3], Number(m[4])) ? allow : deny]; })) }; }
  const vi = t('violations'); if (vi) keys.violations = { ids: vi.options.filter((op) => { const m = /^(\S+) → (\S+) (TCP|UDP) (\d+)$/.exec(op.text)!; return !flowOk({ src: m[1], dst: m[2], proto: m[3] as 'TCP' | 'UDP', port: Number(m[4]) }); }).map((op) => op.id) };
  const ad = t('admin'); if (ad) keys.admin = { ids: [ad.options.find((op) => /jump host/.test(op.text))!.id] };
  const ew = t('eastwest'); if (ew) keys.eastwest = { ids: [ew.options.find((op) => /^Micro-segmentation/.test(op.text))!.id] };
  const be = t('benign'); if (be) keys.benign = { ids: be.options.filter((op) => { const m = /^(.+) → (.+) (TCP|UDP) (\d+)$/.exec(op.text)!; const [fz, tz, pr, p] = [byName[m[1]], byName[m[2]], m[3], Number(m[4])]; return ok(fz, tz, pr, p) && seen.some((s) => zoneOf(cidr, s.src) === fz && zoneOf(cidr, s.dst) === tz && s.proto === pr && s.port === p); }).map((op) => op.id) };
  return { keys, problems: [] };
}

export const segmentDesign: PbqTemplate<Facts> = {
  id: 'fw-segment', version: 6, topic: 'firewall', domain: 'Security Operations', name: 'Segmentation design and flow audit',
  concepts: ['segmentation', 'false-positive-triage'],
  variants: ['place-web', 'place-app', 'place-db'], provides: [], accepts: [],
  drawFacts, build, solve,
};
