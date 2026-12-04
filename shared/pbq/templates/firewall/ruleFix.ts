/**
 * Firewall 1: a first-match rule table, a zone map with required flows and an incident ticket, an exam-sized traffic
 * log, and the security register (reference: approved scanners, the scanner vendor's address range whose new list has
 * not arrived, the support vendor, the uptime monitor, the change record). Keys come from the rule simulator
 * (engines/firewall.ts); the solver re-parses the exhibit text and re-simulates every option. The anchor asks how to
 * handle a port-scan alert: hostile recon (plain), the approved scanner (benign) or an address nobody can vouch for yet
 * (L3 gap: it sits in the vendor's range but is not on the list).
 */
import { RULE_HEAD, applyEdit, editText, firstMatch, inCidr, meetsAll, parseEdit, parseReq, parseRuleRow, portMatches, reqText, ruleRow, type Flow, type FlowReq, type FwEdit, type FwRule } from '../../engines/firewall';
import { cells } from '../../engines/log';
import { DOC_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, iso, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { optionByText } from '../../solverView';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, hotspot, multi, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Kind = 'plain' | 'benign' | 'gap';
interface Facts {
  variant: 'outage' | 'overpermissive'; kind: Kind; prefix: string; z: { dmz: number; app: number; db: number; users: number; mgmt: number };
  web: string; relay: string; backup: string; jumpPeer: number; app: string[]; db: string; users: string[]; jump: string; vendor: string; monitor: string;
  scanners: string[]; visitor: string; monitor2: string; prober: string; vrange: string; suspect: string; sites: string[]; c2: string; compromised: string; base: number; level: Level; org: string;
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  // A chained segment (core facts) is always plain.
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const a = f.int(1, 250);
  const prefix = core ? core.internalNet.split('.').slice(0, 2).join('.') : `10.${a}`;
  const coreUsers = core ? Number(core.internalNet.split('.')[2]) : -1;
  const zones = f.sample([10, 20, 30, 40, 50, 60, 70, 80].filter((x) => x !== coreUsers), 5);
  const [dmz, app, db, mgmt] = zones;
  const users = core ? coreUsers : zones[4];
  const net = (o: number, h: number) => `${prefix}.${o}.${h}`;
  const coreHost = core ? Number(core.users[0].ip.split('.').pop()) : -1;
  const uh = distinct(6, () => { let x = f.int(20, 230); while (x === coreHost) x = f.int(20, 230); return x; });
  const nets = f.shuffle(DOC_NETS);
  // nets[1] is the scanner vendor's range; nets[0] and nets[2] hold everyone else.
  const ext = distinct(14, () => `${f.pick([nets[0], nets[2]])}.${f.int(2, 254)}`).filter((x) => x !== core?.actorIp);
  // A scanner address never equals a Mixed chain's actor addresses (redrawn only then, so other seeds keep their draws).
  const coreExt = [core?.actorIp, core?.actorIp2, core?.serverIp];
  const sc = distinct(3, () => { let x: string; do x = `${nets[1]}.${f.int(2, 254)}`; while (coreExt.includes(x)); return x; });
  const scanners = [sc[0], sc[1]];
  const suspect = kind === 'benign' ? scanners[0] : kind === 'gap' ? sc[2] : ext[0];
  const dmzH = distinct(2, () => f.int(10, 40));
  return {
    variant: f.chance(0.5) ? 'outage' : 'overpermissive', kind, prefix, z: { dmz, app, db, users, mgmt },
    web: net(dmz, dmzH[0]), relay: net(dmz, dmzH[1]), backup: net(mgmt, f.int(41, 60)), app: [net(app, f.int(10, 19)), net(app, f.int(20, 29))], db: net(db, f.int(10, 40)),
    users: uh.slice(0, 5).map((h) => net(users, h)), jump: net(mgmt, f.int(5, 20)), jumpPeer: f.int(30, 40), vendor: ext[1], monitor: ext[2], monitor2: ext[10], prober: ext[11],
    scanners, visitor: ext[3], vrange: `${nets[1]}.0/24`, suspect, sites: ext.slice(4, 9), c2: core?.actorIp ?? ext[9],
    compromised: core ? core.users[0].ip : net(users, uh[5]), base: core?.baseTime ?? drawBaseTime(f), level,
    org: core?.org ?? f.pick(['Hollis Manufacturing', 'Meridian Retail Group', 'Larkspur County Services', 'Calder Freight']),
  };
}

const sub = (fa: Facts, o: number) => `${fa.prefix}.${o}.0/24`;

function rulesOf(fa: Facts): FwRule[] {
  const z = fa.z;
  const base: FwRule[] = [
    { id: '10', action: 'ALLOW', src: 'ANY', dst: fa.web, port: '443', proto: 'TCP', note: 'Public HTTPS to web' },
    { id: '20', action: 'ALLOW', src: sub(fa, z.dmz), dst: sub(fa, z.app), port: '8443', proto: 'TCP', note: 'Web tier to app tier' },
    { id: '30', action: 'ALLOW', src: sub(fa, z.app), dst: fa.db, port: '1433', proto: 'TCP', note: 'App tier to SQL' },
    { id: '40', action: 'ALLOW', src: sub(fa, z.users), dst: sub(fa, z.dmz), port: '443', proto: 'TCP', note: 'Staff to intranet web' },
    { id: '45', action: 'ALLOW', src: fa.backup, dst: sub(fa, z.db), port: '445', proto: 'TCP', note: 'Nightly DB backups' },
    { id: '50', action: 'ALLOW', src: fa.jump, dst: 'ANY', port: '22,3389', proto: 'TCP', note: 'Admin jump host' },
    { id: '55', action: 'ALLOW', src: sub(fa, z.users), dst: fa.relay, port: '587', proto: 'TCP', note: 'Staff mail submission' },
    { id: '60', action: 'DENY', src: sub(fa, z.users), dst: sub(fa, z.db), port: 'ANY', proto: 'ANY', note: 'Staff never reach DB zone' },
    { id: '70', action: 'ALLOW', src: sub(fa, z.users), dst: 'ANY', port: '80,443', proto: 'TCP', note: 'Staff web browsing' },
    { id: '90', action: 'DENY', src: 'ANY', dst: 'ANY', port: 'ANY', proto: 'ANY', note: 'Default deny' },
  ];
  if (fa.variant === 'outage') base.splice(2, 0, { id: '25', action: 'DENY', src: 'ANY', dst: sub(fa, z.db), port: '1433', proto: 'TCP', note: 'CHG-4412 restrict SQL' });
  else base.splice(1, 0, { id: '15', action: 'ALLOW', src: 'ANY', dst: 'ANY', port: '3389', proto: 'TCP', note: 'CHG-4398 vendor support (temp)' });
  return base;
}

function reqsOf(fa: Facts): FlowReq[] {
  const f = (src: string, dst: string, port: number): Flow => ({ src, dst, port, proto: 'TCP' });
  const out: FlowReq[] = [
    { flow: f(fa.visitor, fa.web, 443), allow: true, label: 'public site' },
    { flow: f(fa.app[0], fa.db, 1433), allow: true, label: 'app to SQL' },
    { flow: f(fa.users[0], fa.web, 443), allow: true, label: 'staff intranet' },
    { flow: f(fa.users[1], fa.db, 1433), allow: false, label: 'staff to SQL' },
    { flow: f(fa.scanners[1], fa.users[2], 3389), allow: false, label: 'internet RDP to staff' },
  ];
  if (fa.variant === 'overpermissive') out.push(
    { flow: f(fa.vendor, fa.jump, 3389), allow: true, label: 'vendor to jump host' },
    { flow: f(fa.vendor, fa.users[0], 3389), allow: false, label: 'vendor to staff PCs' },
    { flow: f(fa.vendor, fa.jump.replace(/\.\d+$/, `.${fa.jumpPeer}`), 3389), allow: false, label: 'vendor limited to the jump host' },
    { flow: f(fa.visitor, fa.jump, 3389), allow: false, label: 'only the vendor reaches the jump host' },
  );
  return out;
}
function containReqs(fa: Facts): FlowReq[] {
  const f = (src: string, dst: string, port: number): Flow => ({ src, dst, port, proto: 'TCP' });
  return [
    { flow: f(fa.compromised, fa.c2, 443), allow: false, label: 'containment: C2' },
    { flow: f(fa.compromised, fa.web, 443), allow: false, label: 'containment: no internal access' },
    { flow: f(fa.users[1], fa.web, 443), allow: true, label: 'containment: other staff keep intranet' },
  ];
}

interface LogEv { t: number; seq: number; flow: Flow; fw: 'perimeter' | 'internal'; role: string }
const VERDICT = {
  hostile: 'Keep open: the source is on no approved list, so treat it as hostile recon',
  close: 'Close: the source is an approved scanner, probing the DMZ as registered',
  unknown: 'Cannot tell: the source is in the vendor range, but not on its address list',
  denied: 'Close: every probe it sent was denied, so the scan cannot matter at all',
  every: 'Keep open: any scan of the DMZ is an attack and must always be escalated',
  noise: 'Close: internet scans are background noise and never need any review',
} as const;

/** Why rule x does or does not decide flow f (first-match walk). */
function ruleWhy(rules: readonly FwRule[], x: FwRule, f: Flow, winner: FwRule): string {
  const flow = `${f.src} → ${f.dst}:${f.port}`;
  if (x === winner) return `Correct: walking the table top-down, rule ${x.id} is the first rule whose source, destination, port and protocol all match ${flow}.`;
  if (!inCidr(f.src, x.src)) return `Rule ${x.id} only matches sources in ${x.src}; ${f.src} is not one of them.`;
  if (!inCidr(f.dst, x.dst)) return `Rule ${x.id} only matches destination ${x.dst}; this flow goes to ${f.dst}.`;
  if (!portMatches(x.port, f.port)) return `Rule ${x.id} only matches port ${x.port}; this flow uses ${f.port}.`;
  return rules.indexOf(x) > rules.indexOf(winner) ? `Rule ${x.id} would match too, but it sits below rule ${winner.id} and is never reached for this flow.` : `Rule ${x.id} does not decide this flow.`;
}

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const rules = rulesOf(fa);
  const reqs = reqsOf(fa);
  const creqs = containReqs(fa);
  const A = { id: '', kind: 'table' as const, title: 'Firewall policy (evaluated top-down, first match wins)', source: 'Firewall management console', lines: table(RULE_HEAD, rules.map(ruleRow)) };
  const z = fa.z;
  const B = { id: '', kind: 'report' as const, title: 'Zone map and required flows', source: 'Network design document', lines: [
    ...table(['Zone', 'Subnet', 'Key hosts'], [['DMZ', sub(fa, z.dmz), `web ${fa.web}, mail relay ${fa.relay}`], ['App', sub(fa, z.app), `app ${fa.app.join(', ')}`], ['DB', sub(fa, z.db), `sql ${fa.db}`], ['Staff', sub(fa, z.users), 'workstations'], ['Mgmt', sub(fa, z.mgmt), `jump ${fa.jump}, backup ${fa.backup}`]]),
    '', 'Required behaviour:', ...reqs.map(reqText), '', `Incident ticket: ${fa.compromised} is beaconing to ${fa.c2}; at the firewall, block every connection it starts.`, ...creqs.map(reqText),
  ] };
  // Traffic log.
  const evs: LogEv[] = [];
  let seq = 0;
  const at = (min: number) => fa.base + min * 60_000 + n.int(0, 59) * SEC;
  const push = (min: number, flow: Flow, role: string) => evs.push({ t: at(min), seq: seq++, flow, fw: flow.src.startsWith(fa.prefix) && flow.dst.startsWith(fa.prefix) ? 'internal' : 'perimeter', role });
  const tcp = (src: string, dst: string, port: number): Flow => ({ src, dst, port, proto: 'TCP' });
  const keyFlows: Flow[] = fa.variant === 'outage'
    ? [tcp(fa.app[0], fa.db, 1433), tcp(fa.app[1], fa.db, 1433), tcp(fa.app[1], fa.db, 1433)]
    : [tcp(fa.prober, fa.users[2], 3389), tcp(fa.sites[0], fa.users[0], 3389), tcp(fa.vendor, fa.jump, 3389)];
  keyFlows.forEach((fl, i) => push(5 + i * 2, fl, 'key'));
  [0, 1, 2].forEach(() => push(n.int(0, 30), tcp(fa.compromised, fa.c2, 443), 'c2'));
  // The flagged scanner and the approved one (and, apart from the benign variant, the second approved scanner too).
  const PROBE = [22, 23, 445, 8080, 21, 25, 3306, 5900];
  const probes = (src: string, k: number, role: string) => n.sample(PROBE, k).forEach((p) => push(n.int(0, 30), tcp(src, fa.web, p), role));
  probes(fa.suspect, level === 1 ? 3 : 4, 'suspect');
  probes(fa.scanners[1], level === 1 ? 2 : 3, 'scanner');
  if (!benign) probes(fa.scanners[0], 2, 'scanner');
  push(n.int(0, 30), tcp(fa.visitor, fa.web, 443), 'visitor');
  push(n.int(0, 30), tcp(fa.users[0], fa.web, 443), 'noise');
  push(n.int(0, 30), tcp(fa.users[1], fa.web, 443), 'noise');
  push(n.int(0, 30), tcp(fa.web, fa.app[1], 8443), 'noise');
  if (fa.variant === 'outage') push(n.int(0, 30), tcp(fa.vendor, fa.jump, 3389), 'vendor');
  const target = level === 1 ? n.int(18, 23) : level === 2 ? n.int(42, 48) : n.int(64, 72);
  // app[0] and users[2] only appear in the culprit flow, so its cited line is the only one carrying those addresses.
  const staffNoise = [fa.users[0], fa.users[1], fa.users[3], fa.users[4]];
  const NOISE: (() => [Flow, string])[] = [
    () => [tcp(n.pick(staffNoise), n.pick(fa.sites), n.pick([80, 443, 443])), 'browse'],
    () => [tcp(n.pick(staffNoise), fa.web, 443), 'noise'],
    () => [tcp(n.pick([fa.monitor, fa.monitor2]), fa.web, 443), 'monitor'],
    () => [tcp(fa.web, fa.app[1], 8443), 'noise'],
    () => [tcp(fa.app[1], fa.db, 1433), 'noise'],
    () => [tcp(fa.backup, fa.db, 445), 'noise'],
    () => [tcp(n.pick(staffNoise), fa.relay, 587), 'noise'],
    () => [tcp(fa.jump, n.pick([fa.db, fa.web, fa.app[1]]), n.pick([22, 3389])), 'noise'],
  ];
  push(n.int(0, 30), tcp(fa.monitor, fa.web, 443), 'monitor');
  push(n.int(0, 30), tcp(fa.monitor2, fa.web, 443), 'monitor');
  while (evs.length < target) { const [fl, role] = n.pick(NOISE)(); push(n.int(0, 30), fl, role); }
  evs.sort((x, y) => x.t - y.t || x.seq - y.seq);
  const off = level === 3 ? 60 : 0;
  const logLine = (e: LogEv) => {
    const m = firstMatch(rules, e.flow);
    const name = e.fw === 'perimeter' ? 'fw-edge' : 'fw-core';
    return `${iso(e.t, e.fw === 'internal' ? off : 0)} ${name} ${m?.action ?? 'DENY'} ${e.flow.proto} ${e.flow.src}:${40000 + (e.seq * 131) % 20000} -> ${e.flow.dst}:${e.flow.port}`;
  };
  const C = { id: '', kind: 'log' as const, title: off ? 'Firewall traffic log (fw-edge in UTC, fw-core in UTC+01:00)' : 'Firewall traffic log (times UTC)', source: 'Firewall syslog', lines: evs.map(logLine) };
  // Security register (reference).
  const ordRef: string[][] = [
    [fa.scanners[0], 'Approved scanner', 'Quarterly ASV scan of the DMZ from this address'],
    [fa.scanners[1], 'Approved scanner', 'Quarterly ASV scan of the DMZ from this address'],
    [fa.vrange, 'Scanner vendor range', 'Vendor is moving scanners within this range; new address list not yet received'],
    ['Scanner vendor contact', 'Contact', 'Account manager; phone number on the contract (out of band)'],
    [fa.vendor, 'Support vendor', `Remote support: RDP to the jump host ${fa.jump} only`],
    [fa.monitor, 'Monitoring', 'Uptime checks of the public site'],
    [fa.monitor2, 'Monitoring', 'Certificate expiry checks of the public site'],
    fa.variant === 'outage' ? ['CHG-4412', 'Change', 'Restrict SQL to the app tier; approved for last night’s window'] : ['CHG-4398', 'Change', 'Temporary vendor RDP rule; to be scoped to the jump host'],
    ['Edge NetFlow', 'Log source', 'Flow records for all edge traffic, kept 14 days'],
  ];
  const R = referenceExhibit({ id: '', title: 'Security register: approved external sources and changes', source: 'SOC register', columns: ['Item', 'Type', 'Note'], rows: ordRef });
  const arts = [A, B, C, R];
  arts.forEach((x, i) => { x.id = 'ABCD'[i]; });
  const CI = C.id; const RI = R.id;
  const rL = (item: string) => { const i = ordRef.findIndex((x) => x[0] === item); return i < 0 ? [] : [i + 3]; };
  const cLines = (pred: (e: LogEv) => boolean) => evs.flatMap((e, i) => (pred(e) ? [i + 1] : []));
  const aLine = (id: string) => rules.findIndex((x) => x.id === id) + 3;
  const ruleLabel = (x: FwRule) => `Rule ${x.id}: ${x.action} ${x.src} → ${x.dst} port ${x.port}`;
  const tag = { topic: 'firewall' as const };
  const tasks: Task[] = [];
  const outage = fa.variant === 'outage';
  const pickOpts = (key: Opt, others: Opt[]) => o.shuffle([key, ...o.shuffle(others)].slice(0, nOpts));
  const S = fa.suspect;

  // 1. the port-scan alert (anchor)
  const vKey: keyof typeof VERDICT = benign ? 'close' : gapK ? 'unknown' : 'hostile';
  const vWhy: Record<keyof typeof VERDICT, string> = {
    hostile: vKey === 'hostile' ? `Correct (BN-3): ${S} is neither an approved scanner nor in the vendor range in Exhibit ${RI}, so nothing explains the probes.` : benign ? `${S} is listed as an approved scanner in Exhibit ${RI}.` : `Violates AN-1: ${S} sits in ${fa.vrange}, whose new address list has not arrived; nothing yet shows it is hostile.`,
    close: vKey === 'close' ? `Correct (BN-1, BN-3): ${S} is an approved scanner in Exhibit ${RI}, and it only probed the DMZ web server.` : gapK ? `Violates BN-3: ${S} is not on the approved list; being inside the vendor range is not approval.` : `Violates BN-3: ${S} is on no approved list in Exhibit ${RI}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${S} is in ${fa.vrange}, where the vendor is moving scanners, but the new list has not been received.` : `${S} is ${benign ? 'listed by address' : 'outside the vendor range'}, so the register settles it.`,
    denied: 'Denied probes still show someone mapping the perimeter; whether that is allowed depends on who sent them.',
    every: 'Approved scans are expected; escalating them wastes the SOC’s time (BN-1).',
    noise: 'Scans from unknown sources are reviewed against the register; they are not automatically noise.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: [CI, RI], concept: 'false-positive-triage', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-2'] : ['BN-3'],
    prompt: `The perimeter IDS raised a port-scan alert for ${S} against the DMZ web server (Exhibit ${CI}). How should the alert be handled?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as (keyof typeof VERDICT)[]).filter((k) => k !== vKey).map((k) => ({ id: `v-${k}`, text: VERDICT[k], why: vWhy[k] }))), correct: `v-${vKey}`,
    reason: benign ? `${S} is an approved scanner in Exhibit ${RI}, and its probes stay on the DMZ web server: close the alert as expected activity.` : gapK ? `${S} is in ${fa.vrange}, the scanner vendor’s range, but not on its address list, and the register says the new list has not arrived. The alert cannot be closed or escalated until the vendor confirms the address.` : `${S} is on no approved list and outside the vendor range in Exhibit ${RI}: unexplained probes of the perimeter are hostile reconnaissance until shown otherwise.`,
    takeaway: 'Check a scan’s source against the register before closing or escalating.',
    hints: [`Find ${S} in Exhibit ${RI}, by address and by range.`, 'Does being in a vendor’s range make an address approved?'],
    evidence: [ev(CI, cLines((e) => e.role === 'suspect').slice(0, 1)), ev(RI, benign ? rL(S) : rL(fa.vrange))],
    plausible: benign ? ['v-every', 'v-hostile'] : gapK ? ['v-close', 'v-hostile'] : ['v-denied', 'v-close'] }, o));

  // 2. the unconfirmed address (L3 gap)
  if (gapK) {
    const G: Opt[] = [
      { id: 'g-vendor', text: `Ask the vendor’s contract contact whether ${S} is theirs`, why: `Correct (AN-2): the vendor is an independent source for its own addresses, reached out of band (Exhibit ${RI}).` },
      { id: 'g-close', text: `Close the alert, since ${S} sits inside the vendor’s range`, why: 'Violates BN-3: an address in a range is not on the approved list; anyone else could hold it.' },
      { id: 'g-block', text: `Block the whole ${fa.vrange} range at the edge until they reply`, why: 'Disrupts the approved scanners in that range, which the register lists.' },
      { id: 'g-hostile', text: `Escalate ${S} as hostile recon, since it is not on the list`, why: 'Violates AN-1: the list is known to be out of date; its absence is a gap, not evidence.' },
      { id: 'g-wait', text: 'Wait for next quarter’s scan and compare the addresses then', why: 'Leaves an unexplained source unresolved for months.' },
      { id: 'g-denied', text: `Close it, since every probe from ${S} was denied anyway`, why: 'Denied probes still need an explanation; the question is who sent them.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: [CI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the team settle the alert for ${S}?`, options: o.shuffle(G), correct: 'g-vendor',
      reason: `Exhibit ${RI} says the vendor is moving scanners within ${fa.vrange} and the new list has not arrived. Only the vendor can say whether ${S} is theirs; ask through the contract contact, not through anything the unknown source controls.`,
      takeaway: 'An out-of-date allow-list is a gap: confirm with its owner, out of band.',
      hints: [`What does Exhibit ${RI} say about ${fa.vrange}?`, 'Who can vouch for a scanner address?'],
      evidence: [ev(CI, cLines((e) => e.role === 'suspect').slice(0, 1)), ev(RI, [...rL(fa.vrange), ...rL('Scanner vendor contact')])], plausible: ['g-close', 'g-hostile'] }, o));
  }

  // 3. which rule causes the problem
  const kf = keyFlows[0];
  const culprit = firstMatch(rules, kf)!;
  const intended = outage ? rules.find((x) => x.id === '30')! : rules.find((x) => x.id === '50')!;
  const others = n.shuffle(rules.filter((x) => x !== culprit && x !== intended && x.id !== '90'));
  const cRules = [culprit, intended, rules.find((x) => x.id === '90')!, ...others].slice(0, nOpts);
  tasks.push(single({ ...tag, id: 'culprit', exhibitRefs: ['A', CI], concept: 'firewall-rule-order',
    prompt: outage ? `After last night’s change, the app servers cannot reach SQL (${kf.src} → ${kf.dst}:1433 in Exhibit ${CI}). Which rule is responsible?` : `Exhibit ${CI} shows internet hosts reaching staff PCs on 3389 (e.g. ${kf.src} → ${kf.dst}:${kf.port}). Which rule allows this?`,
    options: cRules.map((x) => ({ id: `cul-${x.id}`, text: ruleLabel(x), why: ruleWhy(rules, x, kf, culprit) })), correct: `cul-${culprit.id}`,
    reason: `Rules are evaluated top-down and the first match wins. Rule ${culprit.id} (${culprit.note}) matches the flow before ${outage ? 'the intended allow, rule 30' : 'any narrower rule'}, so it decides the outcome.`,
    takeaway: 'Find the first matching rule, not the most specific one.',
    hints: ['Walk Exhibit A from the top for this exact flow.', 'Check source, destination, port and protocol for each rule in order.'],
    evidence: [ev('A', [aLine(culprit.id)]), ev(CI, cLines((e) => e.flow === kf))], plausible: [`cul-${intended.id}`] }, o));

  // 4. best fix (simulated)
  const fixes: FwEdit[] = outage
    ? [{ op: 'move-below', id: '25', below: '30' }, { op: 'delete', id: '90' }, { op: 'change', id: '25', rule: { action: 'ALLOW', src: 'ANY', dst: sub(fa, z.db), port: '1433', proto: 'TCP' } }, { op: 'move-below', id: '30', below: '60' },
      { op: 'insert-top', rule: { action: 'ALLOW', src: 'ANY', dst: fa.db, port: '1433', proto: 'TCP' } }, { op: 'move-below', id: '60', below: '70' }]
    : [{ op: 'change', id: '15', rule: { action: 'ALLOW', src: fa.vendor, dst: fa.jump, port: '3389', proto: 'TCP' } }, { op: 'move-below', id: '15', below: '90' }, { op: 'change', id: '15', rule: { action: 'ALLOW', src: fa.vendor, dst: 'ANY', port: '3389', proto: 'TCP' } },
      { op: 'change', id: '15', rule: { action: 'ALLOW', src: fa.vendor, dst: sub(fa, z.mgmt), port: '3389', proto: 'TCP' } }, { op: 'delete', id: '15' }, { op: 'change', id: '15', rule: { action: 'ALLOW', src: 'ANY', dst: fa.jump, port: '3389', proto: 'TCP' } }];
  const passing = fixes.filter((e) => meetsAll(applyEdit(rules, e), reqs));
  const failsOn = (e: FwEdit) => reqs.find((q) => !meetsAll(applyEdit(rules, e), [q]))!;
  const fOpts: Opt[] = fixes.map((e, i) => ({ id: `fix-${i}`, text: editText(e), why: passing.includes(e) ? 'Correct: after this change every “Required behaviour” flow in Exhibit B behaves as specified.' : `After "${editText(e)}", the "${failsOn(e).label}" flow is still ${failsOn(e).allow ? 'blocked' : 'allowed'}, against Exhibit B.` }));
  const fKey = fOpts[fixes.indexOf(passing[0])];
  tasks.push(single({ ...tag, id: 'fix', exhibitRefs: ['A', 'B'], concept: 'least-privilege-rules', prompt: 'Which single change meets every line under “Required behaviour” in Exhibit B? (The incident ticket’s containment lines are a separate task.)',
    options: pickOpts(fKey, fOpts.filter((x) => x !== fKey)), correct: fKey.id,
    reason: outage ? 'Moving the restrictive rule below the app-to-SQL allow restores the app tier while still blocking everyone else from SQL. Turning the deny into an allow would open SQL to every source.' : 'Narrowing the temporary rule to the vendor address and the jump host keeps vendor support working and closes RDP to everything else.',
    takeaway: 'Fix rule order or scope; never fix an outage by opening access wider than needed.',
    hints: ['Test each option against every MUST line under “Required behaviour”.', 'Watch for options that fix one flow but open another.'],
    evidence: [ev('A', [aLine(culprit.id)]), ev('B', [B.lines.findIndex((l) => l.includes(`(${outage ? 'app to SQL' : 'vendor to jump host'})`)) + 1])], plausible: ['fix-2'] }, o));

  // 5. which flows are currently allowed
  const cand: { f: Flow; label: string }[] = [
    { f: tcp(fa.users[0], fa.web, 443), label: `${fa.users[0]} → ${fa.web}:443` },
    { f: tcp(fa.app[1], fa.db, 1433), label: `${fa.app[1]} → ${fa.db}:1433` },
    { f: tcp(fa.users[2], fa.db, 1433), label: `${fa.users[2]} → ${fa.db}:1433` },
    { f: tcp(fa.jump, fa.db, 22), label: `${fa.jump} → ${fa.db}:22` },
    { f: tcp(fa.visitor, fa.users[1], 3389), label: `${fa.visitor} → ${fa.users[1]}:3389` },
    { f: tcp(fa.web, fa.db, 1433), label: `${fa.web} → ${fa.db}:1433` },
  ];
  const allowedIds = cand.flatMap((c, i) => (firstMatch(rules, c.f)?.action === 'ALLOW' ? [`fl-${i}`] : []));
  tasks.push(multi({ ...tag, id: 'flows', exhibitRefs: ['A'], concept: 'firewall-rule-order', prompt: `With the policy exactly as shown in Exhibit A, which flows are allowed? Select ${allowedIds.length}.`,
    options: cand.map((c, i) => { const m = firstMatch(rules, c.f)!; return { id: `fl-${i}`, text: `TCP ${c.label}`, why: `For ${c.label} the first match is rule ${m.id} (${m.action}${m.note ? `, ${m.note}` : ''}).` }; }),
    correct: allowedIds,
    reason: 'Each flow is decided by the first rule that matches it. Flows that reach no specific allow fall through to the default deny at the bottom of the table.',
    takeaway: 'Simulate each flow against the table in order; stop at the first match.',
    hints: ['Work through one flow at a time, top to bottom in Exhibit A.', 'Remember the broad rules near the top.'],
    evidence: [ev('A', [...new Set(cand.filter((_, i) => allowedIds.includes(`fl-${i}`)).map((c) => aLine(firstMatch(rules, c.f)!.id)))])] }, o));

  // 6. containment rule
  const cfix: FwEdit[] = [
    { op: 'insert-top', rule: { action: 'DENY', src: fa.compromised, dst: 'ANY', port: 'ANY', proto: 'ANY' } },
    { op: 'insert-end', rule: { action: 'DENY', src: fa.compromised, dst: 'ANY', port: 'ANY', proto: 'ANY' } },
    { op: 'insert-top', rule: { action: 'DENY', src: sub(fa, z.users), dst: 'ANY', port: 'ANY', proto: 'ANY' } },
    { op: 'insert-top', rule: { action: 'DENY', src: 'ANY', dst: fa.c2, port: 'ANY', proto: 'ANY' } },
    { op: 'insert-top', rule: { action: 'DENY', src: fa.compromised, dst: fa.c2, port: 'ANY', proto: 'ANY' } },
    { op: 'insert-top', rule: { action: 'DENY', src: 'ANY', dst: fa.compromised, port: 'ANY', proto: 'ANY' } },
  ];
  const cpass = cfix.filter((e) => meetsAll(applyEdit(rules, e), creqs));
  const CWHY = [
    'Correct: placed first, it blocks every connection the host starts and nothing else.',
    'Appended below the default deny and the staff allow rules, it is never reached: the host keeps its access.',
    'Blocking the whole staff subnet cuts off every other employee too, against the containment lines.',
    `Only traffic to ${fa.c2} stops; the host can still reach internal servers such as ${fa.web}.`,
    `Only the host’s C2 sessions stop; its connections to internal servers are still allowed.`,
    'This blocks connections made to the host, not the ones it starts, so the beacon continues.',
  ];
  const ctOpts = cfix.map((e, i) => ({ id: `ct-${i}`, text: editText(e), why: cpass.includes(e) ? CWHY[0] : CWHY[i] }));
  const ctKey = ctOpts[cfix.indexOf(cpass[0])];
  tasks.push(single({ ...tag, id: 'contain', exhibitRefs: ['A', 'B'], concept: 'segmentation', prompt: `Exhibit B’s incident ticket asks the firewall to block every connection ${fa.compromised} starts. Which change meets the containment MUST lines without disrupting other staff?`,
    options: pickOpts(ctKey, ctOpts.filter((x) => x !== ctKey)), correct: ctKey.id,
    reason: `A host-specific deny at the top of the table matches before the staff allow rules, so ${fa.compromised} is cut off while other staff keep their access. A rule at the bottom never matches, blocking only the C2 address leaves lateral movement open, and blocking traffic to the host does not stop what it starts. The firewall only sees traffic that crosses it, so peers on the same staff subnet still need host-level isolation (for example EDR network containment).`,
    takeaway: 'Containment rules must be specific and placed above the rules they override.',
    hints: ['Where must a deny rule sit to beat an allow rule?', 'Check the containment MUST lines in Exhibit B.'],
    evidence: [ev(CI, cLines((e) => e.role === 'c2').slice(0, 1)), ev('B', [B.lines.findIndex((l) => l.startsWith('Incident ticket')) + 1])], plausible: ['ct-3'] }, o));

  // 7. which rule matched each log line (more rows than distinct rules)
  const pick1 = (pred: (e: LogEv) => boolean) => cLines(pred)[0];
  const picks = [pick1((e) => e.role === 'c2'), pick1((e) => e.role === 'browse'), pick1((e) => e.role === 'suspect'), pick1((e) => e.role === 'key'), pick1((e) => e.role === 'monitor'), pick1((e) => e.role === 'scanner')]
    .filter((x): x is number => x !== undefined).slice(0, level === 1 ? 4 : 5).sort((a, b) => a - b);
  const ruleChoices = rules.map((x) => ({ id: `r-${x.id}`, text: `Rule ${x.id}` }));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'match', exhibitRefs: ['A', CI], concept: 'firewall-rule-order', prompt: `For each Exhibit ${CI} line, choose the rule that handled it.`, choices: ruleChoices,
    rows: picks.map((ln, i) => { const e = evs[ln - 1]; const m = firstMatch(rules, e.flow)!; return { id: `m-${i}`, label: `Line ${ln}: ${e.flow.src} → ${e.flow.dst}:${e.flow.port}`, correct: `r-${m.id}`, why: `Rule ${m.id} is the first rule matching ${e.flow.src} → ${e.flow.dst}:${e.flow.port}${m.note ? ` (${m.note})` : ''}.` }; }),
    reason: 'Every log line is the result of exactly one rule: the first one in the table that matches all of its fields.',
    takeaway: 'Log action plus first-match simulation tells you which rule to change.',
    hints: ['Copy the source, destination and port of each line.', 'Then walk Exhibit A from the top.'],
    evidence: [ev(CI, picks), ev('A', [...new Set(picks.map((ln) => aLine(firstMatch(rules, evs[ln - 1].flow)!.id)))])] }, o));

  // 8. external sources the register approves (S itself is left out, so the shape never depends on the variant)
  const approvedSrc = [fa.scanners[1], fa.monitor, fa.monitor2];
  const unapproved = [fa.c2, fa.visitor, ...fa.sites.filter((x) => evs.some((e) => e.flow.dst === x))].filter((x) => x !== S);
  const srcShown = [...approvedSrc, ...unapproved.slice(0, level === 1 ? 2 : 3)];
  tasks.push(multi({ ...tag, id: 'approved', exhibitRefs: [CI, RI], concept: 'false-positive-triage', rules: ['BN-3'],
    prompt: `Apart from ${S}, which of these external addresses in Exhibit ${CI} does Exhibit ${RI} list as approved? Select ${approvedSrc.length}.`,
    options: srcShown.map((x) => ({ id: `ap-${x}`, text: x, why: approvedSrc.includes(x) ? `Correct: Exhibit ${RI} lists ${x} (${ordRef.find((q) => q[0] === x)![1].toLowerCase()}).` : x === fa.c2 ? `${x} is the address the compromised host beacons to; it is on no list.` : x === fa.visitor ? `${x} is an ordinary visitor of the public site; it is on no list.` : `${x} is a site staff browse to; it is on no list.` })),
    correct: approvedSrc.map((x) => `ap-${x}`),
    reason: `Exhibit ${RI} lists the approved scanners and the monitoring services by address. Everything else in the log, however routine, is not on the register.`,
    takeaway: 'Approved means listed in the register, by address.',
    hints: [`Look up each address in Exhibit ${RI}.`, 'Routine traffic is not the same as approved.'],
    evidence: [ev(CI, [pick1((e) => e.flow.src === fa.monitor), pick1((e) => e.flow.src === fa.scanners[1])].filter((x): x is number => x !== undefined)), ev(RI, approvedSrc.flatMap(rL))], plausible: [`ap-${fa.visitor}`] }, o));

  // 9. reachability hotspot on a zone diagram
  const nodes = [
    { id: 'n-net', label: 'Internet', sub: fa.c2, x: 110, y: 60, ip: fa.c2 },
    { id: 'n-web', label: 'DMZ web', sub: fa.web, x: 340, y: 60, ip: fa.web },
    { id: 'n-app', label: 'App server', sub: fa.app[0], x: 570, y: 60, ip: fa.app[0] },
    { id: 'n-db', label: 'SQL server', sub: fa.db, x: 570, y: 220, ip: fa.db },
    { id: 'n-jump', label: 'Jump host', sub: fa.jump, x: 340, y: 220, ip: fa.jump },
  ];
  const reach = nodes.filter((x) => firstMatch(rules, tcp(fa.compromised, x.ip, 443))?.action === 'ALLOW');
  tasks.push(hotspot({ ...tag, id: 'reach', exhibitRefs: ['A'], concept: 'segmentation', prompt: `Before any change, which destinations can ${fa.compromised} (staff zone) reach on TCP 443? Select ${reach.length}.`,
    diagram: { width: 680, height: 290, nodes: [...nodes.map(({ ip: _ip, ...x }) => x), { id: 'n-host', label: 'Staff PC', sub: fa.compromised, x: 110, y: 220 }], links: [['n-host', 'n-net'], ['n-host', 'n-web'], ['n-host', 'n-jump'], ['n-web', 'n-app'], ['n-app', 'n-db']] },
    targets: nodes.map((x) => { const m2 = firstMatch(rules, tcp(fa.compromised, x.ip, 443))!; return { id: x.id, text: `${x.label} (${x.ip})`, why: `${fa.compromised} → ${x.ip}:443 first matches rule ${m2.id} (${m2.action}${m2.note ? `, ${m2.note}` : ''}).` }; }),
    correct: reach.map((x) => x.id),
    reason: 'Rule 70 allows staff to any destination on 80 and 443, which includes internal servers, while rule 60 blocks the DB zone first. Broad "ANY" destinations in allow rules reach further than their comment suggests.',
    takeaway: 'An allow rule with destination ANY includes internal zones, not just the internet.',
    hints: ['Simulate the flow to each destination with the staff source address.', 'Check where the staff deny rule sits relative to the browsing rule.'],
    evidence: [ev('A', [aLine('60'), aLine('70')])] }, o));

  const order = level === 1 ? ['verdict', 'culprit', 'flows', 'fix', 'contain', 'reach']
    : level === 2 ? ['verdict', 'culprit', 'fix', 'contain', 'match', 'approved', 'flows']
      : gapK ? ['verdict', 'gap', 'culprit', 'fix', 'contain', 'match', 'approved'] : ['verdict', 'approved', 'culprit', 'fix', 'contain', 'match'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'fw-rules', title: ph.pick(outage ? ['App tier lost database access', 'SQL outage after a firewall change', 'Change window broke the app', 'Database unreachable from app servers'] : ['RDP exposed to the internet', 'Over-permissive vendor rule', 'Unexpected inbound RDP', 'Temporary rule left in place']),
    intro: ph.pick([`You are on the network security team; the IDS has also raised a port-scan alert for ${S}.`, `A ticket landed in the firewall team queue this morning, next to an IDS alert for ${S}.`, `The SOC asks you to confirm what the firewall allows and to triage an IDS alert for ${S}.`]),
    context: ph.pick([`${fa.org} keeps a strict three-tier design for its customer application.`, `${fa.org} requires every firewall change to keep the documented required flows.`, `${fa.org} runs production and staff networks behind the same firewall pair.`]),
    variant: `${fa.variant}-${kind}`, artifacts: arts, tasks: ordered,
    walkthrough: [
      { text: `Look up ${S} in Exhibit ${RI}: ${benign ? 'an approved scanner, so close the alert' : gapK ? 'inside the vendor range but not on the list, so confirm with the vendor' : 'not listed and outside the vendor range, so it is hostile recon'}.`, evidenceRefs: [ev(RI, benign ? rL(S) : rL(fa.vrange))] },
      { text: `Start with the symptom in Exhibit ${CI} and copy the exact flow (${kf.src} → ${kf.dst}:${kf.port}).`, evidenceRefs: [ev(CI, cLines((e) => e.flow === kf))] },
      { text: `Walk Exhibit A top-down: rule ${culprit.id} is the first match.`, evidenceRefs: [ev('A', [aLine(culprit.id)])] },
      { text: 'Test each fix against every “Required behaviour” line in Exhibit B, not just the broken flow.' },
      { text: 'For containment, a host deny must sit above the staff allow rules; candidates lose points by appending it at the bottom.' },
    ],
    meta: { falsePositives: level === 1 ? 1 : level === 2 ? 2 : 3, mixedFormat: off !== 0, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${S} is an approved scanner probing the DMZ as registered: the port-scan alert is a false positive.` : undefined },
    fingerprint: [`fw-rules:${fa.variant}`, kind, fa.prefix, fa.compromised, fa.c2, S],
  };
}

/* ---------- independent solver: reads the exhibit text and re-simulates ---------- */
function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const head = (a: { lines: readonly string[] }) => cells(a.lines[0] ?? '');
  const A = seg.artifacts.find((a) => head(a).includes('Action'));
  const B = seg.artifacts.find((a) => a.lines.some((l) => l.startsWith('Required behaviour')));
  const C = seg.artifacts.find((a) => a.kind === 'log');
  const R = seg.artifacts.find((a) => head(a).includes('Note') && head(a).includes('Type'));
  if (!A || !B || !C || !R) return { keys, problems: ['missing exhibits'] };
  const reg = R.lines.slice(2).map(cells);
  if (!reg.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const rules = A.lines.slice(2).map((l) => parseRuleRow(cells(l))).filter((x): x is FwRule => !!x);
  const reqs = B.lines.map(parseReq).filter((x): x is FlowReq => !!x);
  const base = reqs.filter((q) => !q.label.startsWith('containment'));
  const creqs = reqs.filter((q) => q.label.startsWith('containment'));
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = task.options.find((x) => x.text === text); if (op) keys[id] = { ids: [op.id] }; else problems.push(`${id}: no option "${text}"`); };
  const approved = new Set(reg.filter((c) => /^(Approved scanner|Support vendor|Monitoring)$/.test(c[1])).map((c) => c[0]));
  const scannerOk = new Set(reg.filter((c) => c[1] === 'Approved scanner').map((c) => c[0]));
  const pendingRanges = reg.filter((c) => c[1] === 'Scanner vendor range' && /not yet received/.test(c[2])).map((c) => c[0]);
  const vt = t('verdict');
  const S = vt ? /alert for (\S+) against/.exec(vt.prompt)?.[1] ?? '' : '';
  if (vt) byText('verdict', scannerOk.has(S) ? VERDICT.close : pendingRanges.some((cidr) => inCidr(S, cidr)) ? VERDICT.unknown : VERDICT.hostile);
  const gp = t('gap');
  if (gp) { const op = gp.options.filter((x) => /^Ask the vendor’s contract contact/.test(x.text)); if (!scannerOk.has(S) && pendingRanges.some((cidr) => inCidr(S, cidr)) && reg.some((c) => c[1] === 'Contact') && op.length === 1) keys.gap = { ids: [op[0].id] }; else problems.push('gap: address is not pending'); }
  const flowOf = (text: string): Flow | null => { const m = /(\d+\.\d+\.\d+\.\d+) → (\d+\.\d+\.\d+\.\d+):(\d+)/.exec(text); return m ? { src: m[1], dst: m[2], port: Number(m[3]), proto: 'TCP' } : null; };
  const cul = t('culprit');
  if (cul) { const kf = flowOf(cul.prompt)!; const m = firstMatch(rules, kf)!; keys.culprit = { ids: cul.options.filter((op) => op.text.startsWith(`Rule ${m.id}:`)).map((op) => op.id) }; }
  const evalOpts = (taskId: string, req: FlowReq[]) => {
    const task = t(taskId); if (!task) return;
    const ok = task.options.filter((op) => { const e = parseEdit(op.text); if (!e) { problems.push(`${taskId}: cannot parse "${op.text}"`); return false; } return meetsAll(applyEdit(rules, e), req); });
    if (ok.length !== 1) problems.push(`${taskId}: ${ok.length} options pass the simulator`);
    keys[taskId] = { ids: ok.map((op) => op.id) };
  };
  evalOpts('fix', base);
  evalOpts('contain', creqs);
  const fl = t('flows'); if (fl) keys.flows = { ids: fl.options.filter((op) => firstMatch(rules, flowOf(op.text)!)?.action === 'ALLOW').map((op) => op.id) };
  const mt = t('match');
  if (mt) keys.match = { rows: Object.fromEntries((mt.rows ?? []).map((row) => {
    const ln = Number(/^Line (\d+):/.exec(row.label)![1]);
    const lm = /(\S+) (ALLOW|DENY) TCP (\S+):\d+ -> (\S+):(\d+)$/.exec(C.lines[ln - 1])!;
    const rule = firstMatch(rules, { src: lm[3], dst: lm[4], port: Number(lm[5]), proto: 'TCP' })!;
    if (rule.action !== lm[2]) problems.push(`log line ${ln} action ${lm[2]} disagrees with rule ${rule.id}`);
    const choice = optionByText(mt, `Rule ${rule.id}`);
    if (!choice) problems.push(`match: no choice reads "Rule ${rule.id}"`);
    return [row.id, choice ?? ''];
  })) };
  // Every traffic-log verdict must be what the policy (first match) gives, not only the lines a task asks about.
  C.lines.forEach((l, i) => {
    const lm = /(ALLOW|DENY) TCP (\S+):\d+ -> (\S+):(\d+)$/.exec(l);
    if (!lm) return;
    const rule = firstMatch(rules, { src: lm[2], dst: lm[3], port: Number(lm[4]), proto: 'TCP' });
    if ((rule?.action ?? 'DENY') !== lm[1]) problems.push(`log line ${i + 1} says ${lm[1]} but the policy gives ${rule ? `rule ${rule.id} ${rule.action}` : 'default deny'}`);
  });
  const ap = t('approved'); if (ap) keys.approved = { ids: ap.options.filter((op) => approved.has(op.text)).map((op) => op.id) };
  const rt = t('reach');
  if (rt) keys.reach = { ids: (rt.diagram?.nodes ?? []).filter((nd) => rt.options.some((op) => op.id === nd.id)).filter((nd) => firstMatch(rules, { src: /(\S+) \(staff zone\)/.exec(rt.prompt)![1], dst: nd.sub!, port: 443, proto: 'TCP' })?.action === 'ALLOW').map((nd) => nd.id) };
  return { keys, problems };
}

export const ruleFix: PbqTemplate<Facts> = {
  id: 'fw-rules', version: 7, topic: 'firewall', domain: 'Security Operations', name: 'First-match rule analysis, fix and containment',
  concepts: ['firewall-rule-order', 'least-privilege-rules', 'segmentation', 'false-positive-triage', 'collection-gap'],
  variants: ['outage-plain', 'overpermissive-plain', 'outage-benign', 'overpermissive-benign', 'outage-gap', 'overpermissive-gap'], provides: ['containment'], accepts: ['compromised-host', 'attacker-ip'],
  review3: true,
  drawFacts, build, solve,
};
