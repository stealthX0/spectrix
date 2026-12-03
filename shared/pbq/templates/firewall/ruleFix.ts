/**
 * Firewall 1: a first-match rule table, a zone map with required flows, and a traffic log. Keys come from the rule
 * simulator (engines/firewall.ts); the solver re-parses the exhibit text and re-simulates every option.
 */
import { DIFFICULTY } from '../../difficulty';
import { RULE_HEAD, applyEdit, editText, firstMatch, meetsAll, parseEdit, parseReq, parseRuleRow, reqText, ruleRow, type Flow, type FlowReq, type FwEdit, type FwRule } from '../../engines/firewall';
import { cells } from '../../engines/log';
import { DOC_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, iso, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { optionByText } from '../../solverView';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, hotspot, multi, rowsTask, single, type Opt } from '../helpers';

interface Facts {
  variant: 'outage' | 'overpermissive'; prefix: string; z: { dmz: number; app: number; db: number; users: number; mgmt: number };
  web: string; jumpPeer: number; app: string[]; db: string; users: string[]; jump: string; vendor: string; scanners: string[]; c2: string; compromised: string;
  base: number; nFp: number; level: Level; org: string;
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const a = f.int(1, 250);
  const prefix = core ? core.internalNet.split('.').slice(0, 2).join('.') : `10.${a}`;
  const coreUsers = core ? Number(core.internalNet.split('.')[2]) : -1;
  const zones = f.sample([10, 20, 30, 40, 50, 60, 70, 80].filter((x) => x !== coreUsers), 5);
  const [dmz, app, db, mgmt] = zones;
  const users = core ? coreUsers : zones[4];
  const net = (o: number, h: number) => `${prefix}.${o}.${h}`;
  // In a Mixed chain the compromised host is the CoreFacts user: the other staff addresses must differ from it.
  const coreHost = core ? Number(core.users[0].ip.split('.').pop()) : -1;
  const uh = distinct(4, () => { let x = f.int(20, 230); while (x === coreHost) x = f.int(20, 230); return x; });
  const nets = f.shuffle(DOC_NETS);
  return {
    variant: f.chance(0.5) ? 'outage' : 'overpermissive', prefix, z: { dmz, app, db, users, mgmt },
    web: net(dmz, f.int(10, 30)), app: [net(app, f.int(10, 19)), net(app, f.int(20, 29))], db: net(db, f.int(10, 40)),
    users: uh.slice(0, 3).map((h) => net(users, h)), jump: net(mgmt, f.int(5, 20)), jumpPeer: f.int(30, 60), vendor: `${nets[0]}.${f.int(2, 254)}`,
    scanners: [`${nets[1]}.${f.int(2, 120)}`, `${nets[1]}.${f.int(121, 254)}`, `${nets[2]}.${f.int(2, 254)}`], c2: core?.actorIp ?? `${nets[2]}.${f.int(2, 254)}`,
    compromised: core ? core.users[0].ip : net(users, uh[3]), base: core?.baseTime ?? drawBaseTime(f), nFp: f.int(k.falsePositives[0], k.falsePositives[1]), level,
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
    { id: '50', action: 'ALLOW', src: fa.jump, dst: 'ANY', port: '22,3389', proto: 'TCP', note: 'Admin jump host' },
    { id: '60', action: 'DENY', src: sub(fa, z.users), dst: sub(fa, z.db), port: 'ANY', proto: 'ANY', note: 'Staff never reach DB zone' },
    { id: '70', action: 'ALLOW', src: sub(fa, z.users), dst: 'ANY', port: '80,443', proto: 'TCP', note: 'Staff web browsing' },
    { id: '90', action: 'DENY', src: 'ANY', dst: 'ANY', port: 'ANY', proto: 'ANY', note: 'Default deny' },
  ];
  if (fa.variant === 'outage') base.splice(2, 0, { id: '25', action: 'DENY', src: 'ANY', dst: sub(fa, z.db), port: '1433', proto: 'TCP', note: 'CHG-4412 restrict SQL' });
  else base.splice(1, 0, { id: '15', action: 'ALLOW', src: 'ANY', dst: 'ANY', port: '3389', proto: 'TCP', note: 'Vendor support (temp)' });
  return base;
}

function reqsOf(fa: Facts): FlowReq[] {
  const f = (src: string, dst: string, port: number): Flow => ({ src, dst, port, proto: 'TCP' });
  const out: FlowReq[] = [
    { flow: f(fa.scanners[2], fa.web, 443), allow: true, label: 'public site' },
    { flow: f(fa.app[0], fa.db, 1433), allow: true, label: 'app to SQL' },
    { flow: f(fa.users[0], fa.web, 443), allow: true, label: 'staff intranet' },
    { flow: f(fa.users[1], fa.db, 1433), allow: false, label: 'staff to SQL' },
    { flow: f(fa.scanners[0], fa.users[2], 3389), allow: false, label: 'internet RDP to staff' },
  ];
  if (fa.variant === 'overpermissive') out.push({ flow: f(fa.vendor, fa.jump, 3389), allow: true, label: 'vendor to jump host' }, { flow: f(fa.vendor, fa.users[0], 3389), allow: false, label: 'vendor to staff PCs' }, { flow: f(fa.vendor, fa.jump.replace(/\.\d+$/, `.${fa.jumpPeer}`), 3389), allow: false, label: 'vendor limited to the jump host' });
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

interface LogEv { t: number; seq: number; flow: Flow; fw: 'perimeter' | 'internal' }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const rules = rulesOf(fa);
  const reqs = reqsOf(fa);
  const creqs = containReqs(fa);
  const A = { id: 'A', kind: 'table' as const, title: 'Firewall policy (evaluated top-down, first match wins)', source: 'Firewall management console', lines: table(RULE_HEAD, rules.map(ruleRow)) };
  const z = fa.z;
  const B = { id: 'B', kind: 'report' as const, title: 'Zone map and required flows', source: 'Network design document', lines: [
    ...table(['Zone', 'Subnet', 'Key hosts'], [['DMZ', sub(fa, z.dmz), `web ${fa.web}`], ['App', sub(fa, z.app), `app ${fa.app.join(', ')}`], ['DB', sub(fa, z.db), `sql ${fa.db}`], ['Staff', sub(fa, z.users), 'workstations'], ['Mgmt', sub(fa, z.mgmt), `jump ${fa.jump}`]]),
    '', 'Required behaviour:', ...reqs.map(reqText), '', `Incident ticket: ${fa.compromised} is beaconing to ${fa.c2}; at the firewall, block every connection it starts.`, ...creqs.map(reqText),
  ] };
  // Traffic log.
  const evs: LogEv[] = [];
  let seq = 0;
  const at = (min: number) => fa.base + min * 60_000 + n.int(0, 59) * SEC;
  const push = (min: number, flow: Flow, fw: LogEv['fw']) => evs.push({ t: at(min), seq: seq++, flow, fw });
  const tcp = (src: string, dst: string, port: number): Flow => ({ src, dst, port, proto: 'TCP' });
  const keyFlows: Flow[] = fa.variant === 'outage'
    ? [tcp(fa.app[0], fa.db, 1433), tcp(fa.app[1], fa.db, 1433), tcp(fa.app[0], fa.db, 1433)]
    : [tcp(fa.scanners[0], fa.users[2], 3389), tcp(fa.scanners[1], fa.users[0], 3389), tcp(fa.vendor, fa.jump, 3389)];
  keyFlows.forEach((fl, i) => push(5 + i * 2, fl, fl.src.startsWith('10.') ? 'internal' : 'perimeter'));
  [0, 1, 2].forEach((i) => push(n.int(0, 20), tcp(fa.compromised, fa.c2, 443), 'perimeter'));
  push(n.int(0, 20), tcp(fa.scanners[2], fa.web, 443), 'perimeter');
  push(n.int(0, 20), tcp(fa.users[0], fa.web, 443), 'internal');
  // The flows task offers a flow to users[1]: the log always shows that address too.
  push(n.int(0, 20), tcp(fa.users[1], fa.web, 443), 'internal');
  push(n.int(0, 20), tcp(fa.web, fa.app[1], 8443), 'internal');
  for (let i = 0; i < fa.nFp; i++) { const s = fa.scanners[i % 2]; push(n.int(0, 20), tcp(s, fa.web, n.pick([22, 23, 445, 8080])), 'perimeter'); push(n.int(0, 20), tcp(s, fa.web, n.pick([21, 25, 3306])), 'perimeter'); }
  const extra = n.int(0, Math.max(0, DIFFICULTY[level].noise[0] - 3));
  for (let i = 0; i < extra; i++) push(n.int(0, 20), tcp(fa.users[n.int(0, 2)], fa.web, 443), 'internal');
  evs.sort((x, y) => x.t - y.t || x.seq - y.seq);
  const off = level === 3 ? 60 : 0;
  const logLine = (e: LogEv) => {
    const m = firstMatch(rules, e.flow);
    const name = e.fw === 'perimeter' ? 'fw-edge' : 'fw-core';
    return `${iso(e.t, e.fw === 'internal' ? off : 0)} ${name} ${m?.action ?? 'DENY'} ${e.flow.proto} ${e.flow.src}:${40000 + (e.seq * 131) % 20000} -> ${e.flow.dst}:${e.flow.port}`;
  };
  const C = { id: 'C', kind: 'log' as const, title: off ? 'Firewall traffic log (fw-edge in UTC, fw-core in UTC+01:00)' : 'Firewall traffic log (times UTC)', source: 'Firewall syslog', lines: evs.map(logLine) };
  const cLines = (pred: (e: LogEv) => boolean) => evs.flatMap((e, i) => (pred(e) ? [i + 1] : []));
  const aLine = (id: string) => rules.findIndex((x) => x.id === id) + 3;
  const ruleLabel = (x: FwRule) => `Rule ${x.id}: ${x.action} ${x.src} → ${x.dst} port ${x.port}`;
  const tag = { topic: 'firewall' as const };
  const tasks = [];
  const outage = fa.variant === 'outage';

  // 1. which rule causes the problem
  const kf = keyFlows[0];
  const culprit = firstMatch(rules, kf)!;
  const intended = outage ? rules.find((x) => x.id === '30')! : rules.find((x) => x.id === '50')!;
  const dflt = rules.find((x) => x.id === '90')!;
  const other = outage ? rules.find((x) => x.id === '60')! : rules.find((x) => x.id === '70')!;
  const cOpts: Opt[] = [culprit, intended, dflt, other].map((x) => ({ id: `cul-${x.id}`, text: ruleLabel(x), why: x === culprit ? `Correct: walking the table top-down, rule ${x.id} is the first rule whose source, destination, port and protocol all match ${kf.src} → ${kf.dst}:${kf.port}.` : x === intended ? `Rule ${x.id} would ${outage ? 'allow this flow, but it sits below rule ' + culprit.id + ' and is never reached' : 'only cover traffic from the jump host, not from the internet'}.` : x === dflt ? `The default deny only applies when nothing above it matches; rule ${culprit.id} matches first.` : outage ? `Rule ${x.id} only matches sources in the staff zone; this flow comes from the app tier.` : `Rule ${x.id} only matches staff-zone sources on ports 80 and 443; this flow is inbound RDP from the internet.` }));
  tasks.push(single({ ...tag, id: 'culprit', exhibitRefs: ['A', 'C'], concept: 'firewall-rule-order',
    prompt: outage ? `After last night’s change, the app servers cannot reach SQL (${kf.src} → ${kf.dst}:1433 in Exhibit C). Which rule is responsible?` : `Exhibit C shows internet hosts reaching staff PCs on 3389 (e.g. ${kf.src} → ${kf.dst}:${kf.port}). Which rule allows this?`,
    options: cOpts, correct: `cul-${culprit.id}`,
    reason: `Rules are evaluated top-down and the first match wins. Rule ${culprit.id} (${culprit.note}) matches the flow before ${outage ? 'the intended allow, rule 30' : 'any narrower rule'}, so it decides the outcome.`,
    takeaway: 'Find the first matching rule, not the most specific one.',
    hints: ['Walk Exhibit A from the top for this exact flow.', 'Check source, destination, port and protocol for each rule in order.'],
    evidence: [ev('A', [aLine(culprit.id)]), ev('C', cLines((e) => e.flow.dst === kf.dst && e.flow.port === kf.port))], plausible: [`cul-${intended.id}`] }, o));

  // 2. best fix (simulated)
  const fixes: FwEdit[] = outage
    ? [{ op: 'move-below', id: '25', below: '30' }, { op: 'delete', id: '90' }, { op: 'change', id: '25', rule: { action: 'ALLOW', src: 'ANY', dst: sub(fa, z.db), port: '1433', proto: 'TCP' } }, { op: 'move-below', id: '30', below: '60' }]
    : [{ op: 'change', id: '15', rule: { action: 'ALLOW', src: fa.vendor, dst: fa.jump, port: '3389', proto: 'TCP' } }, { op: 'move-below', id: '15', below: '90' }, { op: 'change', id: '15', rule: { action: 'ALLOW', src: fa.vendor, dst: 'ANY', port: '3389', proto: 'TCP' } }, { op: 'change', id: '15', rule: { action: 'ALLOW', src: fa.vendor, dst: sub(fa, z.mgmt), port: '3389', proto: 'TCP' } }];
  const passing = fixes.filter((e) => meetsAll(applyEdit(rules, e), reqs));
  const failsOn = (e: FwEdit) => reqs.find((q) => !meetsAll(applyEdit(rules, e), [q]))!;
  const fOpts: Opt[] = fixes.map((e, i) => ({ id: `fix-${i}`, text: editText(e), why: passing.includes(e) ? 'Correct: after this change every “Required behaviour” flow in Exhibit B behaves as specified.' : `After "${editText(e)}", the "${failsOn(e).label}" flow is still ${failsOn(e).allow ? 'blocked' : 'allowed'}, against Exhibit B.` }));
  tasks.push(single({ ...tag, id: 'fix', exhibitRefs: ['A', 'B'], concept: 'least-privilege-rules', prompt: 'Which single change meets every line under “Required behaviour” in Exhibit B? (The incident ticket’s containment lines are a separate task.)', options: fOpts, correct: `fix-${fixes.indexOf(passing[0])}`,
    reason: outage ? 'Moving the restrictive rule below the app-to-SQL allow restores the app tier while still blocking everyone else from SQL. Turning the deny into an allow would open SQL to every source.' : 'Narrowing the temporary rule to the vendor address and the jump host keeps vendor support working and closes RDP to everything else.',
    takeaway: 'Fix rule order or scope; never fix an outage by opening access wider than needed.',
    hints: ['Test each option against every MUST line under “Required behaviour”.', 'Watch for options that fix one flow but open another.'],
    evidence: [ev('A', [aLine(culprit.id)])], plausible: ['fix-2'] }, o));

  // 3. which flows are currently allowed
  const cand: { f: Flow; label: string }[] = [
    { f: tcp(fa.users[0], fa.web, 443), label: `${fa.users[0]} → ${fa.web}:443` },
    { f: tcp(fa.app[1], fa.db, 1433), label: `${fa.app[1]} → ${fa.db}:1433` },
    { f: tcp(fa.users[2], fa.db, 1433), label: `${fa.users[2]} → ${fa.db}:1433` },
    { f: tcp(fa.jump, fa.db, 22), label: `${fa.jump} → ${fa.db}:22` },
    { f: tcp(fa.scanners[1], fa.users[1], 3389), label: `${fa.scanners[1]} → ${fa.users[1]}:3389` },
    { f: tcp(fa.web, fa.db, 1433), label: `${fa.web} → ${fa.db}:1433` },
  ];
  const allowedIds = cand.flatMap((c, i) => (firstMatch(rules, c.f)?.action === 'ALLOW' ? [`fl-${i}`] : []));
  tasks.push(multi({ ...tag, id: 'flows', exhibitRefs: ['A'], concept: 'firewall-rule-order', prompt: `With the policy exactly as shown in Exhibit A, which flows are allowed? Select ${allowedIds.length}.`,
    options: cand.map((c, i) => { const m = firstMatch(rules, c.f)!; return { id: `fl-${i}`, text: `TCP ${c.label}`, why: `For ${c.label} the first match is rule ${m.id} (${m.action}${m.note ? `, ${m.note}` : ''}).` }; }),
    correct: allowedIds,
    reason: 'Each flow is decided by the first rule that matches it. Flows that reach no specific allow fall through to the default deny at the bottom of the table.',
    takeaway: 'Simulate each flow against the table in order; stop at the first match.',
    hints: ['Work through one flow at a time, top to bottom in Exhibit A.', 'Remember the broad rules near the top.'],
    evidence: [ev('A', rules.map((x) => aLine(x.id)))] }, o));

  // 4. containment rule
  const cfix: FwEdit[] = [
    { op: 'insert-top', rule: { action: 'DENY', src: fa.compromised, dst: 'ANY', port: 'ANY', proto: 'ANY' } },
    { op: 'insert-end', rule: { action: 'DENY', src: fa.compromised, dst: 'ANY', port: 'ANY', proto: 'ANY' } },
    { op: 'insert-top', rule: { action: 'DENY', src: sub(fa, z.users), dst: 'ANY', port: 'ANY', proto: 'ANY' } },
    { op: 'insert-top', rule: { action: 'DENY', src: 'ANY', dst: fa.c2, port: 'ANY', proto: 'ANY' } },
  ];
  const cpass = cfix.filter((e) => meetsAll(applyEdit(rules, e), creqs));
  const cfail = (e: FwEdit) => creqs.find((q) => !meetsAll(applyEdit(rules, e), [q]))!;
  tasks.push(single({ ...tag, id: 'contain', exhibitRefs: ['A', 'B'], concept: 'segmentation', prompt: `Exhibit B’s incident ticket asks the firewall to block every connection ${fa.compromised} starts. Which change meets the containment MUST lines without disrupting other staff?`,
    options: cfix.map((e, i) => ({ id: `ct-${i}`, text: editText(e), why: cpass.includes(e) ? 'Correct: placed first, it blocks every connection the host starts and nothing else.' : `It fails "${cfail(e).label}": ${cfail(e).allow ? 'it blocks traffic that must keep working' : 'the host can still connect'}.` })),
    correct: `ct-${cfix.indexOf(cpass[0])}`,
    reason: `A host-specific deny at the top of the table matches before the staff allow rules, so ${fa.compromised} is cut off while other staff keep their access. A rule at the bottom never matches, and blocking only the C2 address leaves lateral movement open. The firewall only sees traffic that crosses it, so peers on the same staff subnet still need host-level isolation (for example EDR network containment).`,
    takeaway: 'Containment rules must be specific and placed above the rules they override.',
    hints: ['Where must a deny rule sit to beat an allow rule?', 'Check the containment MUST lines in Exhibit B.'],
    evidence: [ev('C', cLines((e) => e.flow.src === fa.compromised))], plausible: ['ct-3'] }, o));

  // 5. which rule matched each log line
  const picks = [cLines((e) => e.flow.src === fa.compromised)[0], cLines((e) => e.flow.dst === fa.web && e.flow.port === 443 && !e.flow.src.startsWith('10.'))[0], cLines((e) => e.flow.dst === kf.dst && e.flow.port === kf.port)[0]].filter((x) => x !== undefined);
  const ruleChoices = rules.map((x) => ({ id: `r-${x.id}`, text: `Rule ${x.id}` }));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'match', exhibitRefs: ['A', 'C'], concept: 'firewall-rule-order', prompt: 'For each Exhibit C line, choose the rule that handled it.', choices: ruleChoices,
    rows: picks.map((ln, i) => { const e = evs[ln - 1]; const m = firstMatch(rules, e.flow)!; return { id: `m-${i}`, label: `Line ${ln}: ${e.flow.src} → ${e.flow.dst}:${e.flow.port}`, correct: `r-${m.id}`, why: `Rule ${m.id} is the first rule matching ${e.flow.src} → ${e.flow.dst}:${e.flow.port}${m.note ? ` (${m.note})` : ''}.` }; }),
    reason: 'Every log line is the result of exactly one rule: the first one in the table that matches all of its fields.',
    takeaway: 'Log action plus first-match simulation tells you which rule to change.',
    hints: ['Copy the source, destination and port of each line.', 'Then walk Exhibit A from the top.'],
    evidence: [ev('C', picks)] }, o));

  // 6. reachability hotspot on a zone diagram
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
    evidence: [ev('A', [aLine('40'), aLine('60'), aLine('70')])] }, o));

  const ph = r.phrase;
  return {
    templateId: 'fw-rules', title: ph.pick(outage ? ['App tier lost database access', 'SQL outage after a firewall change', 'Change window broke the app', 'Database unreachable from app servers'] : ['RDP exposed to the internet', 'Over-permissive vendor rule', 'Unexpected inbound RDP', 'Temporary rule left in place']),
    intro: ph.pick(['You are on the network security team reviewing the edge and core firewalls.', 'A ticket landed in the firewall team queue this morning.', 'The SOC asks you to confirm what the firewall actually allows.', 'An auditor wants proof the policy matches the design.']),
    context: ph.pick([`${fa.org} keeps a strict three-tier design for its customer application.`, `${fa.org} requires every firewall change to keep the documented required flows.`, `${fa.org} runs production and staff networks behind the same firewall pair.`]),
    variant: fa.variant, artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: `Start with the symptom in Exhibit C and copy the exact flow (${kf.src} → ${kf.dst}:${kf.port}).`, evidenceRefs: [ev('C', cLines((e) => e.flow.dst === kf.dst && e.flow.port === kf.port))] },
      { text: `Walk Exhibit A top-down: rule ${culprit.id} is the first match.`, evidenceRefs: [ev('A', [aLine(culprit.id)])] },
      { text: 'Test each fix against every “Required behaviour” line in Exhibit B, not just the broken flow.' },
      { text: `Ignore the scanner probes being denied by the default rule: expected noise${fa.nFp ? ' (false positives if alerted)' : ''}.`, evidenceRefs: fa.nFp ? [ev('C', cLines((e) => fa.scanners.slice(0, 2).includes(e.flow.src) && e.flow.dst === fa.web))] : undefined },
      { text: 'For containment, a host deny must sit above the staff allow rules; candidates lose points by appending it at the bottom.' },
    ],
    meta: { falsePositives: fa.nFp, mixedFormat: off !== 0 },
    fingerprint: [`fw-rules:${fa.variant}`, fa.prefix, fa.compromised, fa.c2],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const [A, B, C] = seg.artifacts;
  const rules = A.lines.slice(2).map((l) => parseRuleRow(cells(l))).filter((x): x is FwRule => !!x);
  const reqs = B.lines.map(parseReq).filter((x): x is FlowReq => !!x);
  const base = reqs.filter((q) => !q.label.startsWith('containment'));
  const creqs = reqs.filter((q) => q.label.startsWith('containment'));
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id)!;
  const flowOf = (text: string): Flow | null => { const m = /(\d+\.\d+\.\d+\.\d+) → (\d+\.\d+\.\d+\.\d+):(\d+)/.exec(text); return m ? { src: m[1], dst: m[2], port: Number(m[3]), proto: 'TCP' } : null; };
  const cul = t('culprit');
  const kf = flowOf(cul.prompt)!;
  const m = firstMatch(rules, kf)!;
  keys.culprit = { ids: [cul.options.find((o) => o.text.startsWith(`Rule ${m.id}:`))!.id] };
  const evalOpts = (taskId: string, req: FlowReq[]) => {
    const ok = t(taskId).options.filter((o) => { const e = parseEdit(o.text); if (!e) { problems.push(`${taskId}: cannot parse "${o.text}"`); return false; } return meetsAll(applyEdit(rules, e), req); });
    if (ok.length !== 1) problems.push(`${taskId}: ${ok.length} options pass the simulator`);
    return ok.map((o) => o.id);
  };
  keys.fix = { ids: evalOpts('fix', base) };
  keys.contain = { ids: evalOpts('contain', creqs) };
  keys.flows = { ids: t('flows').options.filter((o) => firstMatch(rules, flowOf(o.text)!)?.action === 'ALLOW').map((o) => o.id) };
  const mt = t('match');
  keys.match = { rows: Object.fromEntries((mt.rows ?? []).map((row) => {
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
  const rt = t('reach');
  keys.reach = { ids: (rt.diagram?.nodes ?? []).filter((nd) => rt.options.some((op) => op.id === nd.id)).filter((nd) => firstMatch(rules, { src: /(\S+) \(staff zone\)/.exec(rt.prompt)![1], dst: nd.sub!, port: 443, proto: 'TCP' })?.action === 'ALLOW').map((nd) => nd.id) };
  return { keys, problems };
}

export const ruleFix: PbqTemplate<Facts> = {
  id: 'fw-rules', version: 5, topic: 'firewall', domain: 'Security Operations', name: 'First-match rule analysis, fix and containment',
  concepts: ['firewall-rule-order', 'least-privilege-rules', 'segmentation'],
  variants: ['outage', 'overpermissive'], provides: ['containment'], accepts: ['compromised-host', 'attacker-ip'],
  drawFacts, build, solve,
};
