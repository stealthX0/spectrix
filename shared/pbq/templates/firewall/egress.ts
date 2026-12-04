/**
 * Firewall 2: egress filtering. A temporary allow-all outbound rule lets workstations send SMTP, SMB, IRC or DNS
 * straight to the internet. The egress policy names hosts by role, and the asset register (reference) maps roles to
 * addresses, says which clock each firewall logs in and admits that hosts built since its last sync are missing. The
 * anchor is an outbound-SMTP alert: a workstation spam bot (plain), the registered second relay (benign) or a server the
 * register does not know yet (L3 gap). The fix is simulated with the first-match engine.
 */
import { allowed, applyEdit, editText, inCidr, parseEdit, parseRuleRow, RULE_HEAD, ruleRow, type Flow, type FwEdit, type FwRule } from '../../engines/firewall';
import { cells } from '../../engines/log';
import { DOC_NETS, PRIVATE_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, iso, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { joinList, table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, referenceExhibit, single, type Opt } from '../helpers';

type Kind = 'plain' | 'benign' | 'gap';
type Viol = 'smtp' | 'dns' | 'smb' | 'irc';
type Decoy = 'relay' | 'ntp' | 'backup';
const VIOL: Record<Viol, { port: number; proto: 'TCP' | 'UDP'; what: string }> = {
  smtp: { port: 25, proto: 'TCP', what: 'SMTP straight to the internet' },
  dns: { port: 53, proto: 'UDP', what: 'DNS to an outside resolver' },
  smb: { port: 445, proto: 'TCP', what: 'SMB to the internet' },
  irc: { port: 6667, proto: 'TCP', what: 'IRC to the internet' },
};

interface Facts {
  kind: Kind; user: string; srv: string; ws: string[]; relay: string; relay2: string; oldRelay: string; dns: string; labDns: string; ntp: string; bkp: string; bkpDst: string; newSrv: string;
  ext: string[]; viols: Viol[]; decoys: Decoy[]; flagged: string; base: number; offset: number; level: Level; org: string;
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const [u, s] = f.sample(PRIVATE_NETS, 2);
  const wsN = distinct(6, () => f.int(20, 220));
  const srvN = distinct(9, () => f.int(5, 90));
  const ext = distinct(9, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}`);
  const at = (i: number) => `${s}.${srvN[i]}`;
  const ws = wsN.map((x) => `${u}.${x}`);
  const nDecoy = level === 1 ? 1 : level === 2 ? 2 : 3;
  const fa: Facts = {
    kind, user: `${u}.0/24`, srv: `${s}.0/24`, ws, relay: at(0), relay2: at(1), oldRelay: at(2), dns: at(3), labDns: at(4), ntp: at(5), bkp: at(6), bkpDst: ext[8], newSrv: at(7), ext,
    viols: f.sample<Viol>(['smtp', 'dns', 'smb', 'irc'], level === 3 ? 3 : 2), decoys: f.sample<Decoy>(['relay', 'ntp', 'backup'], nDecoy), flagged: '',
    base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120]) : 0, level,
    org: core?.org ?? f.pick(['Hollis Manufacturing', 'Meridian Retail Group', 'Brightwater Credit Union', 'Arcadia Software']),
  };
  // The two mail-capable distractor checks need a non-SMTP violation, so SMTP alone never makes up the set.
  if (fa.viols.every((v) => v === 'smtp')) fa.viols = ['smtp', 'dns'];
  fa.flagged = kind === 'benign' ? fa.relay2 : kind === 'gap' ? fa.newSrv : ws[0];
  return fa;
}

function rulesOf(fa: Facts): FwRule[] {
  return [
    { id: '10', action: 'ALLOW', src: `${fa.relay}/32`, dst: 'ANY', port: '25', proto: 'TCP', note: 'Mail relay' },
    { id: '12', action: 'ALLOW', src: `${fa.relay2}/32`, dst: 'ANY', port: '25', proto: 'TCP', note: 'Mail relay 2' },
    { id: '20', action: 'ALLOW', src: `${fa.dns}/32`, dst: 'ANY', port: '53', proto: 'UDP', note: 'Internal resolver' },
    { id: '25', action: 'ALLOW', src: `${fa.ntp}/32`, dst: 'ANY', port: '123', proto: 'UDP', note: 'Time server' },
    { id: '30', action: 'ALLOW', src: fa.user, dst: 'ANY', port: '80,443', proto: 'TCP', note: 'Staff web' },
    { id: '35', action: 'ALLOW', src: `${fa.bkp}/32`, dst: `${fa.bkpDst}/32`, port: '443', proto: 'TCP', note: 'Cloud backup' },
    { id: '40', action: 'ALLOW', src: 'ANY', dst: 'ANY', port: 'ANY', proto: 'ANY', note: 'Temporary: migration' },
  ];
}
interface F { t: number; seq: number; src: string; dst: string; port: number; proto: 'TCP' | 'UDP'; bytes: number; kind: string; fw: 'hq' | 'dc' }

const VERDICT = {
  escalate: 'Escalate: a staff workstation is sending mail out to the internet',
  close: 'Close: the host is a registered mail relay; mailing is its job',
  unknown: 'Cannot tell yet: a server missing from a register known as stale',
  volume: 'Close: far too few sessions were sent for a spam bot to be at work',
  every: 'Escalate: any host that uses port 25 to reach the internet is a spam bot',
  rule: 'Close: the firewall allowed every one of these, so they were approved',
} as const;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const rules = rulesOf(fa);
  const H = fa.flagged;
  const E: F[] = [];
  let seq = 0;
  const t0 = fa.base;
  const fwOf = (src: string): 'hq' | 'dc' => (inCidr(src, fa.srv) ? 'dc' : 'hq');
  const push = (min: number, src: string, dst: string, port: number, proto: 'TCP' | 'UDP', bytes: number, k: string) => E.push({ t: t0 + min * MIN + n.int(0, 59) * SEC, seq: seq++, src, dst, port, proto, bytes, kind: k, fw: fwOf(src) });
  const vHost: Record<Viol, string> = { smtp: fa.ws[1], dns: fa.ws[2], smb: fa.ws[3], irc: fa.ws[4] };
  for (const v of fa.viols) {
    const reps = v === 'smtp' ? 3 : 2;
    for (let i = 0; i < reps; i++) push(n.int(4, 55), vHost[v], v === 'smtp' ? n.pick(fa.ext.slice(0, 4)) : fa.ext[v === 'dns' ? 5 : v === 'smb' ? 6 : 7], VIOL[v].port, VIOL[v].proto, n.int(400, 9000), v);
  }
  // The flagged host's SMTP sessions.
  for (let i = 0; i < 3; i++) push(n.int(4, 55), H, n.pick(fa.ext.slice(0, 4)), 25, 'TCP', n.int(900, 40000), 'flagged');
  if (fa.decoys.includes('relay')) for (let i = 0; i < 2; i++) push(n.int(4, 55), fa.relay, n.pick(fa.ext.slice(0, 4)), 25, 'TCP', n.int(2000, 60000), 'relay');
  if (fa.decoys.includes('ntp')) push(n.int(4, 55), fa.ntp, fa.ext[4], 123, 'UDP', 76, 'ntp');
  if (fa.decoys.includes('backup')) push(n.int(4, 55), fa.bkp, fa.bkpDst, 443, 'TCP', n.int(4_000_000_000, 9_000_000_000), 'backup');
  // The resolver is always present, early, so the clock question has a data-centre session to anchor on.
  push(n.int(0, 2), fa.dns, fa.ext[4], 53, 'UDP', n.int(60, 400), 'res');
  push(n.int(4, 55), fa.ws[5], n.pick(fa.ext.slice(0, 5)), 443, 'TCP', n.int(3000, 900000), 'web5');
  push(n.int(4, 55), vHost[fa.viols[0]], n.pick(fa.ext.slice(0, 5)), n.pick([80, 443]), 'TCP', n.int(3000, 900000), 'vweb');
  const target = level === 1 ? n.int(18, 23) : level === 2 ? n.int(40, 47) : n.int(64, 72);
  const NOISE: (() => void)[] = [
    () => push(n.int(0, 55), n.pick(fa.ws), n.pick(fa.ext.slice(0, 6)), n.pick([80, 443, 443]), 'TCP', n.int(3000, 900000), 'web'),
    () => push(n.int(0, 55), n.pick(fa.ws), n.pick(fa.ext.slice(0, 6)), 443, 'TCP', n.int(3000, 900000), 'web'),
    () => push(n.int(0, 55), fa.dns, n.pick([fa.ext[4], fa.ext[5]]), 53, 'UDP', n.int(60, 400), 'res'),
    () => { if (!benign) push(n.int(0, 55), fa.relay2, n.pick(fa.ext.slice(0, 4)), 25, 'TCP', n.int(2000, 60000), 'relay2'); },
  ];
  while (E.length < target) n.pick(NOISE)();
  const local = level === 3;
  const stamp = (e: F) => (local ? iso(e.t, e.fw === 'dc' ? fa.offset : 0).slice(0, 19).replace('T', ' ') : iso(e.t));
  E.sort((a, b) => stamp(a).localeCompare(stamp(b)) || a.seq - b.seq);
  const fl = (e: F): Flow => ({ src: e.src, dst: e.dst, port: e.port, proto: e.proto });
  const A = { id: 'A', kind: 'table' as const, title: 'Egress rules (outbound, first match; implicit deny after the last rule)', source: 'Perimeter firewall policy', ordered: false, lines: table(RULE_HEAD, rules.map(ruleRow)) };
  const B = { id: 'B', kind: 'table' as const, title: local ? 'Outbound sessions (fw-hq and fw-dc merged, as each firewall logged them)' : 'Outbound sessions (UTC)', source: 'Firewall session log',
    lines: table(['start', 'fw', 'src', 'dst', 'dport', 'proto', 'bytes', 'rule'], E.map((e) => { const m = rules.find((x) => allowed([x], fl(e)))!; return [stamp(e), `fw-${e.fw}`, e.src, e.dst, String(e.port), e.proto, String(e.bytes), m.id]; })) };
  const C = { id: 'C', kind: 'table' as const, title: 'Egress policy: only these outbound services are permitted (hosts by role)', source: 'Network security standard', ordered: false, lines: table(['Source', 'Destination', 'Service', 'Purpose'], [
    ['Mail relay', 'ANY', 'TCP 25', 'The relays send all outbound mail'],
    ['Internal resolver', 'ANY', 'UDP 53', 'Only the internal resolver queries the internet'],
    ['Time server', 'ANY', 'UDP 123', 'Time server syncs with public NTP'],
    [`Staff subnet ${fa.user}`, 'ANY', 'TCP 80,443', 'Staff web browsing'],
    ['Backup server', 'Backup provider endpoint', 'TCP 443', 'Nightly backup to the cloud provider'],
  ]) };
  const day = (d: number) => iso(t0 - d * 86_400_000).slice(0, 10);
  const regRows: string[][] = [
    [fa.relay, 'Mail relay', 'Primary relay; all staff mail goes through it'],
    [fa.relay2, 'Mail relay', `Secondary relay, in service since ${day(40)}`],
    [fa.oldRelay, 'Decommissioned', `Former mail relay, retired ${day(90)}; must not send mail`],
    [fa.dns, 'Internal resolver', 'Forwards all staff DNS'],
    [fa.labDns, 'Lab resolver', 'Lab network only; no internet access'],
    [fa.ntp, 'Time server', 'Syncs with public NTP'],
    [fa.bkp, 'Backup server', 'Runs the nightly backup job'],
    [fa.bkpDst, 'Backup provider endpoint', 'Cloud provider ingest address'],
    ['fw-hq', 'Log source', 'Staff edge firewall; session times in UTC'],
    ['fw-dc', 'Log source', fa.offset ? `Data-centre firewall; session times in site local time (UTC+0${fa.offset / 60}:00)` : 'Data-centre firewall; session times in UTC'],
    ['Register sync', 'Note', `Last full sync ${day(12)}; server-subnet hosts built after it are not yet listed`],
  ];
  const R = referenceExhibit({ id: 'D', title: 'Asset register: server roles and log sources', source: 'CMDB export', columns: ['Host', 'Role', 'Note'], rows: regRows });
  const RI = R.id;
  const rL = (item: string) => { const i = regRows.findIndex((x) => x[0] === item); return i < 0 ? [] : [i + 3]; };
  const cRow = (role: string) => C.lines.findIndex((l) => cells(l)[0]?.startsWith(role)) + 1;
  const aLine = (id: string) => rules.findIndex((x) => x.id === id) + 3;
  const bL = (pred: (e: F) => boolean) => E.flatMap((e, i) => (pred(e) ? [i + 3] : []));
  const firstLine = (pred: (e: F) => boolean) => bL(pred).slice(0, 1);
  const tag = { topic: 'firewall' as const };
  const tasks: Task[] = [];
  const lab = (e: F) => `${e.src} → ${e.dst}:${e.port}/${e.proto}`;
  const firstOf = (k: string) => E.find((e) => e.kind === k)!;
  const pickOpts = (key: Opt, others: Opt[]) => o.shuffle([key, ...o.shuffle(others)].slice(0, nOpts));

  // 1. the outbound-SMTP alert (anchor)
  const vKey: keyof typeof VERDICT = benign ? 'close' : gapK ? 'unknown' : 'escalate';
  const vWhy: Record<keyof typeof VERDICT, string> = {
    escalate: vKey === 'escalate' ? `Correct: ${H} is in the staff subnet, and only the relays in Exhibit ${RI} may send mail.` : benign ? `${H} is a registered mail relay in Exhibit ${RI}, not a workstation.` : `${H} is in the server subnet, not the staff subnet.`,
    close: vKey === 'close' ? `Correct (BN-1, BN-3): Exhibit ${RI} lists ${H} as a mail relay, and the policy lets relays send on TCP 25.` : gapK ? `Violates BN-3: ${H} is not in Exhibit ${RI}, so nothing shows it is a relay.` : `Violates BN-3: ${H} is a staff workstation, not one of the relays in Exhibit ${RI}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${H} is a server-subnet host missing from Exhibit ${RI}, whose last sync predates new builds.` : `${H} is ${benign ? 'listed in' : 'a workstation, outside what'} the register ${benign ? 'as a relay' : 'covers'}, so it settles the question.`,
    volume: 'A handful of sessions in one hour is how a quiet spam bot behaves; count does not decide it.',
    every: 'The relays send on port 25 by design (Exhibit C); the source decides, not the port.',
    rule: 'Rule 40 allows everything during the migration, so “allowed” says nothing about policy.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['B', RI], concept: 'false-positive-triage', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-2'] : ['BN-3'],
    prompt: `The outbound anomaly rule flagged ${H} for outbound SMTP to outside servers (Exhibit B). How should the alert be handled?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as (keyof typeof VERDICT)[]).filter((k) => k !== vKey).map((k) => ({ id: `v-${k}`, text: VERDICT[k], why: vWhy[k] }))), correct: `v-${vKey}`,
    reason: benign ? `Exhibit ${RI} lists ${H} as the secondary mail relay, and Exhibit C permits mail relays to send on TCP 25: close the alert as expected activity.` : gapK ? `${H} sits in the server subnet but is not in Exhibit ${RI}, and the register says hosts built since its last sync are missing. It may be a new relay or a compromised server; the alert can be neither closed nor escalated until someone who knows the host confirms it.` : `${H} is a staff workstation (Exhibit C’s staff subnet) sending SMTP directly to outside mail servers; only the relays in Exhibit ${RI} may. That is the classic sign of a spam bot.`,
    takeaway: 'Judge outbound mail by the source’s registered role, not by the port or the firewall’s verdict.',
    hints: [`Find ${H} in Exhibit ${RI}.`, 'Which subnet is it in, and who may send mail?'],
    evidence: [ev('B', firstLine((e) => e.kind === 'flagged')), benign ? ev(RI, rL(H)) : gapK ? ev(RI, rL('Register sync')) : ev(RI, [...rL(fa.relay), ...rL(fa.relay2)])],
    plausible: benign ? ['v-every', 'v-escalate'] : gapK ? ['v-close', 'v-escalate'] : ['v-volume', 'v-rule'] }, o));

  // 2. the unregistered server (L3 gap)
  if (gapK) {
    const G: Opt[] = [
      { id: 'g-owner', text: `Ask the server owners’ build records what ${H} was built for`, why: 'Correct (AN-2): the build records are an independent source for a host the register has not caught up with.' },
      { id: 'g-close', text: `Close it, since ${H} sits in the server subnet next to the relays`, why: 'Violates BN-3: being near the relays is not being registered as one.' },
      { id: 'g-bot', text: `Escalate ${H} as a spam bot, since it is not in the register`, why: 'Violates AN-1: the register is known to be out of date; its absence is a gap, not evidence.' },
      { id: 'g-block', text: 'Block outbound TCP 25 for the whole server subnet until resolved', why: 'Breaks both registered relays and all outbound mail.' },
      { id: 'g-wait', text: 'Wait for the next register sync and look at the alert again then', why: 'Leaves an unexplained mail sender running with no end date.' },
      { id: 'g-self', text: `Read ${H}’s own mail logs to decide whether its mail is legitimate`, why: 'If the host is compromised, its own logs are not an independent source.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['B', RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the team settle the alert for ${H}?`, options: o.shuffle(G), correct: 'g-owner',
      reason: `Exhibit ${RI} admits that server-subnet hosts built since its last sync are missing, so ${H}’s absence proves nothing. The team that built it can say what it is; the host’s own logs cannot, if it is compromised.`,
      takeaway: 'A stale register is a gap: ask the owner of the missing record.',
      hints: [`What does Exhibit ${RI} say about its last sync?`, 'Which source does not depend on the host itself?'],
      evidence: [ev('B', firstLine((e) => e.kind === 'flagged')), ev(RI, rL('Register sync'))], plausible: ['g-close', 'g-self'] }, o));
  }

  // 3. which session started first, on one clock
  const others = E.filter((e) => e.src !== H);
  const keyE = others.filter((e) => e.fw === 'dc').sort((a, b) => a.t - b.t)[0];
  const later = n.shuffle(others.filter((e) => e.fw === 'hq' && e.t > keyE.t + 2 * MIN && e.t < keyE.t + Math.max(fa.offset, 50) * MIN));
  const firstOpts = [keyE, ...later.filter((e, i, a) => e.fw === 'hq' && a.findIndex((x) => stamp(x) === stamp(e)) === i && stamp(e) !== stamp(keyE)).slice(0, nOpts - 1)];
  const optText = (e: F) => `${stamp(e)} on fw-${e.fw}`;
  tasks.push(single({ ...tag, id: 'first', exhibitRefs: ['B', RI], concept: 'time-normalization',
    prompt: 'Exhibit B merges both firewalls’ session logs as each one recorded them. Which of these sessions actually started first?',
    options: o.shuffle(firstOpts.map((e) => ({ id: `fs-${e.seq}`, text: optText(e), why: e === keyE ? `Correct: fw-dc logs in site local time (Exhibit ${RI}); converted to UTC, this ${keyE.src} session comes before every other option.` : `fw-hq logs in UTC, so ${stamp(e)} (${e.src}) is already UTC and later than the fw-dc session once that is converted.` }))), correct: `fs-${keyE.seq}`,
    reason: `Exhibit ${RI} says fw-hq logs in UTC and fw-dc in site local time (UTC+0${fa.offset / 60}:00). Subtracting the offset from the fw-dc session puts ${keyE.src} → ${keyE.dst}:${keyE.port} first.`,
    takeaway: 'Put every log on one clock before you order events.',
    hints: [`What clock does each firewall use, per Exhibit ${RI}?`, 'Convert the fw-dc times to UTC first.'],
    evidence: [ev('B', bL((e) => e === keyE)), ev(RI, [...rL('fw-hq'), ...rL('fw-dc')])], plausible: [`fs-${later[0]?.seq}`] }, o));

  // 4. which sessions break the policy (the flagged host is left out, so the shape never depends on the variant)
  const vOpts = fa.viols.map((v) => firstOf(v));
  const web = firstOf('web5');
  const res = firstOf('res');
  const vweb = firstOf('vweb');
  tasks.push(multi({ ...tag, id: 'violations', exhibitRefs: ['B', 'C'], concept: 'egress-filtering', prompt: `Apart from ${H}’s sessions, which of these break the egress policy? Select ${vOpts.length}.`,
    options: [
      ...vOpts.map((e) => ({ id: `v-${e.kind}`, text: lab(e), why: `Correct: workstation ${e.src} sending ${VIOL[e.kind as Viol].what}; only the services in Exhibit C may leave.` })),
      { id: 'v-web', text: lab(web), why: `Staff web browsing from ${web.src} on 80/443 is permitted.` },
      { id: 'v-vweb', text: lab(vweb), why: `${vweb.src} breaks the policy elsewhere, but this session is ordinary staff web browsing on ${vweb.port}, which is permitted.` },
      { id: 'v-res', text: lab(res), why: `${res.src} is the internal resolver, the one host allowed to query outside DNS.` },
    ], correct: vOpts.map((e) => `v-${e.kind}`),
    reason: `Egress policy is an allow list: anything not listed is a violation. Workstations have no approved reason to send ${joinList(fa.viols.map((v) => ({ smtp: 'mail', smb: 'SMB', irc: 'IRC', dns: 'DNS' } as Record<string, string>)[v]), 'or')} directly to the internet, so those flows suggest malware or misuse.`,
    takeaway: 'Outbound traffic needs an allow list too.',
    hints: ['Check each session’s source and service against Exhibit C.', 'A server sending its own listed service is permitted; a workstation doing it is not.'],
    evidence: [ev('B', vOpts.map((e) => E.indexOf(e) + 3)), ev('C', [cRow('Staff subnet')])], plausible: ['v-vweb', 'v-res'] }, o));

  // 5. which rule lets them out
  const cIds = ['40', '30', '10', '12', '20', '35'].slice(0, nOpts);
  const cWhy: Record<string, string> = {
    '40': 'Correct: the temporary allow-all rule matches everything the earlier rules did not, so the violations hit it.',
    '30': 'Rule 30 only allows staff web on 80 and 443.', '10': 'Rule 10 only covers the primary relay’s own address.', '12': 'Rule 12 only covers the secondary relay’s own address.',
    '20': 'Rule 20 only covers the internal resolver.', '35': 'Rule 35 only covers the backup server to its provider.',
  };
  tasks.push(single({ ...tag, id: 'culprit', exhibitRefs: ['A', 'B'], concept: 'firewall-rule-order', prompt: 'Which rule lets the violating workstation sessions out?',
    options: o.shuffle(cIds.map((id) => ({ id: `r-${id}`, text: `Rule ${id}`, why: cWhy[id] }))), correct: 'r-40',
    reason: 'Each violating session matches no specific rule, so first match falls through to rule 40, which allows any source to any destination on any port. The rule column in Exhibit B confirms it.',
    takeaway: 'A forgotten allow-all at the bottom defeats the allow list above it.',
    hints: ['Walk the rules top-down for one violating session.', 'Check the rule column in Exhibit B.'],
    evidence: [ev('A', [aLine('40')]), ev('B', vOpts.slice(0, 1).map((e) => E.indexOf(e) + 3))], plausible: ['r-30'] }, o));

  // 6. the fix (simulated)
  const edits: FwEdit[] = [
    { op: 'delete', id: '40' },
    { op: 'insert-top', rule: { action: 'DENY', src: fa.user, dst: 'ANY', port: '25', proto: 'TCP' } },
    { op: 'move-below', id: '30', below: '40' },
    { op: 'insert-top', rule: { action: 'DENY', src: 'ANY', dst: 'ANY', port: '25', proto: 'TCP' } },
    { op: 'move-below', id: '10', below: '40' },
    { op: 'insert-end', rule: { action: 'DENY', src: 'ANY', dst: 'ANY', port: 'ANY', proto: 'ANY' } },
  ];
  const rq = {
    allow: [{ src: fa.relay, dst: fa.ext[0], port: 25, proto: 'TCP' }, { src: fa.relay2, dst: fa.ext[1], port: 25, proto: 'TCP' }, { src: fa.dns, dst: fa.ext[4], port: 53, proto: 'UDP' }, { src: fa.ntp, dst: fa.ext[4], port: 123, proto: 'UDP' }, { src: fa.ws[5], dst: fa.ext[2], port: 443, proto: 'TCP' }, { src: fa.bkp, dst: fa.bkpDst, port: 443, proto: 'TCP' }] as Flow[],
    block: vOpts.map(fl),
  };
  const works = (e: FwEdit) => { const rs = applyEdit(rules, e); return rq.allow.every((f) => allowed(rs, f)) && rq.block.every((f) => !allowed(rs, f)); };
  const ew: string[] = [
    'Correct: with rule 40 gone, the implicit deny blocks everything not explicitly allowed, and every Exhibit C service keeps its own rule.',
    `Stops workstation mail only; ${fa.viols.filter((v) => v !== 'smtp').map((v) => VIOL[v].what.split(' ')[0]).join(' and ')} from workstations still match rule 40.`,
    'Rule 40 would then match staff web before rule 30, which changes nothing: everything is still allowed.',
    'Blocks both mail relays too, breaking all outbound mail.',
    'The primary relay still gets out through rule 40, and so does every violation.',
    'A deny below the allow-all is never reached, so nothing changes.',
  ];
  const fOpts = edits.map((e, i) => ({ id: `e-${i}`, text: editText(e), why: ew[i] }));
  const fKey = fOpts[edits.findIndex(works)];
  tasks.push(single({ ...tag, id: 'fix', exhibitRefs: ['A', 'C'], concept: 'egress-filtering', prompt: 'Which single change enforces the egress policy without breaking a permitted service?',
    options: pickOpts(fKey, fOpts.filter((x) => x !== fKey)), correct: fKey.id,
    reason: 'Rules 10 to 35 already implement every permitted service. Removing the allow-all lets the implicit deny do its job; narrower denies only cover one symptom.',
    takeaway: 'Remove the allow-all; let the default deny work.',
    hints: ['Test each change against every Exhibit C service.', 'Then test it against every violating session.'],
    evidence: [ev('A', [aLine('40')])], plausible: ['e-1'] }, o));

  // 7. why only the resolver sends DNS
  const D: Opt[] = [
    { id: 'd-control', text: 'So every lookup is logged and filtered inside', why: 'Correct: clients that query outside resolvers bypass logging, sinkholes and filtering, and can tunnel data.' },
    { id: 'd-speed', text: 'Outside resolvers answer more slowly than ours do', why: 'Speed is not a security reason; the concern is visibility and control.' },
    { id: 'd-cost', text: 'The provider charges for each DNS query it carries', why: 'There is no per-query charge in the scenario; this is about control.' },
    { id: 'd-udp', text: 'DNS over UDP can never pass through a firewall', why: 'UDP crosses firewalls when a rule allows it, as rule 20 shows.' },
    { id: 'd-sec', text: 'Outside resolvers cannot validate signed DNS zones', why: 'Public resolvers commonly validate DNSSEC; that is not the reason.' },
    { id: 'd-terms', text: 'Public resolvers forbid business networks by terms', why: 'Usage terms are not why the policy exists; control of lookups is.' },
  ];
  tasks.push(single({ ...tag, id: 'dns', exhibitRefs: ['C'], concept: 'egress-filtering', prompt: 'Why does the policy let only the internal resolver send DNS to the internet?',
    options: pickOpts(D[0], D.slice(1)), correct: 'd-control',
    reason: 'Forcing DNS through the resolver keeps every lookup visible, lets sinkholes and filtering work, and removes an easy tunneling path.',
    takeaway: 'Force DNS through internal resolvers.',
    hints: ['What is lost if a client uses an outside resolver?', 'Think logging and sinkholes.'],
    evidence: [ev('C', [cRow('Internal resolver')])], plausible: ['d-speed'] }, o));

  // 8. permitted look-alikes (needs the register to map addresses to roles)
  const allD: Decoy[] = ['relay', 'ntp', 'backup'];
  const dLabel: Record<Decoy, string> = { relay: `${fa.relay} sending to the internet on TCP 25`, ntp: `${fa.ntp} sending to the internet on UDP 123`, backup: `${fa.bkp} sending to ${fa.bkpDst} on TCP 443` };
  const smtpLike = fa.viols.includes('smtp') ? vHost.smtp : fa.oldRelay;
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['B', 'C', RI], concept: 'false-positive-triage', rules: ['BN-3'], prompt: `Before tuning an outbound anomaly rule, you review the items below. Which appear in Exhibit B and are also permitted by Exhibit C? Select ${fa.decoys.length}.`,
    options: [
      ...fa.decoys.map((d) => ({ id: `b-${d}`, text: dLabel[d], why: `Correct: Exhibit ${RI} gives ${dLabel[d].split(' ')[0]} the role Exhibit C permits for this service, and Exhibit B shows it.` + (d === 'backup' ? ' Size alone is not a violation.' : '') })),
      { id: 'b-smtp', text: `${smtpLike} sending to the internet on TCP 25`, why: smtpLike === fa.oldRelay ? `Exhibit ${RI} lists ${smtpLike} as decommissioned, and Exhibit B has no session from it.` : `${smtpLike} is a staff workstation; only the relays may send mail.` },
      { id: 'b-resmail', text: `${fa.dns} sending to the internet on TCP 25`, why: `${fa.dns} is the internal resolver: Exhibit B shows it sending DNS, never mail, and Exhibit C gives it no mail service.` },
      ...(smtpLike === fa.oldRelay ? [{ id: 'b-lab', text: `${fa.labDns} sending to the internet on UDP 53`, why: `Exhibit ${RI} lists ${fa.labDns} as the lab resolver with no internet access, and Exhibit B has no session from it.` }]
        : [{ id: 'b-old', text: `${fa.oldRelay} sending to the internet on TCP 25`, why: `Exhibit ${RI} lists ${fa.oldRelay} as a decommissioned relay, and Exhibit B has no session from it.` }]),
      ...allD.filter((d) => !fa.decoys.includes(d)).slice(0, 3 - fa.decoys.length).map((d) => ({ id: `b-${d}`, text: dLabel[d], why: `Exhibit C would permit it, but Exhibit B has no such session from ${d === 'relay' ? fa.relay : d === 'ntp' ? fa.ntp : fa.bkp}.` })),
    ], correct: fa.decoys.map((d) => `b-${d}`),
    reason: `Servers with a registered role (Exhibit ${RI}) use ports that would be suspicious from a workstation, and backups move large volumes. Exhibit C permits those roles.`,
    takeaway: 'Judge outbound traffic by source role and documented purpose.',
    hints: [`Find each address in Exhibit ${RI}, then its role in Exhibit C.`, 'Make sure the session appears in Exhibit B.'],
    evidence: [ev('B', fa.decoys.map((d) => E.indexOf(firstOf(d)) + 3)), ev(RI, fa.decoys.map((d) => rL(d === 'relay' ? fa.relay : d === 'ntp' ? fa.ntp : fa.bkp)[0]))], plausible: ['b-smtp'] }, o));

  const order = level === 1 ? ['verdict', 'violations', 'culprit', 'benign', 'fix', 'dns']
    : level === 2 ? ['verdict', 'benign', 'violations', 'culprit', 'fix', 'dns']
      : gapK ? ['verdict', 'gap', 'first', 'benign', 'violations', 'culprit', 'fix'] : ['verdict', 'first', 'benign', 'violations', 'culprit', 'fix', 'dns'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'fw-egress', title: ph.pick(['Egress filtering review', 'Outbound traffic out of policy', 'What is leaving the network?', 'Temporary rule audit']),
    intro: ph.pick([`An outbound anomaly alert for ${H} opened the investigation.`, `An audit compared outbound sessions with the egress standard after an alert for ${H}.`, `The migration finished last month, its firewall rule is still there, and ${H} has just been flagged.`]),
    context: ph.pick([`${fa.org} only allows outbound services listed in its network security standard.`, `${fa.org} sends all mail through its relays and all DNS through one resolver.`, `${fa.org} backs up nightly to a cloud provider over HTTPS.`]),
    variant: `${kind}-${fa.viols.filter((v) => v !== 'smtp')[0]}`, artifacts: [A, B, C, R], tasks: ordered,
    walkthrough: [
      { text: `Look up ${H} in Exhibit ${RI}: ${benign ? 'a registered mail relay, so close the alert' : gapK ? 'missing, from a register that admits it is behind, so ask the server team' : 'a workstation, so escalate it as a likely spam bot'}.`, evidenceRefs: [ev(RI, benign ? rL(H) : rL('Register sync'))] },
      { text: 'Check every other session in Exhibit B against the allow list in Exhibit C.', evidenceRefs: [ev('B', vOpts.map((e) => E.indexOf(e) + 3))] },
      { text: 'The violations all match rule 40, the temporary allow-all.', evidenceRefs: [ev('A', [aLine('40')])] },
      { text: 'Deleting rule 40 enforces the policy; every permitted service has its own rule above it.' },
      { text: 'Candidates lose points by flagging the backup upload, blocking port 25 for everyone, or ordering fw-dc events without converting their clock.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: fa.offset !== 0, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${H} is the registered secondary mail relay: the outbound-SMTP alert is a false positive.` : undefined },
    fingerprint: ['fw-egress', kind, fa.user, H, fa.viols.join(',')],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const head = (a: { lines: readonly string[] }) => cells(a.lines[0] ?? '');
  const A = seg.artifacts.find((a) => head(a).includes('Action'));
  const B = seg.artifacts.find((a) => head(a).includes('dport'));
  const C = seg.artifacts.find((a) => head(a).includes('Purpose'));
  const R = seg.artifacts.find((a) => head(a).includes('Role'));
  if (!A || !B || !C || !R) return { keys, problems: ['missing exhibits'] };
  const reg = R.lines.slice(2).map(cells);
  if (!reg.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const hostsOf = (role: string) => reg.filter((c) => c[1] === role).map((c) => `${c[0]}/32`);
  const rules = A.lines.slice(2).map((l) => parseRuleRow(cells(l))).filter((x): x is FwRule => !!x);
  const policy: FwRule[] = C.lines.slice(2).map(cells).flatMap((c, i) => {
    const [proto, port] = c[2].split(' ');
    const srcs = c[0].startsWith('Staff subnet ') ? [c[0].slice('Staff subnet '.length)] : hostsOf(c[0]);
    const dsts = c[1] === 'ANY' ? ['ANY'] : hostsOf(c[1]);
    return srcs.flatMap((src) => dsts.map((dst) => ({ id: `p${i}`, action: 'ALLOW' as const, src, dst, port, proto: proto as 'TCP' | 'UDP' })));
  });
  const staff = C.lines.slice(2).map(cells).find((c) => c[0].startsWith('Staff subnet '))![0].slice('Staff subnet '.length);
  const clock = (fw: string) => { const c = reg.find((x) => x[0] === fw); if (!c) return null; const m = /UTC\+(\d\d):(\d\d)/.exec(c[2]); return m ? Number(m[1]) * 60 + Number(m[2]) : /in UTC/.test(c[2]) ? 0 : null; };
  const sessions = B.lines.slice(2).map(cells).map((c) => ({ start: c[0], fw: c[1], src: c[2], dst: c[3], port: Number(c[4]), proto: c[5] as 'TCP' | 'UDP', rule: c[7] }));
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = task.options.find((x) => x.text === text); if (op) keys[id] = { ids: [op.id] }; else problems.push(`${id}: no option "${text}"`); };
  const vt = t('verdict');
  const H = vt ? /flagged (\S+) for outbound/.exec(vt.prompt)?.[1] ?? '' : '';
  const regd = reg.find((c) => c[0] === H);
  const serverNet = (ip: string) => reg.some((c) => /^\d/.test(c[0]) && c[0].split('.').slice(0, 3).join('.') === ip.split('.').slice(0, 3).join('.'));
  const stale = reg.some((c) => /hosts built after it are not yet listed/.test(c[2]));
  const vKind = regd?.[1] === 'Mail relay' ? 'close' : inCidr(H, staff) ? 'escalate' : !regd && serverNet(H) && stale ? 'unknown' : null;
  if (vt) { if (vKind) byText('verdict', VERDICT[vKind]); else problems.push(`verdict: cannot place ${H}`); }
  const gp = t('gap');
  if (gp) { if (vKind === 'unknown') byText('gap', `Ask the server owners’ build records what ${H} was built for`); else problems.push('gap: the flagged host is not a register gap'); }
  const others = sessions.filter((s) => s.src !== H);
  const viol = others.filter((s) => !allowed(policy, s));
  const parseLab = (text: string) => { const m = /^(\S+) → (\S+):(\d+)\/(TCP|UDP)$/.exec(text)!; return { src: m[1], dst: m[2], port: Number(m[3]), proto: m[4] as 'TCP' | 'UDP' }; };
  const vi = t('violations'); if (vi) keys.violations = { ids: vi.options.filter((op) => !allowed(policy, parseLab(op.text))).map((op) => op.id) };
  const cu = t('culprit'); if (cu) { const ids = new Set(viol.map((v) => rules.find((r) => allowed([r], v))?.id)); keys.culprit = { ids: cu.options.filter((op) => ids.has(op.text.replace('Rule ', ''))).map((op) => op.id) }; }
  const fx = t('fix');
  if (fx) {
    const reps = policy.map((p) => ({ src: p.src.replace(/\.0\/24$/, '.77').replace('/32', ''), dst: p.dst === 'ANY' ? '203.0.113.200' : p.dst.replace('/32', ''), port: Number(p.port.split(',').pop()), proto: p.proto as 'TCP' | 'UDP' }));
    keys.fix = { ids: fx.options.filter((op) => { const e = parseEdit(op.text); if (!e) return false; const rs = applyEdit(rules, e); return reps.every((f) => allowed(rs, f)) && viol.every((f) => !allowed(rs, f)); }).map((op) => op.id) };
  }
  const dn = t('dns'); if (dn) keys.dns = { ids: dn.options.filter((op) => /logged and filtered/.test(op.text)).map((op) => op.id) };
  const be = t('benign');
  if (be) keys.benign = { ids: be.options.filter((op) => {
    const m = /^(\S+) sending to (.+) on (TCP|UDP) (\d+)$/.exec(op.text);
    const mine = m ? sessions.filter((x) => x.src === m[1] && (m[2] === 'the internet' || x.dst === m[2]) && x.proto === m[3] && x.port === Number(m[4])) : [];
    return mine.length > 0 && mine.every((x) => allowed(policy, x));
  }).map((op) => op.id) };
  const fs = t('first');
  if (fs) {
    const utc = (text: string) => {
      const m = /^(.+) on (fw-\w+)$/.exec(text)!;
      const off = clock(m[2]); if (off === null) { problems.push(`first: no clock for ${m[2]}`); return NaN; }
      const z = /Z$/.test(m[1]) ? m[1] : `${m[1].replace(' ', 'T')}Z`;
      return Date.parse(z) - off * 60_000;
    };
    const ts = fs.options.map((op) => ({ op, u: utc(op.text) }));
    const min = Math.min(...ts.map((x) => x.u));
    keys.first = { ids: ts.filter((x) => x.u === min).map((x) => x.op.id) };
  }
  return { keys, problems };
}

export const egress: PbqTemplate<Facts> = {
  id: 'fw-egress', version: 6, topic: 'firewall', domain: 'Security Operations', name: 'Egress filtering and an allow-all rule',
  concepts: ['egress-filtering', 'firewall-rule-order', 'false-positive-triage', 'collection-gap', 'time-normalization'],
  variants: ['plain-dns', 'plain-smb', 'plain-irc', 'benign-dns', 'benign-smb', 'benign-irc', 'gap-dns', 'gap-smb', 'gap-irc'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
