/**
 * Firewall 2: egress filtering. A temporary allow-all outbound rule lets workstations send SMTP, SMB, IRC or DNS
 * straight to the internet. Compare the outbound flow log with the egress policy, find the violations, the rule that
 * permits them and the fix (simulated with the first-match engine), while documented server exceptions stay working.
 */
import { DIFFICULTY, LEGACY_LOG_CAP } from '../../difficulty';
import { allowed, applyEdit, editText, parseEdit, parseRuleRow, RULE_HEAD, ruleRow, type Flow, type FwEdit, type FwRule } from '../../engines/firewall';
import { cells } from '../../engines/log';
import { DOC_NETS, PRIVATE_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, iso, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { joinList, table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, multi, single } from '../helpers';

type Viol = 'smtp' | 'dns' | 'smb' | 'irc';
type Decoy = 'relay' | 'ntp' | 'backup';
const VIOL: Record<Viol, { port: number; proto: 'TCP' | 'UDP'; what: string }> = {
  smtp: { port: 25, proto: 'TCP', what: 'SMTP straight to the internet' },
  dns: { port: 53, proto: 'UDP', what: 'DNS to an outside resolver' },
  smb: { port: 445, proto: 'TCP', what: 'SMB to the internet' },
  irc: { port: 6667, proto: 'TCP', what: 'IRC to the internet' },
};

interface Facts { user: string; srv: string; ws: string[]; relay: string; dns: string; ntp: string; bkp: string; bkpDst: string; ext: string[]; viols: Viol[]; decoys: Decoy[]; base: number; offset: number; level: Level; org: string }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const [u, s] = f.sample(PRIVATE_NETS, 2);
  const wsN = distinct(6, () => f.int(20, 220));
  const srvN = distinct(4, () => f.int(5, 60));
  const ext = distinct(6, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}`);
  return {
    user: `${u}.0/24`, srv: `${s}.0/24`, ws: wsN.map((x) => `${u}.${x}`), relay: `${s}.${srvN[0]}`, dns: `${s}.${srvN[1]}`, ntp: `${s}.${srvN[2]}`, bkp: `${s}.${srvN[3]}`, bkpDst: ext[5], ext,
    viols: ['smtp' as Viol, ...f.sample<Viol>(['dns', 'smb', 'irc'], level === 1 ? 1 : 2)], decoys: f.sample<Decoy>(['relay', 'ntp', 'backup'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]))),
    base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120, -300]) : 0, level, org: core?.org ?? f.pick(['Hollis Manufacturing', 'Meridian Retail Group', 'Brightwater Credit Union', 'Arcadia Software']),
  };
}

function rulesOf(fa: Facts): FwRule[] {
  return [
    { id: '10', action: 'ALLOW', src: `${fa.relay}/32`, dst: 'ANY', port: '25', proto: 'TCP', note: 'Mail relay' },
    { id: '20', action: 'ALLOW', src: `${fa.dns}/32`, dst: 'ANY', port: '53', proto: 'UDP', note: 'Internal resolver' },
    { id: '25', action: 'ALLOW', src: `${fa.ntp}/32`, dst: 'ANY', port: '123', proto: 'UDP', note: 'Time server' },
    { id: '30', action: 'ALLOW', src: fa.user, dst: 'ANY', port: '80,443', proto: 'TCP', note: 'Staff web' },
    { id: '35', action: 'ALLOW', src: `${fa.bkp}/32`, dst: `${fa.bkpDst}/32`, port: '443', proto: 'TCP', note: 'Cloud backup' },
    { id: '40', action: 'ALLOW', src: 'ANY', dst: 'ANY', port: 'ANY', proto: 'ANY', note: 'Temporary: migration' },
  ];
}
interface F { t: number; seq: number; src: string; dst: string; port: number; proto: 'TCP' | 'UDP'; bytes: number; kind: string; fw: 'hq' | 'dc' }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const rules = rulesOf(fa);
  const E: F[] = [];
  let seq = 0;
  const t0 = fa.base;
  const vHost: Record<Viol, string> = { smtp: fa.ws[0], dns: fa.ws[1], smb: fa.ws[2], irc: fa.ws[3] };
  for (const v of fa.viols) {
    const reps = v === 'smtp' ? 4 : 2;
    for (let i = 0; i < reps; i++) E.push({ t: t0 + n.int(0, 50) * MIN + n.int(0, 59) * SEC, seq: seq++, src: vHost[v], dst: v === 'smtp' ? n.pick(fa.ext.slice(0, 4)) : fa.ext[v === 'dns' ? 1 : v === 'smb' ? 2 : 3], port: VIOL[v].port, proto: VIOL[v].proto, bytes: n.int(400, 9000), kind: v, fw: 'hq' });
  }
  if (fa.decoys.includes('relay')) for (let i = 0; i < 2; i++) E.push({ t: t0 + n.int(0, 55) * MIN, seq: seq++, src: fa.relay, dst: n.pick(fa.ext.slice(0, 4)), port: 25, proto: 'TCP', bytes: n.int(2000, 60000), kind: 'relay', fw: 'dc' });
  if (fa.decoys.includes('ntp')) E.push({ t: t0 + n.int(0, 55) * MIN, seq: seq++, src: fa.ntp, dst: fa.ext[4], port: 123, proto: 'UDP', bytes: 76, kind: 'ntp', fw: 'dc' });
  if (fa.decoys.includes('backup')) E.push({ t: t0 + n.int(0, 55) * MIN, seq: seq++, src: fa.bkp, dst: fa.bkpDst, port: 443, proto: 'TCP', bytes: n.int(4_000_000_000, 9_000_000_000), kind: 'backup', fw: 'dc' });
  const nNoise = Math.max(3, Math.min(LEGACY_LOG_CAP[level] - 1 - E.length, n.int(k.noise[0], k.noise[1])));
  // The two web-only workstations always appear, so the spam-bot distractors are hosts the candidate can see.
  for (let i = 0; i < nNoise; i++) E.push({ t: t0 + n.int(0, 55) * MIN + n.int(0, 59) * SEC, seq: seq++, src: i < 2 ? fa.ws[4 + i] : n.pick(fa.ws), dst: n.pick(fa.ext.slice(0, 5)), port: n.pick([80, 443, 443]), proto: 'TCP', bytes: n.int(3000, 900000), kind: 'web', fw: 'hq' });
  E.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const fl = (e: F): Flow => ({ src: e.src, dst: e.dst, port: e.port, proto: e.proto });
  const A = { id: 'A', kind: 'table' as const, title: 'Egress rules (outbound, first match; implicit deny after the last rule)', source: 'Perimeter firewall policy', ordered: false, lines: table(RULE_HEAD, rules.map(ruleRow)) };
  const stamp = (e: F) => (fa.offset && e.fw === 'dc' ? iso(e.t, fa.offset) : iso(e.t));
  const B = { id: 'B', kind: 'table' as const, title: fa.offset ? 'Outbound sessions (fw-hq in UTC; fw-dc in local time, offset shown)' : 'Outbound sessions (UTC)', source: 'Firewall session log',
    lines: table(['start', 'fw', 'src', 'dst', 'dport', 'proto', 'bytes', 'rule'], E.map((e) => { const m = rules.find((x) => allowed([x], fl(e))) ?? rules[5]; return [stamp(e), `fw-${e.fw}`, e.src, e.dst, String(e.port), e.proto, String(e.bytes), m.id]; })) };
  const C = { id: 'C', kind: 'table' as const, title: 'Egress policy: only these outbound services are permitted', source: 'Network security standard', ordered: false, lines: table(['Source', 'Destination', 'Service', 'Purpose'], [
    [`${fa.relay}/32`, 'ANY', 'TCP 25', 'Mail relay sends all outbound mail'],
    [`${fa.dns}/32`, 'ANY', 'UDP 53', 'Only the internal resolver queries the internet'],
    [`${fa.ntp}/32`, 'ANY', 'UDP 123', 'Time server syncs with public NTP'],
    [fa.user, 'ANY', 'TCP 80,443', 'Staff web browsing'],
    [`${fa.bkp}/32`, `${fa.bkpDst}/32`, 'TCP 443', 'Nightly backup to the cloud provider'],
  ]) };
  const bL = (pred: (e: F) => boolean) => E.flatMap((e, i) => (pred(e) ? [i + 3] : []));
  const tag = { topic: 'firewall' as const };
  const tasks = [];
  const lab = (e: F) => `${e.src} → ${e.dst}:${e.port}/${e.proto}`;
  const firstOf = (kind: string) => E.find((e) => e.kind === kind)!;

  const vOpts = fa.viols.map((v) => firstOf(v));
  const dOpts = fa.decoys.map((d) => firstOf(d));
  const web = firstOf('web');
  tasks.push(multi({ ...tag, id: 'violations', exhibitRefs: ['B', 'C'], concept: 'egress-filtering', prompt: `Which sessions break the egress policy? Select ${vOpts.length}.`,
    options: [
      ...vOpts.map((e) => ({ id: `v-${e.kind}`, text: lab(e), why: `Correct: a workstation sending ${VIOL[e.kind as Viol].what}; only the services in Exhibit C may leave.` })),
      ...dOpts.map((e) => ({ id: `v-${e.kind}`, text: lab(e), why: `Exhibit C permits this: ${e.kind === 'relay' ? 'the mail relay sends outbound mail' : e.kind === 'ntp' ? 'the time server syncs with public NTP' : 'the backup server uploads to the cloud provider'}.` })),
      { id: 'v-web', text: lab(web), why: 'Staff web browsing on 80/443 is permitted.' },
    ], correct: vOpts.map((e) => `v-${e.kind}`),
    reason: `Egress policy is an allow list: anything not listed is a violation. Here workstations have no approved reason to send ${joinList(fa.viols.map((v) => ({ smtp: 'mail', smb: 'SMB', irc: 'IRC', dns: 'DNS' } as Record<string, string>)[v]), 'or')} directly to the internet, so those flows suggest malware or misuse.`,
    takeaway: 'Outbound traffic needs an allow list too.',
    hints: ['Check each session’s source and service against Exhibit C.', fa.decoys.includes('backup') ? 'Large is not the same as forbidden: check the backup row.' : 'A server sending its own listed service is permitted; a workstation doing it is not.'],
    evidence: [ev('B', bL((e) => fa.viols.includes(e.kind as Viol)))], plausible: fa.decoys.includes('backup') ? ['v-backup'] : [`v-${fa.decoys[0]}`] }, o));

  tasks.push(single({ ...tag, id: 'culprit', exhibitRefs: ['A', 'B'], concept: 'firewall-rule-order', prompt: 'Which rule lets the violating sessions out?',
    options: ['40', '30', '10', '20'].map((id) => ({ id: `r-${id}`, text: `Rule ${id}`, why: id === '40' ? 'Correct: the temporary allow-all rule matches everything the earlier rules did not, so the violations hit it.' : id === '30' ? 'Rule 30 only allows staff web on 80 and 443.' : id === '10' ? 'Rule 10 only covers the mail relay’s own address.' : 'Rule 20 only covers the internal resolver.' })),
    correct: 'r-40',
    reason: 'Each violating session matches no specific rule, so first match falls through to rule 40, which allows any source to any destination on any port. The rule column in Exhibit B confirms it.',
    takeaway: 'A forgotten allow-all at the bottom defeats the allow list above it.',
    hints: ['Walk the rules top-down for one violating session.', 'Check the rule column in Exhibit B.'],
    evidence: [ev('A', [8]), ev('B', bL((e) => fa.viols.includes(e.kind as Viol)))], plausible: ['r-30'] }, o));

  const edits: FwEdit[] = [
    { op: 'delete', id: '40' },
    { op: 'insert-top', rule: { action: 'DENY', src: fa.user, dst: 'ANY', port: '25', proto: 'TCP' } },
    { op: 'move-below', id: '30', below: '40' },
    { op: 'insert-top', rule: { action: 'DENY', src: 'ANY', dst: 'ANY', port: '25', proto: 'TCP' } },
  ];
  const req = (fa2: Facts): { allow: Flow[]; block: Flow[] } => ({
    allow: [{ src: fa2.relay, dst: fa2.ext[0], port: 25, proto: 'TCP' }, { src: fa2.dns, dst: fa2.ext[1], port: 53, proto: 'UDP' }, { src: fa2.ntp, dst: fa2.ext[4], port: 123, proto: 'UDP' }, { src: fa2.ws[4], dst: fa2.ext[2], port: 443, proto: 'TCP' }, { src: fa2.bkp, dst: fa2.bkpDst, port: 443, proto: 'TCP' }],
    block: vOpts.map(fl),
  });
  const rq = req(fa);
  const works = (e: FwEdit) => { const rs = applyEdit(rules, e); return rq.allow.every((f) => allowed(rs, f)) && rq.block.every((f) => !allowed(rs, f)); };
  const ew: string[] = [
    'Correct: with rule 40 gone, the implicit deny blocks everything not explicitly allowed, and every Exhibit C service keeps its own rule.',
    `Stops workstation mail only; ${fa.viols.length > 1 ? 'the other violations still match rule 40' : 'any other outbound service would still match rule 40'}.`,
    'Rule 40 would then match staff web before rule 30, which changes nothing: everything is still allowed.',
    'Blocks the mail relay too, breaking all outbound mail.',
  ];
  tasks.push(single({ ...tag, id: 'fix', exhibitRefs: ['A', 'C'], concept: 'egress-filtering', prompt: 'Which single change enforces the egress policy without breaking a permitted service?',
    options: edits.map((e, i) => ({ id: `e-${i}`, text: editText(e), why: ew[i] })), correct: `e-${edits.findIndex(works)}`,
    reason: 'Rules 10 to 35 already implement every permitted service. Removing the allow-all lets the implicit deny do its job; narrower denies only cover one symptom.',
    takeaway: 'Remove the allow-all; let the default deny work.',
    hints: ['Test each change against every Exhibit C service.', 'Then test it against every violating session.'],
    evidence: [ev('A', [8])], plausible: ['e-1'] }, o));

  const smtpHost = vHost.smtp;
  tasks.push(single({ ...tag, id: 'spam', exhibitRefs: ['B', 'C'], concept: 'egress-filtering', prompt: 'Which host is most likely infected with a spam bot?',
    options: [smtpHost, fa.relay, fa.ws[4], fa.ws[5]].map((h) => ({ id: `s-${h}`, text: h, why: h === smtpHost ? `Correct: a workstation opening SMTP sessions straight to outside mail servers; only the relay should send mail.` : h === fa.relay ? 'This is the mail relay; sending on port 25 is its job.' : `${h} only browses the web.` })),
    correct: `s-${smtpHost}`,
    reason: `${smtpHost} sends SMTP directly to outside mail servers, bypassing the relay and its filtering: the classic sign of a spam bot.`,
    takeaway: 'Workstation SMTP to the internet usually means a spam bot.',
    hints: ['Who sends on port 25?', 'Which of them is supposed to?'],
    evidence: [ev('B', bL((e) => e.kind === 'smtp'))], plausible: [`s-${fa.relay}`] }, o));

  tasks.push(single({ ...tag, id: 'dns', exhibitRefs: ['C'], concept: 'egress-filtering', prompt: 'Why does the policy let only the internal resolver send DNS to the internet?',
    options: [
      { id: 'd-control', text: 'So all lookups are logged and filtered internally', why: 'Correct: clients that query outside resolvers bypass logging, sinkholes and filtering, and can tunnel data.' },
      { id: 'd-speed', text: 'Outside resolvers are slower than the internal one', why: 'Speed is not a security reason; the concern is visibility and control.' },
      { id: 'd-cost', text: 'The provider charges per DNS query sent', why: 'There is no per-query charge in the scenario; this is about control.' },
      { id: 'd-tcp', text: 'DNS over UDP cannot cross a firewall', why: 'UDP crosses firewalls when a rule allows it, as rule 20 shows.' },
    ], correct: 'd-control',
    reason: 'Forcing DNS through the resolver keeps every lookup visible, lets sinkholes and filtering work, and removes an easy tunneling path.',
    takeaway: 'Force DNS through internal resolvers.',
    hints: ['What is lost if a client uses an outside resolver?', 'Think logging and sinkholes.'],
    evidence: [ev('C', [4])], plausible: ['d-speed'] }, o));

  const allD: Decoy[] = ['relay', 'ntp', 'backup'];
  const dLabel: Record<Decoy, string> = { relay: `${fa.relay} sending on TCP 25`, ntp: `${fa.ntp} sending on UDP 123`, backup: `${fa.bkp} uploading several GB to ${fa.bkpDst}` };
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['B', 'C'], concept: 'false-positive-triage', prompt: `Before tuning an outbound anomaly rule, you review the items below. Which items appear in Exhibit B and are also permitted by Exhibit C? Select ${fa.decoys.length}.`,
    options: [
      ...fa.decoys.map((d) => ({ id: `b-${d}`, text: dLabel[d], why: `Correct: Exhibit C lists ${dLabel[d].split(" ")[0]} with this service, and Exhibit B shows it.` + (d === 'backup' ? ' Size alone is not a violation.' : '') })),
      { id: 'b-smtp', text: `${smtpHost} sending on TCP 25`, why: 'Only the relay may send mail; this is a workstation.' },
      ...allD.filter((d) => !fa.decoys.includes(d)).slice(0, 3 - fa.decoys.length).map((d) => ({ id: `b-${d}`, text: dLabel[d], why: `Exhibit C would permit it, but Exhibit B has no such session from ${d === 'relay' ? fa.relay : d === 'ntp' ? fa.ntp : fa.bkp}.` })),
    ], correct: fa.decoys.map((d) => `b-${d}`),
    reason: 'Servers with a documented purpose use ports that would be suspicious from a workstation, and backups move large volumes. Exhibit C explains them.',
    takeaway: 'Judge outbound traffic by source and documented purpose.',
    hints: ['Find each source in Exhibit C.', 'Make sure the session appears in Exhibit B.'],
    evidence: [ev('B', bL((e) => fa.decoys.includes(e.kind as Decoy)))], plausible: ['b-smtp'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'fw-egress', title: ph.pick(['Egress filtering review', 'Outbound traffic out of policy', 'What is leaving the network?', 'Temporary rule audit']),
    intro: ph.pick(['A blocklist provider listed the company’s public address for sending spam.', 'An audit compared outbound sessions with the egress standard.', 'The migration finished last month, but its firewall rule is still there.', 'The SOC saw workstations talking to the internet on unusual ports.']),
    context: ph.pick([`${fa.org} only allows outbound services listed in its network security standard.`, `${fa.org} sends all mail through one relay and all DNS through one resolver.`, `${fa.org} backs up nightly to a cloud provider over HTTPS.`]),
    variant: `viol-${fa.viols.join('-')}`, artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: 'Check every session in Exhibit B against the allow list in Exhibit C.', evidenceRefs: [ev('B', bL((e) => fa.viols.includes(e.kind as Viol)))] },
      { text: 'The violations all match rule 40, the temporary allow-all.', evidenceRefs: [ev('A', [8])] },
      { text: 'Deleting rule 40 enforces the policy; every permitted service has its own rule above it.' },
      { text: 'Candidates lose points by flagging the backup upload or blocking port 25 for everyone.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: fa.offset !== 0 },
    fingerprint: ['fw-egress', fa.user, smtpHost, fa.viols.join(',')],
  };
}

function solve(seg: SolverView): SolverResult {
  const [A, B, C] = seg.artifacts;
  const rules = A.lines.slice(2).map((l) => parseRuleRow(cells(l))).filter((x): x is FwRule => !!x);
  const policy: FwRule[] = C.lines.slice(2).map(cells).map((c, i) => { const [proto, port] = c[2].split(' '); return { id: `p${i}`, action: 'ALLOW', src: c[0], dst: c[1], port, proto: proto as 'TCP' | 'UDP' }; });
  const sessions = B.lines.slice(2).map(cells).map((c) => ({ src: c[2], dst: c[3], port: Number(c[4]), proto: c[5] as 'TCP' | 'UDP', rule: c[7] }));
  const viol = sessions.filter((s) => !allowed(policy, s));
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const parseLab = (text: string) => { const m = /^(\S+) → (\S+):(\d+)\/(TCP|UDP)$/.exec(text)!; return { src: m[1], dst: m[2], port: Number(m[3]), proto: m[4] as 'TCP' | 'UDP' }; };
  const vi = t('violations'); if (vi) keys.violations = { ids: vi.options.filter((op) => !allowed(policy, parseLab(op.text))).map((op) => op.id) };
  const cu = t('culprit'); if (cu) { const ids = new Set(viol.map((v) => rules.find((r) => allowed([r], v))?.id)); keys.culprit = { ids: cu.options.filter((op) => ids.has(op.text.replace('Rule ', ''))).map((op) => op.id) }; }
  const fx = t('fix');
  if (fx) {
    const reps = policy.map((p) => ({ src: p.src.replace(/\.0\/24$/, '.77').replace('/32', ''), dst: p.dst === 'ANY' ? '203.0.113.200' : p.dst.replace('/32', ''), port: Number(p.port.split(',').pop()), proto: p.proto as 'TCP' | 'UDP' }));
    keys.fix = { ids: fx.options.filter((op) => { const e = parseEdit(op.text); if (!e) return false; const rs = applyEdit(rules, e); return reps.every((f) => allowed(rs, f)) && viol.every((f) => !allowed(rs, f)); }).map((op) => op.id) };
  }
  const sp = t('spam'); if (sp) { const relay = policy.find((p) => p.port === '25')!.src.replace('/32', ''); const s = new Set(sessions.filter((x) => x.port === 25 && x.src !== relay).map((x) => x.src)); keys.spam = { ids: sp.options.filter((op) => s.has(op.text)).map((op) => op.id) }; }
  const dn = t('dns'); if (dn) keys.dns = { ids: [dn.options.find((op) => /logged and filtered/.test(op.text))!.id] };
  const be = t('benign');
  if (be) keys.benign = { ids: be.options.filter((op) => { const src = op.text.split(' ')[0]; const mine = sessions.filter((x) => x.src === src); return mine.length > 0 && mine.every((x) => allowed(policy, x)) && policy.some((p) => p.src === `${src}/32`); }).map((op) => op.id) };
  return { keys, problems: [] };
}

export const egress: PbqTemplate<Facts> = {
  id: 'fw-egress', version: 5, topic: 'firewall', domain: 'Security Operations', name: 'Egress filtering and an allow-all rule',
  concepts: ['egress-filtering', 'firewall-rule-order', 'false-positive-triage'],
  variants: ['viol-smtp-dns', 'viol-smtp-smb', 'viol-smtp-irc', 'viol-smtp-dns-smb', 'viol-smtp-dns-irc', 'viol-smtp-smb-irc'], provides: [], accepts: [],
  drawFacts, build, solve,
};
