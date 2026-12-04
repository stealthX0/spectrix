/**
 * IR 1: multi-host EDR timeline with a reference register (sites and clock offsets, the approved jump host and updater,
 * the scanner, evidence custodians, the firewall flow log). Find Patient Zero (at L3 the timeline shows each host's
 * local clock, offsets only in the register), decide whether a host the SOC added to the scope belongs there (it may be
 * compromised, an approved deployment, or unknowable because its agent went silent), pick the hosts to isolate, the
 * containment, the response order, order of volatility, IR phases and the broken chain-of-custody entry.
 */
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, EXT_DOMAINS, distinct, fakeHash, username } from '../../engines/pools';
import { drawBaseTime, iso, parseIso, MIN, SEC } from '../../engines/time';
import { IR_ACTIONS, VOLATILITY, bestContainment, classifyAction, lifecycleOrder, type ActionId } from '../../rules/ir';
import { choiceByLabel, optionByText } from '../../solverView';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, ordering, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Kind = 'plain' | 'benign' | 'gap';
type Break = 'hash' | 'gap' | 'unsigned' | 'custodian';
/** Sites and their fixed clock offsets (minutes east of UTC). */
const SITES: [string, number][] = [['London', 0], ['Chicago', -360], ['Toronto', -300], ['Mumbai', 330], ['Sydney', 600], ['Madrid', 60], ['Tokyo', 540], ['Sao Paulo', -180], ['Johannesburg', 120]];
const DEPTS = ['FIN', 'HR', 'OPS', 'ENG', 'SAL', 'LEG', 'MKT', 'PAY', 'RND', 'IT', 'CS', 'PR'];
const offText = (m: number) => (m === 0 ? 'UTC' : `UTC${m < 0 ? '-' : '+'}${String(Math.floor(Math.abs(m) / 60)).padStart(2, '0')}:${String(Math.abs(m) % 60).padStart(2, '0')}`);
const readOff = (s: string) => { const m = /UTC(?:([+-])(\d\d):(\d\d))?/.exec(s); return m ? (m[1] ? (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])) : 0) : undefined; };

interface Host { name: string; site: number }
interface Facts {
  level: Level; kind: Kind; org: string; base: number; c2: string; upd: string; chg: string; agent: string; doc: string; doc2: string;
  attack: Host[]; p0: number; fwd: number; deploy: Host[]; blocked: Host; silent: Host; quiet: Host[]; suspect: number;
  users: string[]; brk: Break; analyst: string[]; outsider: string;
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  // A chained segment (core facts) is always plain: a benign or gap segment cannot hand a compromised host on.
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const nA = level === 1 ? 3 : 4;
  const nQ = level === 1 ? 3 : level === 2 ? 4 : 5;
  const nD = level === 1 ? 1 : 2;
  const total = nA + nD + 2 + nQ;
  const nums = distinct(total, () => f.int(1, 199));
  const depts = f.shuffle(DEPTS);
  const sites = f.shuffle(SITES.map((_, i) => i));
  const names = nums.map((x, i) => `WS-${depts[i % depts.length]}-${String(x).padStart(3, '0')}`);
  if (core) {
    names[0] = core.users[0].host;
    // Another drawn name can equal the chain's host; renumber only that one (above the drawn range), so the register
    // never lists a host twice.
    names.forEach((x, i) => { if (i > 0 && x === names[0]) names[i] = x.replace(/-\d{3}$/, `-${200 + i}`); });
  }
  const hosts = names.map((name, i) => ({ name, site: sites[i % sites.length] }));
  const attack = hosts.slice(0, nA);
  const p0 = core ? 0 : f.int(0, nA - 1);
  // L2+: the attachment was forwarded, so a second host opened it later (in UTC). At L3 its local clock reads earlier.
  const fwd = level === 1 ? -1 : (p0 + 1 + f.int(0, nA - 2)) % nA;
  if (level === 3 && fwd >= 0) {
    const east = SITES.map((s, i) => [i, s[1]] as const).filter(([, m]) => m >= 330).map(([i]) => i);
    const west = SITES.map((s, i) => [i, s[1]] as const).filter(([, m]) => m <= -180).map(([i]) => i);
    attack[p0].site = f.pick(east);
    attack[fwd].site = f.pick(west);
  }
  const deploy = hosts.slice(nA, nA + nD);
  const blocked = hosts[nA + nD];
  const silent = hosts[nA + nD + 1];
  const quiet = hosts.slice(nA + nD + 2);
  const laterals = attack.map((_, i) => i).filter((i) => i !== p0 && i !== fwd);
  const users = distinct(4, () => username(f));
  if (core) users[0] = core.users[0].name;
  const analyst = distinct(4, () => username(f));
  return {
    level, kind, org: core?.org ?? f.pick(['Northwind Health', 'Larkspur County Services', 'Meridian Retail Group', 'Calder Freight']), base: core?.baseTime ?? drawBaseTime(f),
    c2: core?.c2Domain ?? f.pick(EXT_DOMAINS), upd: f.pick(BENIGN_DOMAINS.slice(0, 10)), chg: `CHG-${f.int(2100, 4999)}`, agent: f.pick(['agentupd', 'swdeploy', 'patchsvc']),
    doc: f.pick(['Q3_report.docm', 'invoice_0412.docm', 'salary_review.docm', 'shipping_notice.docm']), doc2: f.pick(['remittance.xlsm', 'timesheet.xlsm', 'order_form.xlsm']),
    attack, p0, fwd, deploy, blocked, silent, quiet,
    // The host the SOC added to the scope: a lateral host (plain), an approved deployment (benign), or the silent host (gap).
    suspect: kind === 'plain' ? f.pick(laterals) : -1,
    users, brk: f.pick<Break>(level === 1 ? ['hash', 'gap', 'unsigned'] : ['hash', 'gap', 'unsigned', 'custodian']), analyst: analyst.slice(0, 3), outsider: analyst[3],
  };
}

interface Ev { t: number; seq: number; host: Host; text: string; role: string }
const PHASES = ['Preparation', 'Detection and analysis', 'Containment, eradication, and recovery', 'Post-incident activity'];
const VERDICT = {
  comp: 'Right: an infected host logged on to it, and it now calls the C2 server',
  benign: 'Wrong: its logon and check-ins match the approved jump host and updater',
  unknown: 'Cannot tell: its agent went silent after the session, so EDR saw nothing',
  any: 'Right: any remote admin logon followed by a service install is compromise',
  later: 'Wrong: its alerts all come after Patient Zero’s, so it was never reached',
  clean: 'Wrong: it raised no malware detection, so the host is clean and closable',
} as const;
const beaconText = (d: string) => `Periodic HTTPS connection to ${d} every 60 s started`;
const lateralText = (src: string, svc: string) => `Type 3 admin logon from ${src}, then service install ${svc}`;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const p0 = fa.attack[fa.p0];
  const fwd = fa.fwd >= 0 ? fa.attack[fa.fwd] : undefined;
  const suspect: Host = kind === 'plain' ? fa.attack[fa.suspect] : benign ? fa.deploy[0] : fa.silent;
  const all = [...fa.attack, ...fa.deploy, fa.blocked, fa.silent, ...fa.quiet];
  const offOf = (h: Host) => (level === 3 ? SITES[h.site][1] : 0);
  const E: Ev[] = [];
  let seq = 0;
  const jit = () => n.int(0, 59) * SEC;
  const add = (t: number, host: Host, text: string, role: string) => E.push({ t, seq: seq++, host, text, role });
  const t0 = fa.base;
  add(t0, p0, `User ${fa.users[0]} opened macro-enabled attachment ${fa.doc}; WINWORD.EXE spawned powershell.exe`, 'initial');
  add(t0 + n.int(1, 4) * MIN + jit(), p0, beaconText(fa.c2), 'beacon');
  if (fwd) {
    const tf = t0 + n.int(12, 40) * MIN + jit();
    add(tf, fwd, `User ${fa.users[1]} opened macro-enabled attachment ${fa.doc}; WINWORD.EXE spawned powershell.exe`, 'initial');
    add(tf + n.int(1, 4) * MIN + jit(), fwd, beaconText(fa.c2), 'beacon');
  }
  // Lateral hosts: reached from Patient Zero or, at L2+, from the second infected host.
  let t = t0 + n.int(45, 60) * MIN;
  fa.attack.forEach((h, i) => {
    if (i === fa.p0 || i === fa.fwd) return;
    const src = fwd && n.chance(0.5) ? fwd : p0;
    const tl = t + jit();
    add(tl, h, lateralText(src.name, 'svcupd'), 'lateral');
    add(tl + n.int(1, 3) * MIN + jit(), h, beaconText(fa.c2), 'beacon');
    t += n.int(10, 25) * MIN;
  });
  // Approved software deployment from the jump host (look-alike of the lateral movement and the beacon).
  for (const h of fa.deploy) {
    const td = t0 + n.int(-100, 100) * MIN + jit();
    add(td, h, lateralText('SRV-ADM-01', fa.agent), 'deploy');
    add(td + n.int(1, 3) * MIN + jit(), h, beaconText(fa.upd), 'deploy-beacon');
  }
  add(t0 + n.int(-90, 60) * MIN + jit(), fa.blocked, `User ${fa.users[2]} opened macro-enabled attachment ${fa.doc2}; macro blocked by policy`, 'blocked');
  // A silent agent: in the gap variant right after a session from Patient Zero; otherwise on a quiet host, unrelated.
  const silentHost = gapK ? fa.silent : fa.quiet[0];
  const ts = gapK ? t + n.int(5, 20) * MIN + jit() : t0 + n.int(-60, 60) * MIN + jit();
  if (gapK) add(ts, fa.silent, `Inbound SMB session from ${p0.name}`, 'gap-smb');
  add(ts + n.int(1, 3) * MIN + jit(), silentHost, 'EDR agent heartbeat lost', 'gap-lost');
  // Another agent drops and comes back (ordinary churn), so a lost heartbeat alone is no tell.
  const churn = fa.quiet[1];
  const tc = t0 + n.int(-120, 60) * MIN + jit();
  add(tc, churn, 'EDR agent heartbeat lost', 'churn');
  add(tc + n.int(20, 50) * MIN + jit(), churn, 'EDR agent heartbeat restored', 'churn');
  const target = level === 1 ? n.int(18, 23) : level === 2 ? n.int(38, 46) : n.int(62, 70);
  const NOISE = [
    () => 'Scheduled antivirus scan completed, no detections',
    () => `Signature update 1.${n.int(380, 420)}.${n.int(10, 99)} applied`,
    () => 'USB storage device connected (device control: allowed)',
    () => 'Port scan detected (source: SRV-SCAN-01)',
    () => `PsExec used by it.admin under change ${fa.chg}`,
    () => 'Outbound SMB session to SRV-FILE-01',
    () => 'Browser download blocked by reputation filter',
  ];
  // Hosts whose agent goes silent log nothing after it, so noise stays off them.
  const noisy = all.filter((h) => h !== silentHost);
  // Attack hosts already carry several events; most noise goes to the others so mention counts give nothing away.
  const calm = noisy.filter((h) => !fa.attack.includes(h));
  while (E.length < target) {
    const host = n.chance(0.75) ? n.pick(calm) : n.pick(noisy);
    // File-sharing between ordinary workstations, so host names other than the attack chain's recur in the events too.
    const text = n.chance(0.25) ? `Inbound SMB session from ${n.pick(calm.filter((x) => x !== host)).name}` : n.pick(NOISE)();
    add(t0 + n.int(-180, 180) * MIN + jit(), host, text, 'noise');
  }
  // L3: each host reports its own local clock and the export is sorted by that text, so normalization matters.
  const stamp = (e: Ev) => (level === 3 ? iso(e.t, offOf(e.host)).slice(0, 19).replace('T', ' ') : iso(e.t));
  if (level === 3) E.sort((a, b) => (stamp(a) < stamp(b) ? -1 : stamp(a) > stamp(b) ? 1 : a.seq - b.seq));
  else E.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A = { id: '', kind: 'table' as const, title: level === 3 ? 'EDR alert timeline (each host reports its local clock; offsets in the asset register)' : 'EDR alert timeline (times UTC)', source: 'EDR console export',
    lines: table(['time', 'host', 'event'], E.map((e) => [stamp(e), e.host.name, e.text])), ordered: level !== 3 };
  const aL = (pred: (e: Ev) => boolean) => E.flatMap((e, i) => (pred(e) ? [i + 3] : []));

  // Chain of custody: one broken entry among nOpts.
  const h = fakeHash(n, 64).slice(0, 16);
  const d = fakeHash(n, 64).slice(0, 16);
  const fl = fakeHash(n, 64).slice(0, 16);
  // Whole minutes: the evidence system records custody times to the minute.
  const cts = (m: number) => iso(Math.floor(t0 / MIN) * MIN + (180 + m) * MIN);
  const [memId, diskId] = [`M-${n.int(10, 49)}`, `D-${n.int(50, 89)}`];
  const [a0, a1, a2] = fa.analyst;
  const rows: string[][] = [
    ['1', `Memory image ${memId}`, `${a0} (collected)`, cts(0), `SHA256 ${h}`, 'Signed'],
    ['2', `Memory image ${memId}`, `${a0} -> ${a1}`, cts(35), `SHA256 ${fa.brk === 'hash' ? fakeHash(n, 64).slice(0, 16) : h}`, fa.brk === 'unsigned' ? 'Not signed' : 'Signed'],
    ['3', `Memory image ${memId}`, fa.brk === 'gap' ? `(no record) -> ${a2}` : `${a1} -> ${a2}`, cts(120), `SHA256 ${h}`, 'Signed'],
    ['4', `Disk image ${diskId}`, `${a0} (collected)`, cts(60), `SHA256 ${d}`, 'Signed'],
    ['5', `Disk image ${diskId}`, `${a0} -> ${fa.brk === 'custodian' ? fa.outsider : a2}`, cts(95), `SHA256 ${d}`, 'Signed'],
    ['6', 'Firewall flow export (incident window)', `${a2} (collected)`, cts(130), `SHA256 ${fl}`, 'Signed'],
  ].slice(0, nOpts);
  const B = { id: '', kind: 'table' as const, title: 'Chain of custody log', source: 'Evidence management system', ordered: false, lines: table(['#', 'Item', 'Custody', 'Time (UTC)', 'Hash', 'Signature'], rows) };

  // Reference register.
  const hostRows = all.map((x) => [x.name, 'Workstation', `${SITES[x.site][0]} office; EDR clock ${offText(SITES[x.site][1])}`]).sort((x, y) => (x[0] < y[0] ? -1 : 1));
  const ordRef: string[][] = [
    ...hostRows,
    ['SRV-ADM-01', 'Jump host', `Only approved source of admin logons; deploys ${fa.agent} under ${fa.chg}`],
    [fa.upd, 'Approved service', `Software updater check-in every 60 s, installed by ${fa.agent}`],
    ['SRV-SCAN-01', 'Scanner', 'Approved vulnerability scanner; weekly port scans of all subnets'],
    [fa.chg, 'Change', 'Software rollout this week; it.admin may use PsExec from SRV-ADM-01'],
    ['SRV-FILE-01', 'File server', 'Department shares; workstations connect over SMB'],
    ['Firewall flow log', 'Log source', 'Flows for every user subnet, kept 30 days'],
    ...fa.analyst.map((x) => [x, 'Evidence custodian', 'Authorized to hold forensic images']),
  ];
  const R = referenceExhibit({ id: '', title: 'Asset and change register (approved sources, custodians)', source: 'CMDB and change calendar', columns: ['Item', 'Type', 'Note'], rows: ordRef });
  const arts = [A, B, R];
  arts.forEach((a, i) => { a.id = 'ABC'[i]; });
  const RI = R.id;
  const rL = (item: string) => { const i = ordRef.findIndex((x) => x[0] === item); return i < 0 ? [] : [i + 3]; };
  const tag = { topic: 'ir' as const };
  const tasks: Task[] = [];
  const pickOpts = (key: Opt, others: Opt[]) => o.shuffle([key, ...o.shuffle(others)].slice(0, nOpts));
  const site = (x: Host) => `${SITES[x.site][0]} (${offText(SITES[x.site][1])})`;

  // 1. verdict on the host the SOC added (anchor)
  const vKey: keyof typeof VERDICT = benign ? 'benign' : gapK ? 'unknown' : 'comp';
  const srcOf = /from (\S+),/.exec(E.find((e) => e.host === suspect && e.role === 'lateral')?.text ?? '')?.[1] ?? p0.name;
  const vWhy: Record<keyof typeof VERDICT, string> = {
    comp: vKey === 'comp' ? `Correct (BN-5): the logon comes from ${srcOf}, an infected workstation and not the approved jump host, and ${suspect.name} then calls ${fa.c2}.` : benign ? `Violates BN-3: the logon on ${suspect.name} comes from SRV-ADM-01 and its check-ins go to ${fa.upd}, both approved in Exhibit ${RI}.` : `Violates AN-1: Exhibit A shows only the SMB session on ${suspect.name} before its agent went silent; no logon or callout is recorded.`,
    benign: vKey === 'benign' ? `Correct (BN-1, BN-3): SRV-ADM-01 is the approved jump host and ${fa.upd} the approved updater in Exhibit ${RI}; ${fa.agent} is the rollout under ${fa.chg}.` : gapK ? `Nothing on ${suspect.name} comes from the jump host or reaches ${fa.upd}; its agent simply stopped reporting.` : `Violates BN-5: the logon comes from ${srcOf}, not SRV-ADM-01, and the callouts go to ${fa.c2}, which is not approved.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): the agent on ${suspect.name} lost its heartbeat right after the session and never came back, so EDR cannot show what happened next.` : `${suspect.name}’s agent kept reporting through the whole period, so its events can be read.`,
    any: `Violates BN-5: a logon from the approved jump host with a service install is how ${fa.chg} deploys ${fa.agent}; the source decides.`,
    later: 'Hosts reached by lateral movement always show activity after Patient Zero; later alerts prove nothing.',
    clean: 'A missing malware detection proves little: lateral movement with admin tools rarely triggers one.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', RI], concept: 'false-positive-triage', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-2'] : ['BN-5'],
    prompt: `The SOC put ${suspect.name} on the incident’s isolation list. Does that decision hold up?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as (keyof typeof VERDICT)[]).filter((x) => x !== vKey).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] }))), correct: `v-${vKey}`,
    reason: benign ? `${suspect.name} shows a logon from SRV-ADM-01 installing ${fa.agent}, then check-ins to ${fa.upd} every 60 s. Exhibit ${RI} lists SRV-ADM-01 as the approved jump host and ${fa.upd} as the updater installed by ${fa.agent}: this is the ${fa.chg} rollout, not the intrusion.`
      : gapK ? `${suspect.name} took an SMB session from ${p0.name} and its EDR agent lost its heartbeat minutes later, with no restore in the export. Absence of alerts after that is a gap, not evidence; the firewall flow log in Exhibit ${RI} covers the period.`
        : `${suspect.name} takes an admin logon from ${srcOf} (an infected workstation, not the approved jump host SRV-ADM-01) with a service install, then calls ${fa.c2}, which is not in Exhibit ${RI}.`,
    takeaway: 'Check the source of an admin logon and the destination of callouts against the register before scoping a host.',
    hints: [`Read every event for ${suspect.name} in Exhibit A.`, `Which sources and services does Exhibit ${RI} approve?`],
    evidence: [ev('A', aL((e) => e.host === suspect && ['lateral', 'beacon', 'deploy', 'deploy-beacon', 'gap-smb', 'gap-lost'].includes(e.role))), ev(RI, gapK ? rL('Firewall flow log') : benign ? [...rL('SRV-ADM-01'), ...rL(fa.upd)] : rL('SRV-ADM-01'))],
    plausible: benign ? ['v-any', 'v-comp'] : gapK ? ['v-comp', 'v-clean'] : ['v-benign', 'v-later'] }, o));

  // 2. gap handling (L3 gap)
  if (gapK) {
    const G: Opt[] = [
      { id: 'g-flows', text: `Pull ${suspect.name}’s connections from the firewall flow log for the silent period`, why: `Correct (AN-2): the flow log in Exhibit ${RI} recorded that period independently of the EDR agent.` },
      { id: 'g-clean', text: `Record ${suspect.name} as clean, since EDR logged no logon or service on it`, why: 'Violates AN-1: the agent was not reporting, so no alerts is not evidence of no activity.' },
      { id: 'g-comp', text: `Record ${suspect.name} as compromised, since an infected host opened a session to it`, why: 'Violates AN-3: an SMB session alone has innocent explanations; find the evidence that tells them apart.' },
      { id: 'g-reimage', text: `Reimage ${suspect.name} now, so its status no longer matters to the report`, why: 'Violates IR-3: reimaging destroys the evidence that would answer the question.' },
      { id: 'g-drop', text: `Drop ${suspect.name} from the incident until its EDR agent reports again`, why: 'Violates AN-1: a gap is reported as a gap; dropping the host hides it.' },
      { id: 'g-wait', text: `Keep watching ${suspect.name} for EDR alerts until the agent comes back online`, why: 'The agent may never return on its own, and waiting leaves the question open; the flow log answers it now.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the team settle whether ${suspect.name} was compromised?`,
      options: o.shuffle(G), correct: 'g-flows',
      reason: `The EDR agent on ${suspect.name} stopped reporting minutes after the SMB session and never came back, so EDR cannot answer. Exhibit ${RI} lists the firewall flow log, kept 30 days for every user subnet: an independent record of the same period.`,
      takeaway: 'Fill a sensor gap from an independent source that saw the same period.',
      hints: [`When did ${suspect.name}’s agent stop reporting?`, `Which other source in Exhibit ${RI} recorded that period?`],
      evidence: [ev('A', aL((e) => e.role === 'gap-smb' || e.role === 'gap-lost')), ev(RI, rL('Firewall flow log'))], plausible: ['g-clean', 'g-comp'] }, o));
  }

  // 3. Patient Zero
  const firstLocal = level === 3 && fwd ? fwd : undefined;
  const p0Cands = [...fa.attack, fa.blocked, ...fa.deploy, ...fa.quiet].filter((x) => x !== suspect || kind === 'plain');
  const p0Shown = [p0, ...(fwd ? [fwd] : []), fa.blocked, ...p0Cands.filter((x) => x !== p0 && x !== fwd && x !== fa.blocked)].slice(0, nOpts);
  const p0Why = (x: Host) => x === p0 ? `Correct: ${x.name} opened ${fa.doc} first${level === 3 ? ` once each local time is converted to UTC with Exhibit ${RI}` : ''}; every other infection follows it.`
    : x === fwd ? (level === 3 ? `${x.name}’s local clock (${offText(SITES[x.site][1])}) reads earlier, but in UTC it opened the forwarded copy after ${p0.name}.` : `${x.name} opened a forwarded copy of ${fa.doc} later than ${p0.name}.`)
      : x === fa.blocked ? `${x.name}’s macro was blocked by policy, so nothing ran there.`
        : fa.attack.includes(x) ? `${x.name} was reached by an admin logon from an infected host, so it was infected later.`
          : fa.deploy.includes(x) ? `${x.name} only shows the approved ${fa.agent} rollout from SRV-ADM-01.` : `${x.name} shows only routine events.`;
  tasks.push(single({ ...tag, id: 'p0', exhibitRefs: level === 3 ? ['A', RI] : ['A'], concept: level === 3 ? 'time-normalization' : 'patient-zero', prompt: 'Which host is Patient Zero?',
    options: p0Shown.map((x) => ({ id: `p-${x.name}`, text: x.name, why: p0Why(x) })), correct: `p-${p0.name}`,
    reason: `Patient Zero is the first host where the initial access ran (${fa.doc} spawning PowerShell): ${p0.name}.${fwd ? ` ${fwd.name} opened a forwarded copy later.` : ''}${level === 3 && fwd ? ` The timeline shows local clocks, so convert ${p0.name} (${site(p0)}) and ${fwd.name} (${site(fwd)}) to UTC before comparing.` : ''}`,
    takeaway: 'Patient Zero has the earliest initial-access event, after normalizing time zones.',
    hints: ['Which hosts show the attachment actually running?', level === 3 ? `Convert each of those times to UTC with the offsets in Exhibit ${RI}.` : 'Ignore a macro that policy blocked.'],
    evidence: [ev('A', aL((e) => e.role === 'initial')), ...(level === 3 ? [ev(RI, [...rL(p0.name), ...(fwd ? rL(fwd.name) : [])])] : [])],
    plausible: [...(firstLocal ? [`p-${firstLocal.name}`] : []), `p-${fa.blocked.name}`] }, o));

  // 4. hosts to isolate (multi)
  // Same shape in every variant: one infected host is left off when the suspect is not one of them.
  const lat = fa.attack.filter((_, i) => i !== fa.p0 && i !== fa.fwd);
  const comp = kind === 'plain' ? fa.attack.filter((x) => x !== suspect) : fa.attack.filter((x) => x !== lat[lat.length - 1]);
  const decoys = [...fa.deploy.filter((x) => x !== suspect), fa.blocked, ...(gapK ? [] : [fa.quiet[0]]), fa.quiet[1]].slice(0, level === 1 ? 2 : 3);
  const scopeShown = all.filter((x) => comp.includes(x) || decoys.includes(x));
  const dWhy = (x: Host) => fa.deploy.includes(x) ? `${x.name} only took the approved ${fa.agent} rollout from SRV-ADM-01 and checks in to ${fa.upd} (Exhibit ${RI}).`
    : x === fa.blocked ? `${x.name}’s macro was blocked by policy, and nothing else on it is unusual.` : `${x.name} shows routine events only; an agent heartbeat drop on its own is not a compromise.`;
  tasks.push(multi({ ...tag, id: 'scope', exhibitRefs: ['A', RI], concept: 'containment-vs-eradication', rules: ['IR-4', 'IR-5', 'BN-4'],
    prompt: `Which of these other hosts must be isolated now? Select ${comp.length}.`,
    options: scopeShown.map((x) => ({ id: `s-${x.name}`, text: x.name, why: comp.includes(x) ? `Correct: ${x.name} calls ${fa.c2}, which no entry in Exhibit ${RI} approves.` : dWhy(x) })),
    correct: comp.map((x) => `s-${x.name}`),
    reason: `Every host with an active callout to ${fa.c2} needs containment now (IR-4). The 60-second check-ins to ${fa.upd} come from the approved updater in Exhibit ${RI}; isolating those hosts would disrupt the business and fix nothing (BN-4).`,
    takeaway: 'Contain every host with active C2, and only those.',
    hints: ['Which hosts make periodic callouts?', `Which callout destinations does Exhibit ${RI} approve?`],
    evidence: [ev('A', aL((e) => e.role === 'beacon' && comp.includes(e.host))), ev(RI, rL(fa.upd))], plausible: fa.deploy.filter((x) => decoys.includes(x)).slice(0, 1).map((x) => `s-${x.name}`) }, o));

  // 5. containment
  const cand: ActionId[] = (['isolate', 'poweroff', 'reimage', 'segment-site', 'monitor', 'remove-persist'] as ActionId[]).slice(0, nOpts);
  const v = bestContainment(cand, { activeThreat: true });
  const ctext: Record<string, string> = { isolate: 'Isolate the affected hosts with the EDR agent', poweroff: 'Power off the affected hosts at once', reimage: 'Reimage the affected hosts straight away', 'segment-site': 'Cut the entire office off from the corporate WAN', monitor: 'Keep monitoring the hosts to learn more first', 'remove-persist': 'Remove the svcupd service from the hosts first' };
  const cwhy: Record<string, string> = { isolate: 'Correct: stops C2 and spread on exactly the affected hosts while memory stays intact.', poweroff: 'Violates IR-3: powering off destroys the memory evidence still to be imaged.', reimage: 'Violates IR-3 and IR-1: wipes evidence and jumps to recovery before scoping and containment.', 'segment-site': 'Violates IR-5: far more disruptive than isolating the known hosts.', monitor: 'Violates IR-4: the hosts are actively calling out, so watching alone lets the attacker keep working.', 'remove-persist': 'Violates IR-1: removing the service is eradication; with live C2 the attacker simply reinstalls it.' };
  tasks.push(single({ ...tag, id: 'contain', exhibitRefs: ['A'], concept: 'containment-vs-eradication', prompt: 'Every infected machine is still calling out to the C2 server. Which containment action is best?', options: cand.map((c) => ({ id: `c-${c}`, text: ctext[c], why: cwhy[c] })), correct: `c-${v.best}`, rules: ['IR-1', 'IR-3', 'IR-4', 'IR-5'],
    reason: 'EDR isolation contains every beaconing host with the least disruption and keeps them running for memory capture. Powering off or reimaging destroys evidence; cutting the whole site off is disproportionate; watching or removing the service first leaves the attacker active.',
    takeaway: 'Least disruptive containment that fully stops the threat and keeps evidence.',
    hints: ['Which option preserves volatile evidence?', 'Which option affects only the hosts involved?'],
    evidence: [ev('A', aL((e) => e.role === 'beacon'))], plausible: ['c-segment-site'] }, o));

  // 6. IR sequencing
  const steps = lifecycleOrder(['memory', 'isolate', 'remove-persist', 'restore', 'lessons']);
  const stext: Record<string, string> = { memory: 'Capture memory from each isolated host while it stays powered on', isolate: 'Isolate all affected hosts', 'remove-persist': 'Remove the svcupd service and the macro payload', restore: 'Restore the hosts to service and monitor closely', lessons: 'Hold a lessons-learned review and update the playbook' };
  tasks.push(ordering({ ...tag, id: 'sequence', exhibitRefs: ['A'], concept: 'ir-lifecycle', prompt: 'The infected hosts are still beaconing, and EDR isolation keeps a host powered on with its memory intact. Put the response steps in the correct order.', rules: ['IR-4', 'IR-3', 'IR-2', 'IR-6'],
    items: steps.map((s, i) => ({ id: `s-${s}`, text: stext[s], why: `Step ${i + 1}: ${IR_ACTIONS[s].phase === 'evidence' ? 'volatile evidence from the contained host, before anything destroys it (IR-3)' : IR_ACTIONS[s].phase === 'contain' ? 'the hosts are actively beaconing: contain now; EDR isolation keeps memory intact (IR-4)' : IR_ACTIONS[s].phase === 'eradicate' ? 'eradicate before recovery (IR-2)' : IR_ACTIONS[s].phase === 'recover' ? 'recovery after the cause is removed' : 'post-incident activity last (IR-6)'}.` })),
    correctOrder: steps.map((s) => `s-${s}`),
    reason: 'Contain the active intrusion with isolation (it keeps the hosts running), capture memory before anything reboots them, remove the svcupd service, restore and monitor, then improve the process. Restoring before eradication would reinfect the hosts.',
    takeaway: 'Contain (without destroying evidence), capture, eradicate, recover, learn.',
    hints: ['Does EDR isolation destroy memory? Does waiting let the attacker spread?', 'Restoring a host that still has persistence reinfects it.'],
    evidence: [ev('A', aL((e) => e.role === 'lateral' && (kind !== 'plain' || e.host === suspect)).slice(0, 1))] }, o));

  // 7. order of volatility
  const vol = o.sample([0, 1, 2, 3, 4, 5], level === 1 ? 4 : 5).sort((a, b) => a - b).map((i) => VOLATILITY[i]);
  tasks.push(ordering({ ...tag, id: 'volatility', exhibitRefs: ['B'], concept: 'order-of-volatility', prompt: 'Order these sources from an affected workstation by order of volatility, most volatile first.', rules: ['IR-7'],
    items: vol.map((x, i) => ({ id: `v-${VOLATILITY.indexOf(x)}`, text: x, why: `Position ${i + 1}: ${x} ${i === 0 ? 'changes or disappears soonest' : i === vol.length - 1 ? 'is the most persistent of these' : 'sits between the others in how quickly it changes'}.` })),
    correctOrder: vol.map((x) => `v-${VOLATILITY.indexOf(x)}`),
    reason: 'Collect from the most to the least volatile (RFC 3227): registers and cache; memory with the process table and network state; temporary files; disk; remote logs; then archival media.',
    takeaway: 'Most volatile first: CPU and RAM before disk and logs.',
    hints: ['Which source is gone the moment the power is cut?', 'Remote logs and archived backups change least.'],
    evidence: [ev('B', [3, 6])] }, o));

  // 8. chain of custody
  const bad = fa.brk === 'gap' ? 3 : fa.brk === 'custodian' ? 5 : 2;
  const ccWhy = (x: number) => x === bad ? `Correct: ${fa.brk === 'hash' ? 'the hash no longer matches the hash recorded at collection' : fa.brk === 'gap' ? 'there is no record of who held the image before this transfer' : fa.brk === 'unsigned' ? 'the transfer was not signed, so it cannot be attributed' : `${fa.outsider} is not an authorized evidence custodian in Exhibit ${RI}`}.`
    : x === 1 ? 'The original collection is signed and hashed.' : x === 4 ? 'The disk image has its own hash and a signed collection record.' : x === 5 ? `The disk image went to ${a2}, an authorized custodian, signed and with the same hash.` : x === 6 ? 'The flow export is a separate item with its own signed collection record.' : `Entry ${x} is signed, between authorized custodians, and its hash matches entry 1.`;
  tasks.push(single({ ...tag, id: 'custody', exhibitRefs: level === 1 ? ['B'] : ['B', RI], concept: 'chain-of-custody', prompt: 'Which entry in Exhibit B breaks the chain of custody?',
    options: rows.map((x) => ({ id: `cc-${x[0]}`, text: `Entry ${x[0]}`, why: ccWhy(Number(x[0])) })),
    correct: `cc-${bad}`, rules: ['IR-8'],
    reason: `Every transfer must show who handed the evidence to whom, when, with a signature and a matching hash, and only authorized custodians may hold it. Entry ${bad} ${fa.brk === 'hash' ? 'records a different hash, so integrity is in question' : fa.brk === 'gap' ? 'has no named previous custodian' : fa.brk === 'unsigned' ? 'is not signed' : `hands the image to ${fa.outsider}, who is not on the custodian list`}.`,
    takeaway: 'Who, when, signature, a matching hash and an authorized holder for every transfer.',
    hints: ['Compare each memory image hash with entry 1.', level === 1 ? 'Check that every transfer names both people and is signed.' : `Check every recipient against the custodians in Exhibit ${RI}.`],
    evidence: [ev('B', [bad + 2]), ...(level >= 2 ? [ev(RI, fa.brk === 'custodian' ? fa.analyst.flatMap(rL) : rL(fa.analyst[2]))] : [])], plausible: [bad === 2 ? 'cc-3' : 'cc-2'] }, o));

  // 9. IR phases (more rows than phases)
  const pChoices = PHASES.map((p, i) => ({ id: `ph-${i}`, text: p }));
  const phRows = [
    { id: 'pr-prep', label: 'Deploying EDR agents with isolation rights before any incident', correct: 'ph-0', why: 'Tooling put in place in advance is preparation.' },
    { id: 'pr-det', label: 'Correlating the EDR alerts to confirm an incident and its scope', correct: 'ph-1', why: 'Confirming and scoping an incident from alerts is detection and analysis.' },
    { id: 'pr-cer', label: 'Isolating the infected hosts and removing the svcupd service', correct: 'ph-2', why: 'Isolation and removal of persistence fall in containment, eradication, and recovery.' },
    { id: 'pr-post', label: 'Writing the incident report and updating detection rules', correct: 'ph-3', why: 'Reports and improvements after recovery are post-incident activity.' },
    { id: 'pr-table', label: 'Running a tabletop exercise of the malware playbook before any incident', correct: 'ph-0', why: 'Exercises held in advance are preparation.' },
    { id: 'pr-rest', label: 'Restoring the hosts from clean images and watching them closely', correct: 'ph-2', why: 'Recovery is part of containment, eradication, and recovery.' },
  ].slice(0, level === 1 ? 5 : 6);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'phases', exhibitRefs: ['A'], concept: 'ir-lifecycle', prompt: 'Assign each activity to its IR lifecycle phase.', choices: pChoices, rows: phRows,
    reason: 'The IR lifecycle has four phases: preparation; detection and analysis; containment, eradication, and recovery; and post-incident activity.',
    takeaway: 'Know which phase each activity belongs to.',
    hints: ['Which activities happen before the incident?', 'Which activity happens after systems are back?'],
    evidence: [ev('A', aL((e) => e.role === 'lateral' && (kind !== 'plain' || e.host === suspect)).slice(0, 1))] }, o));

  const order = level === 1 ? ['verdict', 'scope', 'p0', 'custody', 'contain', 'volatility']
    : level === 2 ? ['verdict', 'scope', 'p0', 'custody', 'contain', 'sequence', 'phases']
      : gapK ? ['verdict', 'gap', 'scope', 'p0', 'custody', 'contain', 'sequence'] : ['verdict', 'scope', 'p0', 'custody', 'contain', 'sequence'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'ir-p0', title: ph.pick(['Multi-host intrusion: find Patient Zero', 'EDR alerts across several workstations', 'Incident response coordination', 'Containment and evidence handling']),
    intro: ph.pick([`You are the incident handler on call; the SOC has started an incident scope list that includes ${suspect.name}.`, `The SOC escalated a cluster of EDR alerts to IR and added ${suspect.name} to the scope.`, `An overnight alert storm needs a timeline and a response plan; the SOC’s scope list includes ${suspect.name}.`]),
    context: ph.pick([`${fa.org} has offices in several time zones; the asset register records each workstation’s site and clock.`, `${fa.org} may need the evidence for law enforcement, so custody matters.`, `${fa.org}’s EDR can isolate hosts remotely while keeping them powered on.`]),
    variant: `${level === 3 ? 'mixed-zones' : `break-${fa.brk}`}-${kind}`, artifacts: arts, tasks: ordered,
    walkthrough: [
      { text: level === 3 ? `Convert every timestamp in Exhibit A to UTC with the offsets in Exhibit ${RI} before comparing hosts.` : `Read Exhibit A by time, setting aside events Exhibit ${RI} explains.`, evidenceRefs: [ev('A', aL((e) => e.role === 'initial'))] },
      { text: `${p0.name} has the first initial access; the callouts to ${fa.c2} mark every infected host.`, evidenceRefs: [ev('A', aL((e) => e.role === 'beacon'))] },
      { text: benign ? `${suspect.name} only took the approved ${fa.agent} rollout from SRV-ADM-01: it does not belong in the scope.` : gapK ? `${suspect.name}’s agent went silent after a session from ${p0.name}: check the firewall flow log before deciding.` : `${suspect.name} was reached from ${srcOf} and calls ${fa.c2}: it belongs in the scope.` },
      { text: 'Contain with EDR isolation, capture memory, then eradicate and recover.' },
      { text: `In Exhibit B, entry ${bad} breaks custody.`, evidenceRefs: [ev('B', [bad + 2])] },
      { text: 'Candidates lose points by trusting local clock readings, by scoping hosts the approved rollout touched, or by powering hosts off before imaging memory.' },
    ],
    meta: { falsePositives: level === 1 ? 1 : level === 2 ? 2 : 3, mixedFormat: level === 3, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${suspect.name} only took the approved ${fa.agent} rollout: the SOC’s scoping of it is a false positive.` : undefined },
    fingerprint: ['ir-p0', p0.name, fa.c2, kind, all.map((x) => x.name).join(',')],
  };
}

/* ---------- independent solver: reads the exhibit text and the rule table only ---------- */
function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const head = (a: { lines: readonly string[] }) => cells(a.lines[0] ?? '');
  const A = seg.artifacts.find((a) => head(a).includes('event'));
  const C = seg.artifacts.find((a) => head(a).includes('Custody'));
  const R = seg.artifacts.find((a) => head(a).includes('Note') && head(a).includes('Type'));
  if (!A || !C || !R) return { keys, problems: ['missing exhibits'] };
  const reg = R.lines.slice(2).map(cells);
  if (!reg.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const offs = new Map(reg.filter((c) => c[1] === 'Workstation').map((c) => [c[0], readOff(c[2]) ?? 0]));
  const jump = new Set(reg.filter((c) => c[1] === 'Jump host').map((c) => c[0]));
  const approved = new Set(reg.filter((c) => c[1] === 'Approved service').map((c) => c[0]));
  const custodians = new Set(reg.filter((c) => c[1] === 'Evidence custodian').map((c) => c[0]));
  const flowLog = reg.some((c) => c[1] === 'Log source' && /firewall flow/i.test(c[0]));
  const rows = A.lines.slice(2).map(cells).map((c) => {
    const zoned = /(Z|[+-]\d\d:\d\d)$/.test(c[0]);
    const t = zoned ? parseIso(c[0])! : parseIso(`${c[0]}Z`)! - (offs.get(c[1]) ?? 0) * MIN;
    return { t, host: c[1], text: c[2] };
  });
  const ran = rows.filter((x) => /spawned powershell\.exe/.test(x.text)).sort((a, b) => a.t - b.t);
  if (!ran.length) return { keys, problems: ['no initial access'] };
  const p0 = ran[0].host;
  // Infected: initial access ran, or an admin logon from an infected host that is not an approved jump host.
  const infected = new Set(ran.map((x) => x.host));
  for (let changed = true; changed;) {
    changed = false;
    for (const x of rows) {
      const m = /^Type 3 admin logon from (\S+), then service install/.exec(x.text);
      if (m && !jump.has(m[1]) && infected.has(m[1]) && !infected.has(x.host)) { infected.add(x.host); changed = true; }
    }
  }
  const callout = (h: string) => rows.filter((x) => x.host === h).map((x) => /^Periodic HTTPS connection to (\S+) every/.exec(x.text)?.[1]).filter((d): d is string => !!d);
  const beaconing = new Set([...new Set(rows.map((x) => x.host))].filter((h) => callout(h).some((d) => !approved.has(d))));
  const silentAfter = (h: string) => {
    const mine = rows.filter((x) => x.host === h).sort((a, b) => a.t - b.t);
    const smb = mine.find((x) => { const m = /^Inbound SMB session from (\S+)$/.exec(x.text); return !!m && infected.has(m[1]); });
    if (!smb) return false;
    const lost = mine.find((x) => x.t >= smb.t && x.text === 'EDR agent heartbeat lost');
    return !!lost && !mine.some((x) => x.t > lost.t);
  };
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = task.options.find((x) => x.text === text); if (op) keys[id] = { ids: [op.id] }; else problems.push(`${id}: no option "${text}"`); };
  const vt = t('verdict');
  const X = vt ? /The SOC put (\S+) on/.exec(vt.prompt)?.[1] ?? '' : '';
  if (vt) {
    const logons = rows.filter((x) => x.host === X && /^Type 3 admin logon from/.test(x.text));
    if (infected.has(X) && beaconing.has(X)) byText('verdict', VERDICT.comp);
    else if (silentAfter(X)) { if (!flowLog) problems.push('verdict: no independent source'); byText('verdict', VERDICT.unknown); }
    else if (logons.length && logons.every((x) => jump.has(/from (\S+),/.exec(x.text)![1])) && callout(X).every((d) => approved.has(d))) byText('verdict', VERDICT.benign);
    else problems.push(`verdict: cannot classify ${X}`);
  }
  const gp = t('gap');
  if (gp) { const ok = gp.options.filter((op) => /firewall flow log/.test(op.text)); if (ok.length === 1 && flowLog && silentAfter(X)) keys.gap = { ids: [ok[0].id] }; else problems.push('gap: no independent source'); }
  const pz = t('p0'); if (pz) { const id = optionByText(pz, p0); if (id) keys.p0 = { ids: [id] }; else problems.push('p0: not offered'); }
  const sc = t('scope'); if (sc) keys.scope = { ids: sc.options.filter((op) => beaconing.has(op.text)).map((op) => op.id) };
  // Read each option's wording as an IR action, then apply the rule table (IR-1, IR-3, IR-4, IR-5) and the lifecycle order.
  const read = (op: { id: string; text: string }) => { const a = classifyAction(op.text); if (!a) problems.push(`unreadable action wording: ${op.text}`); return { id: op.id, a: a as ActionId }; };
  const ct = t('contain');
  if (ct) { const cands = ct.options.map(read); const v = bestContainment(cands.map((c) => c.a), { activeThreat: true }); keys.contain = { ids: cands.filter((c) => c.a === v.best).map((c) => c.id) }; }
  const sq = t('sequence');
  if (sq) { const seq = sq.options.map(read); keys.sequence = { ids: lifecycleOrder(seq.map((c) => c.a)).map((a) => seq.find((c) => c.a === a)!.id) }; }
  const vo = t('volatility');
  if (vo) keys.volatility = { ids: [...vo.options].sort((a, b) => VOLATILITY.indexOf(a.text as (typeof VOLATILITY)[number]) - VOLATILITY.indexOf(b.text as (typeof VOLATILITY)[number])).map((op) => op.id) };
  const cu = t('custody');
  if (cu) {
    const cr = C.lines.slice(2).map(cells);
    const firstHash = new Map<string, string>();
    for (const c of cr) if (!firstHash.has(c[1])) firstHash.set(c[1], c[4]);
    const names = (s: string) => s.replace(/\(collected\)|\(no record\)/g, '').split('->').map((x) => x.trim()).filter(Boolean);
    const bad = cr.filter((c) => c[4] !== firstHash.get(c[1]) || c[5] !== 'Signed' || /no record/.test(c[2]) || names(c[2]).some((x) => !custodians.has(x)));
    if (bad.length !== 1) problems.push(`custody: expected one broken entry, found ${bad.length}`);
    else byText('custody', `Entry ${bad[0][0]}`);
  }
  const pt = t('phases');
  const phaseOf = (label: string) => (/before any incident/.test(label) ? 'Preparation' : /^Correlating .* confirm/.test(label) ? 'Detection and analysis' : /^(Isolating|Removing|Restoring)/.test(label) ? 'Containment, eradication, and recovery' : /^Writing the incident report/.test(label) ? 'Post-incident activity' : '');
  if (pt) keys.phases = { rows: Object.fromEntries((pt.rows ?? []).map((row) => [row.id, choiceByLabel(pt, phaseOf(row.label)) ?? '?'])) };
  return { keys, problems };
}

export const patientZero: PbqTemplate<Facts> = {
  id: 'ir-p0', version: 10, topic: 'ir', domain: 'Incident Response and Management', name: 'Patient Zero, scoping, sequencing, volatility and custody',
  concepts: ['patient-zero', 'time-normalization', 'false-positive-triage', 'collection-gap', 'containment-vs-eradication', 'ir-lifecycle', 'order-of-volatility', 'chain-of-custody'],
  variants: ['break-hash-plain', 'break-gap-plain', 'break-unsigned-plain', 'break-custodian-plain', 'break-hash-benign', 'break-custodian-benign', 'mixed-zones-plain', 'mixed-zones-benign', 'mixed-zones-gap'], provides: [], accepts: ['compromised-host', 'compromised-account'],
  review3: true,
  drawFacts, build, solve,
};
