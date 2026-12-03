/**
 * Windows 2: service persistence. A service list with paths, start modes and signers, service-install events (4697)
 * and change records. Find the unauthorized service (no change record, installed right after an RDP logon by an account with no approved change), its
 * installer, an unquoted service path weakness, documented look-alikes (false positives) and the eradication order.
 */
import { DIFFICULTY, LEGACY_LOG_CAP } from '../../difficulty';
import { cells } from '../../engines/log';
import { distinct, username } from '../../engines/pools';
import { drawBaseTime, dt, iso, MIN, SEC } from '../../engines/time';
import { classifyAction, lifecycleOrder, type ActionId } from '../../rules/ir';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, multi, ordering, single } from '../helpers';

type Decoy = 'inhouse' | 'vendor' | 'monitor';
interface Svc { name: string; display: string; start: string; acct: string; path: string; signer: string; kind: string }
const SIGNED = 'Microsoft Windows';
const BASE_SVCS: Svc[] = [
  { name: 'wuauserv', display: 'Windows Update', start: 'Manual', acct: 'LocalSystem', path: 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p', signer: SIGNED, kind: 'base' },
  { name: 'Spooler', display: 'Print Spooler', start: 'Auto', acct: 'LocalSystem', path: 'C:\\Windows\\System32\\spoolsv.exe', signer: SIGNED, kind: 'base' },
  { name: 'W32Time', display: 'Windows Time', start: 'Manual', acct: 'LocalService', path: 'C:\\Windows\\system32\\svchost.exe -k LocalService', signer: SIGNED, kind: 'base' },
  { name: 'EventLog', display: 'Windows Event Log', start: 'Auto', acct: 'LocalService', path: 'C:\\Windows\\System32\\svchost.exe -k LocalServiceNetworkRestricted -p', signer: SIGNED, kind: 'base' },
  { name: 'Dnscache', display: 'DNS Client', start: 'Auto', acct: 'NetworkService', path: 'C:\\Windows\\system32\\svchost.exe -k NetworkService -p', signer: SIGNED, kind: 'base' },
  { name: 'MSSQLSERVER', display: 'SQL Server (MSSQLSERVER)', start: 'Auto', acct: 'NT Service\\MSSQLSERVER', path: '"C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe" -sMSSQLSERVER', signer: 'Microsoft Corporation', kind: 'base' },
];
const DECOYS: Record<Decoy, Svc> = {
  inhouse: { name: 'PayrollBridge', display: 'Payroll Bridge', start: 'Auto', acct: '.\\svc_payroll', path: 'D:\\Apps\\PayrollBridge\\bridge.exe', signer: '(unsigned)', kind: 'inhouse' },
  vendor: { name: 'BkAgent', display: 'Backup Agent', start: 'Auto', acct: 'LocalSystem', path: 'C:\\ProgramData\\BackupCo\\bkagent.exe', signer: 'BackupCo Inc.', kind: 'vendor' },
  monitor: { name: 'MonAgent', display: 'Monitoring Agent', start: 'Auto', acct: 'LocalSystem', path: '"C:\\Program Files\\MonVendor\\monagent.exe"', signer: 'MonVendor Ltd', kind: 'monitor' },
};
/** Signed vendor agents with an unquoted path containing spaces (one per PBQ, so the answer is not one memorable name). */
const UNQUOTED_POOL: Svc[] = [
  { name: 'AcmeSync', display: 'Acme File Sync Agent', start: 'Auto', acct: 'LocalSystem', path: 'C:\\Program Files\\Acme Tools\\Sync Agent\\acmesync.exe', signer: 'Acme Tools Ltd', kind: 'unquoted' },
  { name: 'ScanAssist', display: 'Scan Assist Service', start: 'Auto', acct: 'LocalSystem', path: 'C:\\Program Files\\Scan Assist\\Agent Core\\scanagent.exe', signer: 'Scan Assist Inc.', kind: 'unquoted' },
  { name: 'PrintHubSvc', display: 'Print Hub Queue Service', start: 'Auto', acct: 'LocalSystem', path: 'C:\\Program Files\\Print Hub\\Queue Service\\phsvc.exe', signer: 'PrintHub Ltd', kind: 'unquoted' },
  { name: 'DocBridge', display: 'Document Bridge Agent', start: 'Auto', acct: 'LocalSystem', path: 'C:\\Program Files\\Doc Bridge\\Bridge Agent\\docbridge.exe', signer: 'DocBridge GmbH', kind: 'unquoted' },
];
/** The programs Windows tries, in order, for an unquoted path: each space-separated prefix plus .exe, then the full path. */
export function unquotedCandidates(path: string): string[] {
  const parts = path.split(' ');
  return parts.slice(1).map((_, i) => `${parts.slice(0, i + 1).join(' ')}.exe`);
}
/** Malicious services masquerade with ordinary-sounding names, some close to the approved agents' names. */
const BAD = [
  { name: 'UpdHelper', display: 'Windows Update Helper' },
  { name: 'MsSyncSvc', display: 'Microsoft Sync Service' },
  { name: 'TelHost', display: 'Telemetry Host Service' },
  { name: 'svcupd', display: 'Service Update' },
  { name: 'BackupHost', display: 'Backup Host Service' },
  { name: 'MonitorSvc', display: 'Monitoring Service' },
  { name: 'PrintAgent', display: 'Print Agent Service' },
  { name: 'DataBridge', display: 'Data Bridge Service' },
];
const DIRS = ['C:\\ProgramData\\SyncCache', 'C:\\Windows\\Temp', 'C:\\Users\\Public\\Libraries'];

interface Facts { host: string; bad: number; unq: number; dir: number; user: string; admin: string; decoys: Decoy[]; base: number; offset: number; ticket: number; level: Level; org: string }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const names = distinct(2, () => username(f));
  return {
    host: `SRV-${f.pick(['APP', 'FS', 'SQL', 'PAY'])}-${String(f.int(1, 12)).padStart(2, '0')}`, bad: f.int(0, BAD.length - 1), unq: f.int(0, UNQUOTED_POOL.length - 1), dir: f.int(0, DIRS.length - 1),
    user: core?.users[0].name ?? names[0], admin: names[1], decoys: f.sample<Decoy>(['inhouse', 'vendor', 'monitor'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]))),
    base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120, -300, -240]) : 0, ticket: f.int(1000, 9999), level,
    org: core?.org ?? f.pick(['Meridian Retail Group', 'Calder Freight', 'Pinecrest University', 'Brightwater Credit Union']),
  };
}

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const b = BAD[fa.bad];
  const UNQUOTED = UNQUOTED_POOL[fa.unq];
  const bad: Svc = { name: b.name, display: b.display, start: 'Auto', acct: 'LocalSystem', path: `${DIRS[fa.dir]}\\${b.name.toLowerCase()}.exe`, signer: '(unsigned)', kind: 'bad' };
  const svcs = [BASE_SVCS[5], ...n.sample(BASE_SVCS.slice(0, 5), level === 1 ? 3 : 4), UNQUOTED, bad, ...fa.decoys.map((d) => DECOYS[d])];
  const shown = o.shuffle(svcs);
  const A = { id: 'A', kind: 'table' as const, title: `Services on ${fa.host}`, source: 'Service inventory (name, start mode, account, path, signer)', ordered: false,
    lines: table(['Name', 'StartMode', 'Account', 'Signer', 'PathName'], shown.map((s) => [s.name, s.start, s.acct, s.signer, s.path])) };
  // Install events.
  interface Ev { t: number; seq: number; id: number; detail: string; kind: string }
  const E: Ev[] = [];
  let seq = 0;
  const t0 = fa.base;
  E.push({ t: t0, seq: seq++, id: 4624, detail: `Logon type 10 (RDP) | Account: ${fa.user}`, kind: 'logon' });
  // Own seconds for every row: the noise rows already have them, so whole-minute bad/decoy rows would stand out.
  E.push({ t: t0 + n.int(3, 9) * MIN + n.int(0, 59) * SEC, seq: seq++, id: 4697, detail: `Service installed: ${bad.name} | File: ${bad.path} | Subject: ${fa.user}`, kind: 'bad' });
  E.push({ t: t0 + n.int(10, 14) * MIN + n.int(0, 59) * SEC, seq: seq++, id: 7036, detail: `The ${bad.display} service entered the running state`, kind: 'bad-run' });
  fa.decoys.forEach((d) => E.push({ t: t0 - n.int(60, 600) * MIN - n.int(0, 59) * SEC, seq: seq++, id: 4697, detail: `Service installed: ${DECOYS[d].name} | File: ${DECOYS[d].path.replace(/"/g, '')} | Subject: ${fa.admin}`, kind: d }));
  const nNoise = Math.max(2, Math.min(LEGACY_LOG_CAP[level] - 2 - E.length, n.int(k.noise[0], k.noise[1])));
  // The first noise row is always a service-account network logon: its account is the installer task's routine
  // distractor, so it must be in the exhibit.
  const svcAcct = n.pick(['svc_sql', 'svc_backup', 'svc_web']);
  E.push({ t: t0 - n.int(30, 600) * MIN - n.int(0, 59) * SEC, seq: seq++, id: 4624, detail: `Logon type 3 | Account: ${svcAcct}`, kind: 'noise' });
  for (let i = 1; i < nNoise; i++) {
    // Never the Event Log service: its stop would be a defence-evasion signal (and later events could not be logged).
    const s = n.pick(BASE_SVCS.filter((x) => x.name !== 'EventLog'));
    E.push(n.chance(0.5)
      ? { t: t0 + n.int(-600, 60) * MIN + n.int(0, 59) * SEC, seq: seq++, id: 7036, detail: `The ${s.display} service entered the ${n.pick(['running', 'stopped'])} state`, kind: 'noise' }
      : { t: t0 + n.int(-600, 60) * MIN + n.int(0, 59) * SEC, seq: seq++, id: 4624, detail: `Logon type 3 | Account: ${n.pick(['svc_sql', 'svc_backup', 'svc_web'])}`, kind: 'noise' });
  }
  E.sort((a, c) => a.t - c.t || a.seq - c.seq);
  // A service cannot enter the state it is already in: after its first noise row, each service alternates.
  const lastState = new Map<string, string>();
  for (const e of E) {
    const m = e.kind === 'noise' ? /^The (.+) service entered the (running|stopped) state$/.exec(e.detail) : null;
    if (!m) continue;
    const prev = lastState.get(m[1]);
    const state = prev === undefined ? m[2] : prev === 'running' ? 'stopped' : 'running';
    lastState.set(m[1], state);
    e.detail = `The ${m[1]} service entered the ${state} state`;
  }
  const B = { id: 'B', kind: 'table' as const, title: fa.offset ? `Events from ${fa.host} (local time, offset shown)` : `Events from ${fa.host} (UTC)`, source: 'Security and System event logs',
    lines: table(['time', 'EventID', 'detail'], E.map((e) => [fa.offset ? iso(e.t, fa.offset) : dt(e.t), String(e.id), e.detail])) };
  const chg = [
    ...fa.decoys.map((d, i) => [`CHG-${fa.ticket + i}`, `Install ${DECOYS[d].name} (${DECOYS[d].display}) on ${fa.host}`, fa.admin]),
    [`CHG-${fa.ticket + 7}`, 'Monthly OS patching, all servers', fa.admin],
  ];
  const C = { id: 'C', kind: 'table' as const, title: 'Approved changes this month', source: 'Change management', ordered: false, lines: table(['Change', 'Description', 'Implementer'], chg) };
  const aL = (pred: (s: Svc) => boolean) => shown.flatMap((s, i) => (pred(s) ? [i + 3] : []));
  const bL = (pred: (e: Ev) => boolean) => E.flatMap((e, i) => (pred(e) ? [i + 3] : []));
  const tag = { topic: 'windows' as const };
  const tasks = [];
  const d0 = DECOYS[fa.decoys[0]];
  const longBase = shown.filter((s) => s.kind === 'base').sort((x, y) => y.name.length - x.name.length)[0];

  tasks.push(single({ ...tag, id: 'service', exhibitRefs: ['A', 'B', 'C'], concept: 'persistence', prompt: `Which service on ${fa.host} is unauthorized persistence?`,
    options: [
      { id: 'v-bad', text: bad.name, why: `Correct: an unsigned binary in ${DIRS[fa.dir]}, auto-start as LocalSystem, installed by ${fa.user} right after an RDP logon, with no change record.` },
      { id: 'v-decoy', text: d0.name, why: `${d0.name} was installed by ${fa.admin} under an approved change in Exhibit C.` },
      { id: 'v-unq', text: UNQUOTED.name, why: `${UNQUOTED.name} is a signed vendor agent; its unquoted path is a weakness, not an intrusion.` },
      { id: 'v-base', text: longBase.name, why: `${longBase.name} is signed by ${longBase.signer} and runs from ${/Program Files/.test(longBase.path) ? 'Program Files' : 'System32'}: a standard installed service.` },
    ], correct: 'v-bad',
    reason: `${bad.name} borrows a Windows-sounding name and runs an unsigned binary from ${DIRS[fa.dir]}, but what sets it apart from the approved services is that Exhibit B shows ${fa.user} installing it minutes after an RDP logon and no change in Exhibit C covers it.`,
    takeaway: 'A new service with no change record, installed by an unexpected account, is the suspect.',
    hints: ['Check each service’s signer and folder.', 'Which recent install has no matching change in Exhibit C?'],
    evidence: [ev('A', aL((s) => s.kind === 'bad')), ev('B', bL((e) => e.kind === 'bad'))], plausible: ['v-decoy'] }, o));

  // Distinguishing evidence only: a signal is keyed when no approved service in Exhibit A shares it. The in-house
  // decoy is unsigned and runs from D:\Apps; the vendor decoy runs from a ProgramData subfolder. So the signature and
  // folder signals are keyed only when no approved service shares them; the answer never rests on folder permissions.
  const others = shown.filter((s) => s.kind !== 'bad');
  const autoN = others.filter((s) => s.start === 'Auto').length;
  const sysNames = others.filter((s) => s.acct === 'LocalSystem').map((s) => s.name);
  const unsignedOk = others.find((s) => s.signer === '(unsigned)');
  const pdOk = others.find((s) => !/^"?C:\\(Program Files|Windows\\System32)\\/i.test(s.path));
  const sigOpts = [
    { id: 'g-chg', text: 'No approved change covers its install', ok: true, why: 'Correct: every approved service installed this month has a change record in Exhibit C; this one has none.' },
    { id: 'g-inst', text: 'It was installed minutes after an RDP logon by an account with no approved change', ok: true, why: `Correct: ${fa.user} installed it right after an RDP logon, while every approved install was done by ${fa.admin} under a change.` },
    unsignedOk
      ? { id: 'g-sign', text: 'Its binary is unsigned', ok: false, why: `${unsignedOk.name} is unsigned too and is approved, so a missing signature does not set this service apart here.` }
      : { id: 'g-sign', text: 'Its binary is unsigned', ok: true, why: 'Correct: every other service in Exhibit A is signed; this one is not.' },
    pdOk
      ? { id: 'g-path', text: 'Its binary sits outside Program Files and System32', ok: false, why: `${pdOk.name} also runs from outside Program Files and System32 and is approved, so the folder alone does not set this service apart here.` }
      : { id: 'g-path', text: 'Its binary sits outside Program Files and System32', ok: true, why: `Correct: every other service in Exhibit A runs from Program Files or System32; this one runs from ${DIRS[fa.dir]}.` },
    { id: 'g-auto', text: 'It starts automatically', ok: false, why: `${autoN} other services in Exhibit A also start automatically.` },
    { id: 'g-sys', text: 'It runs as LocalSystem', ok: false, why: `Approved services in Exhibit A also run as LocalSystem (${sysNames.slice(0, 3).join(', ')}).` },
  ];
  tasks.push(multi({ ...tag, id: 'signals', exhibitRefs: ['A', 'B', 'C'], concept: 'persistence', prompt: `Which observations set ${bad.name} apart from the approved services on ${fa.host}? Select ${sigOpts.filter((x) => x.ok).length}.`,
    options: sigOpts.map(({ id, text, why }) => ({ id, text, why })), correct: sigOpts.filter((x) => x.ok).map((x) => x.id),
    reason: `Only evidence that the approved services do not share separates the rogue service from them. Start mode and account are shared${unsignedOk ? `; so is a missing signature (${unsignedOk.name})` : ''}${pdOk ? `; so is a folder outside Program Files (${pdOk.name})` : ''}. The install with no change record, by an account that made no approved change, right after an RDP logon, is what sets it apart.`,
    takeaway: 'Key on what differs from the approved services: change record, installer, and whatever else only the suspect has.',
    hints: ['Which properties does it share with the approved services?', 'Which properties does only this service have?'],
    evidence: [ev('A', aL((s) => s.kind === 'bad')), ev('B', bL((e) => e.kind === 'bad' || e.kind === 'logon'))], plausible: ['g-sys'] }, o));

  tasks.push(single({ ...tag, id: 'installer', exhibitRefs: ['B'], concept: 'account-manipulation', prompt: 'Which account installed the unauthorized service, and so must be treated as compromised?',
    options: [
      { id: 'u-user', text: fa.user, why: `Correct: the 4697 event for ${bad.name} names ${fa.user} as the subject, right after their RDP logon.` },
      { id: 'u-admin', text: fa.admin, why: `${fa.admin} installed the approved services under change records.` },
      { id: 'u-sys', text: 'SYSTEM', why: 'SYSTEM runs the service, but the install event names a user as the subject.' },
      { id: 'u-svc', text: svcAcct, why: `${svcAcct} only appears in routine network logons, not in any install event.` },
    ], correct: 'u-user',
    reason: `Event 4697 records who installed a service. For ${bad.name} it is ${fa.user}, who logged on over RDP minutes before, so that account must be treated as compromised until proven otherwise.`,
    takeaway: '4697 names the installer; scope from that account.',
    hints: [`Find the 4697 event for ${bad.name}.`, 'Read its Subject field.'],
    evidence: [ev('B', bL((e) => e.kind === 'bad' || e.kind === 'logon'))], plausible: ['u-admin'] }, o));

  const quoted = shown.find((s) => s.kind === 'base' && s.path.startsWith('"'));
  tasks.push(single({ ...tag, id: 'unquoted', exhibitRefs: ['A'], concept: 'unquoted-path', prompt: 'Which service has an unquoted service path that a local user could abuse to escalate privileges?',
    options: [
      { id: 'q-unq', text: UNQUOTED.name, why: `Correct: the path has spaces and no quotes, so Windows tries ${unquotedCandidates(UNQUOTED.path).slice(0, 2).join(' and ')} first.` },
      { id: 'q-quoted', text: quoted!.name, why: 'Its path has spaces but is quoted, so Windows reads it as one path.' },
      { id: 'q-sys', text: shown.find((s) => s.kind === 'base' && !s.path.startsWith('"'))!.name, why: 'The executable part of its path has no spaces, so quoting does not matter.' },
      { id: 'q-bad', text: bad.name, why: 'Its path has no spaces; its problem is that it should not exist.' },
    ], correct: 'q-unq',
    reason: 'When a service path contains spaces and is not quoted, Windows tries each space-separated prefix as an executable. Anyone who can write one of those locations gets code run as the service account (LocalSystem here); whether a standard user can depends on the folder permissions, which by default protect the drive root and Program Files.',
    takeaway: 'Spaces + no quotes in a service path = privilege escalation risk.',
    hints: ['Look for paths with spaces.', 'Which of those is not wrapped in quotes?'],
    evidence: [ev('A', aL((s) => s.kind === 'unquoted'))], plausible: ['q-quoted'] }, o));

  // Fillers are services that really are on the host but that no change covers, so no option is ruled out by absence.
  const fillers = [{ s: UNQUOTED, why: `${UNQUOTED.name} is a signed vendor agent already on the host, but no change in Exhibit C covers it.` },
    { s: BASE_SVCS[5], why: `${BASE_SVCS[5].name} is the long-standing SQL Server service; no change in Exhibit C covers it.` }];
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', 'C'], concept: 'false-positive-triage', prompt: `A new-service alert fires on every service install. Which services on ${fa.host} are covered by an approved change in Exhibit C, so their alerts are false positives? Select ${fa.decoys.length}.`,
    options: [
      ...fa.decoys.map((d) => ({ id: `b-${d}`, text: DECOYS[d].name, why: `Correct: ${DECOYS[d].name} appears in Exhibit A and an approved change in Exhibit C covers it${DECOYS[d].signer === '(unsigned)' ? ', even though the in-house binary is unsigned' : ''}.` })),
      { id: 'b-bad', text: bad.name, why: `No change covers ${bad.name}; it is the unauthorized service.` },
      ...fillers.slice(0, 3 - fa.decoys.length).map((x, i) => ({ id: `b-x${i}`, text: x.s.name, why: x.why })),
    ], correct: fa.decoys.map((d) => `b-${d}`),
    reason: 'An unsigned in-house tool or an agent in ProgramData can look suspicious, but an approved change explains it. Confirm against change records before escalating.',
    takeaway: 'Change records turn odd-looking services into expected ones.',
    hints: ['Find each name in Exhibit C.', 'Check that the change names this host.'],
    evidence: [ev('A', aL((s) => fa.decoys.includes(s.kind as Decoy)))], plausible: ['b-bad'] }, o));

  const steps = lifecycleOrder(['memory', 'isolate', 'remove-persist', 'restore', 'lessons']);
  const st: Record<string, string> = { memory: `Capture memory and copy ${bad.name}’s binary with its hash`, isolate: `Isolate ${fa.host} and disable the account that installed the service`, 'remove-persist': `Stop and delete the ${bad.name} service and its binary`, restore: `Return ${fa.host} to service and watch it closely`, lessons: 'Review how the RDP access was obtained and update controls' };
  tasks.push(ordering({ ...tag, id: 'order', exhibitRefs: ['A', 'B'], domain: 'Incident Response and Management', concept: 'containment-vs-eradication', prompt: 'Put the response steps in order.', rules: ['IR-4', 'IR-3', 'IR-2', 'IR-6'],
    items: steps.map((s, i) => ({ id: `o-${s}`, text: st[s], why: `Step ${i + 1}: ${({ isolate: 'contain the host and the compromised account; isolation keeps memory intact (IR-4)', memory: 'volatile evidence and the sample before anything is deleted (IR-3)', 'remove-persist': 'remove the persistence (IR-2)', restore: 'recover once the cause is gone', lessons: 'lessons learned last (IR-6)' } as Record<string, string>)[s]}.` })),
    correctOrder: steps.map((s) => `o-${s}`),
    reason: 'Isolating the host and disabling the account stop the attacker without destroying anything; capture memory and the binary before deleting the service, which would destroy the sample; restoring before removal would leave the persistence in place.',
    takeaway: 'Contain, capture, eradicate, recover, learn.',
    hints: ['What is lost if the service is deleted before anything else?', 'Recovery comes after the cause is removed.'],
    evidence: [ev('A', aL((s) => s.kind === 'bad'))] }, o));

  const ph = r.phrase;
  return {
    templateId: 'win-service', title: ph.pick(['Suspicious Windows service', 'Service persistence hunt', 'New service alert review', 'Server autostart review']),
    intro: ph.pick([`EDR flagged a new auto-start service on ${fa.host}.`, `A weekly autostart diff for ${fa.host} shows new entries.`, `An analyst noticed an RDP logon to ${fa.host} from an unusual account.`, `Threat hunting for service-based persistence started with ${fa.host}.`]),
    context: ph.pick([`${fa.org} requires a change record for every software install on servers.`, `${fa.org} signs its own tools only when they ship to customers.`, `${fa.org} lets service desk staff use RDP to reach servers.`]),
    variant: `dir-${fa.dir}`, artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: 'Scan Exhibit A for unsigned binaries and paths outside Program Files and System32.', evidenceRefs: [ev('A', aL((s) => s.kind === 'bad'))] },
      { text: 'Match each recent install in Exhibit B to a change in Exhibit C.', evidenceRefs: [ev('B', bL((e) => e.id === 4697))] },
      { text: `${bad.name} has no change and was installed by ${fa.user}: persistence and a compromised account.` },
      { text: `${UNQUOTED.name} is a separate weakness: unquoted path with spaces.`, evidenceRefs: [ev('A', aL((s) => s.kind === 'unquoted'))] },
      { text: 'Candidates lose points by flagging documented in-house or vendor services.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: fa.offset !== 0 },
    fingerprint: ['win-service', fa.host, bad.name, fa.user],
  };
}

function solve(seg: SolverView): SolverResult {
  const [A, B, C] = seg.artifacts;
  const svcs = A.lines.slice(2).map(cells).map((c) => ({ name: c[0], signer: c[3], path: c[4] }));
  const changes = C.lines.slice(2).join('\n');
  const writable = /^"?C:\\(ProgramData|Windows\\Temp|Users)\\/i;
  const bad = svcs.filter((s) => s.signer === '(unsigned)' && writable.test(s.path) && !changes.includes(` ${s.name} `));
  if (bad.length !== 1) return { keys: {}, problems: [`expected one bad service, found ${bad.length}`] };
  const ev4697 = B.lines.slice(2).map(cells).map((c) => /Service installed: (\S+) \| File: .* \| Subject: (\S+)/.exec(c[2])).filter((m): m is RegExpExecArray => !!m);
  const installer = ev4697.find((m) => m[1] === bad[0].name)?.[2];
  const unq = svcs.filter((s) => !s.path.startsWith('"') && / /.test(s.path.split(/\.exe/i)[0]));
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const sv = t('service'); if (sv) keys.service = { ids: [sv.options.find((op) => op.text === bad[0].name)!.id] };
  const sg = t('signals');
  if (sg) {
    // A signal counts only if no approved service (one an approved change covers) in Exhibit A shares it.
    const approved = svcs.filter((s) => s !== bad[0] && changes.includes(` ${s.name} `));
    const shared = (text: string) => /unsigned/.test(text) ? approved.some((s) => s.signer === '(unsigned)') : /outside Program Files/.test(text) ? approved.some((s) => !/^"?C:\\(Program Files|Windows\\System32)\\/i.test(s.path)) : true;
    keys.signals = { ids: sg.options.filter((op) => /^(No approved change|It was installed minutes after an RDP logon)/.test(op.text) || ((/unsigned|outside Program Files/.test(op.text)) && !shared(op.text))).map((op) => op.id) };
  }
  const ins = t('installer'); if (ins) keys.installer = { ids: [ins.options.find((op) => op.text === installer)!.id] };
  const uq = t('unquoted'); if (uq) keys.unquoted = { ids: uq.options.filter((op) => unq.some((s) => s.name === op.text)).map((op) => op.id) };
  const be = t('benign'); if (be) keys.benign = { ids: be.options.filter((op) => svcs.some((s) => s.name === op.text) && changes.includes(` ${op.text} `)).map((op) => op.id) };
  const od = t('order');
  const problems: string[] = [];
  if (od) {
    // Read each step's wording as an IR action and order the actions with the lifecycle rules (IR-2, IR-3, IR-4, IR-6).
    const acts = od.options.map((op) => ({ id: op.id, a: classifyAction(op.text) }));
    if (acts.some((x) => !x.a)) problems.push('order: a step does not read as a known action');
    else keys.order = { ids: lifecycleOrder(acts.map((x) => x.a as ActionId)).map((a) => acts.find((x) => x.a === a)!.id) };
  }
  return { keys, problems };
}

export const servicePersist: PbqTemplate<Facts> = {
  id: 'win-service', version: 8, topic: 'windows', domain: 'Security Operations', name: 'Service persistence and unquoted paths',
  concepts: ['persistence', 'account-manipulation', 'unquoted-path', 'false-positive-triage', 'containment-vs-eradication'],
  variants: ['dir-0', 'dir-1', 'dir-2'], provides: [], accepts: [],
  drawFacts, build, solve,
};
