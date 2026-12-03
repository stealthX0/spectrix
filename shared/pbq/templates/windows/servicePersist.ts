/**
 * Windows 2 (review 3): service persistence. Exhibit A is the server's service inventory, Exhibit B its Security and
 * System events, and the reference exhibit is the month's change records (with a rejected change and a change for
 * another server as near-misses). The alert flags every new auto-start service installed this month.
 *
 * Kinds, with the same title, intro, context and task list:
 *  - plain: one new service has no change record: an unsigned binary installed by a user right after an RDP logon;
 *  - scope (L2+): a change names the service, but for another server (BN-5);
 *  - benign (L2 about 10%, L3 about 17%): every new service is covered by an approved change for this server, installed
 *    by the change's implementer (BN-1);
 *  - gap (L3): plain, but the Security log has overwritten its oldest events, so the install event and the installer of
 *    the rogue service are gone (AN-1).
 * Every kind also has a signed vendor agent with an unquoted path (a weakness, not an intrusion).
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { distinct, username } from '../../engines/pools';
import { day, drawBaseTime, dt, iso, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single } from '../helpers';

type Kind = 'plain' | 'scope' | 'benign' | 'gap';
type Decoy = 'inhouse' | 'vendor' | 'monitor' | 'report';
interface Svc { name: string; display: string; start: string; acct: string; path: string; signer: string; kind: string }
const SIGNED = 'Microsoft Windows';
const W = (name: string, display: string, start: string, acct: string, path: string): Svc => ({ name, display, start, acct, path, signer: SIGNED, kind: 'base' });
const BASE_SVCS: Svc[] = [
  W('wuauserv', 'Windows Update', 'Manual', 'LocalSystem', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p'),
  W('Spooler', 'Print Spooler', 'Auto', 'LocalSystem', 'C:\\Windows\\System32\\spoolsv.exe'),
  W('W32Time', 'Windows Time', 'Manual', 'LocalService', 'C:\\Windows\\system32\\svchost.exe -k LocalService'),
  W('Dnscache', 'DNS Client', 'Auto', 'NetworkService', 'C:\\Windows\\system32\\svchost.exe -k NetworkService -p'),
  W('LanmanServer', 'Server', 'Auto', 'LocalSystem', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p'),
  W('LanmanWorkstation', 'Workstation', 'Auto', 'NetworkService', 'C:\\Windows\\System32\\svchost.exe -k NetworkService -p'),
  W('BITS', 'Background Intelligent Transfer Service', 'Manual', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k netsvcs -p'),
  W('Schedule', 'Task Scheduler', 'Auto', 'LocalSystem', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p'),
  W('WinRM', 'Windows Remote Management (WS-Management)', 'Auto', 'NetworkService', 'C:\\Windows\\System32\\svchost.exe -k NetworkService -p'),
  W('TermService', 'Remote Desktop Services', 'Manual', 'NetworkService', 'C:\\Windows\\System32\\svchost.exe -k NetworkService'),
  W('CryptSvc', 'Cryptographic Services', 'Auto', 'NetworkService', 'C:\\Windows\\system32\\svchost.exe -k NetworkService -p'),
  W('Winmgmt', 'Windows Management Instrumentation', 'Auto', 'LocalSystem', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p'),
  W('WinDefend', 'Microsoft Defender Antivirus Service', 'Auto', 'LocalSystem', '"C:\\ProgramData\\Microsoft\\Windows Defender\\platform\\4.18.24090.11-0\\MsMpEng.exe"'),
  { ...W('MSSQLSERVER', 'SQL Server (MSSQLSERVER)', 'Auto', 'NT Service\\MSSQLSERVER', '"C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe" -sMSSQLSERVER'), signer: 'Microsoft Corporation' },
];
const DECOYS: Record<Decoy, Svc> = {
  inhouse: { name: 'PayrollBridge', display: 'Payroll Bridge', start: 'Auto', acct: '.\\svc_payroll', path: 'D:\\Apps\\PayrollBridge\\bridge.exe', signer: '(unsigned)', kind: 'inhouse' },
  vendor: { name: 'BkAgent', display: 'Backup Agent', start: 'Auto', acct: 'LocalSystem', path: 'C:\\ProgramData\\BackupCo\\bkagent.exe', signer: 'BackupCo Inc.', kind: 'vendor' },
  monitor: { name: 'MonAgent', display: 'Monitoring Agent', start: 'Auto', acct: 'LocalSystem', path: '"C:\\Program Files\\MonVendor\\monagent.exe"', signer: 'MonVendor Ltd', kind: 'monitor' },
  report: { name: 'RptCollector', display: 'Report Collector', start: 'Auto', acct: 'LocalSystem', path: 'C:\\ProgramData\\RptCo\\collector.exe', signer: '(unsigned)', kind: 'report' },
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
const ORGS = ['Meridian Retail Group', 'Calder Freight', 'Pinecrest University', 'Brightwater Credit Union'];

interface Facts {
  level: Level; org: string; host: string; other: string; kind: Kind; bad: number; unq: number; dir: number; user: string; admin: string;
  decoys: Decoy[]; base: number; offset: number; ticket: number; refFirst: boolean;
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const kind: Kind = core || level === 1 ? 'plain' : level === 2 ? f.weighted<Kind>([['benign', 0.1], ['scope', 0.3], ['plain', 0.6]]) : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['scope', 0.2], ['plain', 0.33]]);
  const nNew = level === 1 ? 2 : level === 2 ? 3 : 4;
  const names = distinct(2, () => username(f));
  const role = f.pick(['APP', 'FS', 'SQL', 'PAY']);
  const [h1, h2] = distinct(2, () => f.int(1, 12));
  return {
    level, org: core?.org ?? f.pick(ORGS), host: `SRV-${role}-${String(h1).padStart(2, '0')}`, other: `SRV-${role}-${String(h2).padStart(2, '0')}`, kind,
    bad: f.int(0, BAD.length - 1), unq: f.int(0, UNQUOTED_POOL.length - 1), dir: f.int(0, DIRS.length - 1),
    user: core?.users[0].name ?? names[0], admin: names[1], decoys: f.sample<Decoy>(['inhouse', 'vendor', 'monitor', 'report'], kind === 'benign' ? nNew : nNew - 1),
    base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120, -300, -240]) : 0, ticket: f.int(1000, 9899), refFirst: level >= 2 && f.chance(0.25),
  };
}

const CLASS = [
  { id: 'c-bad', text: 'New; no change covers it' },
  { id: 'c-scope', text: 'New; a change names another server' },
  { id: 'c-ok', text: 'New; covered by an approved change' },
  { id: 'c-std', text: 'Standard Windows service' },
  { id: 'c-unq', text: 'Vendor agent with an unquoted path' },
];
const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the change records, and tune the alert for them' },
  { id: 'escalate-contain', text: 'Escalate as an incident: isolate the server and disable the installing account' },
  { id: 'close-no-note', text: 'Close without a note, because every new service is set to start automatically' },
  { id: 'disable-rule', text: 'Disable the detection rule, since service installs on servers are routine work' },
  { id: 'suppress-host', text: 'Suppress all new-service alerts from this server for the rest of the month' },
  { id: 'keep-open', text: 'Keep the alert open and wait for the next weekly autostart diff of the server' },
];
const NEXT_WHY: Record<TriageId, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-3): every new service matches an approved change for this server, installed by its implementer.' : 'Violates BN-3: one new service is not covered by an approved change for this server.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: isolating a server for approved installs disrupts it and fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): an unauthorized service is persistence; contain the server and the account.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the change records cited.' : 'Violates BN-3: a start mode explains nothing about authorization.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune for the approved changes; disabling the rule blinds the SOC.' : 'Violates BN-5: the alert caught real persistence; disabling it hides the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing the server also hides misuse; exclude the approved changes only.' : 'Violates BN-5: suppressing the server hides an active compromise.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the change records already explain every new service.' : 'Violates BN-3: the persistence is already in place; waiting helps the attacker.'),
  tune: () => 'Tuning alone leaves the finding unresolved.',
};
const FIX = {
  quote: 'Quote the ImagePath value of the service in the registry',
  rename: 'Rename the service so its name no longer contains any spaces',
  manual: 'Set the service to Manual so it no longer starts at boot',
  account: 'Run the service as LocalService instead of LocalSystem',
  delete: 'Delete the service, because a vendor agent cannot be fixed',
  firewall: 'Block the vendor agent\u2019s outbound traffic at the firewall',
} as const;
type FixId = keyof typeof FIX;

interface Ev { t: number; seq: number; id: string; detail: string; kind: string }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const kind = fa.kind; const benign = kind === 'benign'; const gap = kind === 'gap';
  const [lo, hi] = k.targets.logLines;
  const goal = level === 1 ? n.int(lo + 2, hi - 3) : level === 2 ? n.int(lo + 6, hi - 4) : n.int(lo + 12, hi - 5);
  const b = BAD[fa.bad];
  const UNQ = UNQUOTED_POOL[fa.unq];
  const bad: Svc | undefined = benign ? undefined : { name: b.name, display: b.display, start: 'Auto', acct: 'LocalSystem', path: `${DIRS[fa.dir]}\\${b.name.toLowerCase()}.exe`, signer: '(unsigned)', kind: 'bad' };
  const decoys = fa.decoys.map((d) => DECOYS[d]);
  const base = n.sample(BASE_SVCS.slice(0, 13), level === 1 ? 6 : level === 2 ? 9 : 11);
  const svcs = [BASE_SVCS[13], ...base, UNQ, ...(bad ? [bad] : []), ...decoys];
  const shown = [...svcs].sort((x, y) => x.name.localeCompare(y.name));
  const A: Artifact = { id: 'A', kind: 'table', ordered: false, title: `Services on ${fa.host}`, source: 'Service inventory (name, display name, start mode, account, signer, path)',
    lines: table(['Name', 'DisplayName', 'StartMode', 'Account', 'Signer', 'PathName'], shown.map((s) => [s.name, s.display, s.start, s.acct, s.signer, s.path])) };

  // Events: installs (4697) and service starts (7036) of every new service, logons, and routine service state changes.
  const E: Ev[] = [];
  let seq = 0;
  const t0 = fa.base;
  const add = (t: number, id: string, detail: string, kind2: string) => E.push({ t, seq: seq++, id, detail, kind: kind2 });
  const start = t0 - n.int(5, 9) * 60 * MIN;
  // Decoys: installed by the change implementer earlier in the day, each after its own logon.
  const decoyT = decoys.map(() => start + n.int(20, 280) * MIN + n.int(0, 59) * SEC);
  decoys.forEach((d, i) => {
    add(decoyT[i] - n.int(2, 6) * MIN, '4624', `Logon type 10 (RDP) | Account: ${fa.admin}`, 'admin-logon');
    add(decoyT[i], '4697', `Service installed: ${d.name} | File: ${d.path.replace(/"/g, '')} | Subject: ${fa.admin}`, `inst-${d.kind}`);
    add(decoyT[i] + n.int(1, 3) * MIN + n.int(0, 59) * SEC, '7036', `The ${d.display} service entered the running state`, `run-${d.kind}`);
  });
  if (bad) {
    add(t0, '4624', `Logon type 10 (RDP) | Account: ${fa.user}`, 'logon');
    add(t0 + n.int(3, 9) * MIN + n.int(0, 59) * SEC, '4697', `Service installed: ${bad.name} | File: ${bad.path} | Subject: ${fa.user}`, 'inst-bad');
    add(t0 + n.int(10, 14) * MIN + n.int(0, 59) * SEC, '7036', `The ${bad.display} service entered the running state`, 'run-bad');
  }
  const svcAcct = n.pick(['svc_sql', 'svc_backup', 'svc_web']);
  const end = t0 + n.int(40, 90) * MIN;
  const at = () => start + n.int(0, Math.floor((end - start) / SEC)) * SEC;
  add(at(), '4624', `Logon type 3 | Account: ${svcAcct}`, 'noise');
  // The user's own routine file-share logon, late in the day, in every kind (so the account is always in the exhibit).
  add(t0 + n.int(20, 35) * MIN + n.int(0, 59) * SEC, '4624', `Logon type 3 | Account: ${fa.user}`, 'user-net');
  const routine = shown.filter((s) => s.kind === 'base' && !['WinDefend', 'Winmgmt', 'CryptSvc'].includes(s.name));
  while (E.length < goal - (gap ? 1 : 0)) {
    const x = n.int(0, 9);
    if (x < 5) add(at(), '7036', `The ${n.pick(routine).display} service entered the running state`, 'noise');
    else if (x < 8) add(at(), '4624', `Logon type 3 | Account: ${n.pick(['svc_sql', 'svc_backup', 'svc_web'])}`, 'noise');
    else add(at(), '4672', `Special privileges assigned to new logon | Account: ${n.pick(['SYSTEM', svcAcct])}`, 'noise');
  }
  // Gap: the Security log overwrote its oldest events; the rogue install (and its logon) are older than what is left.
  let oldest = 0;
  if (gap && bad) {
    // Between the install and the service start, so the install is gone and the start is kept.
    const ti = E.find((e) => e.kind === 'inst-bad')!.t; const tr = E.find((e) => e.kind === 'run-bad')!.t;
    oldest = ti + n.int(30, Math.max(31, Math.floor((tr - ti) / SEC) - 30)) * SEC;
    for (let i = E.length - 1; i >= 0; i--) if (E[i].t < oldest && E[i].id !== '7036') E.splice(i, 1);
    // Keep the exhibit at its size with later routine events.
    while (E.length < goal - 1) add(oldest + n.int(60, Math.floor((end - oldest) / SEC)) * SEC, n.chance(0.5) ? '4624' : '4672', n.chance(0.5) ? `Logon type 3 | Account: ${svcAcct}` : `Special privileges assigned to new logon | Account: SYSTEM`, 'noise');
    add(oldest, '-', 'Oldest retained Security event (log size limit reached; older events overwritten)', 'oldest');
  }
  E.sort((a, c) => a.t - c.t || a.seq - c.seq);
  // A service cannot enter the state it is already in: after its first routine row, each service alternates.
  const lastState = new Map<string, string>();
  for (const e of E) {
    const m = e.kind === 'noise' ? /^The (.+) service entered the (running|stopped) state$/.exec(e.detail) : null;
    if (!m) continue;
    const prev = lastState.get(m[1]);
    const state = prev === undefined ? (n.chance(0.5) ? 'running' : 'stopped') : prev === 'running' ? 'stopped' : 'running';
    lastState.set(m[1], state);
    e.detail = `The ${m[1]} service entered the ${state} state`;
  }
  const B: Artifact = { id: '', kind: 'table', ordered: false, title: fa.offset ? `Security and System events from ${fa.host} (local time, offset shown)` : `Security and System events from ${fa.host} (UTC)`, source: 'Windows event logs',
    lines: table(['time', 'EventID', 'detail'], E.map((e) => [fa.offset ? iso(e.t, fa.offset) : dt(e.t), e.id, e.detail])) };

  // Change records: one per decoy (this server, the implementer), patching, a rejected change and (scope) the rogue
  // service's change for another server.
  const chgRows: string[][] = decoys.map((d, i) => [`CHG-${fa.ticket + i}`, `Install ${d.name} (${d.display}) on ${fa.host}`, fa.admin, day(decoyT[i]), 'Approved']);
  chgRows.push([`CHG-${fa.ticket + 7}`, 'Monthly OS patching, all servers', fa.admin, day(start), 'Approved']);
  chgRows.push([`CHG-${fa.ticket + 8}`, `Install RemoteAssist (Remote Support Agent) on ${fa.host}`, fa.admin, day(start), 'Rejected']);
  if (kind === 'scope' && bad) chgRows.push([`CHG-${fa.ticket + 9}`, `Install ${bad.name} (${bad.display}) on ${fa.other}`, fa.admin, day(t0), 'Approved']);
  else if (level >= 2) chgRows.push([`CHG-${fa.ticket + 9}`, `Install ${decoys[0].name} (${decoys[0].display}) on ${fa.other}`, fa.admin, day(start), 'Approved']);
  const C = referenceExhibit({ id: '', title: 'Change records this month', source: 'Change management', columns: ['Change', 'Description', 'Implementer', 'Date', 'Status'], rows: n.shuffle(chgRows) });
  const arts = fa.refFirst ? [A, C, B] : [A, B, C];
  arts.forEach((a, i) => { a.id = 'ABC'[i]; });
  const BI = B.id; const CI = C.id;
  const aL = (pred: (s: Svc) => boolean) => shown.flatMap((s, i) => (pred(s) ? [i + 3] : []));
  const bL = (pred: (e: Ev) => boolean) => E.flatMap((e, i) => (pred(e) ? [i + 3] : []));
  const cL = (pred: (c: string[]) => boolean) => C.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  const cOf = (name: string, host = fa.host) => cL((c) => c[1].startsWith(`Install ${name} `) && c[1].endsWith(` on ${host}`) && c[4] === 'Approved');
  const nOpts = level >= 2 ? 6 : 4;
  const tag = { topic: 'windows' as const };
  const tasks: Task[] = [];
  const newSvcs = [...(bad ? [bad] : []), ...decoys];
  const decoyNames = decoys.map((d) => d.name).join(', ');
  const BAD_WHY = !bad ? '' : kind === 'scope' ? `Exhibit ${CI} approves ${bad.name} only for ${fa.other}, not for ${fa.host} (BN-5), and ${fa.user}, not the implementer, installed it`
    : gap ? `no approved change in Exhibit ${CI} covers ${bad.name}, an unsigned binary in ${DIRS[fa.dir]} that entered the running state this morning`
      : `no approved change in Exhibit ${CI} covers ${bad.name}, and ${fa.user} installed it minutes after an RDP logon`;
  const docRefs = decoys.flatMap((d) => cOf(d.name));

  // 1. verdict (anchor)
  const vOpts = [
    ...(bad ? [{ id: 'v-bad', text: bad.name, why: `Correct: ${BAD_WHY}.` }] : []),
    { id: 'v-none', text: 'None of them', why: benign ? `Correct (BN-1): each new service (${decoyNames}) has an approved change for ${fa.host} and was installed by its implementer.` : `${bad!.name} is not covered: ${BAD_WHY}.` },
    ...decoys.map((d) => ({ id: `v-${d.kind}`, text: d.name, why: `${d.name} was installed by ${fa.admin} under an approved change for ${fa.host}${d.signer === '(unsigned)' ? ', even though the in-house binary is unsigned' : ''}.` })),
    { id: 'v-unq', text: UNQ.name, why: `${UNQ.name} is a signed vendor agent already on the server; its unquoted path is a weakness, not an intrusion.` },
    { id: 'v-sql', text: BASE_SVCS[13].name, why: 'The long-standing SQL Server service, signed and installed long before this month.' },
  ];
  const vKey = bad ? 'v-bad' : 'v-none';
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, CI], concept: 'persistence', rules: benign ? ['BN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    prompt: `The alert flagged the services installed on ${fa.host} this month. Which of them, if any, is unauthorized persistence?`,
    options: o.shuffle([vOpts.find((x) => x.id === vKey)!, ...o.shuffle(vOpts.filter((x) => x.id !== vKey))].slice(0, nOpts)), correct: vKey,
    reason: bad ? `${BAD_WHY[0].toUpperCase()}${BAD_WHY.slice(1)}. The other new services (${decoyNames}) match approved changes for ${fa.host}.` : `Every new service (${decoyNames}) matches an approved change for ${fa.host} and was installed by ${fa.admin}, the implementer: the alerts are false positives.`,
    takeaway: 'A new service needs an approved change for this server and the expected installer.',
    hints: [`List the 4697 and 7036 events in Exhibit ${BI} for new services.`, `Match each to an approved change for ${fa.host} in Exhibit ${CI}.`],
    evidence: bad ? [ev('A', aL((s) => s === bad)), ev(BI, bL((e) => e.kind === (gap ? 'run-bad' : 'inst-bad'))), ev(CI, kind === 'scope' ? [...cOf(bad.name, fa.other), ...docRefs] : docRefs)] : [ev('A', aL((s) => decoys.includes(s))), ev(BI, bL((e) => e.kind.startsWith('inst-'))), ev(CI, docRefs)],
    plausible: [bad ? `v-${decoys[0].kind}` : 'v-unq'] }, o));

  // 2. installer (anchor; at L3 with a gap, it is the gap task)
  const iOpts = [
    { id: 'u-user', text: fa.user, why: gap ? `No retained event names ${fa.user} as an installer; the install is older than the oldest Security event.` : bad ? `Correct: the 4697 event for ${bad.name} names ${fa.user} as the subject, right after an RDP logon.` : `${fa.user} installed nothing this month.` },
    { id: 'u-admin', text: fa.admin, why: benign ? `${fa.admin} installed every new service, each under an approved change, so the account did nothing unauthorized.` : `${fa.admin} installed only the services that approved changes cover.` },
    { id: 'u-none', text: 'None: the implementer installed each one under its change', why: benign ? `Correct (BN-1): every 4697 event names ${fa.admin}, the implementer of the matching approved change.` : 'One new service has no approved change for this server.' },
    { id: 'u-gap', text: 'Unknown: the install is older than the oldest retained event', why: gap ? `Correct (AN-1): the Security log overwrote its oldest events, and ${bad!.name} entered the running state just after the oldest retained event, so its 4697 event is gone.` : 'The install events are all still in the log.' },
    { id: 'u-sys', text: 'SYSTEM', why: 'SYSTEM runs services, but a 4697 event names the user who installed one as the subject.' },
    { id: 'u-svc', text: svcAcct, why: `${svcAcct} only appears in routine network logons, never as an installer.` },
  ];
  const iKey = gap ? 'u-gap' : benign ? 'u-none' : 'u-user';
  tasks.push(single({ ...tag, id: 'installer', exhibitRefs: [BI, CI], concept: gap ? 'collection-gap' : 'account-manipulation', rules: gap ? ['AN-1'] : benign ? ['BN-1'] : undefined,
    prompt: 'Which account, if any, installed a service without an approved change, and so must be treated as compromised?',
    options: o.shuffle([iOpts.find((x) => x.id === iKey)!, ...o.shuffle(iOpts.filter((x) => x.id !== iKey))].slice(0, nOpts)), correct: iKey,
    reason: gap ? `Event 4697 would name the installer, but the Security log reached its size limit and overwrote everything before ${fa.offset ? iso(oldest, fa.offset) : dt(oldest)}; the rogue install is older. The approved changes in Exhibit ${CI} were all implemented by ${fa.admin}, but none covers ${bad!.name}. Report the installer as unknown and recover it from another source, such as a log forwarder.`
      : benign ? `Every 4697 event names ${fa.admin}, who implements the matching approved changes.` : `Event 4697 records who installed a service: for ${bad!.name} it is ${fa.user}, after an RDP logon. Treat that account as compromised until proven otherwise.`,
    takeaway: gap ? 'Overwritten events are a gap: say the installer is unknown rather than guess.' : '4697 names the installer; scope from that account.',
    hints: [`Find the 4697 events in Exhibit ${BI}.`, `Compare each subject with the implementer in Exhibit ${CI}.`],
    evidence: gap ? [ev(BI, bL((e) => e.kind === 'oldest' || e.kind === 'run-bad')), ev(CI, docRefs)] : bad ? [ev(BI, bL((e) => e.kind === 'inst-bad' || e.kind === 'logon')), ev(CI, docRefs)] : [ev(BI, bL((e) => e.kind.startsWith('inst-'))), ev(CI, docRefs)],
    plausible: [gap ? 'u-user' : benign ? 'u-admin' : 'u-admin'] }, o));

  // 3. unquoted path
  const quoted = shown.filter((s) => s.path.startsWith('"') && / /.test(s.path.split('" ')[0]) && s.kind !== 'unquoted');
  const noSpace = shown.filter((s) => s.kind === 'base' && !s.path.startsWith('"') && !/ /.test(s.path.split(/\.exe/i)[0]));
  const qOpts = [
    { id: 'q-unq', text: UNQ.name, why: `Correct: the path has spaces and no quotes, so Windows tries ${unquotedCandidates(UNQ.path).slice(0, 2).join(' and ')} first.` },
    ...quoted.map((s) => ({ id: `q-${s.name}`, text: s.name, why: `${s.name}\u2019s path has spaces but is quoted, so Windows reads it as one path.` })),
    ...noSpace.map((s) => ({ id: `q-${s.name}`, text: s.name, why: `The executable part of ${s.name}\u2019s path has no spaces, so quoting does not matter.` })),
    ...(bad ? [{ id: 'q-bad', text: bad.name, why: `${bad.name}\u2019s path has no spaces; its problem is that it should not exist.` }] : []),
  ];
  tasks.push(single({ ...tag, id: 'unquoted', exhibitRefs: ['A'], concept: 'unquoted-path', prompt: 'Which service has an unquoted service path that a local user could abuse to escalate privileges?',
    options: o.shuffle([qOpts[0], ...qOpts.filter((x) => x.id.startsWith('q-') && quoted.some((s) => `q-${s.name}` === x.id)).slice(0, 1), ...o.shuffle(qOpts.slice(1))].filter((x, i, a) => a.indexOf(x) === i).slice(0, nOpts)), correct: 'q-unq',
    reason: 'When a service path contains spaces and is not quoted, Windows tries each space-separated prefix as an executable. Anyone who can write one of those locations gets code run as the service account (LocalSystem here); whether a standard user can depends on the folder permissions.',
    takeaway: 'Spaces + no quotes in a service path = privilege escalation risk.',
    hints: ['Look for paths with spaces.', 'Which of those is not wrapped in quotes?'],
    evidence: [ev('A', aL((s) => s.kind === 'unquoted'))], plausible: quoted.length ? [`q-${quoted[0].name}`] : ['q-unq'] }, o));

  // 4. classify services (dropdown; more rows than distinct answers)
  const clRows = [...newSvcs, UNQ, ...n.sample(base, level === 1 ? 1 : 2)].slice(0, level === 1 ? 4 : 6);
  const clOf = (s: Svc) => (s === bad ? (kind === 'scope' ? 'c-scope' : 'c-bad') : decoys.includes(s) ? 'c-ok' : s.kind === 'unquoted' ? 'c-unq' : 'c-std');
  const clWhy = (s: Svc) => (s === bad ? `${BAD_WHY}.` : decoys.includes(s) ? `${s.name} is new this month; an approved change for ${fa.host} covers it.` : s.kind === 'unquoted' ? `${s.name} is a signed vendor agent whose path has spaces and no quotes.` : `${s.name} is a standard service signed by ${s.signer}.`);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', CI], concept: 'false-positive-triage',
    prompt: `Classify each service using Exhibit A and the change records in Exhibit ${CI}.`, choices: CLASS,
    rows: o.shuffle(clRows).map((s, i) => ({ id: `row-${i}`, label: s.name, correct: clOf(s), why: clWhy(s) })),
    reason: `A change covers a service only for the server it names. ${kind === 'scope' && bad ? `The change for ${bad.name} names ${fa.other}.` : 'Rejected changes approve nothing.'}`,
    takeaway: 'Match the service and the server in the change record.',
    hints: [`Find each service name in Exhibit ${CI}.`, 'Check the server and the status of the change.'],
    evidence: [ev('A', aL((s) => clRows.includes(s))), ev(CI, [...new Set([...clRows.flatMap((s) => cOf(s.name)), ...(kind === 'scope' && bad ? cOf(bad.name, fa.other) : [])])])], plausible: ['c-ok'] }, o));

  // 5. disposition
  const d = bestDisposition(NEXT.map((x) => x.id), { benign });
  tasks.push(single({ ...tag, id: 'next', exhibitRefs: [BI, CI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication', rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
    prompt: `Use Exhibit ${BI} and Exhibit ${CI}. What should the analyst do with the new-service alerts?`,
    options: o.shuffle([NEXT.find((x) => x.id === d.best)!, ...o.shuffle(NEXT.filter((x) => x.id !== d.best))].slice(0, nOpts).map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) }))), correct: `n-${d.best}`,
    reason: benign ? `Every new service (${decoyNames}) is covered by an approved change for ${fa.host}, so the alerts are closed as false positives with the changes cited, and the alert is tuned for them only.` : `${BAD_WHY[0].toUpperCase()}${BAD_WHY.slice(1)}. An unauthorized auto-start service is persistence: contain the server and the account, then eradicate.`,
    takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'Contain the host and the account before removing persistence.',
    hints: [`Decide first whether Exhibit ${CI} covers every new service.`, 'Which option follows the triage rules for that verdict?'],
    evidence: bad ? [ev(BI, bL((e) => e.kind === (gap ? 'run-bad' : 'inst-bad'))), ev(CI, kind === 'scope' ? [...cOf(bad.name, fa.other), ...docRefs] : docRefs)] : [ev(BI, bL((e) => e.kind.startsWith('inst-'))), ev(CI, docRefs)],
    plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));

  // 6. fixing the unquoted path
  const fWhy: Record<FixId, string> = {
    quote: 'Correct: with the path quoted, Windows reads it as one file name and never tries the prefixes.',
    rename: 'The service name is not the problem; the path in ImagePath is.',
    manual: 'A manual service can still be started, and the path is still read unquoted.',
    account: 'A lower-privileged account limits the impact but leaves the hijackable path in place.',
    delete: 'Quoting the path fixes it; deleting a signed vendor agent breaks what it does.',
    firewall: 'Network rules do nothing about which file Windows runs at start-up.',
  };
  tasks.push(single({ ...tag, id: 'fix', exhibitRefs: ['A'], concept: 'unquoted-path', prompt: `What fixes the weakness in ${UNQ.name}\u2019s configuration?`,
    options: o.shuffle(['quote', ...o.shuffle((Object.keys(FIX) as FixId[]).filter((x) => x !== 'quote'))].slice(0, nOpts).map((x) => ({ id: `f-${x}`, text: FIX[x as FixId], why: fWhy[x as FixId] }))), correct: 'f-quote',
    reason: `${UNQ.name}\u2019s path, ${UNQ.path}, has spaces and no quotes. Wrapping the path in quotes in the service's ImagePath value is the fix; folder permissions that stop users writing to C:\\ and Program Files are a second layer.`,
    takeaway: 'Quote service paths; check folder permissions as defence in depth.',
    hints: ['Which part of the configuration does Windows parse?', 'What makes Windows read a path with spaces as one file?'],
    evidence: [ev('A', aL((s) => s.kind === 'unquoted'))], plausible: ['f-account'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'win-service', title: ph.pick(['New service alert review', 'Service persistence hunt', 'Server autostart review', 'Services installed this month']),
    intro: ph.pick([`EDR flags every new auto-start service; ${fa.host} had ${newSvcs.length} this month.`, `A monthly autostart diff for ${fa.host} shows ${newSvcs.length} new services.`, `Threat hunting for service-based persistence started with the ${newSvcs.length} new services on ${fa.host}.`]),
    context: ph.pick([`${fa.org} requires an approved change record for every software install on a server; Exhibit ${CI} is complete for this month.`, `${fa.org} records every server install in change management (Exhibit ${CI}, complete), and signs its own tools only when they ship to customers.`]),
    variant: `${kind}-dir-${fa.dir}`, artifacts: arts, tasks,
    walkthrough: [
      { text: `List the services installed this month from the 4697 and 7036 events in Exhibit ${BI}.`, evidenceRefs: [ev(BI, bL((e) => e.kind.startsWith('run-')))] },
      { text: `Match each to an approved change for ${fa.host} in Exhibit ${CI}, and check the installer.`, evidenceRefs: [ev(CI, docRefs)] },
      bad ? { text: `${bad.name} is the finding: ${BAD_WHY}.` } : { text: 'Every new service is covered: close the alerts with the change records cited and tune narrowly (BN-1, BN-2).' },
      ...(gap ? [{ text: 'The Security log overwrote the rogue install: the installer is unknown (AN-1).' }] : []),
      { text: `${UNQ.name} is a separate weakness: an unquoted path with spaces.`, evidenceRefs: [ev('A', aL((s) => s.kind === 'unquoted'))] },
      { text: 'Common traps: flagging unsigned in-house tools that a change covers, trusting a change for another server, and guessing an installer the log no longer holds.' },
    ],
    meta: { falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], decoys.length)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gap ? 'gap' : undefined,
      verdict: benign ? `Every new service on ${fa.host} is covered by an approved change and was installed by its implementer.` : undefined },
    fingerprint: [`win-service:${kind}`, fa.host, bad?.name ?? 'none', fa.user],
  };
}

function solve(seg: SolverView): SolverResult {
  const keys: SolverResult['keys'] = {};
  const problems: string[] = [];
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('PathName'));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('EventID'));
  const C = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Implementer'));
  if (!A || !B || !C) return { keys, problems: ['missing exhibits'] };
  const chg = C.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  if (!chg.length) return { keys, problems: [`Exhibit ${C.id} has no rows`] };
  const host = /^Services on (\S+)/.exec(A.title)?.[1] ?? '';
  const svcs = A.lines.slice(2).map(cells).map((c) => ({ name: c[0], display: c[1], signer: c[4], path: c[5] }));
  const ev = B.lines.slice(2).map(cells);
  const installs = ev.flatMap((c) => { const m = /Service installed: (\S+) \| File: .* \| Subject: (\S+)/.exec(c[2] ?? ''); return m ? [{ name: m[1], subject: m[2] }] : []; });
  const started = ev.flatMap((c) => { const m = /^The (.+) service entered the running state$/.exec(c[2] ?? ''); return m ? [m[1]] : []; });
  // New services: those with an install event, and (when the Security log overwrote its oldest events) any service not
  // signed by Microsoft that the System log shows entering the running state.
  const changeFor = (name: string, h: string) => chg.find((c) => c[1].startsWith(`Install ${name} `) && c[1].endsWith(` on ${h}`) && c[4] === 'Approved');
  const anyChange = (name: string) => chg.find((c) => c[1].startsWith(`Install ${name} `) && c[4] === 'Approved');
  const newNames = new Set(installs.map((x) => x.name));
  for (const s of svcs) if (!/^Microsoft /.test(s.signer) && started.includes(s.display)) newNames.add(s.name);
  const bad = [...newNames].filter((nm) => { const c = changeFor(nm, host); const inst = installs.find((x) => x.name === nm); return !c || (inst && inst.subject !== c[2]); });
  if (bad.length > 1) return { keys, problems: [`expected at most one unauthorized service, found ${bad.length}`] };
  const B0 = bad[0];
  const benign = !B0;
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = optionByText(task, text); if (op) keys[id] = { ids: [op] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', B0 ?? 'None of them');
  const inst = B0 ? installs.find((x) => x.name === B0) : undefined;
  byText('installer', !B0 ? 'None: the implementer installed each one under its change' : inst ? inst.subject : 'Unknown: the install is older than the oldest retained event');
  const unq = svcs.filter((s) => !s.path.startsWith('"') && / /.test(s.path.split(/\.exe/i)[0]));
  if (unq.length === 1) byText('unquoted', unq[0].name); else problems.push(`unquoted: ${unq.length} candidates`);
  // The fix for an unquoted path is quoting it (the path is what Windows parses).
  byText('fix', FIX.quote);
  const cl = t('class');
  if (cl) keys.class = { rows: Object.fromEntries((cl.rows ?? []).map((row) => {
    const s = svcs.find((x) => x.name === row.label);
    const id = row.label === B0 ? (anyChange(row.label) ? 'c-scope' : 'c-bad') : newNames.has(row.label) ? 'c-ok' : s && unq.includes(s) ? 'c-unq' : 'c-std';
    return [row.id, choiceByLabel(cl, CLASS.find((c) => c.id === id)!.text) ?? '?'];
  })) };
  const next = t('next');
  if (next) {
    const acts = next.options.map((x) => ({ id: x.id, a: classifyTriage(x.text) }));
    if (acts.some((x) => !x.a)) problems.push('next: an option does not read as a disposition');
    const dd = bestDisposition(acts.flatMap((x) => (x.a ? [x.a] : [])), { benign });
    const hit = acts.filter((x) => x.a === dd.best);
    if (hit.length === 1) keys.next = { ids: [hit[0].id] }; else problems.push('next: rules do not give exactly one answer');
  }
  return { keys, problems };
}

export const servicePersist: PbqTemplate<Facts> = {
  id: 'win-service', version: 9, topic: 'windows', domain: 'Security Operations', name: 'New services: persistence, out of scope or approved',
  concepts: ['persistence', 'account-manipulation', 'unquoted-path', 'false-positive-triage', 'alert-tuning', 'containment-vs-eradication', 'collection-gap'],
  variants: ['plain-dir-0', 'plain-dir-1', 'plain-dir-2', 'scope-dir-0', 'scope-dir-1', 'scope-dir-2', 'benign-dir-0', 'gap-dir-0', 'gap-dir-1', 'gap-dir-2'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
