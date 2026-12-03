/**
 * Windows 3 (review 3): process tree triage. Exhibit A is an EDR process snapshot of a server, Exhibit C the EDR alert
 * and event log for the flagged processes, and the reference exhibit is the server operations runbook of documented
 * administrative tooling (with a retired tool and another server's entry as decoys).
 *
 * Kinds, with the same title, intro, context and task list:
 *  - plain: one flagged process is malicious: a masquerading svchost.exe, an LSASS dump through comsvcs.dll, or a web
 *    shell (w3wp.exe starting cmd.exe); the other flagged processes are documented tooling;
 *  - scope (L2+): the documented procdump64.exe is pointed at lsass.exe instead of its approved target (BN-5);
 *  - benign (L2 about 10%, L3 about 17%): every flagged process is documented tooling used inside its entry (BN-1);
 *  - gap (L3): plain, but the malicious process's parent has exited and the EDR dropped events at its start, so what
 *    started it is unknown (AN-1).
 * The solver re-derives every key from the three exhibits.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { distinct, DOC_NETS, username } from '../../engines/pools';
import { day, drawBaseTime, iso, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single } from '../helpers';

type Tech = 'masq' | 'dump' | 'webshell';
type Kind = 'plain' | 'scope' | 'benign' | 'gap';
type Decoy = 'procdump' | 'sccm' | 'backup' | 'defender';
interface Facts {
  level: Level; org: string; host: string; kind: Kind; tech: Tech | null; user: string; admin: string; decoys: Decoy[];
  pids: number[]; base: number; offset: number; ticket: number; winFrom: number; winTo: number; ext: string; bkp: string; refFirst: boolean;
}

const S32 = 'C:\\Windows\\System32';
const NORMAL_PARENT: Record<string, string> = { 'svchost.exe': 'services.exe', 'lsass.exe': 'wininit.exe', 'services.exe': 'wininit.exe', 'taskhostw.exe': 'svchost.exe', 'spoolsv.exe': 'services.exe' };
const ORGS = ['Larkspur County Services', 'Arcadia Software', 'Hollis Manufacturing', 'Northwind Health'];
const DAY = 86_400_000;

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const kind: Kind = core || level === 1 ? 'plain' : level === 2 ? f.weighted<Kind>([['benign', 0.1], ['scope', 0.3], ['plain', 0.6]]) : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['scope', 0.2], ['plain', 0.33]]);
  const tech: Tech | null = kind === 'benign' ? null : kind === 'scope' ? 'dump' : kind === 'gap' ? f.pick<Tech>(['masq', 'dump']) : f.pick<Tech>(['masq', 'dump', 'webshell']);
  const nFlag = level === 1 ? 2 : level === 2 ? 3 : 4;
  // Benign: every flagged process is a documented tool, and procdump of the app pool is always one of them.
  // Scope: the bad process is procdump itself, so the decoys come from the other tools.
  const others = f.sample<Decoy>(['sccm', 'backup', 'defender'], 3);
  const decoys: Decoy[] = kind === 'benign' ? (['procdump', ...others] as Decoy[]).slice(0, nFlag) : kind === 'scope' ? others.slice(0, nFlag - 1) : f.sample<Decoy>(['procdump', 'sccm', 'backup', 'defender'], nFlag - 1);
  const names = distinct(2, () => username(f));
  const base = core?.baseTime ?? drawBaseTime(f);
  return {
    level, org: core?.org ?? f.pick(ORGS), host: `SRV-${f.pick(['WEB', 'APP', 'IIS', 'PORTAL'])}-${String(f.int(1, 12)).padStart(2, '0')}`, kind, tech,
    user: core?.users[0].name ?? names[0], admin: names[1], decoys, pids: distinct(120, () => f.int(300, 9900)), base,
    offset: level === 3 ? f.pick([60, 120, -300, 330]) : 0, ticket: f.int(1000, 9999),
    winFrom: base - f.int(3, 7) * DAY, winTo: base + f.int(2, 7) * DAY, ext: `${f.pick(DOC_NETS)}.${f.int(2, 254)}`, bkp: `10.${f.int(1, 30)}.${f.int(1, 250)}.${f.int(2, 250)}`,
    refFirst: level >= 2 && f.chance(0.25),
  };
}

const TECHNIQUE = {
  masq: 'Masquerading as a system process from the wrong folder',
  dump: 'OS credential dumping from the memory of lsass.exe',
  webshell: 'Server-side web shell running commands under IIS',
  inject: 'Process injection into the admin\u2019s explorer.exe',
  task: 'Scheduled task persistence created by the user',
  none: 'No technique: every flagged process is documented tooling',
} as const;
type TechId = keyof typeof TECHNIQUE;
const IMPACT = {
  masq: 'Collect the fake binary and hunt for its hash on other servers',
  dump: 'Reset the passwords of every account that logged on to the server',
  webshell: 'Find and remove the script in the web root and review the uploads',
  none: 'Record the change and runbook entries in the ticket; nothing else',
  reboot: 'Reboot the server to clear the flagged processes from its memory',
  sccm: 'Remove the SCCM client from the server until the review is complete',
} as const;
type ImpactId = keyof typeof IMPACT;
const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the runbook entries, and tune the alert for them' },
  { id: 'escalate-contain', text: 'Escalate as an incident: isolate the server with the EDR agent and keep memory' },
  { id: 'close-no-note', text: 'Close without a note, since every flagged binary is signed by its vendor' },
  { id: 'disable-rule', text: 'Disable the detection rule, because admin tools on servers trigger it every week' },
  { id: 'suppress-host', text: 'Suppress all process alerts from this server until the next patch window' },
  { id: 'keep-open', text: 'Keep the alert open and wait for a second alert from the same process tree' },
];
const NEXT_WHY: Record<TriageId, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-3): every flagged process matches a runbook entry, inside its target and window; record that and tune narrowly.' : 'Violates BN-3: one flagged process is not covered by any runbook entry within its scope.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: isolating a server for documented maintenance disrupts it and fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): an unexplained malicious process means an incident; isolation keeps memory for analysis.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the evidence recorded.' : 'Violates BN-3: a vendor signature does not make a process\u2019s use legitimate.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune for the documented tools; disabling the rule blinds the SOC.' : 'Violates BN-5: the alert caught a real attack; disabling it hides the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing the whole server also hides misuse; exclude the documented entries only.' : 'Violates BN-5: suppressing the server hides an active compromise.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the runbook already explains every flagged process.' : 'Violates BN-3: waiting gives the attacker more time on the server.'),
  tune: () => 'Tuning alone leaves the finding unresolved.',
};
const CLASS = [
  { id: 'c-bad', text: 'Malicious: no runbook entry covers it' },
  { id: 'c-scope', text: 'Runbook tool used outside its entry' },
  { id: 'c-doc', text: 'Documented tooling inside its entry' },
  { id: 'c-sys', text: 'Normal Windows process, not tooling' },
  { id: 'c-retired', text: 'Retired tool: its entry is withdrawn' },
];
const GAP_TEXT = {
  unknown: 'Unknown: its parent has exited and its start event was in the dropped span',
  explorer: 'The admin\u2019s explorer.exe, because it is the only interactive shell in the list',
  services: 'services.exe, because every process running as SYSTEM descends from it',
  w3wp: 'The IIS worker process, because web shells are the usual way into the server',
  self: 'Nothing: a process with a parent ID that matches no row started itself',
  edr: 'The EDR agent, because it was the process that recorded the alert itself',
} as const;

interface P { pid: number; ppid: number; user: string; image: string; cmd: string; t: number; role: string }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const kind = fa.kind; const benign = kind === 'benign'; const gap = kind === 'gap';
  const [lo, hi] = k.targets.logLines;
  const goal = level === 1 ? n.int(lo + 2, hi - 3) : level === 2 ? n.int(lo + 6, hi - 4) : n.int(lo + 14, hi - 5);
  const pid = [...fa.pids];
  const take = () => pid.shift()!;
  // Never-live PIDs (exited parents) come from the end of the pool.
  const dead = () => pid.pop()!;
  const boot = fa.base - n.int(2, 9) * DAY;
  const P: P[] = [];
  const add = (ppid: number, user: string, image: string, cmd: string, t: number, role = 'base') => { const p = { pid: take(), ppid, user, image, cmd, t, role }; P.push(p); return p; };
  add(4, 'SYSTEM', `${S32}\\smss.exe`, 'smss.exe', boot);
  // wininit.exe, winlogon.exe and csrss.exe are started by child smss.exe instances that exit, so their PPIDs match no
  // row (SANS "Hunt Evil").
  const smssChild = dead();
  add(smssChild, 'SYSTEM', `${S32}\\csrss.exe`, 'csrss.exe ObjectDirectory=\\Windows', boot + SEC);
  const wininit = add(smssChild, 'SYSTEM', `${S32}\\wininit.exe`, 'wininit.exe', boot + 2 * SEC);
  const winlogon = add(dead(), 'SYSTEM', `${S32}\\winlogon.exe`, 'winlogon.exe', boot + 2 * SEC);
  const services = add(wininit.pid, 'SYSTEM', `${S32}\\services.exe`, 'services.exe', boot + 3 * SEC);
  const lsass = add(wininit.pid, 'SYSTEM', `${S32}\\lsass.exe`, 'lsass.exe', boot + 3 * SEC);
  const svc = (grp: string, user = 'SYSTEM', dt = 5) => add(services.pid, user, `${S32}\\svchost.exe`, `svchost.exe -k ${grp} -p`, boot + dt * SEC);
  const dcom = svc('DcomLaunch', 'SYSTEM', 4);
  const netsvcs = svc('netsvcs');
  svc('RPCSS', 'NETWORK SERVICE');
  svc('NetworkService', 'NETWORK SERVICE', 6);
  const was = add(services.pid, 'SYSTEM', `${S32}\\svchost.exe`, 'svchost.exe -k iissvcs', boot + 8 * SEC);
  const w3wp = add(was.pid, 'IIS APPPOOL\\Portal', `${S32}\\inetsrv\\w3wp.exe`, 'w3wp.exe -ap "Portal"', boot + 60 * SEC);
  const spool = add(services.pid, 'SYSTEM', `${S32}\\spoolsv.exe`, 'spoolsv.exe', boot + 9 * SEC);
  const mpeng = add(services.pid, 'SYSTEM', 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe', 'MsMpEng.exe', boot + 10 * SEC);
  const logon = fa.base - n.int(60, 180) * MIN - n.int(0, 59) * SEC;
  add(netsvcs.pid, fa.admin, `${S32}\\taskhostw.exe`, 'taskhostw.exe', logon + n.int(4, 20) * SEC);
  const explorer = add(dead(), fa.admin, 'C:\\Windows\\explorer.exe', 'explorer.exe', logon);
  add(winlogon.pid, 'DWM-1', `${S32}\\dwm.exe`, '"dwm.exe"', boot + 4 * SEC);
  const t0 = fa.base;
  // The attacker's own RDP session (not for a web shell, which runs under the app pool).
  const userExplorer = fa.tech === 'masq' || fa.tech === 'dump' ? add(dead(), fa.user, 'C:\\Windows\\explorer.exe', 'explorer.exe', t0 - n.int(10, 50) * MIN - n.int(0, 59) * SEC) : undefined;
  let bad: P | undefined; let badParent: P | undefined;
  if (kind === 'scope') bad = add(explorer.pid, fa.admin, 'C:\\Tools\\Sysinternals\\procdump64.exe', `procdump64.exe -accepteula -ma ${lsass.pid} C:\\Dumps\\ls.dmp`, t0, 'bad');
  else if (fa.tech === 'masq') bad = add(gap ? dead() : userExplorer!.pid, fa.user, `C:\\Users\\${fa.user}\\AppData\\Roaming\\svchost.exe`, 'svchost.exe', t0, 'bad');
  else if (fa.tech === 'dump') {
    if (!gap) badParent = add(userExplorer!.pid, fa.user, `${S32}\\WindowsPowerShell\\v1.0\\powershell.exe`, 'powershell.exe -nop', t0 - n.int(1, 4) * MIN - n.int(0, 59) * SEC, 'bad-parent');
    bad = add(gap ? dead() : badParent!.pid, fa.user, `${S32}\\rundll32.exe`, `rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump ${lsass.pid} C:\\Windows\\Temp\\d.dmp full`, t0, 'bad');
  } else if (fa.tech === 'webshell') bad = add(w3wp.pid, 'IIS APPPOOL\\Portal', `${S32}\\cmd.exe`, 'cmd.exe /c whoami & net localgroup administrators', t0, 'bad');
  const at = () => Math.min(fa.base + 40 * MIN, logon + n.int(60, Math.floor((t0 - logon) / SEC) + 1800) * SEC);
  const decoyP: P[] = [];
  for (const d of fa.decoys) {
    if (d === 'procdump') decoyP.push(add(explorer.pid, fa.admin, 'C:\\Tools\\Sysinternals\\procdump64.exe', `procdump64.exe -accepteula -ma ${w3wp.pid} C:\\Dumps\\portal.dmp`, at(), d));
    if (d === 'sccm') { const ccm = add(services.pid, 'SYSTEM', 'C:\\Windows\\CCM\\CcmExec.exe', 'CcmExec.exe', boot + 20 * SEC); decoyP.push(add(ccm.pid, 'SYSTEM', `${S32}\\WindowsPowerShell\\v1.0\\powershell.exe`, 'powershell.exe -ExecutionPolicy Bypass -File C:\\Windows\\CCM\\SystemTemp\\inventory.ps1', at(), d)); }
    if (d === 'backup') { const bk = add(services.pid, 'SYSTEM', 'C:\\Program Files\\BackupCo\\bkagent.exe', 'bkagent.exe', boot + 25 * SEC); decoyP.push(add(bk.pid, 'SYSTEM', `${S32}\\cmd.exe`, 'cmd.exe /c C:\\Scripts\\pre-backup.cmd', at(), d)); }
    if (d === 'defender') decoyP.push(add(mpeng.pid, 'SYSTEM', 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MpCmdRun.exe', 'MpCmdRun.exe -Scan -ScanType 2', at(), d));
  }
  // Fill: more service hosts and the admin's ordinary programs, up to the exhibit's size.
  const GROUPS = ['LocalService', 'LocalServiceNetworkRestricted', 'LocalSystemNetworkRestricted', 'appmodel', 'UnistackSvcGroup', 'wusvcs', 'utcsvc', 'LocalServiceNoNetwork', 'termsvcs', 'smphost', 'swprv', 'defragsvc'];
  const PROGS = ['notepad.exe', 'mmc.exe', 'Taskmgr.exe', 'msedge.exe', 'ServerManager.exe', 'conhost.exe'];
  let g = 0;
  while (P.length < goal) {
    if (g < GROUPS.length && n.chance(0.5)) svc(GROUPS[g++], n.pick(['SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE']), n.int(5, 30));
    else if (n.chance(0.3)) add(dcom.pid, n.pick(['SYSTEM', 'NETWORK SERVICE', 'LOCAL SERVICE']), `${S32}\\wbem\\WmiPrvSE.exe`, 'WmiPrvSE.exe -secured -Embedding', at());
    else { const c = n.pick(PROGS); add(explorer.pid, fa.admin, c === 'msedge.exe' ? 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' : `${S32}\\${c}`, c, at(), 'noise'); }
  }
  const rows = [...P].sort((a, b) => a.pid - b.pid);
  const stamp = (t: number) => (fa.offset ? iso(t, fa.offset) : iso(t));
  const A: Artifact = { id: 'A', kind: 'table', ordered: false, title: fa.offset ? `Process list from ${fa.host} (start times in host local time, offset shown)` : `Process list from ${fa.host} (start times UTC)`, source: 'EDR process snapshot',
    lines: table(['PID', 'PPID', 'User', 'Started', 'Image', 'CommandLine'], rows.map((p) => [String(p.pid), String(p.ppid), p.user, stamp(p.t), p.image, p.cmd])) };

  // EDR alerts and events (UTC): one alert, one creation event and one follow-on event per flagged process.
  const flagged = n.shuffle([...(bad ? [bad] : []), ...decoyP]);
  const nm = (p: P) => p.image.split('\\').pop()!;
  const ALERT: Record<string, string> = { masq: 'System binary outside System32', dump: 'Process memory dump', webshell: 'Shell spawned by web server', procdump: 'Process memory dump', sccm: 'PowerShell execution policy bypass', backup: 'Script launched by service', defender: 'Unusual child of security product' };
  const roleKey = (p: P) => (p.role === 'bad' ? (kind === 'scope' ? 'procdump' : fa.tech!) : p.role);
  const follow = (p: P) => {
    const key = p.role === 'bad' ? fa.tech! : p.role;
    if (p.role === 'bad' && kind === 'scope') return `FileCreate pid=${p.pid} file=C:\\Dumps\\ls.dmp size=${n.int(40, 90)}MB`;
    return ({
      masq: `NetConnect pid=${p.pid} dst=${fa.ext}:443 proto=tcp`,
      dump: `FileCreate pid=${p.pid} file=C:\\Windows\\Temp\\d.dmp size=${n.int(40, 90)}MB`,
      webshell: `FileCreate pid=${w3wp.pid} file=C:\\inetpub\\wwwroot\\portal\\uploads\\img${n.int(10, 99)}.aspx`,
      procdump: `FileCreate pid=${p.pid} file=C:\\Dumps\\portal.dmp size=${n.int(200, 900)}MB`,
      sccm: `FileCreate pid=${p.pid} file=C:\\Windows\\CCM\\Inventory\\Temp\\hinv.xml`,
      backup: `NetConnect pid=${p.pid} dst=${fa.bkp}:10000 proto=tcp`,
      defender: `FileCreate pid=${p.pid} file=C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\scan.log`,
    } as Record<string, string>)[key];
  };
  const ev0: { t: number; line: string; pid: number; what: string }[] = [];
  for (const p of flagged) {
    const ct = p.t;
    if (!(gap && p === bad)) ev0.push({ t: ct, pid: p.pid, what: 'create', line: `ProcessCreate pid=${p.pid} ppid=${p.ppid} image=${nm(p)} user=${p.user}` });
    ev0.push({ t: ct + n.int(1, 3) * SEC, pid: p.pid, what: 'alert', line: `ALERT "${ALERT[roleKey(p)]}" pid=${p.pid} image=${nm(p)} severity=${n.pick(['medium', 'high'])}` });
    ev0.push({ t: ct + n.int(4, 40) * SEC, pid: p.pid, what: 'follow', line: follow(p) });
  }
  if (gap && bad) ev0.push({ t: bad.t - n.int(2, 20) * SEC, pid: 0, what: 'drop', line: `SENSOR queue overflow: ${n.int(40, 400)} events dropped between ${iso(bad.t - 90 * SEC).slice(11, 19)} and ${iso(bad.t + 30 * SEC).slice(11, 19)}` });
  while (ev0.length < 8) ev0.push({ t: fa.base - n.int(10, 3600) * SEC, pid: 0, what: 'hb', line: `SENSOR heartbeat ok, policy=servers-v${n.int(3, 9)}` });
  ev0.sort((a, b) => a.t - b.t);
  const C: Artifact = { id: '', kind: 'log', title: `EDR alerts and events for ${fa.host} (UTC)`, source: 'EDR console export', lines: ev0.map((e) => `${iso(e.t)} ${fa.host} ${e.line}`) };

  // The runbook of documented tooling.
  const chg = `CHG-${fa.ticket}`;
  const rb: string[][] = [
    ['explorer.exe (admins)', 'procdump64.exe', 'w3wp.exe of the Portal app pool only', `${chg}, ${day(fa.winFrom)} to ${day(fa.winTo)}`],
    ['CcmExec.exe', 'powershell.exe', 'C:\\Windows\\CCM\\SystemTemp\\inventory.ps1', 'standing approval'],
    ['bkagent.exe', 'cmd.exe', 'C:\\Scripts\\pre-backup.cmd', 'standing approval'],
    ['MsMpEng.exe', 'MpCmdRun.exe', 'scheduled scans (-Scan)', 'standing approval'],
    ['explorer.exe (admins)', 'PsExec.exe', 'any', 'retired, no longer approved'],
  ];
  if (level >= 2) rb.push(['sqlservr.exe', 'cmd.exe', 'C:\\Scripts\\sql-maint.cmd (SRV-SQL-01 only)', 'standing approval']);
  const B = referenceExhibit({ id: '', title: 'Documented administrative tooling', source: 'Server operations runbook', columns: ['Parent', 'Child', 'Approved target', 'Approval'], rows: n.shuffle(rb) });
  const arts = fa.refFirst ? [A, B, C] : [A, C, B];
  arts.forEach((a, i) => { a.id = 'ABC'[i]; });
  const BI = B.id; const CI = C.id;
  const aL = (pred: (p: P) => boolean) => rows.flatMap((p, i) => (pred(p) ? [i + 3] : []));
  const cL = (pred: (e: { pid: number; what: string }) => boolean) => ev0.flatMap((e, i) => (pred(e) ? [i + 1] : []));
  const bL = (child: string) => B.lines.flatMap((l, i) => (i >= 2 && cells(l)[1] === child && !/retired/.test(cells(l)[3] ?? '') && !/SRV-SQL/.test(cells(l)[2] ?? '') ? [i + 1] : []));
  const childOf: Record<Decoy, string> = { procdump: 'procdump64.exe', sccm: 'powershell.exe', backup: 'cmd.exe', defender: 'MpCmdRun.exe' };
  const label = (p: P) => `PID ${p.pid} ${nm(p)}`;
  const nOpts = level >= 2 ? 6 : 4;
  const tag = { topic: 'windows' as const };
  const tasks: Task[] = [];
  const DOC_WHY: Record<Decoy, string> = {
    procdump: `procdump of the Portal app pool (PID ${w3wp.pid}, w3wp.exe) matches the runbook entry for ${chg}, inside its window`,
    sccm: 'the SCCM client running its inventory script matches a standing runbook entry',
    backup: 'the backup agent running the pre-backup script matches a standing runbook entry',
    defender: 'Defender running a scheduled scan under MsMpEng.exe matches a standing runbook entry',
  };
  const BAD_WHY = kind === 'scope' ? `procdump64.exe is documented, but only against the Portal app pool; here it dumps PID ${lsass.pid}, which is lsass.exe (BN-5)`
    : fa.tech === 'masq' ? `svchost.exe running from ${fa.user}\u2019s AppData${gap ? '' : ' with explorer.exe as parent'}; the real one lives in System32 under services.exe`
      : fa.tech === 'dump' ? `rundll32 calls comsvcs.dll MiniDump on PID ${lsass.pid}, which is lsass.exe: a credential dump that no runbook entry covers`
        : 'cmd.exe started by the IIS worker process w3wp.exe running recon commands: a web shell';
  const badEv = bad ? cL((e) => e.pid === bad!.pid && e.what !== 'create') : [];
  const flagRef = (p: P) => (p.role === 'bad' ? (kind === 'scope' ? bL('procdump64.exe') : []) : bL(childOf[p.role as Decoy]));
  const normalSvc = netsvcs;
  const docNames = decoyP.map(label).join(', ');
  const wsNote = fa.tech === 'webshell' ? ` Exhibit ${CI} shows PID ${w3wp.pid} w3wp.exe writing a script into the uploads folder.` : '';

  // 1. verdict (anchor)
  const vOpts = [
    ...(bad ? [{ id: 'p-bad', text: label(bad), why: `Correct: ${BAD_WHY}.` }] : []),
    { id: 'p-none', text: 'None of them', why: benign ? 'Correct (BN-1): every flagged process matches a runbook entry, inside its approved target and window.' : `${label(bad!)} is not covered: ${BAD_WHY}.` },
    ...decoyP.map((p) => ({ id: `p-${p.role}`, text: label(p), why: `${label(p)}: ${DOC_WHY[p.role as Decoy]}.` })),
    { id: 'p-svc', text: label(normalSvc), why: `${label(normalSvc)} is a genuine service host: System32, parent services.exe, a -k group.` },
    { id: 'p-lsass', text: label(lsass), why: `${label(lsass)} is the genuine lsass.exe: System32, parent wininit.exe.` },
    { id: 'p-spool', text: label(spool), why: `${label(spool)} is the print spooler: System32, parent services.exe.` },
  ];
  const vKey = bad ? 'p-bad' : 'p-none';
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', CI, BI], concept: 'process-tree', rules: benign ? ['BN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    prompt: `Exhibit ${CI} lists the processes the EDR flagged. Which of them, if any, is malicious?`,
    options: o.shuffle([vOpts.find((x) => x.id === vKey)!, ...o.shuffle(vOpts.filter((x) => x.id !== vKey))].slice(0, nOpts)), correct: vKey,
    reason: bad ? `${BAD_WHY}.${wsNote} The other flagged processes (${docNames}) match runbook entries in Exhibit ${BI}.` : `Each flagged process (${docNames}) and its parent match a runbook entry in Exhibit ${BI}, against the approved target and inside its approval; the alerts are false positives.`,
    takeaway: 'Check path, parent, target and approval for every flagged process, not just its name.',
    hints: [`Find each flagged PID from Exhibit ${CI} in Exhibit A, with its parent.`, `Compare parent, child and target with Exhibit ${BI}.`],
    evidence: bad ? [ev('A', aL((p) => p === bad)), ev(CI, badEv), ev(BI, [...flagRef(bad), ...decoyP.flatMap(flagRef)])] : [ev('A', aL((p) => decoyP.includes(p))), ev(BI, decoyP.flatMap(flagRef))],
    plausible: [bad ? `p-${decoyP[0].role}` : 'p-svc'] }, o));

  // 2. gap (L3 anchor 2)
  if (gap && bad) {
    const gWhy: Record<keyof typeof GAP_TEXT, string> = {
      unknown: `Correct (AN-1): PPID ${bad.ppid} matches no row (the parent has exited) and Exhibit ${CI} dropped events when it started; nothing records its parent.`,
      explorer: 'Violates AN-1: the admin\u2019s explorer.exe has its own PID; nothing links it to this process.',
      services: 'Running as a user, not SYSTEM, and its PPID is not services.exe\u2019s PID.',
      w3wp: 'Violates AN-3: the web worker\u2019s PID is not its PPID, and the more alarming story is not evidence.',
      self: 'A parent that has exited leaves its PID behind; processes do not start themselves.',
      edr: 'The EDR agent observes processes; it is not their parent.',
    };
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', CI], concept: 'collection-gap', rules: ['AN-1', 'AN-3'],
      prompt: 'The malicious process\u2019s parent ID matches no row in Exhibit A. What started it?',
      options: o.shuffle((Object.keys(GAP_TEXT) as (keyof typeof GAP_TEXT)[]).map((id) => ({ id: `g-${id}`, text: GAP_TEXT[id], why: gWhy[id] }))), correct: 'g-unknown',
      reason: `PPID ${bad.ppid} is not in the snapshot, so its parent has exited, and the EDR dropped events around its start, so no creation event names the parent. What started it is a gap, not a fact to infer.`,
      takeaway: 'A missing parent plus dropped events is a gap: say what cannot be known.',
      hints: [`Look for PPID ${bad.ppid} in the PID column.`, `What does Exhibit ${CI} record around its start?`],
      evidence: [ev('A', aL((p) => p === bad)), ev(CI, cL((e) => e.what === 'drop'))], plausible: ['g-explorer', 'g-self'] }, o));
  }

  // 3. technique
  const tKey: TechId = fa.tech ?? 'none';
  const tWhy: Record<TechId, string> = {
    masq: tKey === 'masq' ? 'Correct: a system binary name in the wrong folder.' : 'No flagged process uses a system name from the wrong folder.',
    dump: tKey === 'dump' ? `Correct: the flagged process writes the memory of PID ${lsass.pid} (lsass.exe) to disk.` : 'No flagged process dumps lsass.exe; the only dumps target the app pool, as documented.',
    webshell: tKey === 'webshell' ? 'Correct: the web worker spawns a shell that runs recon commands.' : 'The web worker process starts no shell.',
    inject: 'A process list and these events show no sign of injected code.',
    task: 'No flagged process is schtasks.exe or started by the Task Scheduler for the user.',
    none: tKey === 'none' ? 'Correct (BN-1): every flagged process is documented tooling used as approved.' : 'One flagged process is not covered by the runbook.',
  };
  tasks.push(single({ ...tag, id: 'technique', exhibitRefs: ['A', CI], concept: 'process-tree', prompt: 'Which technique, if any, do the flagged processes show?',
    options: o.shuffle([tKey, ...o.shuffle((Object.keys(TECHNIQUE) as TechId[]).filter((x) => x !== tKey))].slice(0, nOpts).map((x) => ({ id: `k-${x}`, text: TECHNIQUE[x], why: tWhy[x] }))), correct: `k-${tKey}`,
    reason: tKey === 'none' ? `Every flagged process (${docNames}) does what its runbook entry says, against the approved target.` : tKey === 'masq' ? `The name is legitimate but the folder is not: masquerading. ${label(bad!)} also connects out to ${fa.ext}.` : tKey === 'dump' ? `Dumping LSASS memory collects hashes and tickets: OS credential dumping, whichever tool does it. ${label(bad!)} wrote the dump to disk.` : `A shell under the web server process means commands arrive through the web application: a web shell.${wsNote}`,
    takeaway: 'Name the technique from what the process does, not from its name.',
    hints: ['What does the command line or path say it does?', `Which follow-on events in Exhibit ${CI} go with it?`],
    evidence: bad ? [ev('A', aL((p) => p === bad)), ev(CI, badEv.slice(-1))] : [ev('A', aL((p) => decoyP.includes(p))), ev(CI, cL((e) => e.what === 'follow').slice(0, 2))], plausible: [tKey === 'dump' ? 'k-masq' : 'k-dump'] }, o));

  // 4. expected parents (not with a gap, where the L3 pick must keep two tasks that cite the runbook)
  if (!gap) {
    const kids = n.sample(Object.keys(NORMAL_PARENT), level === 1 ? 4 : 5);
    const pChoices = ['services.exe', 'wininit.exe', 'smss.exe', 'svchost.exe', 'explorer.exe', 'winlogon.exe'].map((x) => ({ id: `pp-${x}`, text: x }));
    const inst = (c: string) => rows.find((p) => nm(p) === c && p.image.startsWith(`${S32}\\`) && rows.some((q) => q.pid === p.ppid));
    tasks.push(rowsTask('dropdown', { ...tag, id: 'parents', exhibitRefs: ['A'], concept: 'process-tree', prompt: 'Using the normal instances in Exhibit A, choose the expected parent of each process.', choices: pChoices,
      rows: kids.map((c, i) => ({ id: `pr-${i}`, label: c, correct: `pp-${NORMAL_PARENT[c]}`, why: `${c} is normally started by ${NORMAL_PARENT[c]}; any other parent deserves a look.` })),
      reason: 'Core Windows processes have fixed parents: wininit.exe starts services.exe and lsass.exe, services.exe starts svchost.exe and spoolsv.exe, and a service host starts taskhostw.exe. Knowing this makes a wrong parent stand out.',
      takeaway: 'Know the normal Windows process tree.',
      hints: ['Follow each PPID to the matching PID.', 'Use the instances that run from System32.'],
      // At L3 only two instances are cited, which keeps the cited share of the log under the level's maximum.
      evidence: [ev('A', kids.flatMap((c) => { const x = inst(c); return x ? aL((p) => p === x) : []; }).slice(0, level === 3 ? 2 : 5))], plausible: ['pp-explorer.exe'] }, o));
  }

  // 5. classify flagged and system processes (dropdown; more rows than distinct answers)
  const clRows = [...flagged, ...n.sample([normalSvc, lsass, spool], level === 1 ? 1 : 2)].slice(0, level === 1 ? 4 : 6);
  const clOf = (p: P) => (p === bad ? (kind === 'scope' ? 'c-scope' : 'c-bad') : decoyP.includes(p) ? 'c-doc' : 'c-sys');
  const clWhy = (p: P) => (p === bad ? `${BAD_WHY}.` : decoyP.includes(p) ? `${label(p)}: ${DOC_WHY[p.role as Decoy]}.` : `${label(p)} is a core Windows process in its normal folder under its normal parent.`);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', BI], concept: 'false-positive-triage',
    prompt: `Classify each process using Exhibit A and the runbook in Exhibit ${BI}.`, choices: CLASS,
    rows: o.shuffle(clRows).map((p, i) => ({ id: `row-${i}`, label: label(p), correct: clOf(p), why: clWhy(p) })),
    reason: 'A runbook entry covers a parent, a child and a target; a documented tool aimed at anything else is outside its entry, and a process no entry covers is the finding.',
    takeaway: 'Documented means the same parent, child and target as the entry.',
    hints: [`Match parent and child with Exhibit ${BI}.`, 'Then check the target in the command line.'],
    evidence: [ev('A', aL((p) => clRows.includes(p))), ...(clRows.flatMap(flagRef).length ? [ev(BI, [...new Set(clRows.flatMap(flagRef))])] : [])], plausible: ['c-doc'] }, o));

  // 6. disposition
  const d = bestDisposition(NEXT.map((x) => x.id), { benign });
  tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication', rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
    prompt: `Use Exhibit A and Exhibit ${BI}. What should the analyst do with these alerts?`,
    options: o.shuffle([NEXT.find((x) => x.id === d.best)!, ...o.shuffle(NEXT.filter((x) => x.id !== d.best))].slice(0, nOpts).map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) }))), correct: `n-${d.best}`,
    reason: benign ? `Every flagged process (${docNames}) is covered by a runbook entry within its scope, so the alerts are closed as false positives with the entries cited, and the alert is tuned for those entries only.` : `${BAD_WHY}. The others (${docNames}) are documented, but one unexplained malicious process is an incident: isolate the server through the EDR agent so memory is kept for analysis.`,
    takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'Isolate, keep memory, then investigate.',
    hints: [`Decide first whether Exhibit ${BI} covers every flagged process.`, 'Which option follows the triage rules for that verdict?'],
    evidence: bad ? [ev('A', aL((p) => p === bad)), ev(BI, [...flagRef(bad), ...decoyP.flatMap(flagRef)])] : [ev('A', aL((p) => decoyP.includes(p))), ev(BI, decoyP.flatMap(flagRef))],
    plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));

  // 7. follow-up
  const iKey: ImpactId = fa.tech ?? 'none';
  const iWhy: Record<ImpactId, string> = {
    masq: iKey === 'masq' ? 'Correct: the fake binary is the sample; its hash shows where else it runs.' : 'No fake system binary exists here.',
    dump: iKey === 'dump' ? 'Correct: credentials cached in LSASS must be treated as stolen, so they need resetting.' : 'Nothing read LSASS memory here.',
    webshell: iKey === 'webshell' ? 'Correct: the shell lives in the web application, so it must be found and the upload path closed.' : 'The web worker started no shell.',
    none: iKey === 'none' ? 'Correct (BN-1): the alerts are explained, so the follow-up is recording the evidence.' : 'One flagged process is malicious, so recording is not enough.',
    reboot: 'Rebooting destroys memory evidence and removes nothing that started the processes.',
    sccm: 'The SCCM client is documented tooling; removing it breaks inventory and fixes nothing.',
  };
  tasks.push(single({ ...tag, id: 'impact', exhibitRefs: ['A', CI], concept: 'process-tree', prompt: 'Which follow-up matters most for this finding?',
    options: o.shuffle([iKey, ...o.shuffle((Object.keys(IMPACT) as ImpactId[]).filter((x) => x !== iKey))].slice(0, nOpts).map((x) => ({ id: `i-${x}`, text: IMPACT[x], why: iWhy[x] }))), correct: `i-${iKey}`,
    reason: `The technique decides the follow-up: ${iWhy[iKey].replace(/^Correct( \(BN-1\))?: /, '')} ${bad ? `The finding is ${label(bad)}.${wsNote}` : `The flagged processes were ${docNames}.`}`,
    takeaway: 'The technique decides the follow-up.',
    hints: ['What did the flagged process gain or leave behind?', `Which event in Exhibit ${CI} shows it?`],
    evidence: bad ? [ev('A', aL((p) => p === bad)), ev(CI, badEv.slice(-1))] : [ev(CI, cL((e) => e.what === 'follow').slice(0, 2))], plausible: ['i-reboot'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'win-proc', title: ph.pick(['Process tree review', 'Flagged processes on a server', 'EDR process alert triage', 'What is running on the web server?']),
    intro: ph.pick([`EDR raised several process alerts on ${fa.host}.`, `An analyst pulled a process snapshot from ${fa.host} after a burst of alerts.`, `Threat hunting for abnormal parent-child pairs flagged processes on ${fa.host}.`]),
    context: ph.pick([`${fa.org} runs its customer portal on IIS and manages servers with SCCM and nightly backups. Exhibit ${BI} is the authoritative runbook of approved tooling.`, `${fa.org} lets admins run Sysinternals tools under change control; Exhibit ${BI} is the complete runbook of approved tooling.`]),
    variant: `${fa.tech ?? 'benign'}${kind === 'scope' ? '-scope' : kind === 'gap' ? '-gap' : ''}`, artifacts: arts, tasks,
    walkthrough: [
      { text: `Find each flagged PID from Exhibit ${CI} in Exhibit A, with its parent, path and command line.` },
      { text: `Match each against the runbook in Exhibit ${BI}: parent, child, target and approval.`, evidenceRefs: [ev(BI, [...new Set(decoyP.flatMap(flagRef))])] },
      bad ? { text: `${label(bad)} is the finding: ${BAD_WHY}.`, evidenceRefs: [ev('A', aL((p) => p === bad))] } : { text: 'Every flagged process is documented and in scope: close as false positives and tune narrowly (BN-1, BN-2).' },
      ...(gap ? [{ text: 'Its parent has exited and the EDR dropped events at its start: what started it is unknown (AN-1).' }] : []),
      { text: 'Common traps: trusting a tool because it is documented without checking its target, and flagging documented tooling because it runs PowerShell or cmd.exe.' },
    ],
    meta: { falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], decoyP.length)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gap ? 'gap' : undefined,
      verdict: benign ? 'Every flagged process is documented tooling used against its approved target inside its approval.' : undefined },
    fingerprint: [`win-proc:${kind}`, fa.host, fa.tech ?? 'none', String(bad?.pid ?? 0)],
  };
}

function solve(seg: SolverView): SolverResult {
  const keys: SolverResult['keys'] = {};
  const problems: string[] = [];
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('PPID'));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Approved target'));
  const C = seg.artifacts.find((a) => a.lines.some((l) => / ALERT "/.test(l)));
  if (!A || !B || !C) return { keys, problems: ['missing exhibits'] };
  const rb = B.lines.slice(2).map(cells).filter((c) => c.length >= 4);
  if (!rb.length) return { keys, problems: [`Exhibit ${B.id} has no rows`] };
  const rows = A.lines.slice(2).map(cells).map((c) => ({ pid: Number(c[0]), ppid: Number(c[1]), user: c[2], started: c[3], image: c[4], cmd: c[5] ?? '' }));
  const byPid = new Map(rows.map((x) => [x.pid, x]));
  const nm = (x?: { image: string }) => x?.image.split('\\').pop() ?? '';
  const lsass = rows.find((x) => nm(x) === 'lsass.exe' && /System32/i.test(x.image));
  const flaggedPids = [...new Set(C.lines.flatMap((l) => { const m = / ALERT ".*" pid=(\d+)/.exec(l); return m ? [Number(m[1])] : []; }))];
  const entryFor = (x: (typeof rows)[number]) => rb.find((c) => c[1] === nm(x) && nm(byPid.get(x.ppid)) === c[0].split(' ')[0] && !/retired/.test(c[3]));
  type Cls = 'c-bad' | 'c-scope' | 'c-doc' | 'c-sys';
  const classify = (x: (typeof rows)[number]): { cls: Cls; tech?: Tech } => {
    const name = nm(x);
    if (['svchost.exe', 'lsass.exe', 'services.exe'].includes(name) && !x.image.toLowerCase().startsWith('c:\\windows\\system32\\')) return { cls: 'c-bad', tech: 'masq' };
    const dumpsLsass = !!lsass && /MiniDump|-ma /.test(x.cmd) && new RegExp(`\\b${lsass.pid}\\b`).test(x.cmd);
    const e = entryFor(x);
    if (dumpsLsass) return { cls: e ? 'c-scope' : 'c-bad', tech: 'dump' };
    if (nm(byPid.get(x.ppid)) === 'w3wp.exe' && /cmd\.exe|powershell\.exe/.test(name)) return { cls: 'c-bad', tech: 'webshell' };
    if (e) {
      // The target: procdump's PID must be the Portal app pool; scripts must be the one named.
      const tgtOk = /w3wp/.test(e[2]) ? (() => { const m = /-ma (\d+)/.exec(x.cmd); return !!m && nm(byPid.get(Number(m[1]))) === 'w3wp.exe'; })() : e[2].startsWith('C:\\') ? x.cmd.includes(e[2]) : /-Scan/.test(e[2]) ? / -Scan\b/.test(x.cmd) : true;
      const w = /(\d{4}-\d\d-\d\d) to (\d{4}-\d\d-\d\d)/.exec(e[3]);
      const inWin = !w || (x.started.slice(0, 10) >= w[1] && x.started.slice(0, 10) <= w[2]);
      return { cls: tgtOk && inWin ? 'c-doc' : 'c-scope' };
    }
    if (flaggedPids.includes(x.pid)) return { cls: 'c-bad' };
    return { cls: 'c-sys' };
  };
  const flagged = flaggedPids.map((p) => byPid.get(p)).filter((x): x is NonNullable<typeof x> => !!x);
  if (flagged.length !== flaggedPids.length) problems.push('a flagged PID is not in the process list');
  const bad = flagged.filter((x) => classify(x).cls !== 'c-doc');
  if (bad.length > 1) return { keys, problems: [`expected at most one malicious process, found ${bad.length}`] };
  const b = bad[0];
  const tech: Tech | undefined = b ? classify(b).tech : undefined;
  const benign = !b;
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = optionByText(task, text); if (op) keys[id] = { ids: [op] }; else problems.push(`${id}: no option "${text}"`); };
  const label = (x: { pid: number; image: string }) => `PID ${x.pid} ${nm(x)}`;
  byText('verdict', b ? label(b) : 'None of them');
  byText('technique', TECHNIQUE[tech ?? 'none']);
  byText('impact', IMPACT[tech ?? 'none']);
  const pa = t('parents');
  if (pa) keys.parents = { rows: Object.fromEntries((pa.rows ?? []).map((row) => {
    const normal = rows.find((x) => nm(x) === row.label && x.image.toLowerCase().startsWith('c:\\windows\\system32\\') && byPid.has(x.ppid));
    return [row.id, normal ? choiceByLabel(pa, nm(byPid.get(normal.ppid))) ?? '?' : '?'];
  })) };
  const cl = t('class');
  if (cl) keys.class = { rows: Object.fromEntries((cl.rows ?? []).map((row) => {
    const x = byPid.get(Number(row.label.split(' ')[1]));
    return [row.id, x ? choiceByLabel(cl, CLASS.find((c) => c.id === classify(x).cls)!.text) ?? '?' : '?'];
  })) };
  const next = t('next');
  if (next) {
    const acts = next.options.map((x) => ({ id: x.id, a: classifyTriage(x.text) }));
    if (acts.some((x) => !x.a)) problems.push('next: an option does not read as a disposition');
    const dd = bestDisposition(acts.flatMap((x) => (x.a ? [x.a] : [])), { benign });
    const hit = acts.filter((x) => x.a === dd.best);
    if (hit.length === 1) keys.next = { ids: [hit[0].id] }; else problems.push('next: rules do not give exactly one answer');
  }
  if (t('gap')) {
    // AN-1: a parent that has exited and no creation event for the process leave its origin unknown.
    const created = b && C.lines.some((l) => new RegExp(`ProcessCreate pid=${b.pid}\\b`).test(l));
    if (b && !byPid.has(b.ppid) && !created && C.lines.some((l) => /events dropped/.test(l))) byText('gap', GAP_TEXT.unknown);
    else problems.push('gap: the origin is recorded');
  }
  return { keys, problems };
}

export const procTree: PbqTemplate<Facts> = {
  id: 'win-proc', version: 6, topic: 'windows', domain: 'Security Operations', name: 'Process tree triage: malicious, out of scope or documented tooling',
  concepts: ['process-tree', 'false-positive-triage', 'alert-tuning', 'containment-vs-eradication', 'collection-gap'],
  variants: ['masq', 'dump', 'webshell', 'dump-scope', 'benign', 'masq-gap', 'dump-gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
