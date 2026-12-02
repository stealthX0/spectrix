/**
 * Windows 3: process tree anomalies in an EDR process list. One of: a masquerading svchost.exe (wrong folder and
 * parent), LSASS credential dumping via comsvcs.dll MiniDump, or a web shell (w3wp.exe spawning cmd.exe). Documented
 * admin tooling that looks similar is the false-positive pool. Also normal parent-child pairs, impact and containment.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { distinct, username } from '../../engines/pools';
import { drawBaseTime, iso, MIN, SEC } from '../../engines/time';
import { bestContainment, classifyAction, type ActionId } from '../../rules/ir';
import { choiceByLabel, optionByText } from '../../solverView';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, multi, rowsTask, single } from '../helpers';

type Kind = 'masq' | 'dump' | 'webshell';
type Decoy = 'procdump' | 'sccm' | 'backup';
interface Facts { host: string; kind: Kind; user: string; admin: string; decoys: Decoy[]; pids: number[]; base: number; offset: number; level: Level; org: string; ticket: number; parents: string[] }

const S32 = 'C:\\Windows\\System32';
const NORMAL_PARENT: Record<string, string> = { 'svchost.exe': 'services.exe', 'lsass.exe': 'wininit.exe', 'services.exe': 'wininit.exe', 'taskhostw.exe': 'svchost.exe' };

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const names = distinct(2, () => username(f));
  return {
    host: `SRV-${f.pick(['WEB', 'APP', 'IIS', 'PORTAL'])}-${String(f.int(1, 12)).padStart(2, '0')}`, kind: f.pick<Kind>(['masq', 'dump', 'webshell']),
    user: core?.users[0].name ?? names[0], admin: names[1], decoys: f.sample<Decoy>(['procdump', 'sccm', 'backup'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]))),
    pids: distinct(30, () => f.int(300, 9900)), base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120, -300, 330]) : 0, level,
    org: core?.org ?? f.pick(['Larkspur County Services', 'Arcadia Software', 'Hollis Manufacturing', 'Northwind Health']), ticket: f.int(1000, 9999),
    parents: f.shuffle(['svchost.exe', 'lsass.exe', 'services.exe', 'taskhostw.exe']),
  };
}

/** Option wording per technique and its follow-up; the solver reads the same table (an analyst's naming of the behaviour). */
const TECHNIQUE: Record<Kind, string> = { masq: 'Masquerading as a system process', dump: 'OS credential dumping from LSASS', webshell: 'Server-side web shell' };
const IMPACT: Record<Kind, string> = { masq: 'Collect the fake binary and hunt for its hash on other hosts', dump: 'Reset passwords of every account that logged on to this server', webshell: 'Find and remove the script in the web root; review uploads' };

interface P { pid: number; ppid: number; user: string; image: string; cmd: string; t: number; role: string }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const pid = [...fa.pids];
  const take = () => pid.shift()!;
  const boot = fa.base - n.int(2, 9) * 86_400_000;
  const P: P[] = [];
  const add = (ppid: number, user: string, image: string, cmd: string, t: number, role = 'base') => { const p = { pid: take(), ppid, user, image, cmd, t, role }; P.push(p); return p; };
  add(4, 'SYSTEM', `${S32}\\smss.exe`, 'smss.exe', boot);
  // wininit.exe (session 0) and winlogon.exe (session 1) are each started by a child smss.exe instance that then exits, so
  // their PPIDs point at processes that are no longer in the list (SANS "Hunt Evil"). At most 25 PIDs are taken (indexes
  // 0-24), so fa.pids[26] to fa.pids[29] are never live.
  const wininit = add(fa.pids[27], 'SYSTEM', `${S32}\\wininit.exe`, 'wininit.exe', boot + 2 * SEC);
  add(fa.pids[28], 'SYSTEM', `${S32}\\winlogon.exe`, 'winlogon.exe', boot + 2 * SEC);
  const services = add(wininit.pid, 'SYSTEM', `${S32}\\services.exe`, 'services.exe', boot + 3 * SEC);
  const lsass = add(wininit.pid, 'SYSTEM', `${S32}\\lsass.exe`, 'lsass.exe', boot + 3 * SEC);
  const svc1 = add(services.pid, 'SYSTEM', `${S32}\\svchost.exe`, 'svchost.exe -k netsvcs -p', boot + 5 * SEC);
  add(services.pid, 'NETWORK SERVICE', `${S32}\\svchost.exe`, 'svchost.exe -k NetworkService -p', boot + 6 * SEC);
  // The admin's interactive session: explorer.exe and that session's taskhostw.exe start at logon, and everything the
  // admin launched (tools, decoys, noise) starts after it, never before its parent.
  const logon = fa.base - n.int(60, 180) * MIN - n.int(0, 59) * SEC;
  add(svc1.pid, fa.admin, `${S32}\\taskhostw.exe`, 'taskhostw.exe', logon + n.int(4, 20) * SEC);
  const was = add(services.pid, 'SYSTEM', `${S32}\\svchost.exe`, 'svchost.exe -k iissvcs', boot + 8 * SEC);
  const w3wp = add(was.pid, 'IIS APPPOOL\\Portal', `${S32}\\inetsrv\\w3wp.exe`, 'w3wp.exe -ap "Portal"', boot + 60 * SEC);
  const explorer = add(fa.pids[29], fa.admin, 'C:\\Windows\\explorer.exe', 'explorer.exe', logon);
  const t0 = fa.base;
  let bad: P;
  // The attacker works in fa.user's own (RDP) session: a child process runs as the same user as its explorer.exe. Its
  // PPID points at that session's exited userinit.exe (fa.pids[26] is never live, see above).
  const userExplorer = fa.kind === 'webshell' ? explorer : add(fa.pids[26], fa.user, 'C:\\Windows\\explorer.exe', 'explorer.exe', t0 - n.int(10, 50) * MIN - n.int(0, 59) * SEC);
  if (fa.kind === 'masq') bad = add(userExplorer.pid, fa.user, `C:\\Users\\${fa.user}\\AppData\\Roaming\\svchost.exe`, 'svchost.exe', t0, 'bad');
  else if (fa.kind === 'dump') {
    const ps = add(userExplorer.pid, fa.user, `${S32}\\WindowsPowerShell\\v1.0\\powershell.exe`, 'powershell.exe -nop', t0 - n.int(1, 4) * MIN - n.int(0, 59) * SEC, 'bad-parent');
    bad = add(ps.pid, fa.user, `${S32}\\rundll32.exe`, `rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump ${lsass.pid} C:\\Windows\\Temp\\d.dmp full`, t0, 'bad');
  } else bad = add(w3wp.pid, 'IIS APPPOOL\\Portal', `${S32}\\cmd.exe`, 'cmd.exe /c whoami & net localgroup administrators', t0, 'bad');
  const at = () => logon + n.int(60, Math.floor((t0 - logon) / SEC) + 1800) * SEC;
  let ccm: P | undefined; let bk: P | undefined;
  if (fa.decoys.includes('procdump')) add(explorer.pid, fa.admin, 'C:\\Tools\\Sysinternals\\procdump64.exe', `procdump64.exe -ma ${w3wp.pid} C:\\Dumps\\portal.dmp`, at(), 'procdump');
  if (fa.decoys.includes('sccm')) { ccm = add(services.pid, 'SYSTEM', 'C:\\Windows\\CCM\\CcmExec.exe', 'CcmExec.exe', boot + 20 * SEC); add(ccm.pid, 'SYSTEM', `${S32}\\WindowsPowerShell\\v1.0\\powershell.exe`, 'powershell.exe -ExecutionPolicy Bypass -File C:\\Windows\\CCM\\SystemTemp\\inventory.ps1', at(), 'sccm'); }
  if (fa.decoys.includes('backup')) { bk = add(services.pid, 'SYSTEM', 'C:\\Program Files\\BackupCo\\bkagent.exe', 'bkagent.exe', boot + 25 * SEC); add(bk.pid, 'SYSTEM', `${S32}\\cmd.exe`, 'cmd.exe /c C:\\Scripts\\pre-backup.cmd', at(), 'backup'); }
  const nNoise = Math.max(1, Math.min(level === 3 ? 6 : 4, n.int(k.noise[0], k.noise[1]) - 3));
  for (let i = 0; i < nNoise; i++) {
    const c = n.pick(['notepad.exe', 'mmc.exe', 'msedge.exe', 'Taskmgr.exe']);
    add(explorer.pid, fa.admin, c === 'msedge.exe' ? 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' : `${S32}\\${c}`, c, at(), 'noise');
  }
  const rows = o.shuffle(P).sort((a, b) => a.pid - b.pid);
  const stamp = (t: number) => (fa.offset ? iso(t, fa.offset) : iso(t));
  const A = { id: 'A', kind: 'table' as const, title: fa.offset ? `Process list from ${fa.host} (start times in host local time, offset shown)` : `Process list from ${fa.host} (start times UTC)`, source: 'EDR process snapshot', ordered: false,
    lines: table(['PID', 'PPID', 'User', 'Started', 'Image', 'CommandLine'], rows.map((p) => [String(p.pid), String(p.ppid), p.user, stamp(p.t), p.image, p.cmd])) };
  const B = { id: 'B', kind: 'table' as const, title: 'Documented administrative tooling', source: 'Server operations runbook', ordered: false, lines: table(['Parent', 'Child', 'Purpose'], [
    ['explorer.exe (admins)', 'procdump64.exe', `Crash dumps of the Portal app pool for the vendor (CHG-${fa.ticket})`],
    ['CcmExec.exe', 'powershell.exe', 'SCCM hardware and software inventory script'],
    ['bkagent.exe', 'cmd.exe', 'Pre-backup script that quiesces the database'],
  ]) };
  const aL = (pred: (p: P) => boolean) => rows.flatMap((p, i) => (pred(p) ? [i + 3] : []));
  const name = (p: P) => p.image.split('\\').pop()!;
  const label = (p: P) => `PID ${p.pid} ${name(p)}`;
  const tag = { topic: 'windows' as const };
  const tasks = [];
  const decoyRows = P.filter((p) => fa.decoys.includes(p.role as Decoy));
  const normalSvc = P.find((p) => p.cmd.startsWith('svchost.exe -k netsvcs'))!;
  const KIND_NAME: Record<Kind, string> = { masq: 'a masquerading svchost.exe', dump: 'an LSASS credential dump', webshell: 'a web shell under w3wp.exe' };
  const DECOY_NAME: Record<Decoy, string> = { procdump: 'procdump of the app pool', sccm: 'the SCCM inventory script', backup: 'the pre-backup script' };

  tasks.push(single({ ...tag, id: 'process', exhibitRefs: ['A', 'B'], concept: 'process-tree', prompt: 'Which process is malicious?',
    options: [
      { id: 'p-bad', text: label(bad), why: `Correct: ${fa.kind === 'masq' ? `svchost.exe running from ${fa.user}’s AppData with explorer.exe as parent; the real one lives in System32 under services.exe` : fa.kind === 'dump' ? `rundll32 calls comsvcs.dll MiniDump on PID ${lsass.pid}, which is lsass.exe: a credential dump` : 'cmd.exe started by the IIS worker process w3wp.exe running recon commands: a web shell'}.` },
      ...decoyRows.slice(0, 2).map((p) => ({ id: `p-${p.role}`, text: label(p), why: `${label(p)} matches documented tooling in Exhibit B (${p.role === 'procdump' ? 'vendor crash dumps of the app pool, not LSASS' : p.role === 'sccm' ? 'the SCCM inventory script' : 'the pre-backup script'}).` })),
      { id: 'p-svc', text: label(normalSvc), why: 'This svchost.exe runs from System32 under services.exe with a -k service group: normal.' },
      ...(decoyRows.length < 2 ? [{ id: 'p-lsass', text: label(lsass), why: 'This is the genuine lsass.exe: System32, parent wininit.exe.' }] : []),
    ], correct: 'p-bad',
    reason: fa.kind === 'masq' ? 'Masquerading binaries copy a system name but not its location or parent. A genuine svchost.exe runs from System32 as a child of services.exe and carries a -k group.' : fa.kind === 'dump' ? 'comsvcs.dll MiniDump against the LSASS PID writes LSASS memory, including the credential material it holds, to a file. Legitimate administration rarely does this from an interactive PowerShell, and nothing in Exhibit B covers it.' : 'An IIS worker process rarely has a legitimate reason to start a shell. cmd.exe under w3wp.exe running whoami and group lookups is a web shell executing an attacker’s commands.',
    takeaway: 'Check image path, parent and command line against what is normal.',
    hints: ['For each suspicious row, find its parent by PPID.', 'Compare the path and parent with the normal instances of the same program.'],
    evidence: [ev('A', aL((p) => p.role === 'bad' || p.role === 'bad-parent'))], plausible: decoyRows.length ? [`p-${decoyRows[0].role}`] : ['p-svc'] }, o));

  tasks.push(single({ ...tag, id: 'technique', exhibitRefs: ['A'], concept: 'process-tree', prompt: 'Which technique does the malicious process show?',
    options: [
      { id: 'k-masq', text: TECHNIQUE.masq, why: fa.kind === 'masq' ? 'Correct: a system binary name in the wrong folder with the wrong parent.' : 'No process uses a system name from the wrong folder.' },
      { id: 'k-dump', text: TECHNIQUE.dump, why: fa.kind === 'dump' ? 'Correct: MiniDump of the LSASS PID copies credential material to disk.' : 'Nothing reads LSASS memory here.' },
      { id: 'k-webshell', text: TECHNIQUE.webshell, why: fa.kind === 'webshell' ? 'Correct: the web server worker spawns a shell that runs commands.' : 'The web worker process has no unexpected children.' },
      { id: 'k-inject', text: 'Injection into explorer.exe', why: 'There is no sign of code injected into explorer.exe in a process list like this.' },
    ], correct: `k-${fa.kind}`,
    reason: fa.kind === 'masq' ? 'The name is legitimate but the folder and parent are not: masquerading.' : fa.kind === 'dump' ? 'Dumping LSASS memory to collect hashes and tickets is OS credential dumping.' : 'A shell under the web server process means commands arrive through the web application: a web shell.',
    takeaway: 'Name the technique from what the process does, not from its name.',
    hints: ['What does the command line or location tell you?', 'Who is the parent?'],
    evidence: [ev('A', aL((p) => p.role === 'bad'))], plausible: [fa.kind === 'dump' ? 'k-masq' : 'k-dump'] }, o));

  const pChoices = ['services.exe', 'wininit.exe', 'smss.exe', 'svchost.exe', 'explorer.exe'].map((x) => ({ id: `pp-${x}`, text: x }));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'parents', exhibitRefs: ['A'], concept: 'process-tree', prompt: 'Using the normal instances in Exhibit A, choose the expected parent of each process.', choices: pChoices,
    rows: fa.parents.map((c, i) => ({ id: `pr-${i}`, label: c, correct: `pp-${NORMAL_PARENT[c]}`, why: `${c} is normally started by ${NORMAL_PARENT[c]}; any other parent deserves a look.` })),
    reason: 'Core Windows processes have fixed parents: wininit.exe starts services.exe and lsass.exe, services.exe starts svchost.exe, and the Task Scheduler svchost.exe starts taskhostw.exe. wininit.exe and winlogon.exe come from smss.exe instances that exit, so their PPIDs match nothing. Knowing this makes a wrong parent stand out.',
    takeaway: 'Know the normal Windows process tree.',
    hints: ['Follow each PPID to the matching PID.', 'Use the instances that run from System32.'],
    evidence: [ev('A', aL((p) => p.role === 'base'))], plausible: ['pp-explorer.exe'] }, o));

  // Fillers are real rows of Exhibit A that no runbook entry covers (the attacker's PowerShell parent when there is one,
  // then genuine system processes), so no option can be ruled out just because its PID is missing.
  const parentPs = P.find((p) => p.role === 'bad-parent');
  const fillers = [...(parentPs ? [{ p: parentPs, why: `${label(parentPs)} is PowerShell started by ${fa.user} from explorer.exe; no runbook entry covers an interactive PowerShell, and it launched the LSASS dump.` }] : []),
    { p: normalSvc, why: `${label(normalSvc)} is a genuine Windows service host (System32, parent services.exe), not administrative tooling from Exhibit B.` },
    { p: lsass, why: `${label(lsass)} is the genuine lsass.exe (System32, parent wininit.exe), not administrative tooling from Exhibit B.` }];
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', 'B'], concept: 'false-positive-triage', prompt: `EDR also flagged other processes. Which are documented tooling? Select ${fa.decoys.length}.`,
    options: [
      ...decoyRows.map((p) => ({ id: `b-${p.role}`, text: label(p), why: `Correct: ${label(p)} and its parent match a documented entry in Exhibit B.` + (p.role === 'procdump' ? ' It dumps the app pool, not LSASS.' : '') })),
      { id: 'b-bad', text: label(bad), why: 'Nothing in Exhibit B explains this process; it is the malicious one.' },
      ...fillers.slice(0, 3 - fa.decoys.length).map((x, i) => ({ id: `b-x${i}`, text: label(x.p), why: x.why })),
    ], correct: decoyRows.map((p) => `b-${p.role}`),
    reason: 'Dump tools, PowerShell with -ExecutionPolicy Bypass and cmd.exe children all trigger EDR rules. When the parent, child and target match documented tooling, the alert is a false positive.',
    takeaway: 'Match parent, child and target with documented tooling.',
    hints: ['Look up each process’s parent by PPID.', 'Compare the pair with Exhibit B.'],
    evidence: [ev('A', aL((p) => fa.decoys.includes(p.role as Decoy)))], plausible: ['b-bad'] }, o));

  const imp = IMPACT;
  const impWhy: Record<Kind, string> = { masq: 'the fake binary is the sample: its hash and location tell you where else it runs', dump: 'credentials cached in LSASS must be considered stolen, so they need resetting', webshell: 'the shell lives in the web application, so it must be found and the upload path closed' };
  tasks.push(single({ ...tag, id: 'impact', exhibitRefs: ['A'], concept: 'process-tree', prompt: 'Which follow-up matters most for this finding?',
    options: [
      ...(['masq', 'dump', 'webshell'] as Kind[]).map((x) => ({ id: `i-${x}`, text: imp[x], why: x === fa.kind ? `Correct: ${impWhy[x]}.` : x === 'masq' ? 'That follow-up suits a masquerading binary, and no fake system binary exists here.' : x === 'dump' ? 'That follow-up suits a credential dump, but nothing read LSASS memory here.' : 'That follow-up suits a web shell, but the web worker process started nothing unusual.' })),
      { id: 'i-reboot', text: 'Reboot the server to clear the process from memory', why: 'Rebooting destroys memory evidence and does not remove whatever started the process.' },
    ], correct: `i-${fa.kind}`,
    reason: `Each technique has its own consequence: ${impWhy[fa.kind]}.`,
    takeaway: 'The technique decides the follow-up.',
    hints: ['What did the attacker gain or leave behind?', 'Which option addresses that directly?'],
    evidence: [ev('A', aL((p) => p.role === 'bad'))], plausible: ['i-reboot'] }, o));

  const cand: ActionId[] = ['isolate', 'poweroff', 'reimage', 'monitor'];
  const v = bestContainment(cand, { activeThreat: true });
  const txt: Record<string, string> = { isolate: `Isolate ${fa.host} with the EDR agent`, poweroff: `Power off ${fa.host} at once`, reimage: `Rebuild ${fa.host} from the gold image now`, monitor: `Keep watching ${fa.host} until the weekend` };
  const cw: Record<string, string> = { isolate: 'Correct: cuts the attacker off and keeps memory for analysis (IR-1, IR-3).', poweroff: 'Violates IR-3: memory, including the malicious process and its network connections, is lost.', reimage: 'Violates IR-3: evidence is wiped before scoping.', monitor: 'Violates IR-4: the attacker is active on the host now.' };
  tasks.push(single({ ...tag, id: 'respond', exhibitRefs: ['A'], domain: 'Incident Response and Management', concept: 'containment-vs-eradication', prompt: 'What should happen first?',
    options: cand.map((c) => ({ id: `r-${c}`, text: txt[c], why: cw[c] })), correct: `r-${v.best}`, rules: ['IR-1', 'IR-3', 'IR-4'],
    reason: 'Network isolation through the EDR agent stops the attacker while the host keeps running, so memory can still be captured for analysis.',
    takeaway: 'Isolate, keep memory, then investigate.',
    hints: ['Which option keeps volatile evidence?', 'Is the attacker still active?'],
    evidence: [ev('A', aL((p) => p.role === 'bad'))], plausible: ['r-reimage'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'win-proc', title: ph.pick(['Process tree review', 'Suspicious process on a server', 'EDR process snapshot triage', 'What is running on the web server?']),
    intro: ph.pick([`EDR raised several process alerts on ${fa.host}.`, `An analyst pulled a process snapshot from ${fa.host} after an alert.`, `Threat hunting for abnormal parent-child pairs started with ${fa.host}.`, `The vendor asked for a crash dump from ${fa.host} this week, and alerts followed.`]),
    context: ph.pick([`${fa.org} runs its customer portal on IIS.`, `${fa.org} manages servers with SCCM and nightly backups.`, `${fa.org} lets admins run Sysinternals tools under change control.`]),
    variant: fa.kind, artifacts: [A, B], tasks,
    walkthrough: [
      { text: 'For each flagged process, find the parent by PPID and compare path and parent with the normal instances.', evidenceRefs: [ev('A', aL((p) => p.role === 'base'))] },
      { text: `Rule out documented tooling with Exhibit B (${fa.decoys.map((d) => DECOY_NAME[d]).join(', ')}).` },
      { text: `${label(bad)} is the anomaly: ${KIND_NAME[fa.kind]}.`, evidenceRefs: [ev('A', aL((p) => p.role === 'bad'))] },
      { text: fa.decoys.includes('procdump') ? 'Candidates lose points by treating procdump of the app pool as an LSASS dump.' : 'Candidates lose points by flagging documented tooling just because it runs PowerShell or cmd.exe.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: fa.offset !== 0 },
    fingerprint: ['win-proc', fa.host, fa.kind, String(bad.pid)],
  };
}

function solve(seg: SolverView): SolverResult {
  const [A, B] = seg.artifacts;
  const rows = A.lines.slice(2).map(cells).map((c) => ({ pid: Number(c[0]), ppid: Number(c[1]), image: c[4], cmd: c[5] ?? '' }));
  const byPid = new Map(rows.map((x) => [x.pid, x]));
  const nm = (x?: { image: string }) => x?.image.split('\\').pop() ?? '';
  const lsass = rows.find((x) => nm(x) === 'lsass.exe' && /System32/i.test(x.image));
  const bad: { pid: number; kind: Kind }[] = [];
  for (const x of rows) {
    const name = nm(x);
    if (['svchost.exe', 'lsass.exe', 'services.exe'].includes(name) && !x.image.toLowerCase().startsWith('c:\\windows\\system32\\')) bad.push({ pid: x.pid, kind: 'masq' });
    else if (lsass && /MiniDump|-ma/.test(x.cmd) && new RegExp(`\\b${lsass.pid}\\b`).test(x.cmd)) bad.push({ pid: x.pid, kind: 'dump' });
    else if (nm(byPid.get(x.ppid)) === 'w3wp.exe' && /cmd\.exe|powershell\.exe/.test(name)) bad.push({ pid: x.pid, kind: 'webshell' });
  }
  if (bad.length !== 1) return { keys: {}, problems: [`expected one bad process, found ${bad.length}`] };
  const docs = B.lines.slice(2).map(cells).map((c) => [c[0].split(' ')[0], c[1]]);
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const pidOf = (text: string) => Number(text.split(' ')[1]);
  const pr = t('process'); if (pr) keys.process = { ids: [pr.options.find((op) => pidOf(op.text) === bad[0].pid)!.id] };
  const tech = t('technique'); if (tech) keys.technique = { ids: [optionByText(tech, TECHNIQUE[bad[0].kind])!] };
  const pa = t('parents');
  if (pa) keys.parents = { rows: Object.fromEntries((pa.rows ?? []).map((row) => {
    const normal = rows.find((x) => nm(x) === row.label && x.image.toLowerCase().startsWith('c:\\windows\\system32\\') && byPid.has(x.ppid));
    return [row.id, choiceByLabel(pa, nm(byPid.get(normal!.ppid)))!];
  })) };
  const be = t('benign');
  if (be) keys.benign = { ids: be.options.filter((op) => { const x = byPid.get(pidOf(op.text)); return !!x && nm(x) === op.text.split(' ')[2] && docs.some(([par, ch]) => ch === nm(x) && nm(byPid.get(x.ppid)) === par); }).map((op) => op.id) };
  const im = t('impact'); if (im) keys.impact = { ids: [optionByText(im, IMPACT[bad[0].kind])!] };
  const rt = t('respond');
  if (rt) {
    // Read each option's wording as an IR action and apply the containment rules (IR-1, IR-3, IR-4) to it.
    const acts = rt.options.map((op) => ({ id: op.id, a: classifyAction(op.text) }));
    if (acts.some((x) => !x.a)) return { keys, problems: ['respond: an option does not read as a known action'] };
    const v = bestContainment(acts.map((x) => x.a!), { activeThreat: true });
    const hit = acts.filter((x) => x.a === v.best);
    if (hit.length === 1) keys.respond = { ids: [hit[0].id] };
  }
  return { keys, problems: [] };
}

export const procTree: PbqTemplate<Facts> = {
  id: 'win-proc', version: 5, topic: 'windows', domain: 'Security Operations', name: 'Process tree anomalies',
  concepts: ['process-tree', 'false-positive-triage', 'containment-vs-eradication'],
  variants: ['masq', 'dump', 'webshell'], provides: [], accepts: [],
  drawFacts, build, solve,
};
