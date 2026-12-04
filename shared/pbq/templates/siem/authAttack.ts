/**
 * SIEM 1: an authentication alert, three structures (review 3):
 *  - win: 4625/4624 brute force against a privileged or service account on an RDS host (EDR timeline, account register).
 *    Benign twin: a service account retrying with its old password during a documented password change.
 *    L3 messy: an EDR collection gap, or two explanations (stale credential or guessing) from the approved source.
 *  - vpn: password spray against the VPN gateway, then one success (VPN session log, remote-access register).
 *    Benign twin: the authorized spray test from the listed vendor address inside its engagement window.
 *  - mfa: MFA fatigue in IdP sign-in logs, then an approved push (mailbox audit, user directory).
 * The reference exhibit (account register, remote-access register or user directory) decides the verdict, the scope
 * statement, the source classification and the disposition: approved activity can look malicious, and an unapproved
 * source can look routine. Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { DOC_NETS, FIRST, LAST, PRIVATE_NETS, SERVICE_ACCOUNTS, distinct } from '../../engines/pools';
import { day, drawBaseTime, dt, hms, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Family = 'win' | 'vpn' | 'mfa';
type Kind = 'plain' | 'benign' | 'gap' | 'twoexp';
interface Who { ip: string; user: string; host?: string }
interface Win { start: number; end: number; id: string }

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; offset: number; target: string;
  alert: Who; /** W: the account's approved source; V: the listed test address; M: unused. */
  approved: Who;
  /** W: password-change window for the alert account (benign, or a near-miss from the wrong host); V: engagement window. */
  change?: Win; changeFor?: string; decoyChange?: Win & { acct: string };
  near: Who; typos: Who[]; admin: Who; normals: Who[]; tool: Who; others: string[]; sprayed: string[];
  /** V: the test vendor entry lists another address (near-miss), or there is no test entry at all. */
  vendorListed: boolean;
  /** L3 gap: the EDR sensor was offline from start to end; maintenance listed in Exhibit C or not. */
  gap?: { start: number; end: number; inGap: boolean; listed: boolean };
  threshold: number; windowMin: number;
}

const p2 = (n: number) => String(n).padStart(2, '0');
const hm = (t: number) => hms(t).slice(0, 5);
const winText = (w: Win) => `${day(w.start)} ${hm(w.start)}-${hm(w.end)} UTC`;
const daily = (a: string, b: string) => `daily ${a}-${b} UTC`;
const ORGS = ['Calder Freight', 'Hollis Manufacturing', 'Pinecrest University', 'Meridian Retail Group', 'Northwind Health', 'Arcadia Software'];
const user = (f: Rng) => `${f.pick(FIRST)}.${f.pick(LAST)}`;

/** Messy L3 mix and the benign share per level (benign is never drawn in a Mixed chain). */
function drawKind(f: Rng, family: Family, level: Level, core?: CoreFacts): Kind {
  if (core) return 'plain';
  const benignP = level === 3 ? 0.3 : level === 2 ? 0.16 : 0;
  if (family === 'vpn') return f.chance(benignP) ? 'benign' : 'plain';
  if (family !== 'win') return 'plain';
  if (level === 3) return f.weighted<Kind>([['benign', 0.3], ['gap', 0.3], ['twoexp', 0.22], ['plain', 0.18]]);
  return f.chance(benignP) ? 'benign' : 'plain';
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const family: Family = core ? f.pick<Family>(['vpn', 'mfa']) : f.weighted<Family>([['win', 0.45], ['vpn', 0.3], ['mfa', 0.25]]);
  const kind = drawKind(f, family, level, core);
  const net = core ? core.internalNet.replace(/\.0\/24$/, '') : f.pick(PRIVATE_NETS);
  const srvNet = f.pick(PRIVATE_NETS.filter((x) => x !== net));
  const ips = distinct(12, () => `${net}.${f.int(10, 250)}`).filter((x) => x !== core?.users[0].ip);
  const srvIps = distinct(5, () => `${srvNet}.${f.int(5, 60)}`);
  const nets = f.shuffle(DOC_NETS);
  const pubs = distinct(12, () => `${f.pick(nets)}.${f.int(2, 254)}`).filter((x) => x !== core?.actorIp && x !== core?.actorIp2);
  const names = distinct(16, () => user(f)).filter((u) => u !== core?.users[0].name);
  const base = core?.baseTime ?? drawBaseTime(f);
  const threshold = family === 'win' ? (level === 1 ? 8 : 10) : family === 'vpn' ? (level === 1 ? 6 : 8) : 5;
  const windowMin = family === 'mfa' ? 15 : family === 'vpn' ? 15 : 10;
  const org = core?.org ?? f.pick(ORGS);
  const common = { level, org, base, offset: level === 3 ? f.pick([120, -300, 60, 330, -240]) : 0, threshold, windowMin, kind, family };

  if (family === 'win') {
    const svc = f.sample(SERVICE_ACCOUNTS.filter((s) => s !== 'svc_scan'), 3);
    const adm = distinct(2, () => `${f.pick(FIRST)}_adm`);
    const jump = { host: `SRV-JMP-0${f.int(1, 4)}`, ip: srvIps[0] };
    const svcHost = `SRV-${f.pick(['BKP', 'APP', 'SQL', 'BAT'])}-0${f.int(1, 6)}`;
    // Alert account: a service account (always when benign or two explanations), otherwise a service or admin account.
    const acct = kind === 'benign' || kind === 'twoexp' || f.chance(0.5) ? svc[0] : adm[0];
    const approved: Who = acct === svc[0] ? { user: acct, host: svcHost, ip: srvIps[1] } : { user: acct, host: jump.host, ip: jump.ip };
    const ws = `WS-${f.pick(['FIN', 'OPS', 'ENG', 'HR', 'SAL'])}-${String(f.int(10, 120)).padStart(3, '0')}`;
    const alert: Who = kind === 'benign' || kind === 'twoexp' ? approved : f.chance(0.65) ? { user: acct, host: ws, ip: ips[0] } : { user: acct, ip: pubs[0] };
    const changeStart = base - f.int(4, 14) * MIN;
    const change: Win = { start: changeStart, end: changeStart + f.int(35, 50) * MIN, id: `CHG-${f.int(4100, 5899)}` };
    // Malicious: half the time a change for the same account is in progress (near-miss from the wrong host).
    const changeFor = kind === 'benign' || (kind !== 'twoexp' && acct === svc[0] && f.chance(0.5)) ? acct : undefined;
    const ds = base - f.int(70, 150) * MIN;
    const decoyChange = { start: ds, end: ds + f.int(30, 45) * MIN, id: `CHG-${f.int(5900, 6999)}`, acct: svc[1] };
    const gapStart = kind === 'gap' ? base + f.int(1, 9) * MIN : 0;
    return {
      ...common, target: `SRV-RDS-0${f.int(1, 9)}`, alert, approved, change: changeFor ? change : undefined, changeFor, decoyChange,
      near: { ip: ips[1], user: names[0], host: `WS-${f.pick(['FIN', 'OPS', 'MKT'])}-${String(f.int(121, 240)).padStart(3, '0')}` },
      typos: [{ ip: ips[2], user: names[1] }, { ip: ips[3], user: names[2] }], admin: { user: adm[1], ip: jump.ip, host: jump.host },
      normals: [0, 1, 2, 3].map((i) => ({ ip: ips[4 + i], user: names[3 + i] })), tool: { user: 'svc_scan', ip: srvIps[2], host: `SRV-SCAN-0${f.int(1, 3)}` },
      others: [svc[1], svc[2]], sprayed: [], vendorListed: false,
      gap: kind === 'gap' ? { start: gapStart, end: gapStart + f.int(18, 30) * MIN, inGap: f.chance(0.6), listed: f.chance(0.5) } : undefined,
    };
  }
  if (family === 'vpn') {
    const vendorIp = pubs[1];
    // Malicious: the register lists a test engagement from another address in the vendor's range (near-miss), or none.
    const vendorListed = kind === 'benign' || f.chance(0.6);
    const near = `${vendorIp.split('.').slice(0, 3).join('.')}.${((Number(vendorIp.split('.')[3]) + f.int(3, 40)) % 250) + 2}`;
    const alertIp = kind === 'benign' ? vendorIp : core?.actorIp ?? (vendorListed && !pubs.includes(near) ? near : pubs[0]);
    const es = base - f.int(30, 90) * MIN;
    const sprayed = names.slice(6, 6 + threshold + f.int(1, 3));
    const victim = kind === 'benign' ? `${f.pick(FIRST)}.tester` : core?.users[0].name ?? names[5];
    return {
      ...common, target: `VPN-GW-0${f.int(1, 3)}`, alert: { ip: alertIp, user: victim }, approved: { ip: vendorIp, user: victim },
      change: { start: es, end: es + f.int(4, 7) * 60 * MIN, id: `PT-${f.int(200, 499)}` }, vendorListed,
      near: { ip: pubs[2], user: names[0] }, typos: [{ ip: pubs[3], user: names[1] }, { ip: pubs[4], user: names[2] }],
      admin: { ip: pubs[5], user: names[3] }, normals: [{ ip: pubs[6], user: names[4] }, { ip: pubs[7], user: names[13] }],
      tool: { ip: pubs[8], user: names[12] }, others: [], sprayed,
    };
  }
  const office = pubs[1];
  return {
    ...common, target: 'IdP', alert: { ip: core?.actorIp ?? pubs[0], user: core?.users[0].name ?? names[13] }, approved: { ip: office, user: '' },
    near: { ip: pubs[2], user: names[0] }, typos: [{ ip: office, user: names[1] }], admin: { ip: pubs[3], user: names[2] },
    normals: [0, 1, 2, 3].map((i) => ({ ip: i < 2 ? office : pubs[4 + i - 2], user: names[3 + i] })), tool: { ip: pubs[6], user: names[7] },
    others: [names[8]], sprayed: [], vendorListed: false,
    change: { start: base - f.int(1, 3) * 1440 * MIN, end: base + f.int(1, 3) * 1440 * MIN, id: 'travel' },
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface ARow { t: number; seq: number; ip: string; user: string; ok: boolean; extra: string; who: string }
interface BRow { t: number; seq: number; user: string; act: string; tag: 'session' | 'pre' | 'admin' | 'other' | 'sensor' }

const RECON = ['whoami /all', 'net group "Domain Admins" /domain', 'nltest /dclist:', 'net user /domain', 'quser', 'net localgroup administrators'];
const JOBS: Record<string, string[]> = {
  svc_backup: ['BackupAgent.exe --job nightly-files', 'BackupAgent.exe --verify last', 'robocopy D:\\Shares \\\\SRV-BKP-01\\stage /MIR'],
  svc_sql: ['sqlcmd -S localhost -Q "EXEC dbo.nightly_maint"', 'sqlcmd -S localhost -i purge.sql', 'SQLAGENT.EXE -i MSSQLSERVER'],
  svc_sccm: ['CcmExec.exe', 'ccmsetup.exe /status', 'CmRcService.exe'],
  svc_web: ['w3wp.exe -ap "AppPool"', 'appcmd.exe list apppool', 'iisreset /status'],
  svc_print: ['spoolsv.exe', 'PrintBrm.exe -b -f queues.bak', 'printui.exe /ge'],
};
const jobsOf = (a: string) => JOBS[a] ?? JOBS.svc_backup;
const APPS = ['OUTLOOK.EXE', 'Teams.exe', 'EXCEL.EXE Q3-forecast.xlsx', 'chrome.exe', 'WINWORD.EXE minutes.docx', 'AcroRd32.exe invoice.pdf'];
const ADMIN_ACTS = ['net group "Domain Admins" /domain', 'Get-ADUser -Filter * (PowerShell)', 'mmc.exe dsa.msc', 'gpupdate /force'];

interface Built { A: Artifact; B: Artifact; C: Artifact; aRows: ARow[]; bRows: BRow[]; success: number; firstFail: number; lastFail: number; cLine: (pred: (cells: string[]) => boolean) => number[]; aHead: number; bHead: number; sources: Who[] }

function exhibits(fa: Facts, n: Rng): Built {
  const k = DIFFICULTY[fa.level];
  const [lo, hi] = k.targets.logLines;
  const goal = fa.level === 1 ? n.int(lo + 2, hi - 2) : fa.level === 2 ? n.int(lo + 8, hi - 6) : n.int(lo + 14, hi - 6);
  const A: ARow[] = [];
  let seq = 0;
  const add = (t: number, w: Who, ok: boolean, extra: string, who: string, u = w.user) => A.push({ t, seq: seq++, ip: w.ip, user: u, ok, extra, who });
  const around = (spread = 45) => fa.base + n.int(-spread, spread) * MIN + n.int(0, 59) * SEC;
  let t = fa.base;
  const fam = fa.family;
  // The alert pattern.
  const burstN = fam === 'mfa' ? fa.threshold + n.int(0, 2) : fam === 'vpn' ? fa.sprayed.length : fa.threshold + n.int(1, 3);
  for (let i = 0; i < burstN; i++) {
    add(t, fa.alert, false, fam === 'mfa' ? (n.chance(0.5) ? 'MFA denied' : 'MFA timeout') : fam === 'win' ? (fa.alert.ip === fa.approved.ip ? '4' : '3') : (i % 3 === 2 ? 'unknown user' : 'bad password'), 'alert', fam === 'vpn' ? fa.sprayed[i] : fa.alert.user);
    t += (fam === 'win' ? n.int(15, 35) : fam === 'vpn' ? n.int(25, 70) : n.int(40, 90)) * SEC;
  }
  const firstFail = fa.base;
  const lastFail = t - (A.length ? 0 : 0);
  t += n.int(20, 80) * SEC;
  const success = t;
  add(t, fa.alert, true, fam === 'mfa' ? 'Success (MFA approved)' : fam === 'win' ? (fa.alert.ip === fa.approved.ip ? '4' : n.pick(['10', '3'])) : 'session started', 'alert');
  const lastF = A.filter((x) => !x.ok).pop()!.t;
  // Near-miss: failures below the threshold (one account, no success), and a few typos followed by a success.
  // Near-miss: failures below the threshold within any window; at L2+ two such waves, so the user is as frequent as
  // the alert account.
  const nearN = Math.max(2, fa.threshold - (fa.level === 1 ? n.int(2, 4) : n.int(1, 3)));
  const waves = fam !== 'vpn' && fa.level >= 2 ? 2 : 1;
  let nt = fa.base - n.int(40, 55) * MIN;
  for (let w = 0; w < waves; w++) {
    for (let i = 0; i < (fam === 'vpn' ? 3 : nearN); i++) { add(nt, fa.near, false, fam === 'mfa' ? 'MFA timeout' : fam === 'win' ? '3' : 'bad password', 'near', fam === 'vpn' ? fa.sprayed[i % fa.sprayed.length] : fa.near.user); nt += n.int(40, 70) * SEC; }
    nt += (fa.windowMin + n.int(8, 20)) * MIN;
  }
  // At L2+ the near-miss user then signs in (after a reset) and works normally, so that account is as busy in the
  // exhibits as the alert account and only the source and the order of events tell them apart.
  const nearOk = fam !== 'vpn' && fa.level >= 2 ? nt - n.int(5, 12) * MIN : null;
  if (nearOk !== null) add(nearOk, fa.near, true, fam === 'mfa' ? 'Success (MFA approved)' : '10', 'near');
  for (const ty of fa.typos.slice(0, fa.level === 1 ? 1 : 2)) {
    let tt = around(40);
    add(tt, ty, false, fam === 'mfa' ? 'Bad password' : fam === 'win' ? '3' : 'bad password', 'typo');
    tt += n.int(10, 40) * SEC;
    add(tt, ty, true, fam === 'mfa' ? 'Success (MFA approved)' : fam === 'win' ? '3' : 'session started', 'typo');
  }
  // Approved tooling (W: credential audit across many default names; V: partner; M: traveller).
  const toolN = fam === 'win' ? (fa.level === 1 ? 4 : fa.level === 2 ? n.int(5, 8) : burstN + n.int(2, 4)) : 2;
  const defaults = ['administrator', 'guest', 'test', 'backup', 'admin', 'support', 'scanner', 'operator', 'sa', 'demo', 'helpdesk', 'kiosk', 'training', 'install', 'user1', 'temp', 'sysadmin', 'ftp'];
  let tt = fa.base + n.int(-50, -10) * MIN;
  for (let i = 0; i < toolN; i++) {
    if (fam === 'win') add(tt, fa.tool, false, '3', 'tool', defaults[i % defaults.length]);
    else add(tt, fa.admin, true, fam === 'mfa' ? 'Success (MFA approved)' : 'session started', 'tool');
    tt += n.int(fam === 'win' ? 8 : 600, fam === 'win' ? 25 : 1500) * SEC;
  }
  if (fam === 'win') for (let i = 0; i < (fa.level === 1 ? 1 : 3); i++) add(around(50), fa.admin, true, '10', 'admin');
  if (fam === 'vpn') for (let i = 0; i < 2; i++) add(around(60), fa.tool, i === 0 ? false : true, i === 0 ? 'bad password' : 'session started', 'other', fa.tool.user);
  if (fam === 'mfa') { add(around(60), fa.tool, true, 'Success (MFA approved)', 'other'); add(around(60), { ip: fa.approved.ip, user: fa.alert.user }, true, 'Success (MFA approved)', 'pre'); }
  // Background: ordinary successful sign-ins to fill the exhibit to an exam-sized length.
  while (A.length < goal) {
    const w = n.pick(fa.normals);
    add(around(55), w, true, fam === 'mfa' ? 'Success (MFA approved)' : fam === 'win' ? n.pick(['3', '3', '10']) : 'session started', 'normal');
  }
  A.sort((a, b) => a.t - b.t || a.seq - b.seq);

  const aLines = fam === 'win'
    ? table(['_time', 'EventCode', 'Account_Name', 'Source_Network_Address', 'Logon_Type'], A.map((x) => [dt(x.t), x.ok ? '4624' : '4625', x.user, x.ip, x.extra]))
    : fam === 'vpn'
      ? table(['time', 'user', 'src_ip', 'result', 'detail'], A.map((x) => [dt(x.t), x.user, x.ip, x.ok ? 'OK' : 'FAIL', x.extra]))
      : table(['time', 'user', 'app', 'src_ip', 'result'], A.map((x) => [dt(x.t), x.user, n.pick(['Office 365', 'Office 365', 'VPN', 'Salesforce']), x.ip, x.extra]));
  const Aart: Artifact = fam === 'win'
    ? { id: 'A', kind: 'table', title: `SIEM search: EventCode IN (4624, 4625) host=${fa.target} (times UTC)`, source: 'Splunk-style SIEM table', lines: aLines }
    : fam === 'vpn'
      ? { id: 'A', kind: 'table', title: `VPN gateway authentication log, ${fa.target} (times UTC)`, source: 'VPN gateway syslog (parsed)', lines: aLines }
      : { id: 'A', kind: 'table', title: 'Identity provider sign-in log (times UTC)', source: 'IdP sign-in export', lines: aLines };

  // Exhibit B: what the sessions did.
  const B: BRow[] = [];
  const badd = (bt: number, u: string, act: string, tag: BRow['tag']) => B.push({ t: bt, seq: seq++, user: u, act, tag });
  let bt = success + n.int(1, 4) * MIN + n.int(0, 59) * SEC;
  const benignSession = fa.kind === 'benign';
  const sessionActs = fam === 'win'
    ? (benignSession ? n.sample(jobsOf(fa.alert.user), 3) : n.sample(RECON, 3))
    : fam === 'vpn'
      ? (benignSession ? ['TEST-WEB-01:443 https', 'TEST-WEB-01:443 https', 'TEST-WEB-01:22 ssh'] : n.sample([`SRV-FS-01:445 smb`, `SRV-RDS-02:3389 rdp`, `DC-01:389 ldap`, `SRV-SQL-03:1433 mssql`], 3))
      : n.sample(['New-InboxRule: forward to an external address', 'Add-MFAMethod: new authenticator app', 'MailItemsAccessed: 412 items', 'Set-Mailbox: ForwardingSmtpAddress set'], 3);
  for (const a of sessionActs) {
    if (fa.gap && bt >= fa.gap.start && bt <= fa.gap.end) bt = fa.gap.end + n.int(1, 5) * MIN + n.int(0, 59) * SEC;
    badd(bt, fa.alert.user, a, 'session');
    bt += n.int(2, 9) * MIN + n.int(0, 59) * SEC;
  }
  // The alert account's own earlier activity (before the alert), so time order decides, not the account name.
  if (fa.level >= 2) {
    const pre = fam === 'win' ? (fa.alert.user.startsWith('svc_') ? jobsOf(fa.alert.user) : ADMIN_ACTS) : fam === 'vpn' ? ['MAIL-01:443 https', 'INTRANET-01:443 https'] : ['Send: 1 message', 'MailItemsAccessed: 6 items'];
    const preN = fa.level === 3 ? 2 : 1;
    for (let i = 0; i < preN; i++) {
      const pt = fam === 'win' && fa.alert.user.startsWith('svc_') ? Date.UTC(new Date(fa.base).getUTCFullYear(), new Date(fa.base).getUTCMonth(), new Date(fa.base).getUTCDate(), 1, 10 + i * 17, n.int(0, 59)) : fa.base - n.int(60, 140) * MIN - i * 7 * MIN + n.int(0, 59) * SEC;
      badd(pt, fa.alert.user, pre[i % pre.length], 'pre');
    }
  }
  // Approved administrator doing admin work that looks like reconnaissance (L2+).
  if (fa.level >= 2) {
    const aw = fam === 'win' ? fa.admin.user : fam === 'vpn' ? fa.admin.user : fa.admin.user;
    const acts = fam === 'win' ? n.sample(ADMIN_ACTS, 2) : fam === 'vpn' ? ['DC-01:389 ldap', 'SRV-FS-01:445 smb'] : ['Set-Mailbox: auto-reply on', 'MailItemsAccessed: 12 items'];
    for (const a of acts) badd(fa.base + n.int(-40, 40) * MIN + n.int(0, 59) * SEC, aw, a, 'admin');
  }
  if (nearOk !== null) for (let i = 0; i < 2; i++) badd(nearOk + n.int(2, 30) * MIN + n.int(0, 59) * SEC, fa.near.user, fam === 'win' ? n.pick(APPS) : n.pick(['Send: 1 message', 'MailItemsAccessed: 3 items', 'FileAccessed: report.xlsx']), 'other');
  const bGoal = fa.level === 1 ? 9 : fa.level === 2 ? 13 : n.int(17, 21);
  while (B.length < bGoal) {
    const w = n.pick(fa.normals);
    const act = fam === 'win' ? n.pick(APPS) : fam === 'vpn' ? n.pick(['MAIL-01:443 https', 'INTRANET-01:443 https', 'SRV-FS-01:445 smb', 'CRM-01:443 https']) : n.pick(['Send: 1 message', 'MailItemsAccessed: 3 items', 'FileAccessed: report.xlsx', 'Send: 2 messages']);
    badd(fa.base + n.int(-60, 60) * MIN + n.int(0, 59) * SEC, w.user, act, 'other');
  }
  // Sensor gap: rows inside it are not collected; the sensor's own status rows bracket it.
  let bRows = B;
  if (fa.gap) {
    bRows = B.filter((x) => x.t < fa.gap!.start || x.t > fa.gap!.end);
    bRows.push({ t: fa.gap.start, seq: seq++, user: 'SYSTEM', act: '[sensor] agent disconnected from console', tag: 'sensor' }, { t: fa.gap.end, seq: seq++, user: 'SYSTEM', act: '[sensor] agent reconnected; backlog not recovered', tag: 'sensor' });
  }
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmtB = (x: number) => (off ? iso(x, off) : dt(x));
  const Bart: Artifact = fam === 'win'
    ? { id: 'B', kind: 'table', title: `EDR process timeline for ${fa.target} (${zone})`, source: 'EDR console', lines: table(['time', 'user', 'process / command line'], bRows.map((x) => [fmtB(x.t), x.user, x.act])) }
    : fam === 'vpn'
      ? { id: 'B', kind: 'table', title: `VPN session activity by user (${zone})`, source: 'VPN session log', lines: table(['time', 'user', 'destination and service'], bRows.map((x) => [fmtB(x.t), x.user, x.act])) }
      : { id: 'B', kind: 'table', title: `Mailbox and account audit log (${zone})`, source: 'Unified audit log export', lines: table(['time', 'user', 'operation'], bRows.map((x) => [fmtB(x.t), x.user, x.act])) };

  // Exhibit C: the reference.
  let C: Artifact;
  if (fam === 'win') {
    const rows: string[][] = [];
    const svcRow = (acct: string, host: string, ip: string, purpose: string, extra: string) => rows.push([acct, 'Service', `${host} (${ip})`, purpose, extra]);
    const isSvc = fa.alert.user.startsWith('svc_');
    const alertAcct = fa.alert.user;
    const ap = fa.approved;
    const changeTxt = fa.change ? `; ${fa.change.id} password rotation ${winText(fa.change)}` : '';
    if (isSvc) svcRow(alertAcct, ap.host!, ap.ip, 'Nightly job on the RDS hosts', `${daily('01:00', '02:30')}${changeTxt}`);
    else rows.push([alertAcct, 'Admin', `${ap.host} (${ap.ip})`, 'Server administration', daily('06:00', '20:00')]);
    rows.push([fa.admin.user, 'Admin', `${fa.admin.host} (${fa.admin.ip})`, 'Server administration', daily('06:00', '20:00')]);
    if (!isSvc) rows.push([fa.others[1], 'Service', `SRV-APP-0${(fa.base % 5) + 1} (${fa.approved.ip.replace(/\.\d+$/, '.70')})`, 'Report export', daily('02:00', '03:00')]);
    rows.push([fa.decoyChange!.acct, 'Service', `SRV-BAT-0${(fa.base % 4) + 1} (${fa.approved.ip.replace(/\.\d+$/, '.71')})`, 'Batch transfer', `${daily('00:30', '01:30')}; ${fa.decoyChange!.id} password rotation ${winText(fa.decoyChange!)}`]);
    rows.push([fa.tool.user, 'Security tooling', `${fa.tool.host} (${fa.tool.ip})`, 'Credential audit: default account names', `${day(fa.base)} ${hm(fa.base - 60 * MIN)}-${hm(fa.base + 60 * MIN)} UTC`]);
    if (fa.gap?.listed) rows.push(['EDR sensor', 'Maintenance', fa.target, 'Agent upgrade (sensor offline)', `CHG-${7000 + (fa.base % 900)} ${day(fa.gap.start)} ${hm(fa.gap.start - 2 * MIN)}-${hm(fa.gap.end + 2 * MIN)} UTC`]);
    C = referenceExhibit({ id: 'C', title: 'Privileged and service account register with approved sources and change windows', source: 'IAM register and change calendar', columns: ['Account / item', 'Type', 'Approved source', 'Purpose', 'Approved window'], rows });
  } else if (fam === 'vpn') {
    const rows: string[][] = [];
    if (fa.vendorListed) rows.push([`Test vendor (${fa.change!.id})`, fa.approved.ip, 'Authorized password-spray test of the VPN gateway', `${day(fa.change!.start)} ${hm(fa.change!.start)}-${hm(fa.change!.end)} UTC`]);
    if (fa.kind === 'benign') rows.push([`Test account ${fa.alert.user}`, fa.approved.ip, 'Sign-in by the vendor after the spray; scope TEST-WEB-01 only', `${day(fa.change!.start)} ${hm(fa.change!.start)}-${hm(fa.change!.end)} UTC`]);
    rows.push(['Partner support', fa.admin.ip, `Remote support by ${fa.admin.user}`, daily('07:00', '19:00')]);
    rows.push([`Travel: ${fa.typos[1]?.user ?? fa.typos[0].user}`, fa.typos[1]?.ip ?? fa.typos[0].ip, 'Hotel network during a conference', `${day(fa.base - 1440 * MIN)} to ${day(fa.base + 2880 * MIN)}`]);
    rows.push(['Branch office egress', fa.normals[0].ip, 'Staff at the branch office', daily('00:00', '23:59')]);
    C = referenceExhibit({ id: 'C', title: 'Remote-access register: approved external sources and test engagements', source: 'Network security register', columns: ['Entry', 'Source address', 'Purpose / scope', 'Approved window'], rows });
  } else {
    const rows: string[][] = [
      [fa.alert.user, 'Finance', fa.approved.ip, 'Authenticator app (phone)', 'Office only'],
      [fa.near.user, 'Sales', fa.near.ip, 'Authenticator app (phone)', 'Home office'],
      [fa.admin.user, 'Operations', fa.approved.ip, 'Authenticator app (phone)', `Travel: ${fa.admin.ip}, ${day(fa.change!.start)} to ${day(fa.change!.end)}`],
      [fa.typos[0].user, 'HR', fa.approved.ip, 'Hardware token', 'Office only'],
      [fa.normals[2].user, 'Engineering', fa.normals[2].ip, 'Authenticator app (phone)', 'Home office'],
      [fa.normals[3].user, 'Legal', fa.normals[3].ip, 'Authenticator app (phone)', 'Home office'],
      [fa.tool.user, 'IT', fa.tool.ip, 'Hardware token', 'Home office'],
      ['All staff', '-', fa.approved.ip, '-', 'Office egress address'],
    ];
    C = referenceExhibit({ id: 'C', title: 'User directory: registered sign-in locations and MFA devices', source: 'HR and IAM directory', columns: ['User', 'Department', 'Registered location (address)', 'MFA device', 'Notes'], rows });
  }
  const cLine = (pred: (c: string[]) => boolean) => C.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  const sources: Who[] = [];
  return { A: Aart, B: Bart, C, aRows: A, bRows, success, firstFail, lastFail: lastF, cLine, aHead: 2, bHead: 2, sources };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Tasks                                                                                                              */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT: Record<Family, { mal: string; benign?: string; wrong: string[] }> = {
  win: {
    mal: 'Credential attack on the account: treat the account as compromised',
    benign: 'Approved activity: the service retried with its old password during a documented change',
    wrong: ['Approved activity: the credential audit listed in the register', 'Failed attack: the account was targeted but never signed in', 'User error: a few mistyped passwords before a normal sign-in', 'Approved activity: an administrator signing in from the jump host'],
  },
  vpn: {
    mal: 'Password spray that succeeded: treat the account as compromised',
    benign: 'Approved activity: the authorized spray test from the listed vendor address',
    wrong: ['Password spray with no successful sign-in from the spraying source', 'User error: a few mistyped passwords before a normal sign-in', 'Approved activity: partner support connecting from its listed address', 'Approved activity: a traveller signing in from the registered hotel network'],
  },
  mfa: {
    mal: 'MFA fatigue attack that succeeded: treat the account as compromised',
    wrong: ['MFA fatigue attempt that the user never approved', 'User error: missed prompts on the registered device at home', 'Approved activity: a traveller signing in from the registered hotel address', 'Password spray across many accounts from one source', 'Brute-force guessing of the account password'],
  },
};

const SCOPE: Record<Family, { id: string; text: string }[]> = {
  win: [
    { id: 'in', text: 'Approved source for the account it used, and inside a listed window for that account' },
    { id: 'out', text: 'Approved source for the account it used, but outside every window listed for that account' },
    { id: 'chg', text: 'Not the approved source for that account, though a change for that account was in progress' },
    { id: 'none', text: 'Not the approved source for that account, and no change for that account was in progress' },
    { id: 'other', text: 'Approved source for a different account in the register, not for the account it used' },
    { id: 'tool', text: 'The approved credential-audit source in the register, and inside the audit\u2019s listed window' },
  ],
  vpn: [
    { id: 'in', text: 'A listed test address, and the whole spray falls inside the engagement window' },
    { id: 'out', text: 'A listed test address, but the spray falls outside the engagement window' },
    { id: 'chg', text: 'Not a listed address, though a test engagement is listed from another address' },
    { id: 'none', text: 'Not a listed address, and no test engagement of any kind is in the register' },
    { id: 'other', text: 'The listed partner support address, and inside its approved support hours' },
    { id: 'tool', text: 'The registered travel address of the account it signed in as, inside the dates' },
  ],
  mfa: [
    { id: 'in', text: 'A registered sign-in location of the account it signed in as, per the directory' },
    { id: 'out', text: 'A listed travel address of that same account, but outside the listed travel dates' },
    { id: 'chg', text: 'A registered sign-in location of a different user in the directory, not this one' },
    { id: 'none', text: 'Not a registered, office or travel address of any user listed in the directory' },
    { id: 'other', text: 'The office egress address that the directory lists for all staff sign-ins' },
    { id: 'tool', text: 'A listed travel address of that same account, and inside the listed travel dates' },
  ],
};

const SCOPE_CLAIM: Record<string, string> = {
  in: 'Not both: source and window must match one entry.',
  out: 'Not this one.',
  chg: 'Not this combination.',
  none: 'Not quite.',
  other: 'No.',
  tool: 'Not the audit or travel entry.',
};

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the register entry, and tune the rule for it' },
  { id: 'escalate-contain', text: 'Escalate as an incident: disable the account and block the alerting source' },
  { id: 'close-no-note', text: 'Close the alert without a note, because the account signed in successfully' },
  { id: 'disable-rule', text: 'Disable the detection rule, because it fires far too often on this system' },
  { id: 'suppress-host', text: 'Suppress all alerts from the alerting source for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for more failures before taking any action' },
];
const NEXT_WHY: Record<string, (benign: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the register entry explains every flagged event, inside its window and scope; record it as the reason and exclude only that entry from the rule.' : 'Violates BN-3: no register entry covers the alerting source for this activity, so there is nothing that justifies closing.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: the activity is documented and approved; disabling the account and blocking the source disrupts approved work and fixes nothing.' : 'Correct: the alerting source is not covered by the register, and it signed in after the failures, so contain the account and the source now (IR-4, IR-5).'),
  'close-no-note': (b) => (b ? 'Violates BN-1: even a benign alert is closed with the reason and the evidence recorded.' : 'Violates BN-3: a successful sign-in after the failures is the finding, not a reason to close.'),
  'disable-rule': () => 'Violates BN-2: disabling the rule hides real attacks along with the noise; tune it narrowly instead.',
  'suppress-host': (b) => (b ? 'Violates BN-2: muting every alert from the source for a month is far broader than excluding the approved entry for its purpose.' : 'Violates BN-5: suppressing the alerting source hides an unapproved source that just signed in.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains the alert; leaving it open wastes analyst time without a reason.' : 'Violates IR-4 (and BN-3): the source already signed in, so waiting lets the intrusion continue.'),
};

const CLASS_CHOICES = [
  { id: 'cl-fire-no', text: 'Fired the rule; not covered by Exhibit C' },
  { id: 'cl-fire-yes', text: 'Fired the rule; covered by Exhibit C' },
  { id: 'cl-quiet-yes', text: 'Did not fire the rule; covered by Exhibit C' },
  { id: 'cl-quiet-no', text: 'Did not fire the rule; not covered by Exhibit C' },
];

const RULE_TEXT: Record<Family, (fa: { threshold: number; windowMin: number }) => string> = {
  win: (fa) => `rule AUTH-10 fires when one source records ${fa.threshold} or more failed logons for one account within ${fa.windowMin} minutes`,
  vpn: (fa) => `rule VPN-21 fires when one source fails sign-ins for ${fa.threshold} or more different accounts within ${fa.windowMin} minutes`,
  mfa: (fa) => `rule IDP-05 fires when one source causes ${fa.threshold} or more denied or unanswered MFA requests for one user within ${fa.windowMin} minutes`,
};
const INTROS = [
  'The SOC received a SIEM alert: %RULE%. It fired once this morning on %TARGET%.',
  'A correlation alert needs triage: %RULE%, and it fired on %TARGET%.',
  'Your shift starts with one open alert on %TARGET%: %RULE%.',
  'An analyst escalated an alert for a second opinion: %RULE%; it fired on %TARGET%.',
];
const CONTEXTS: Record<Family, string[]> = {
  win: [
    '%ORG% keeps an account register (Exhibit C). It is authoritative: a source not listed for an account, or activity outside a listed window, is not approved. Assume the change calendar in it is complete.',
    '%ORG% audits privileged access monthly. Exhibit C is the authoritative register of approved sources and windows; assume its change calendar is complete.',
  ],
  vpn: [
    '%ORG% lists every approved external source in a register (Exhibit C). It is authoritative: an address not listed, or activity outside a listed window, is not approved.',
    '%ORG% runs a yearly external test. Exhibit C, the remote-access register, is authoritative for which external sources and windows are approved.',
  ],
  mfa: [
    '%ORG% uses push MFA for every cloud sign-in. Exhibit C, the user directory, is authoritative for registered locations and travel.',
    '%ORG% recently moved staff to push MFA. Exhibit C is the authoritative directory of registered locations, devices and travel.',
  ],
};
const TITLES: Record<Family, string[]> = {
  win: ['Logon failure alert on %TARGET%', 'Authentication alert on %TARGET%', 'AUTH-10 alert on %TARGET%'],
  vpn: ['VPN sign-in alert on %TARGET%', 'Remote-access authentication alert', 'VPN-21 alert on %TARGET%'],
  mfa: ['MFA alert in the identity provider', 'Push MFA alert for a cloud account', 'IDP-05 alert'],
};

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise;
  const o = r.order;
  const k = DIFFICULTY[level];
  const X = exhibits(fa, n);
  const { A, B, C, aRows, bRows, success } = X;
  const fam = fa.family;
  const benign = fa.kind === 'benign';
  const aLine = (pred: (x: ARow) => boolean) => aRows.flatMap((x, i) => (pred(x) ? [i + 1 + X.aHead] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 1 + X.bHead] : []));
  const succLine = aLine((x) => x.who === 'alert' && x.ok);
  const firstLine = aLine((x) => x.who === 'alert' && !x.ok).slice(0, 1);
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const off = fa.offset;
  const fmtB = (x: number) => (off ? iso(x, off) : dt(x));
  const tasks: Task[] = [];
  const tag = { topic: 'siem' as const };

  // C rows that matter.
  const cAlert = fam === 'win' ? X.cLine((c) => c[0] === fa.alert.user) : fam === 'vpn' ? X.cLine((c) => /^Test vendor/.test(c[0]) || /^Test account/.test(c[0])) : X.cLine((c) => c[0] === fa.alert.user);
  // MFA and a VPN source with no test entry: cite the rows a candidate compares against.
  const cRef = cAlert.length ? cAlert : X.cLine((c) => /^Partner|^Travel/.test(c[0])).slice(0, 1);

  // Scope statement, from the facts.
  const scopeKey = fam === 'win'
    ? (benign ? 'in' : fa.kind === 'twoexp' ? 'out' : fa.changeFor ? 'chg' : 'none')
    : fam === 'vpn' ? (benign ? 'in' : fa.vendorListed ? 'chg' : 'none') : 'none';

  // 1. verdict (anchor)
  const V = VERDICT[fam];
  const vKey = benign ? V.benign! : V.mal;
  const vOthers = [...(benign ? [V.mal] : V.benign ? [V.benign] : []), ...o.shuffle(V.wrong)];
  const vWhy = (t: string): string => {
    if (t === vKey) return benign ? `Correct (BN-1, BN-3): the alerting source is the one Exhibit C approves for this activity, every failure falls inside the documented window, and the session afterwards matches the documented purpose.` : `Correct: the alerting source ${fam === 'mfa' ? 'is not a registered location of the user and' : 'is not covered by Exhibit C for this activity, and it'} signed in after the failures, so the account must be treated as compromised (BN-3, BN-5).`;
    if (t === V.mal) return 'The alerting source is covered by Exhibit C for exactly this activity and window, and nothing after the sign-in departs from the documented purpose (BN-3), so it is not an attack.';
    if (t === V.benign) return fam === 'win' ? 'A password change explains retries only from the approved source and inside the change window; here the register does not cover the alerting source for this activity (BN-5).' : 'The register covers only the listed test address inside the engagement window; the alerting source is not that entry (BN-5).';
    if (/never signed in|never approved|no successful/.test(t)) return 'Exhibit A shows a successful sign-in from the alerting source right after the failures, so access was gained.';
    if (/mistyped/.test(t)) return 'A mistyped password gives one or two failures and then a normal sign-in; the alerting source produced a whole run of them, which is what fired the rule.';
    if (/missed prompts/.test(t)) return 'The alerting source is not the user\u2019s registered home or office address, and it ended in an approved push, not in missed prompts.';
    if (/credential audit/.test(t)) return 'The credential audit tries many default account names once each from its own listed source; that is not the source that fired the rule.';
    if (/jump host/.test(t)) return 'The administrator\u2019s jump-host sign-ins are approved and succeed first time; that source did not fire the rule.';
    if (/partner/.test(t)) return 'Partner support signs in from its own listed address without failures; it did not fire the rule.';
    if (/traveller/.test(t)) return 'The registered travel address belongs to another user and shows ordinary sign-ins, not the alert pattern.';
    if (/spray across many/.test(t)) return 'A spray tries many accounts once each; here one user received repeated push requests.';
    return 'Brute force shows many password failures; here the password was accepted and the MFA push was refused again and again.';
  };
  const vOpts: Opt[] = cap(vKey, vOthers, 4).map((t, i) => ({ id: i === 0 ? 'v-key' : `v-${i}`, text: t, why: vWhy(t) }));
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', 'B', 'C'], concept: benign ? 'alert-tuning' : fam === 'mfa' ? 'mfa-fatigue' : fam === 'vpn' ? 'password-spray' : 'brute-force-success',
    prompt: 'Correlate the exhibits. What is the best-supported verdict for this alert?', options: vOpts, correct: 'v-key', rules: benign ? ['BN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    reason: benign ? 'Exhibit C approves the alerting source for this activity inside the window in which every failure falls, and the session that follows does only the documented work. Approved activity that matches its register entry is a false positive for this rule.' : `The alerting source ${fam === 'mfa' ? 'is not a registered location of the user' : 'is not covered by any Exhibit C entry for this activity'}, and the run of failures ends in a successful sign-in from it. That is a successful credential attack.`,
    takeaway: 'An alert is benign only when the reference covers the exact source, account, window and purpose; otherwise a success after failures is a compromise.',
    hints: ['Find the source that fired the rule in Exhibit A, then look it up in Exhibit C.', 'Check the source, the account and the time against the matching Exhibit C entry.'],
    evidence: [ev('A', succLine), ev('C', cRef)], plausible: [benign ? 'v-1' : vOpts.find((x) => /^Approved/.test(x.text))?.id ?? 'v-1'] }, o));

  // 2. anchor 2: scope statement, or the messy task.
  const sOpts: Opt[] = cap(SCOPE[fam].find((x) => x.id === scopeKey)!, SCOPE[fam].filter((x) => x.id !== scopeKey).sort((a, b) => (a.id === 'tool' ? 1 : b.id === 'tool' ? -1 : 0)), 4)
    .map((x) => ({ id: `s-${x.id}`, text: x.text, why: x.id === scopeKey ? `Correct: ${scopeWhy(fa, x.id)}` : `${SCOPE_CLAIM[x.id]} ${scopeWrong(fa, x.id)}` }));
  const scopeTask = single({ ...tag, id: 'scope', exhibitRefs: ['A', 'C'], concept: 'false-positive-triage',
    prompt: 'Compare the source that fired the rule with Exhibit C. Which statement is accurate?', options: o.shuffle(sOpts), correct: `s-${scopeKey}`, rules: ['BN-3', 'BN-5'],
    reason: `Exhibit C is authoritative for approved sources and windows. ${scopeWhy(fa, scopeKey)}`,
    takeaway: 'An approval covers one source, one purpose and one window; check all three.',
    hints: ['Look up the alerting source and the account it used in Exhibit C.', 'Compare the time of the failures with the listed window.'],
    evidence: [ev('A', [...firstLine, ...succLine]), ev('C', cRef)], plausible: [sOpts.find((x) => x.id !== `s-${scopeKey}` && /^s-(chg|out|in)$/.test(x.id))?.id ?? sOpts[1].id] }, o);

  let messy: Task | undefined;
  if (fa.gap) messy = gapTask(fa, X, aLine, bLine, o);
  if (fa.kind === 'twoexp') messy = twoExpTask(fa, X, bLine, o);
  if (messy) tasks.push(messy);
  tasks.push(scopeTask);

  // 3. source that fired the rule
  const srcPool: { ip: string; why: string }[] = [
    { ip: fa.alert.ip, why: `Correct: ${fa.alert.ip} produced the run of failures that meets the rule (${RULE_TEXT[fam](fa).replace(/^rule \S+ fires when /, '')}), then a success.` },
    ...(fam === 'win' ? [{ ip: fa.tool.ip, why: `${fa.tool.ip} has the most failures, but each one names a different default account, so no single account reaches the threshold.` }] : []),
    { ip: fa.near.ip, why: `${fa.near.ip} has failures too, but fewer than the rule's threshold${fam === 'vpn' ? ' of different accounts' : ''}${fam === 'mfa' ? ', for a user signing in from a registered location' : ''}.` },
    { ip: fa.typos[0].ip, why: `${fa.typos[0].ip} shows one failure and then a normal success: a mistyped password.` },
    { ip: fa.admin.ip, why: `${fa.admin.ip} only shows successful sign-ins by an approved ${fam === 'win' ? 'administrator from the jump host' : fam === 'vpn' ? 'partner' : 'traveller'}.` },
    { ip: fa.normals[0].ip, why: `${fa.normals[0].ip} only shows ordinary successful sign-ins.` },
    ...(fam !== 'win' ? [{ ip: fa.tool.ip, why: `${fa.tool.ip} shows ordinary sign-ins by one user, far below the threshold.` }] : []),
    { ip: fa.typos[1]?.ip ?? fa.normals[1].ip, why: `${fa.typos[1]?.ip ?? fa.normals[1].ip} has at most one failure before a normal sign-in.` },
    { ip: fa.normals[1].ip, why: `${fa.normals[1].ip} only shows routine successful sign-ins.` },
    { ip: fa.normals[2]?.ip ?? fa.normals[0].ip, why: `${fa.normals[2]?.ip ?? fa.normals[0].ip} has no failures at all.` },
  ].filter((x, i, a) => a.findIndex((y) => y.ip === x.ip) === i && aRows.some((r) => r.ip === x.ip));
  const srcOpts = srcPool.slice(0, nOpts(4)).map((x, i) => ({ id: i === 0 ? 'src-key' : `src-${i}`, text: x.ip, why: x.why }));
  tasks.push(single({ ...tag, id: 'src', exhibitRefs: ['A'], concept: fam === 'vpn' ? 'password-spray' : fam === 'mfa' ? 'mfa-fatigue' : 'brute-force-success',
    prompt: 'Apply the rule in the scenario to Exhibit A. Which source address fired it?', options: srcOpts, correct: 'src-key',
    reason: `Only ${fa.alert.ip} meets the rule: ${fam === 'vpn' ? 'failures against enough different accounts' : fam === 'mfa' ? 'enough denied or unanswered MFA requests for one user' : 'enough failures for one account'} within the rule's window.`,
    takeaway: 'Apply the rule literally: count per source and per account, inside the time window, not just total failures.',
    hints: ['Group Exhibit A by source address, then by account.', 'Count only the events the rule counts, inside its time window.'],
    evidence: [ev('A', [...firstLine, ...succLine])], plausible: fam === 'win' ? ['src-1'] : ['src-1'] }, o));

  // 6. the session's activity in Exhibit B
  const bOpts = bRows.filter((x) => x.tag !== 'sensor');
  const shown = [...bOpts.filter((x) => x.tag === 'session'), ...bOpts.filter((x) => x.tag === 'pre'), ...bOpts.filter((x) => x.tag === 'admin').slice(0, 1), ...bOpts.filter((x) => x.tag === 'other').slice(0, level === 1 ? 1 : 2)].sort((a, b) => a.t - b.t || a.seq - b.seq);
  // 4. account the alerting source signed in as
  const postUsers = [...new Set(shown.filter((x) => x.tag === 'other' || x.tag === 'admin').map((x) => x.user))];
  const acctPool: { u: string; why: string }[] = [
    { u: fa.alert.user, why: `Correct: the successful sign-in from ${fa.alert.ip} at ${hms(success)} UTC is for ${fa.alert.user}, and Exhibit B shows that account's session afterwards.` },
    { u: fa.near.user, why: `${fa.near.user} had failures and ${level >= 2 && fam !== 'vpn' ? 'a later success' : 'no success'} from its own source ${fa.near.ip}, not from the alerting source.` },
    { u: fa.admin.user, why: `${fa.admin.user} signs in only from its own approved source.` },
    { u: fa.typos[0].user, why: `${fa.typos[0].user} mistyped a password from its own address, then signed in normally.` },
    ...(fam === 'vpn' ? fa.sprayed.slice(0, 2).map((u) => ({ u, why: `${u} was sprayed by the alerting source, but that attempt failed.` })) : []),
    ...(fam === 'win' ? [{ u: fa.others[0], why: `${fa.others[0]} is listed in Exhibit C but has no sign-in from the alerting source.` }] : []),
    ...postUsers.slice(0, 2).map((u) => ({ u, why: `${u} has its own ordinary sessions in Exhibit B, none from the alerting source.` })),
    { u: fa.normals[1].user, why: `${fa.normals[1].user} only has ordinary sign-ins from its own address.` },
    { u: fa.normals[0].user, why: `${fa.normals[0].user} signs in only from its usual address.` },
    ...fa.normals.slice(2).map((w) => ({ u: w.user, why: `${w.user} has only ordinary sign-ins from ${w.ip}, its own address.` })),
    { u: fa.tool.user, why: `${fa.tool.user} is ${fam === 'win' ? 'the credential-audit account, which never signs in from the alerting source' : 'listed in Exhibit C and has no sign-in from the alerting source'}.` },
  ].filter((x, i, a) => a.findIndex((y) => y.u === x.u) === i && (A.lines.join('\n').includes(x.u) || C.lines.join('\n').includes(x.u)));
  const firstSession = bLine((x) => x.tag === 'session').slice(0, 1);
  tasks.push(single({ ...tag, id: 'acct', exhibitRefs: ['A', 'B'], concept: 'log-correlation',
    prompt: 'Which account did the source that fired the rule sign in as, starting the session shown in Exhibit B?', options: acctPool.slice(0, nOpts(4)).map((x, i) => ({ id: i === 0 ? 'ac-key' : `ac-${i}`, text: x.u, why: x.why })), correct: 'ac-key',
    reason: `The success from the alerting source names ${fa.alert.user}, and Exhibit B shows ${fa.alert.user} working right after it. Targeted accounts that never succeeded are not the session.`,
    takeaway: 'Follow the success, not the failures: the account in the successful sign-in owns the session.',
    hints: ['Find the success from the alerting source in Exhibit A.', 'Confirm the account in Exhibit B after that time.'],
    evidence: [ev('A', succLine), ev('B', firstSession)], plausible: ['ac-1'] }, o));

  // 5. time of the success (UTC)
  const firstB = bRows.find((x) => x.tag === 'session')!.t;
  const timeCands: { t: number; why: string; plaus?: boolean }[] = [
    { t: success, why: `Correct: the success from the alerting source at ${hms(success)} UTC in Exhibit A starts the session.` },
    { t: X.firstFail, why: `${hms(X.firstFail)} UTC is the first failure; no access yet.`, plaus: true },
    { t: X.lastFail, why: `${hms(X.lastFail)} UTC is the last failure before the success.` },
    { t: firstB, why: `${hms(firstB)} UTC is the session's first recorded action in Exhibit B, after the sign-in.` },
    ...(off ? [{ t: success + off * MIN, why: `${hms(success + off * MIN)} is the success time shifted by Exhibit B's UTC offset; Exhibit A is already in UTC.`, plaus: true }] : []),
    { t: success + 60 * MIN, why: `${hms(success + 60 * MIN)} UTC is one hour after the success; nothing in Exhibit A happens then for this source.` },
    { t: success - 60 * MIN, why: `${hms(success - 60 * MIN)} UTC is one hour before the success, before the failures began.` },
  ].filter((x, i, a) => a.findIndex((y) => hms(y.t) === hms(x.t)) === i);
  const tOpts = timeCands.slice(0, nOpts(4)).map((x, i) => ({ id: i === 0 ? 'tm-key' : `tm-${i}`, text: `${hms(x.t)} UTC`, why: x.why }));
  tasks.push(single({ ...tag, id: 'time', exhibitRefs: ['A', 'B'], concept: off ? 'time-normalization' : 'log-correlation', prompt: 'At what time (UTC) did the source that fired the rule first sign in successfully?', options: tOpts, correct: 'tm-key',
    reason: `The session begins with the first success from the alerting source, at ${hms(success)} UTC in Exhibit A. Earlier rows are failed attempts${off ? '; Exhibit B is in local time and must be converted' : ''}.`,
    takeaway: off ? 'Normalize every timestamp to UTC before building the timeline.' : 'The first success from the alerting source starts the timeline.',
    hints: ['Check the time zone in each exhibit title.', 'Access starts at a success, not at the first attempt.'],
    evidence: [ev('A', succLine)], plausible: [tOpts.find((x, i) => i > 0 && timeCands[i].plaus)?.id ?? 'tm-1'] }, o));

  const pOpts: Opt[] = shown.map((x, i) => ({ id: `b-${i}`, text: `${fmtB(x.t)}  ${x.act}`, why: x.tag === 'session' ? `Correct: ${x.user} at ${fmtB(x.t)} is after the alerting source's success at ${hms(success)} UTC, in that account's session.` : x.tag === 'pre' ? `${fmtB(x.t)} is before the success at ${hms(success)} UTC, so this is the account's earlier, separate activity.` : x.tag === 'admin' ? `${x.user} at ${fmtB(x.t)} is an approved administrator in its own session; the command looks like reconnaissance but belongs to another account.` : `${x.user} at ${fmtB(x.t)} is another user's ordinary activity, outside the session.` }));
  const pKey = shown.flatMap((x, i) => (x.tag === 'session' ? [`b-${i}`] : []));
  tasks.push(multi({ ...tag, id: 'post', exhibitRefs: ['A', 'B'], concept: off ? 'time-normalization' : 'log-correlation', prompt: `Which entries in Exhibit B belong to the session that began with that successful sign-in? Select ${pKey.length}.`, options: pOpts, correct: pKey,
    reason: `The session starts at ${hms(success)} UTC as ${fa.alert.user}; that account's rows after that time are the session. Earlier rows of the same account, and other accounts' rows, are not.`,
    takeaway: 'Follow the account forward in time from the successful sign-in, in one time zone.',
    hints: ['Find the account and time of the success in Exhibit A.', off ? 'Convert Exhibit B times to UTC before comparing.' : 'Compare each row with the success time.'],
    evidence: [ev('A', succLine), ev('B', bLine((x) => x.tag === 'session'))], plausible: pOpts.filter((x) => /earlier, separate/.test(x.why)).slice(0, 1).map((x) => x.id) }, o));

  // 7. disposition
  const verdictD = bestDisposition(NEXT.map((x) => x.id), { benign });
  const nShown = [NEXT.find((x) => x.id === verdictD.best)!, ...NEXT.filter((x) => x.id !== verdictD.best)].slice(0, nOpts(4));
  tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', 'C'], concept: benign ? 'alert-tuning' : 'alert-priority', prompt: 'Use Exhibit A and Exhibit C. What should the analyst do with this alert?',
    options: nShown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) })), correct: `n-${verdictD.best}`, rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-4'],
    reason: benign ? 'The register entry covers the alerting source, purpose and window, so the alert is closed as a false positive with that entry as the reason, and the rule is tuned to exclude that entry only.' : 'Nothing in the register covers the alerting source for this activity and it signed in, so the alert is an incident: contain the account and the source.',
    takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'An unapproved success after failures is escalated and contained, not tuned away.',
    hints: ['Decide first whether Exhibit C covers the alerting source.', 'Which option follows the triage rules for that verdict?'],
    evidence: [ev('A', succLine), ev('C', cRef)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));

  // 8. classify sources (dropdown, more rows than distinct answers)
  const rowSrc: (Who & { fired: boolean; covered: boolean; why: string })[] = [
    { ...fa.alert, fired: true, covered: benign, why: benign ? `${fa.alert.ip} fired the rule and Exhibit C approves it for this account and window.` : `${fa.alert.ip} fired the rule and no Exhibit C entry covers it for this activity.` },
    ...(fam === 'win' ? [{ ...fa.tool, fired: false, covered: true, why: `${fa.tool.ip} is the listed credential-audit source inside its window; one failure per account stays under the threshold.` }] : []),
    { ...fa.admin, fired: false, covered: true, why: `${fa.admin.ip} is listed in Exhibit C (${fam === 'win' ? 'jump host' : fam === 'vpn' ? 'partner support' : 'travel'}) and only signs in successfully.` },
    { ...fa.near, fired: false, covered: fam === 'mfa', why: fam === 'mfa' ? `${fa.near.ip} is the user's registered home address; a few unanswered prompts stay under the threshold.` : `${fa.near.ip} stays under the threshold and is not listed in Exhibit C.` },
    { ...fa.typos[0], fired: false, covered: fam === 'mfa', why: fam === 'mfa' ? `${fa.typos[0].ip} is the office egress address; one bad password then a success.` : `${fa.typos[0].ip} mistyped once and is not listed in Exhibit C.` },
    ...(fam !== 'mfa' ? [{ ...fa.normals[0], fired: false, covered: fam === 'vpn', why: fam === 'vpn' ? `${fa.normals[0].ip} is the listed branch office egress address.` : `${fa.normals[0].ip} is an ordinary workstation that is not in the register.` }] : [{ ...fa.normals[2], fired: false, covered: true, why: `${fa.normals[2].ip} is that user's registered home address.` }]),
  ].filter((x, i, a) => a.findIndex((y) => y.ip === x.ip) === i && aRows.some((r) => r.ip === x.ip));
  const choiceOf = (x: { fired: boolean; covered: boolean }) => (x.fired ? (x.covered ? 'cl-fire-yes' : 'cl-fire-no') : x.covered ? 'cl-quiet-yes' : 'cl-quiet-no');
  const clRows = rowSrc.slice(0, level === 1 ? 4 : 5);
  const cRowsCited = fam === 'win' ? X.cLine((c) => clRows.some((x) => c[2].includes(`(${x.ip})`))) : X.cLine((c) => clRows.some((x) => c[1] === x.ip || c[2] === x.ip));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', 'C'], concept: 'false-positive-triage', prompt: 'Classify each source address: did it fire the rule (Exhibit A), and does Exhibit C cover its activity?', choices: CLASS_CHOICES,
    rows: clRows.map((x, i) => ({ id: `row-${i}`, label: x.ip, correct: choiceOf(x), why: x.why })),
    reason: `Firing is about the rule's count and window; coverage is about the source, account and window in Exhibit C. ${benign ? 'Here even the source that fired the rule is covered.' : 'Only the source that fired the rule is outside the register, which is what makes it the finding.'}`,
    takeaway: 'Two separate questions: does it meet the rule, and is it approved? A benign alert is one that meets the rule and is approved.',
    hints: ['Count failures per source and account in Exhibit A.', 'Look each address up in Exhibit C, including its window.'],
    evidence: [ev('A', clRows.map((x) => aRows.findIndex((r) => r.ip === x.ip) + 1 + X.aHead)), ev('C', cRowsCited)], plausible: ['cl-quiet-yes'] }, o));

  const sub = (s: string) => s.replace(/%TARGET%/g, fa.target).replace(/%ORG%/g, fa.org).replace(/%RULE%/g, RULE_TEXT[fam](fa));
  const ph = r.phrase;
  const verdictLine = benign
    ? fam === 'win' ? `The run of failures came from ${fa.alert.ip}, the approved source of ${fa.alert.user}, inside its listed password-change window, and the session afterwards ran only that account's documented job.` : `The spray came from ${fa.alert.ip}, the listed test vendor address, inside the engagement window, and the test account only reached its listed scope.`
    : fa.kind === 'twoexp' ? `The failures came from the approved source of ${fa.alert.user}, but outside every listed window and with no change on record; the session then ran reconnaissance commands, which a stale stored password cannot explain.`
      : fa.kind === 'gap' ? `${fa.alert.ip} broke into ${fa.alert.user}; the EDR sensor was offline for part of the session, so what ran then is unknown.` : '';
  return {
    templateId: 'siem-auth', title: sub(ph.pick(TITLES[fam])), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS[fam])),
    variant: `${fam}-${fa.kind === 'plain' ? (fam === 'win' ? 'bruteforce' : fam === 'vpn' ? 'spray' : 'fatigue') : fa.kind}`,
    artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: `Apply the rule to Exhibit A: ${fa.alert.ip} is the only source that meets it${fam === 'win' ? `; ${fa.tool.ip} has more failures, but one per account` : ''}.`, evidenceRefs: [ev('A', firstLine)] },
      { text: `The run ends with a success as ${fa.alert.user} at ${hms(success)} UTC.`, evidenceRefs: [ev('A', succLine)] },
      { text: benign ? `Exhibit C approves exactly this source, account and window, so the alert is a false positive: close it with the entry as the reason and tune the rule for that entry (BN-1, BN-2).` : `Exhibit C does not cover this source for this activity${fa.kind === 'twoexp' ? ' at this time' : ''}, so treat ${fa.alert.user} as compromised and contain it (BN-3, BN-5).`, evidenceRefs: cRef.length ? [ev('C', cRef)] : undefined },
      { text: `Follow ${fa.alert.user} forward in Exhibit B${off ? ' after converting its local times to UTC' : ''}.`, evidenceRefs: [ev('B', bLine((x) => x.tag === 'session'))] },
      { text: 'Common traps: the source with the most failures is not always the one that fired the rule, and a register entry covers only its own source, purpose and window.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], fa.level === 1 ? 1 : 2)), mixedFormat: off !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign && level >= 2 ? 'benign' : fa.kind === 'gap' ? 'gap' : fa.kind === 'twoexp' ? 'two-explanations' : undefined,
      verdict: verdictLine || undefined,
    },
    fingerprint: [`siem-auth:${fam}:${fa.kind}`, fa.target, fa.alert.ip, fa.alert.user],
  };
}

function scopeWhy(fa: Facts, id: string): string {
  const fam = fa.family;
  if (fam === 'mfa') return `${fa.alert.ip} is not listed for ${fa.alert.user} or anyone else in Exhibit C: not a registered location, the office egress or a travel address.`;
  if (fam === 'vpn') {
    if (id === 'in') return `${fa.alert.ip} is the listed test vendor address and the spray falls inside the engagement window.`;
    if (id === 'chg') return `Exhibit C lists a test engagement, but from ${fa.approved.ip}, not from ${fa.alert.ip}; an approval covers only its listed source (BN-5).`;
    return `No Exhibit C entry lists ${fa.alert.ip}, and no test engagement is listed.`;
  }
  if (id === 'in') return `${fa.alert.ip} is the approved source of ${fa.alert.user}, and every failure falls inside the listed password-change window.`;
  if (id === 'out') return `${fa.alert.ip} is the approved source of ${fa.alert.user}, but the failures fall outside its nightly window and no change for it is listed.`;
  if (id === 'chg') return `A password change for ${fa.alert.user} was in progress, but the failures came from ${fa.alert.ip}, not from its approved source ${fa.approved.ip} (BN-5).`;
  return `${fa.alert.user} is approved only from ${fa.approved.ip}, the failures came from ${fa.alert.ip}, and no change for ${fa.alert.user} is listed.`;
}
function scopeWrong(fa: Facts, id: string): string {
  const fam = fa.family;
  const map: Record<string, string> = fam === 'win' ? {
    in: 'The alerting source and window do not both match the account\u2019s register entry.',
    out: fa.alert.ip === fa.approved.ip ? 'The failures fall inside a listed window for that source.' : 'The alerting source is not the approved source of that account at all.',
    chg: fa.alert.ip === fa.approved.ip ? 'The register lists the alerting source as that account\u2019s approved source.' : 'No change for that account is listed in the register.',
    none: fa.alert.ip === fa.approved.ip ? 'The alerting source does match the account\u2019s register entry.' : 'A change for that account is listed and was in progress at the time.',
    other: 'The alerting source is not listed as the approved source of any other account.',
    tool: 'The credential-audit source is a different address, which tries many default names once each.',
  } : fam === 'vpn' ? {
    in: 'The alerting source is not the listed test address, so the engagement does not cover it.',
    out: 'The alerting source is not a listed test address at all.',
    chg: fa.vendorListed ? 'The alerting source is itself the listed test address.' : 'No test engagement is listed in the register.',
    none: fa.vendorListed ? 'A test engagement is listed in the register (from another address or this one).' : 'This statement does not match the register.',
    other: 'The partner support address is a different address that only signs in successfully.',
    tool: 'The travel entry lists a different address and user.',
  } : {
    in: 'The user\u2019s registered location is the office egress address, not the alerting source.',
    out: 'The travel entry belongs to a different user and address.',
    chg: 'No user lists the alerting source as a registered location.',
    none: 'This statement does not match the directory.',
    other: 'The office egress address is a different address.',
    tool: 'That travel entry is for another account, so it cannot cover this sign-in.',
  };
  return map[id];
}

const GAP_TEXT = {
  'L-in': 'Listed maintenance caused the outage; the sign-in fell inside it; what ran then is unknown',
  'L-pre': 'Listed maintenance caused the outage; the session began before it; what ran then is unknown',
  'U-in': 'No listed change explains the outage; the sign-in fell inside it; what ran then is unknown',
  'U-pre': 'No listed change explains the outage; the session began before it; what ran then is unknown',
  none: 'Nothing ran on the host during the outage, because Exhibit B shows no rows for that time',
  alarm: 'The outage proves the intruder stopped the sensor, so its cause needs no further checking',
} as const;

function gapTask(fa: Facts, X: Built, aLine: (p: (x: ARow) => boolean) => number[], bLine: (p: (x: BRow) => boolean) => number[], o: Rng): Task {
  const g = fa.gap!;
  // The success itself may fall inside the gap (only Exhibit A records it) or before it; the outage may be listed.
  const inGap = X.success >= g.start && X.success <= g.end;
  const keyId = `${g.listed ? 'L' : 'U'}-${inGap ? 'in' : 'pre'}` as keyof typeof GAP_TEXT;
  const why = (id: keyof typeof GAP_TEXT): string => {
    if (id === keyId) return `Correct (AN-1, AN-2): ${g.listed ? 'Exhibit C lists the agent upgrade that took the sensor offline' : 'no Exhibit C entry explains the outage, so its cause still needs checking'}; Exhibit A, a separate source, shows the sign-in ${inGap ? 'inside' : 'before'} the outage, and nothing records what ran during it.`;
    if (id === 'none') return 'Violates AN-1: no rows during an outage means nothing was collected, not that nothing ran.';
    if (id === 'alarm') return 'Violates AN-3: nothing in the exhibits shows who or what took the sensor offline; the most alarming explanation is not evidence.';
    const wrongCause = id[0] !== keyId[0];
    const wrongTime = id.slice(2) !== keyId.slice(2);
    if (wrongCause && wrongTime) return `Both halves are wrong: Exhibit C ${g.listed ? 'does' : 'does not'} list the outage, and the sign-in came ${inGap ? 'during' : 'before'} it.`;
    if (wrongCause) return g.listed ? 'Exhibit C does list a maintenance change covering the outage.' : 'Exhibit C lists no change for the sensor on this host.';
    return inGap ? 'The success in Exhibit A falls inside the outage, not before it.' : 'The success in Exhibit A comes before the sensor disconnected.';
  };
  const opts: Opt[] = (Object.keys(GAP_TEXT) as (keyof typeof GAP_TEXT)[]).map((id) => ({ id: `g-${id}`, text: GAP_TEXT[id], why: why(id) }));
  const cRows = g.listed ? X.cLine((c) => c[0] === 'EDR sensor') : X.cLine((c) => c[0] === fa.alert.user);
  return single({ topic: 'siem', id: 'gap', exhibitRefs: ['A', 'B', 'C'], concept: 'collection-gap', prompt: 'Exhibit B has no rows while the EDR sensor was offline. Which statement about that outage and the session is best supported?',
    options: opts, correct: `g-${keyId}`, rules: ['AN-1', 'AN-2', 'AN-3'],
    reason: `The sensor was offline between its disconnect and reconnect rows in Exhibit B. ${g.listed ? 'Exhibit C lists the maintenance that explains why.' : 'No change in Exhibit C explains it, so the cause needs checking.'} ${inGap ? 'Exhibit A still recorded the sign-in during that time' : 'The sign-in came before the outage'}, but no exhibit records what the session ran while the sensor was offline, so that part of the timeline is unknown and is reported as a gap.`,
    takeaway: 'Missing events during an outage are unknown, not absent; fill the gap from an independent source and say what stays unknown.',
    hints: ['Find the sensor\u2019s disconnect and reconnect rows in Exhibit B, then look for a matching change in Exhibit C.', 'Which exhibit kept recording during the outage, and what does it record?'],
    evidence: [ev('A', aLine((x) => x.who === 'alert' && x.ok)), ev('B', bLine((x) => x.tag === 'sensor')), ev('C', cRows)],
    plausible: opts.filter((x) => x.id !== `g-${keyId}` && /^g-[LU]/.test(x.id)).slice(0, 2).map((x) => x.id) }, o);
}

const EXPLAIN_TEXT = {
  guess: 'Guessing: Exhibit C lists nothing that could have left a stale password',
  stale: 'Stale password: a listed change for the account explains why the job retried',
  often: 'Stale password: jobs often fail after changes, whether or not one is listed',
  tie: 'Neither: the exhibits cannot tell these two explanations apart in any way',
  alarm: 'Guessing: a long run of failures from one server is always a real attack',
  other: 'Stale password: the change listed for another service account explains this',
} as const;

function twoExpTask(fa: Facts, X: Built, bLine: (p: (x: BRow) => boolean) => number[], o: Rng): Task {
  const why: Record<keyof typeof EXPLAIN_TEXT, string> = {
    guess: 'Correct (AN-3): under the stated assumption the change calendar is complete, and it lists no change for this account, so the stale-password explanation has nothing to stand on; the reconnaissance in Exhibit B fits guessing too.',
    stale: 'No password change for this account is listed in Exhibit C, and the calendar is assumed complete.',
    often: 'Violates AN-3: the scenario states the governing assumption (the calendar is complete); a general tendency does not override it.',
    tie: 'Violates AN-3: the stated assumption decides between them, and Exhibit B agrees.',
    alarm: 'Violates AN-3: the conclusion must rest on the assumption and the evidence, not on the most alarming reading; failures alone fit both explanations.',
    other: 'Violates BN-5: a change for another account does not cover this account.',
  };
  const opts: Opt[] = (Object.keys(EXPLAIN_TEXT) as (keyof typeof EXPLAIN_TEXT)[]).map((id) => ({ id: `x-${id}`, text: EXPLAIN_TEXT[id], why: why[id] }));
  return single({ topic: 'siem', id: 'explain', exhibitRefs: ['A', 'B', 'C'], concept: 'false-positive-triage',
    prompt: 'Two explanations fit the failures from the account\u2019s approved source: a job retrying with a stale stored password after a password change, or someone guessing the password from that server. Assume the change calendar in Exhibit C is complete. Which conclusion is best supported?',
    options: opts, correct: 'x-guess', rules: ['AN-3', 'BN-5'],
    reason: `A stale stored password needs a password change, and the complete change calendar in Exhibit C lists none for ${fa.alert.user}. That rules out the stale-password explanation; the reconnaissance commands in Exhibit B after the success fit guessing as well.`,
    takeaway: 'When two explanations fit, apply the stated assumption and the evidence that only one of them predicts.',
    hints: ['What does a stale stored password require, and does Exhibit C show it for this account?', 'Check what the account did right after the success in Exhibit B.'],
    evidence: [ev('B', bLine((x) => x.tag === 'session')), ev('C', X.cLine((c) => c[0] === fa.alert.user))], plausible: ['x-stale', 'x-other'] }, o);
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver: reads the exhibit text, the rule stated in the intro and the public task text only            */
/* ------------------------------------------------------------------------------------------------------------------ */

interface PRow { line: number; t: number; user: string; ip: string; ok: boolean; extra: string }

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const A = seg.artifacts.find((a) => a.id === 'A')!;
  const B = seg.artifacts.find((a) => a.id === 'B')!;
  const C = seg.artifacts.find((a) => a.id === 'C')!;
  const head = cells(A.lines[0]);
  const fam: Family = head.includes('EventCode') ? 'win' : head.includes('app') ? 'mfa' : 'vpn';
  const rows: PRow[] = A.lines.slice(2).map((l, i) => {
    const c = cells(l);
    if (fam === 'win') return { line: i + 3, t: parseIso(c[0])!, user: c[2], ip: c[3], ok: c[1] === '4624', extra: c[4] };
    if (fam === 'vpn') return { line: i + 3, t: parseIso(c[0])!, user: c[1], ip: c[2], ok: c[3] === 'OK', extra: c[4] };
    return { line: i + 3, t: parseIso(c[0])!, user: c[1], ip: c[3], ok: /^Success/.test(c[4]), extra: c[4] };
  });
  // The rule, as the intro states it.
  const m = /(\d+) or more .*?within (\d+) minutes/.exec(seg.intro);
  if (!m) return { keys, problems: ['intro states no rule'] };
  const thr = Number(m[1]);
  const win = Number(m[2]) * MIN;
  const counted = (x: PRow) => (fam === 'mfa' ? /^MFA (denied|timeout)/.test(x.extra) : !x.ok);
  const fires = (ip: string) => {
    const evs = rows.filter((x) => x.ip === ip && counted(x));
    return evs.some((e) => {
      const inWin = evs.filter((x) => x.t >= e.t && x.t - e.t <= win);
      if (fam === 'vpn') return new Set(inWin.map((x) => x.user)).size >= thr;
      const per = new Map<string, number>();
      for (const x of inWin) per.set(x.user, (per.get(x.user) ?? 0) + 1);
      return [...per.values()].some((v) => v >= thr);
    });
  };
  const ips = [...new Set(rows.map((x) => x.ip))];
  const alertIps = ips.filter(fires);
  if (alertIps.length !== 1) return { keys, problems: [`expected one source that fires the rule, found ${alertIps.length}`] };
  const P = alertIps[0];
  const fails = rows.filter((x) => x.ip === P && counted(x));
  const succ = rows.find((x) => x.ip === P && x.ok && x.t > fails[0].t);
  if (!succ) return { keys, problems: ['no success from the alerting source'] };
  const U = succ.user;

  // Exhibit C coverage.
  const cRows = C.lines.slice(2).map(cells).filter((c) => c.length >= 4);
  if (!cRows.length) return { keys, problems: ['Exhibit C has no rows'] };
  const inWindow = (w: string, t: number) => {
    const d = new Date(t);
    const tod = d.getUTCHours() * 60 + d.getUTCMinutes();
    for (const x of w.matchAll(/daily (\d\d):(\d\d)-(\d\d):(\d\d) UTC/g)) if (tod >= +x[1] * 60 + +x[2] && tod <= +x[3] * 60 + +x[4]) return true;
    for (const x of w.matchAll(/(\d{4}-\d\d-\d\d) (\d\d:\d\d)-(\d\d:\d\d) UTC/g)) { const a = parseIso(`${x[1]}T${x[2]}:00Z`)!; const b = parseIso(`${x[1]}T${x[3]}:00Z`)!; if (t >= a && t <= b + 59_000) return true; }
    for (const x of w.matchAll(/(\d{4}-\d\d-\d\d) to (\d{4}-\d\d-\d\d)/g)) { const a = parseIso(`${x[1]}T00:00:00Z`)!; const b = parseIso(`${x[2]}T23:59:59Z`)!; if (t >= a && t <= b) return true; }
    return false;
  };
  const covered = (ip: string, users: string[], times: number[]): boolean => {
    if (fam === 'win') return users.every((u) => { const r = cRows.find((c) => c[0] === u && c[2].includes(`(${ip})`)) ?? cRows.find((c) => c[1] === 'Security tooling' && c[2].includes(`(${ip})`)); return !!r && times.every((t) => inWindow(r[4], t)); });
    if (fam === 'vpn') return cRows.some((c) => c[1] === ip && times.every((t) => inWindow(c[3], t)));
    return users.every((u) => cRows.some((c) => (c[0] === u || c[0] === 'All staff') && c[2] === ip) || cRows.some((c) => c[0] === u && new RegExp(`Travel: ${ip.replace(/\./g, '\\.')}(?![\\d.])`).test(c[4]) && times.every((t) => inWindow(c[4], t))));
  };
  const srcUsers = (ip: string) => [...new Set(rows.filter((x) => x.ip === ip).map((x) => x.user))];
  const srcTimes = (ip: string) => rows.filter((x) => x.ip === ip).map((x) => x.t);
  const benign = covered(P, fam === 'vpn' ? [] : [...new Set(fails.map((x) => x.user).concat(U))], [...fails.map((x) => x.t), succ.t]);

  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  const V = VERDICT[fam];
  byText('verdict', benign ? V.benign ?? '' : V.mal);

  // Scope statement.
  let scopeId: string;
  if (fam === 'win') {
    const own = cRows.find((c) => c[0] === U);
    const approvedHere = !!own && own[2].includes(`(${P})`);
    if (approvedHere) scopeId = benign ? 'in' : 'out';
    else scopeId = own && fails.every((x) => [...own[4].matchAll(/CHG-\d+ password rotation (\d{4}-\d\d-\d\d \d\d:\d\d-\d\d:\d\d UTC)/g)].some((w) => inWindow(w[1], x.t))) ? 'chg' : 'none';
  } else if (fam === 'vpn') {
    const vendor = cRows.find((c) => /^Test vendor/.test(c[0]));
    scopeId = vendor && vendor[1] === P ? (benign ? 'in' : 'out') : vendor ? 'chg' : 'none';
  // Exact address match: 198.51.100.22 must not match inside 198.51.100.227.
  } else scopeId = cRows.some((c) => c[2] === P || new RegExp(`(?<![\\d.])${P.replace(/\./g, '\\.')}(?![\\d.])`).test(c[4])) ? 'in' : 'none';
  byText('scope', SCOPE[fam].find((x) => x.id === scopeId)!.text);
  byText('src', P);
  byText('acct', U);
  byText('time', `${new Date(succ.t).toISOString().slice(11, 19)} UTC`);

  // Exhibit B: the account's rows at or after the success (any time zone).
  const post = seg.tasks.find((x) => x.id === 'post');
  if (post) {
    const ids: string[] = [];
    B.lines.slice(2).forEach((l) => {
      const c = cells(l);
      const t = parseIso(c[0]);
      if (t === null || c[1] !== U || t < succ.t) return;
      const opt = post.options.find((x) => x.text === `${c[0]}  ${c[2]}`);
      if (opt) ids.push(opt.id);
    });
    keys.post = { ids };
  }
  const next = seg.tasks.find((x) => x.id === 'next');
  if (next) {
    const acts = next.options.map((x) => ({ id: x.id, a: classifyTriage(x.text) }));
    if (acts.some((x) => !x.a)) problems.push('next: an option does not read as a disposition');
    const d = bestDisposition(acts.flatMap((x) => (x.a ? [x.a] : [])), { benign });
    const hit = acts.filter((x) => x.a === d.best);
    if (hit.length === 1) keys.next = { ids: [hit[0].id] }; else problems.push('next: rules do not give exactly one answer');
  }
  const cls = seg.tasks.find((x) => x.id === 'class');
  if (cls) keys.class = { rows: Object.fromEntries((cls.rows ?? []).map((row) => {
    const ip = row.label;
    const f = ip === P;
    const cov = f ? benign : covered(ip, srcUsers(ip), srcTimes(ip));
    return [row.id, choiceByLabel(cls, CLASS_CHOICES[f ? (cov ? 1 : 0) : cov ? 2 : 3].text) ?? '?'];
  })) };
  const gap = seg.tasks.find((x) => x.id === 'gap');
  if (gap) {
    const sensor = B.lines.slice(2).map(cells).filter((c) => /^\[sensor\]/.test(c[2] ?? '')).map((c) => parseIso(c[0])!);
    if (sensor.length !== 2) problems.push('gap: expected one sensor outage');
    else {
      const inGap = succ.t >= sensor[0] && succ.t <= sensor[1];
      const host = /host=(\S+)/.exec(A.title)?.[1] ?? '';
      const listed = cRows.some((c) => c[0] === 'EDR sensor' && c[2] === host && inWindow(c[4], sensor[0]) && inWindow(c[4], sensor[1]));
      byText('gap', GAP_TEXT[`${listed ? 'L' : 'U'}-${inGap ? 'in' : 'pre'}` as keyof typeof GAP_TEXT]);
    }
  }
  if (seg.tasks.some((x) => x.id === 'explain')) {
    // A stale password needs a listed change for the account covering the failures (the calendar is assumed complete).
    const own = cRows.find((c) => c[0] === U);
    const change = !!own && fails.every((x) => [...own[4].matchAll(/CHG-\d+ password rotation (\d{4}-\d\d-\d\d \d\d:\d\d-\d\d:\d\d UTC)/g)].some((w) => inWindow(w[1], x.t)));
    byText('explain', change ? EXPLAIN_TEXT.stale : EXPLAIN_TEXT.guess);
  }
  return { keys, problems };
}

export const authAttack: PbqTemplate<Facts> = {
  id: 'siem-auth', version: 7, topic: 'siem', domain: 'Security Operations', name: 'Authentication alerts: brute force, spray or MFA fatigue',
  concepts: ['brute-force-success', 'password-spray', 'mfa-fatigue', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'log-correlation', 'time-normalization', 'alert-priority'],
  variants: ['win-bruteforce', 'win-benign', 'win-gap', 'win-twoexp', 'vpn-spray', 'vpn-benign', 'mfa-fatigue'],
  provides: ['compromised-account', 'attacker-ip'], accepts: ['phish-credentials'],
  review3: true,
  drawFacts, build, solve,
};
