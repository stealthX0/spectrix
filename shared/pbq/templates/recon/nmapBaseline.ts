/**
 * Recon 1: Nmap service scan vs an approved baseline: identify server roles, insecure protocols, a rogue service,
 * filtered ports and when a credentialed scan is needed.
 */
import { DIFFICULTY } from '../../difficulty';
import { portInfo } from '../../constants/ports';
import { cells } from '../../engines/log';
import { nmapGrepable, nmapNormal, parseNmapGrepable, parseNmapNormal, type Port, type ScanHost } from '../../engines/net';
import { PRIVATE_NETS, distinct } from '../../engines/pools';
import type { Streams } from '../../rng';
import { joinList, table, withArticle } from '../../text';
import { choiceByLabel } from '../../solverView';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView } from '../../types';
import { ev, multi, rowsTask, single, type Opt } from '../helpers';

type Role = 'web' | 'file' | 'db' | 'printer' | 'mail' | 'ws';
const ROLE_LABEL: Record<Role, string> = { web: 'web server', file: 'Windows file server', db: 'database server', printer: 'network printer', mail: 'mail server', ws: 'admin workstation' };
const P = (port: number, proto: 'tcp' | 'udp', version: string, state: Port['state'] = 'open', script?: string[]): Port => ({ port, proto, state, service: portInfo(port)?.service ?? 'unknown', version, script });

function portsFor(role: Role, r: Streams['facts'], insecure: boolean): Port[] {
  switch (role) {
    case 'web': return [P(22, 'tcp', 'OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)'), P(80, 'tcp', 'nginx 1.24.0'), P(443, 'tcp', 'nginx 1.24.0'), ...(insecure ? [P(21, 'tcp', 'vsftpd 3.0.5')] : [])];
    case 'file': return [P(135, 'tcp', 'Microsoft Windows RPC'), P(139, 'tcp', 'Microsoft Windows netbios-ssn'), P(445, 'tcp', '', 'open', insecure ? ['| smb-protocols:', '|   dialects:', '|     NT LM 0.12 (SMBv1) [dangerous, but default]', '|     2.0.2', '|     2.1', '|     3.0', '|_    3.0.2'] : ['| smb-protocols:', '|   dialects:', '|     3.0', '|     3.0.2', '|_    3.1.1']), P(3389, 'tcp', 'Microsoft Terminal Services', 'filtered')];
    case 'db': return [P(1433, 'tcp', 'Microsoft SQL Server 2019 15.00.2000'), P(135, 'tcp', 'Microsoft Windows RPC'), P(3389, 'tcp', 'Microsoft Terminal Services')];
    case 'printer': return [P(80, 'tcp', 'HP-ChaiSOE 1.0'), ...(insecure ? [P(23, 'tcp', 'Linux telnetd'), P(161, 'udp', 'SNMPv1 server (public)')] : [P(443, 'tcp', 'HP-ChaiSOE 1.0')])];
    case 'mail': return [P(25, 'tcp', 'Postfix smtpd'), P(443, 'tcp', 'nginx 1.24.0'), P(22, 'tcp', 'OpenSSH 9.2p1 Debian 2 (protocol 2.0)'), ...(insecure ? [P(69, 'udp', '')] : [])];
    case 'ws': return [P(135, 'tcp', 'Microsoft Windows RPC'), P(445, 'tcp', ''), P(3389, 'tcp', 'Microsoft Terminal Services')];
  }
  void r;
}

interface H { role: Role; name: string; ip: string; ports: Port[]; approved: string[] }
interface Facts { hosts: H[]; rogue: { hostIdx: number; port: Port }; decoys: { hostIdx: number; port: Port }[]; net: string; level: Level; org: string; oldBannerIdx: number }

const ROGUES: Port[] = [
  { port: 5900, proto: 'tcp', state: 'open', service: 'vnc', version: 'VNC (protocol 3.8)' },
  { port: 4444, proto: 'tcp', state: 'open', service: 'krb524', version: '' },
  { port: 8888, proto: 'tcp', state: 'open', service: 'sun-answerbook', version: 'SimpleHTTPServer 0.6 (Python 3.10.12)' },
];
const DECOYS: Port[] = [
  { port: 8080, proto: 'tcp', state: 'open', service: 'http-proxy', version: 'Jetty 10.0.18' },
  { port: 5432, proto: 'tcp', state: 'open', service: 'postgresql', version: 'PostgreSQL DB 15.4' },
  { port: 3306, proto: 'tcp', state: 'open', service: 'mysql', version: 'MySQL 8.0.35' },
];

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const net = core ? core.internalNet.replace(/\.0\/24$/, '') : f.pick(PRIVATE_NETS);
  const extra = f.shuffle<Role>(['web', 'file', 'mail', 'ws']).slice(0, level === 3 ? 2 : 1);
  const roles = f.shuffle<Role>(['db', 'printer', ...extra]);
  // At L3 the last host goes to the grepable exhibit, which has no script output: keep the file server out of it.
  if (level === 3 && roles[roles.length - 1] === 'file') roles.unshift(roles.pop()!);
  const nums = distinct(roles.length, () => f.int(5, 250));
  const insecureRoles = new Set(f.sample(roles.filter((x) => ['web', 'file', 'printer', 'mail'].includes(x)), level === 1 ? 2 : 3));
  insecureRoles.add('printer');
  const hosts: H[] = roles.map((role, i) => {
    const ports = portsFor(role, f, insecureRoles.has(role));
    const pfx = { web: 'web', file: 'fs', db: 'sql', printer: 'prn', mail: 'mail', ws: 'adm' }[role];
    return { role, name: `${pfx}${String(f.int(1, 9)).padStart(2, '0')}.corp.example`, ip: `${net}.${nums[i]}`, ports, approved: ports.map((p) => `${p.port}/${p.proto}`) };
  });
  const rogueHost = f.int(0, hosts.length - 1);
  const rogue = { hostIdx: rogueHost, port: f.pick(ROGUES) };
  hosts[rogueHost].ports = [...hosts[rogueHost].ports, rogue.port];
  const nDecoy = f.int(k.falsePositives[0], k.falsePositives[1]);
  // Unusual-but-approved ports go to servers first; a printer only gets one when no other host is left, and then the
  // embedded web console on 8080 (DECOYS[0]) rather than a database.
  const isPrn = (i: number) => hosts[i].role === 'printer';
  const pool = hosts.map((_, i) => i).filter((i) => i !== rogueHost);
  const picked = f.sample(pool.filter((i) => !isPrn(i)), Math.min(nDecoy, pool.filter((i) => !isPrn(i)).length));
  const decoyHosts = picked.length < nDecoy ? [...pool.filter(isPrn), ...picked].slice(0, nDecoy) : picked;
  const decoys = decoyHosts.map((hi, j) => ({ hostIdx: hi, port: DECOYS[j] }));
  for (const d of decoys) { hosts[d.hostIdx].ports = [...hosts[d.hostIdx].ports, d.port]; hosts[d.hostIdx].approved.push(`${d.port.port}/${d.port.proto}`); }
  const webIdx = hosts.findIndex((h) => h.role === 'web' || h.role === 'mail');
  // Every PBQ has a filtered port on a host shown in normal output (never the last host, which is grepable at L3).
  const fh = hosts.slice(0, -1).find((h) => h.ports.some((p) => p.state === 'filtered')) ?? hosts[0];
  if (!fh.ports.some((p) => p.state === 'filtered')) {
    // A filtered management port that fits the host: RDP on Windows roles, SSH or HTTPS elsewhere.
    const prefs = ['file', 'db', 'ws'].includes(fh.role) ? [3389, 443, 22] : [22, 443, 3389];
    const port = prefs.find((x) => !fh.ports.some((p) => p.port === x))!;
    fh.ports.push(P(port, 'tcp', '', 'filtered'));
  }
  return { hosts, rogue, decoys, net, level, org: core?.org ?? f.pick(['Pinecrest University', 'Hollis Manufacturing', 'Northwind Health', 'Larkspur County Services']), oldBannerIdx: webIdx };
}

const INSECURE = (p: Port) => [21, 23, 69, 161].includes(p.port) || (p.port === 445 && (p.script ?? []).some((s) => s.includes('SMBv1')));
/** Clear-text or deprecated protocol (by port) -> the secure replacement offered in the dropdown. */
const REPLACEMENT: Record<number, string> = { 21: 'SFTP or FTPS', 23: 'SSH', 69: 'SFTP or FTPS', 161: 'SNMPv3 with authPriv', 445: 'SMBv3 only (disable SMBv1)' };
const REP_CHOICES = [{ id: 'rp-ssh', text: 'SSH' }, { id: 'rp-sftp', text: 'SFTP or FTPS' }, { id: 'rp-snmp3', text: 'SNMPv3 with authPriv' }, { id: 'rp-smb3', text: 'SMBv3 only (disable SMBv1)' }];
const repId = (port: number) => REP_CHOICES.find((c) => c.text === REPLACEMENT[port])!.id;
/** Services offered as "not insecure" distractors, with why each one is protected by design. */
const SECURE_WHY: Record<number, string> = {
  22: 'SSH encrypts the session and the credentials',
  443: 'HTTPS wraps the traffic in TLS',
  1433: 'SQL Server encrypts the login exchange and supports TLS for the whole session',
  3389: 'RDP sessions are encrypted (TLS with Network Level Authentication on current Windows)',
};

/**
 * smb-protocols is a host script, so Nmap prints its output under "Host script results:" after the port table, not
 * under 445/tcp. The scan engine attaches scripts to ports, so the template renders them here.
 */
function hostScripts(lines: string[], hosts: readonly ScanHost[]): string[] {
  const out = [...lines];
  for (const h of hosts) {
    const script = h.ports.flatMap((p) => p.script ?? []);
    if (!script.length) continue;
    const start = out.findIndex((l) => l === `Nmap scan report for ${h.name} (${h.ip})`);
    let end = start + 1;
    while (end < out.length && out[end] !== '') end++;
    const block = out.slice(start, end).filter((l) => !l.startsWith('|'));
    out.splice(start, end - start, ...block, '', 'Host script results:', ...script);
  }
  return out;
}

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const scan: ScanHost[] = fa.hosts.map((h) => ({ name: h.name, ip: h.ip, latency: `0.00${n.int(10, 99)}`, ports: [...h.ports].sort((a, b) => a.proto.localeCompare(b.proto) || a.port - b.port), notShown: 65535 - h.ports.filter((p) => p.proto === 'tcp').length }));
  // At L3 the last host comes from a second run saved in grepable format (mixed formats).
  const normalHosts = level === 3 ? scan.slice(0, -1) : scan;
  const A = { id: 'A', kind: 'terminal' as const, title: 'Nmap service scan of the server subnet', source: 'Nmap (normal output)', lines: hostScripts(nmapNormal(normalHosts, `nmap -sS -sU -sV --script smb-protocols -p T:1-65535,U:69,161 ${fa.net}.0/24`, 256, `${n.int(300, 900)}.${n.int(10, 99)}`), normalHosts) };
  const B = { id: 'B', kind: 'table' as const, title: 'Approved service baseline (CMDB)', source: 'CMDB export', lines: table(['Host', 'IP', 'Role', 'Approved services'], fa.hosts.map((h) => [h.name, h.ip, ROLE_LABEL[h.role], h.approved.join(', ')])) };
  const arts = [A, B];
  if (level === 3) arts.push({ id: 'C', kind: 'terminal' as const, title: 'Second scan run saved as grepable output (-oG)', source: 'Nmap (grepable output)', lines: [`# Nmap -oG output, host ${scan[scan.length - 1].ip}`, ...nmapGrepable(scan.slice(-1))] });
  const where = (h: H) => (level === 3 && h === fa.hosts[fa.hosts.length - 1] ? 'C' : 'A');
  // Evidence for a host's port: its "Nmap scan report" line (which names the IP), the port line and, for SMB, the
  // SMBv1 dialect line under "Host script results:". The grepable line carries all of it.
  const evFor = (h: H, port?: number) => {
    if (where(h) === 'C') return ev('C', [arts[2].lines.findIndex((l) => l.includes(h.ip) && l.includes('Ports:')) + 1]);
    const idx = A.lines.findIndex((l) => l.startsWith('Nmap scan report') && l.includes(`(${h.ip})`));
    if (port === undefined) return ev('A', [idx + 1]);
    let end = idx + 1;
    while (end < A.lines.length && !A.lines[end].startsWith('Nmap scan report')) end++;
    const lines = [idx + 1];
    for (let i = idx + 1; i < end; i++) if (A.lines[i].startsWith(`${port}/`) || (port === 445 && A.lines[i].includes('SMBv1'))) lines.push(i + 1);
    return ev('A', lines);
  };
  const tag = { topic: 'recon' as const };
  const tasks = [];
  const refs = level === 3 ? ['A', 'C'] : ['A'];

  // 1. identify the database server
  const db = fa.hosts.find((h) => h.role === 'db')!;
  // Second audit E-3: a non-database host can carry an approved database port (5432/3306); say so instead of listing
  // only its first three ports, so the explanation does not hide the one fact that makes the option tempting.
  const DB_PORTS = [1433, 1521, 3306, 5432, 27017];
  const dbNote = (h: (typeof fa.hosts)[number]) => {
    const p = h.ports.find((x) => x.state === 'open' && DB_PORTS.includes(x.port));
    return p ? `; its ${p.port}/${p.proto} ${p.service} is a supporting database on that host, while ${db.ip} is built around database services and exposes SQL Server` : '';
  };
  const others = fa.hosts.filter((h) => h !== db).slice(0, 3);
  tasks.push(single({ ...tag, id: 'db', exhibitRefs: refs, concept: 'nmap-reading', prompt: 'Based on the scan output alone, which host is the database server?',
    options: [db, ...others].map((h) => ({ id: `h-${h.ip}`, text: h.ip, why: h === db ? `Correct: ${h.ip} exposes 1433/tcp with a Microsoft SQL Server version string.` : `${h.ip} shows ${joinList(h.ports.filter((p) => p.state === 'open').slice(0, 3).map((p) => `${p.port}/${p.proto} ${p.service}`))}, typical of ${withArticle(ROLE_LABEL[h.role])}${dbNote(h)}.` })),
    correct: `h-${db.ip}`,
    reason: `Port 1433/tcp with the service ms-sql-s and a SQL Server version banner identifies ${db.ip} as the database server. Read the open ports and VERSION column, not the hostname.`,
    takeaway: 'Identify roles from open ports and version banners.',
    hints: ['Which well-known port belongs to Microsoft SQL Server?', 'Check the VERSION column for each host.'],
    evidence: [evFor(db, 1433)] }, o));

  // 2. insecure protocols
  const insecure = fa.hosts.flatMap((h) => h.ports.filter(INSECURE).map((p) => ({ h, p })));
  const secureCands = fa.hosts.flatMap((h) => h.ports.filter((p) => !INSECURE(p) && p.state === 'open' && SECURE_WHY[p.port] !== undefined).map((p) => ({ h, p })));
  const pick2 = o.sample(secureCands, Math.max(2, 6 - insecure.length));
  const svcLabel = (x: { h: H; p: Port }) => `${x.h.ip} ${x.p.port}/${x.p.proto} (${x.p.port === 445 ? 'SMB' : x.p.service})`;
  const insOpts: Opt[] = [...insecure, ...pick2].map((x) => ({ id: `s-${x.h.ip}-${x.p.port}`, text: svcLabel(x), why: INSECURE(x.p) ? `Correct: ${x.p.port === 445 ? 'the smb-protocols script shows the SMBv1 dialect enabled' : portInfo(x.p.port)?.insecure}.` : `${x.p.service} on ${x.p.port}/${x.p.proto} at ${x.h.ip} is not a clear-text protocol: ${SECURE_WHY[x.p.port]}.` }));
  tasks.push(multi({ ...tag, id: 'insecure', exhibitRefs: refs, concept: 'insecure-protocols', prompt: `Which services use insecure protocols that should be replaced or disabled? Select ${insecure.length}.`, options: insOpts, correct: insecure.map((x) => `s-${x.h.ip}-${x.p.port}`),
    reason: `${joinList(insecure.map((x) => `${x.p.port === 445 ? 'SMBv1' : x.p.service.toUpperCase()} on ${x.h.ip}`))} send credentials or data without protection or rely on deprecated protocol versions. SSH, HTTPS, SQL Server logins and RDP are encrypted by design.`,
    takeaway: 'Telnet, FTP, TFTP, SNMP v1/v2c and SMBv1 are the classic insecure protocols.',
    hints: ['Look for well-known clear-text services in the PORT column.', 'Read the smb-protocols output under "Host script results" for the dialects offered.'],
    evidence: insecure.map((x) => evFor(x.h, x.p.port)), plausible: pick2.length ? [`s-${pick2[0].h.ip}-${pick2[0].p.port}`] : undefined }, o));

  // 3. rogue service
  const rh = fa.hosts[fa.rogue.hostIdx];
  const rogueLabel = `${rh.ip} ${fa.rogue.port.port}/tcp`;
  const decoyOpts = fa.decoys.map((d) => ({ h: fa.hosts[d.hostIdx], p: d.port }));
  const filler = fa.hosts.filter((h) => h !== rh).flatMap((h) => h.ports.filter((p) => p.state === 'open' && !fa.decoys.some((d) => d.port === p)).slice(0, 1).map((p) => ({ h, p })));
  const rOpts: Opt[] = [{ id: 'rg-yes', text: rogueLabel, why: `Correct: ${fa.rogue.port.port}/tcp is open on ${rh.ip} but is not in that host’s approved services in Exhibit B.` },
    ...[...decoyOpts, ...filler].slice(0, 3).map((x, i) => ({ id: `rg-${i}`, text: `${x.h.ip} ${x.p.port}/${x.p.proto}`, why: `${x.p.port}/${x.p.proto} on ${x.h.ip} is listed as approved in Exhibit B${fa.decoys.some((d) => d.port === x.p) ? ', even though it looks unusual' : ''}.` }))];
  tasks.push(single({ ...tag, id: 'rogue', exhibitRefs: [...refs, 'B'], concept: 'rogue-service', prompt: 'Comparing the scan with Exhibit B, which open service is not approved?', options: rOpts, correct: 'rg-yes',
    reason: `Only ${rogueLabel} is open without appearing in the approved baseline. Unusual ports that are on the baseline are expected; a service missing from it may be an unauthorized install or persistence.`,
    takeaway: 'Rogue = not on the approved baseline, not just "unusual".',
    hints: ['Compare each host’s open ports with its row in Exhibit B.', 'An odd port can still be approved.'],
    evidence: [evFor(rh, fa.rogue.port.port), ev('B', [fa.hosts.indexOf(rh) + 3])], plausible: decoyOpts.length ? ['rg-0'] : undefined }, o));

  // 4. replacements
  const repChoices = REP_CHOICES;
  // Service and port only: the host address would answer the insecure-services task.
  const repLabel = (x: { h: H; p: Port }) => `${x.p.port === 445 ? 'SMBv1' : x.p.service} on ${x.p.port}/${x.p.proto}`;
  const repRows = insecure.filter((x, i, arr) => arr.findIndex((y) => y.p.port === x.p.port) === i).slice(0, 4);
  if (repRows.length >= 2) tasks.push(rowsTask('dropdown', { ...tag, id: 'replace', exhibitRefs: refs, concept: 'insecure-protocols', prompt: 'Choose the secure replacement for each insecure service.', choices: repChoices,
    rows: repRows.map((x, i) => ({ id: `rr-${i}`, label: repLabel(x), correct: repId(x.p.port), why: `${x.p.port === 445 ? 'SMBv1' : x.p.service} → ${REPLACEMENT[x.p.port]}: ${x.p.port === 445 ? 'SMBv1 is deprecated and lacks the protections of SMB 2 and 3 (SMB 3 adds encryption)' : portInfo(x.p.port)?.insecure}.` })),
    reason: 'Each clear-text protocol has an encrypted, authenticated successor: SSH for Telnet, SFTP/FTPS for FTP and TFTP, SNMPv3 with authentication and privacy, and SMBv3 instead of SMBv1.',
    takeaway: 'Replace, do not just filter, clear-text management protocols.',
    hints: ['Think about which protocol encrypts the same job.', 'SNMP has a version with authentication and privacy.'],
    evidence: repRows.map((x) => evFor(x.h, x.p.port)) }, o));

  // 5. filtered port meaning
  const filtHost = fa.hosts.slice(0, -1).find((h) => h.ports.some((p) => p.state === 'filtered'))!;
  const fport = filtHost.ports.find((p) => p.state === 'filtered')!.port;
  tasks.push(single({ ...tag, id: 'filtered', exhibitRefs: refs, concept: 'nmap-reading', prompt: `What does "filtered" for ${fport}/tcp in the scan tell the analyst?`,
    options: [
      { id: 'f-fw', text: 'A filter dropped the probes, so the state is unknown', why: 'Correct: filtered means Nmap could not tell whether the port is open because packets were dropped.' },
      { id: 'f-auth', text: 'The service is running but requires authentication first', why: 'Authentication happens after a connection; Nmap would report the port as open.' },
      { id: 'f-closed', text: 'The host answered with a reset, so nothing is listening there', why: 'A reset means closed, which Nmap reports separately from filtered.' },
      { id: 'f-down', text: 'The host itself was down during that part of the scan', why: `The same host block reports other open ports, so ${filtHost.ip} was up.` },
    ], correct: 'f-fw',
    reason: `Nmap reports ${fport}/tcp on ${filtHost.ip} as filtered: probes were dropped or blocked, so it cannot determine the state. It does not prove the service is absent: it may still be listening behind a host firewall.`,
    takeaway: 'Filtered = no answer (blocked), not closed and not proven absent.',
    hints: [`Find ${fport}/tcp in ${filtHost.ip}’s block.`, 'How do closed and filtered differ in what the scanner received?'],
    evidence: [evFor(filtHost, fport)], plausible: ['f-closed'] }, o));

  // 6. credentialed vs banner
  // The host with a Linux distribution banner (web or mail), else the SQL Server: both show a version string.
  const wh = fa.hosts[fa.oldBannerIdx] ?? db;
  tasks.push(single({ ...tag, id: 'cred', exhibitRefs: refs, concept: 'vuln-false-positive', domain: 'Vulnerability Management', prompt: 'The server team says every server in the scan is fully patched, although some version strings look old. What is the best way to confirm?',
    options: [
      { id: 'c-cred', text: 'Run a credentialed scan of the installed packages', why: 'Correct: a credentialed scan checks the software actually installed, so fixes that did not change the banner are recognized.' },
      { id: 'c-fast', text: 'Repeat the same scan faster with -T5 to reduce noise', why: 'Timing changes speed, not what the banner says; the result would be the same.' },
      { id: 'c-banner', text: 'Trust the banner, since services always report patch levels', why: 'Banners often keep the upstream version number even after a backported fix.' },
      { id: 'c-passive', text: 'Search public DNS and certificate logs for the host instead', why: 'Passive sources do not show installed package versions on an internal server.' },
    ], correct: 'c-cred',
    reason: `The scan of ${wh.ip} only shows version banners. Banners are inferred evidence and can lag behind the installed fixes (Linux distributions, for example, often backport security fixes without changing the upstream version number). A credentialed (authenticated) scan reads the installed software and settles it.`,
    takeaway: 'Banner says old, admin says patched: run a credentialed scan.',
    hints: ['What can an authenticated scan see that a network scan cannot?', 'Does a service banner always change when a fix is installed?'],
    evidence: [evFor(wh)], plausible: ['c-banner'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'recon-nmap', title: ph.pick(['Server subnet service review', 'Nmap results versus the baseline', 'Quarterly exposure scan', 'Unexpected services on the server VLAN']),
    intro: ph.pick(['You ran an authorized service scan of the server subnet during the maintenance window.', 'The audit team asked for proof that only approved services are exposed internally.', 'A new hire’s scan results need an experienced review before they go into the report.', 'After a merger, the inherited server subnet was scanned for the first time.']),
    context: ph.pick([`${fa.org} keeps an approved service baseline per host in its CMDB.`, `${fa.org} must remove clear-text management protocols before its next audit.`, `${fa.org} had an incident last year that started from an unmanaged remote-access tool.`]),
    variant: level === 3 ? 'mixed-output' : fa.hosts.some((h) => h.role === 'mail') ? 'with-mail' : 'no-mail', artifacts: arts, tasks,
    walkthrough: [
      { text: 'Skim each host block for open ports and the VERSION column to assign roles.', evidenceRefs: [evFor(db, 1433)] },
      { text: `Flag clear-text protocols: ${joinList(insecure.map((x) => svcLabel(x)))}.`, evidenceRefs: insecure.map((x) => evFor(x.h, x.p.port)) },
      { text: `Diff the scan against Exhibit B: only ${rogueLabel} is unapproved.`, evidenceRefs: [evFor(rh, fa.rogue.port.port)] },
      { text: fa.decoys.length ? 'Unusual but approved ports (false positives for "rogue") should be ignored.' : 'Every other service matches the baseline.' },
      { text: 'Candidates lose points by reading "filtered" as closed, or by trusting banners over a credentialed scan.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: level === 3 },
    fingerprint: ['recon-nmap', fa.net, rh.name, String(fa.rogue.port.port)],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const A = seg.artifacts.find((a) => a.id === 'A')!; const B = seg.artifacts.find((a) => a.id === 'B')!; const C = seg.artifacts.find((a) => a.id === 'C');
  const hosts = [...parseNmapNormal(A.lines), ...(C ? parseNmapGrepable(C.lines) : [])];
  const base = new Map(B.lines.slice(2).map(cells).map((c) => [c[1], c[3].split(', ')]));
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const one = (id: string, pick: (text: string) => boolean) => {
    const task = t(id);
    if (!task) return;
    const hit = task.options.filter((o) => pick(o.text));
    if (hit.length === 1) keys[id] = { ids: [hit[0].id] }; else problems.push(`${id}: ${hit.length} options match`);
  };
  const dbs = hosts.filter((h) => h.ports.some((p) => p.port === 1433 && p.state === 'open' && /SQL Server/.test(p.version)));
  if (dbs.length !== 1) problems.push(`db: ${dbs.length} SQL Server hosts`);
  one('db', (x) => x === dbs[0]?.ip);
  // Clear-text by port, and SMB when the host's smb-protocols output (parsed onto its last port) offers SMBv1.
  const smb1 = (h: (typeof hosts)[number]) => h.ports.some((p) => (p.script ?? []).some((s) => /SMBv1/.test(s)));
  const ins = new Set(hosts.flatMap((h) => h.ports.filter((p) => p.state === 'open' && ([21, 23, 69, 161].includes(p.port) || (p.port === 445 && smb1(h)))).map((p) => `${h.ip} ${p.port}/${p.proto}`)));
  const it = t('insecure');
  if (it) keys.insecure = { ids: it.options.filter((o) => ins.has(o.text.split(' (')[0])).map((o) => o.id) };
  const rogue = hosts.flatMap((h) => h.ports.filter((p) => p.state === 'open' && !(base.get(h.ip) ?? []).includes(`${p.port}/${p.proto}`)).map((p) => `${h.ip} ${p.port}/${p.proto}`));
  if (rogue.length !== 1) problems.push(`expected one rogue service, found ${rogue.length}`);
  one('rogue', (x) => x === rogue[0]);
  const rp = t('replace');
  if (rp) keys.replace = { rows: Object.fromEntries((rp.rows ?? []).map((row) => { const port = Number(/ (\d+)\//.exec(row.label)![1]); return [row.id, choiceByLabel(rp, REPLACEMENT[port]) ?? '?']; })) };
  const ft = t('filtered')!;
  const fm = /"filtered" for (\d+)\/tcp in the scan/.exec(ft.prompt)!;
  if (!hosts.some((h) => h.ports.some((p) => p.port === Number(fm[1]) && p.state === 'filtered'))) problems.push('filtered: port is not filtered in the scan');
  // Nmap's state definitions: filtered = no response or an ICMP unreachable, so open or closed cannot be told.
  one('filtered', (x) => /^a filter dropped the probes/i.test(x));
  // Only an authenticated check reads what is installed rather than what the service announces.
  one('cred', (x) => /^run a credentialed scan\b/i.test(x));
  return { keys, problems };
}

export const nmapBaseline: PbqTemplate<Facts> = {
  id: 'recon-nmap', version: 7, topic: 'recon', domain: 'Security Operations', name: 'Nmap scan versus approved baseline',
  concepts: ['nmap-reading', 'insecure-protocols', 'rogue-service', 'vuln-false-positive'],
  variants: ['with-mail', 'no-mail', 'mixed-output'], provides: ['host-inventory'], accepts: [],
  drawFacts, build, solve,
};
