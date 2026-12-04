/**
 * Recon 1 (review 3): an Nmap service scan checked against the approved baseline and the change records.
 *
 * Structures: Nmap normal output, a scanner CSV export of the same run, or (L3) normal output plus a second run saved as
 * grepable output. Two reference exhibits: the CMDB baseline (with retired and unusual-but-approved rows) and the change
 * records (implemented, scheduled, rejected and late changes; only an implemented change dated on or before the scan
 * approves a service).
 *
 * Outcomes, with the same title, intro, context and task list:
 *  - malicious: one open service is approved by neither reference (near-miss change rows for it or for another host);
 *  - benign (L2 about 10%, L3 about 17%): every service the baseline does not list is covered by an implemented change;
 *  - gap (L3): a host the baseline lists as active has no results in the scan, so its services are unknown (AN-1).
 * Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { portInfo } from '../../constants/ports';
import { cells } from '../../engines/log';
import { nmapGrepable, nmapNormal, parseNmapGrepable, parseNmapNormal, type Port, type ScanHost } from '../../engines/net';
import { PRIVATE_NETS, distinct } from '../../engines/pools';
import { day, drawBaseTime, dt } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { joinList, table, withArticle } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Role = 'web' | 'file' | 'db' | 'printer' | 'mail' | 'ws' | 'app';
type Fmt = 'normal' | 'csv' | 'mixed' | 'mixed-csv';
type Kind = 'plain' | 'benign' | 'gap';
type ChgStatus = 'cover' | 'rejected' | 'scheduled' | 'late' | 'other';
const ROLE_LABEL: Record<Role, string> = { web: 'web server', file: 'Windows file server', db: 'database server', printer: 'network printer', mail: 'mail server', ws: 'admin workstation', app: 'application server' };
const PFX: Record<Role, string> = { web: 'web', file: 'fs', db: 'sql', printer: 'prn', mail: 'mail', ws: 'adm', app: 'app' };
const P = (port: number, proto: 'tcp' | 'udp', version: string, state: Port['state'] = 'open', script?: string[]): Port => ({ port, proto, state, service: portInfo(port)?.service ?? 'unknown', version, script });
const SMB1 = ['| smb-protocols:', '|   dialects:', '|     NT LM 0.12 (SMBv1) [dangerous, but default]', '|     2.0.2', '|     2.1', '|     3.0', '|_    3.0.2'];
const SMB3 = ['| smb-protocols:', '|   dialects:', '|     3.0', '|     3.0.2', '|_    3.1.1'];

function portsFor(role: Role, insecure: boolean): Port[] {
  switch (role) {
    case 'web': return [P(22, 'tcp', 'OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)'), P(80, 'tcp', 'nginx 1.24.0'), P(443, 'tcp', 'nginx 1.24.0'), ...(insecure ? [P(21, 'tcp', 'vsftpd 3.0.5')] : [])];
    case 'file': return [P(135, 'tcp', 'Microsoft Windows RPC'), P(139, 'tcp', 'Microsoft Windows netbios-ssn'), P(445, 'tcp', '', 'open', insecure ? SMB1 : SMB3)];
    case 'db': return [P(1433, 'tcp', 'Microsoft SQL Server 2019 15.00.2000'), P(135, 'tcp', 'Microsoft Windows RPC'), P(3389, 'tcp', 'Microsoft Terminal Services')];
    case 'printer': return [P(80, 'tcp', 'HP-ChaiSOE 1.0'), ...(insecure ? [P(23, 'tcp', 'Linux telnetd'), P(161, 'udp', 'SNMPv1 server (public)')] : [P(443, 'tcp', 'HP-ChaiSOE 1.0')])];
    case 'mail': return [P(25, 'tcp', 'Postfix smtpd'), P(443, 'tcp', 'nginx 1.24.0'), P(22, 'tcp', 'OpenSSH 9.2p1 Debian 2 (protocol 2.0)'), ...(insecure ? [P(69, 'udp', '')] : [])];
    case 'ws': return [P(135, 'tcp', 'Microsoft Windows RPC'), P(445, 'tcp', '', 'open', SMB3), P(3389, 'tcp', 'Microsoft Terminal Services')];
    case 'app': return [P(22, 'tcp', 'OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)'), { ...P(8443, 'tcp', 'Apache Tomcat 10.1.15'), service: 'https-alt' }];
  }
}

/** The service the weekly diff flags as new: an unapproved install, or one opened by an implemented change. */
const NEWSVC: (Port & { purpose: string })[] = [
  { port: 5900, proto: 'tcp', state: 'open', service: 'vnc', version: 'VNC (protocol 3.8)', purpose: 'remote support console (VNC)' },
  { port: 8888, proto: 'tcp', state: 'open', service: 'http', version: 'SimpleHTTPServer 0.6 (Python 3.10.12)', purpose: 'temporary file share for a migration' },
  { port: 10000, proto: 'tcp', state: 'open', service: 'http', version: 'MiniServ 2.105 (Webmin httpd)', purpose: 'Webmin administration console' },
  { port: 8081, proto: 'tcp', state: 'open', service: 'http', version: 'Jetty 10.0.18', purpose: 'build server web interface' },
  { port: 6379, proto: 'tcp', state: 'open', service: 'redis', version: 'Redis key-value store 7.0.11', purpose: 'session cache' },
];
/** Opened by an implemented change on another host (L2+): not in the baseline, but approved. */
const CHGSVC: (Port & { purpose: string })[] = [
  { port: 2049, proto: 'tcp', state: 'open', service: 'nfs', version: '3-4 (RPC #100003)', purpose: 'NFS export for the backup job' },
  { port: 5985, proto: 'tcp', state: 'open', service: 'http', version: 'Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)', purpose: 'WinRM for configuration management' },
  { port: 9200, proto: 'tcp', state: 'open', service: 'http', version: 'Elasticsearch REST API 8.11.1', purpose: 'log search API' },
];
/** Unusual but listed in the baseline: they look like rogue services and are approved. */
const DECOYS: Port[] = [
  { port: 8080, proto: 'tcp', state: 'open', service: 'http', version: 'Apache Tomcat 10.1.15' },
  { port: 5432, proto: 'tcp', state: 'open', service: 'postgresql', version: 'PostgreSQL DB 15.4' },
  { port: 3306, proto: 'tcp', state: 'open', service: 'mysql', version: 'MySQL 8.0.35' },
];

interface H { role: Role; name: string; ip: string; ports: Port[]; approved: string[] }
interface Chg { id: string; host: string; summary: string; status: string; date: string; kind: ChgStatus | 'patch' | 'misc'; port?: number }
interface Facts {
  level: Level; org: string; net: string; kind: Kind; fmt: Fmt;
  hosts: H[];
  /** Host index and port of the service the diff flags as new; chg: a second new service opened by a change (L2+). */
  news: { hostIdx: number; port: Port & { purpose: string } };
  chg?: { hostIdx: number; port: Port & { purpose: string } };
  decoys: { hostIdx: number; port: Port }[];
  filt: { hostIdx: number; port: number };
  bannerIdx: number;
  scanAt: number; exportAt: number;
  changes: Chg[];
  retired: { name: string; ip: string; role: Role; retiredOn: string };
  gapHost?: { name: string; ip: string; role: Role };
  refFirst: boolean;
}

const DAY = 86_400_000;
const ORGS = ['Pinecrest University', 'Hollis Manufacturing', 'Northwind Health', 'Larkspur County Services', 'Calder Freight', 'Arcadia Software'];
const INSECURE = (p: Port) => [21, 23, 69, 161].includes(p.port) || (p.port === 445 && (p.script ?? []).some((s) => s.includes('SMBv1')));
const svc = (p: Port) => `${p.port}/${p.proto}`;

/** Data lines one host adds to the scan exhibit. */
const linesOf = (h: H, fmt: Fmt) => (fmt === 'csv' || fmt === 'mixed-csv' ? h.ports.length : 4 + h.ports.length + (h.ports.some((p) => p.script?.length) ? 1 + h.ports.reduce((s, p) => s + (p.script?.length ?? 0), 0) : 0));

function drawKind(f: Rng, level: Level, core?: CoreFacts): Kind {
  if (core || level === 1) return 'plain';
  return level === 3 ? f.weighted<Kind>([['benign', 0.17], ['gap', 0.33], ['plain', 0.5]]) : f.chance(0.1) ? 'benign' : 'plain';
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const kind = drawKind(f, level, core);
  // L3 always adds a second run saved as grepable output (mixed formats).
  const fmt: Fmt = level === 3 ? f.pick<Fmt>(['mixed', 'mixed-csv']) : f.pick<Fmt>(['normal', 'csv']);
  const net = core ? core.internalNet.replace(/\.0\/24$/, '') : f.pick(PRIVATE_NETS);
  const nums = distinct(40, () => f.int(5, 250));
  let ni = 0;
  const usedNames = new Set<string>();
  // Host numbers stay clear of well-known port numbers (21, 22, 23, 25 ...), which tasks also name.
  const nameFor = (role: Role) => { let nm = ''; do nm = `${PFX[role]}${f.int(31, 48)}.corp.example`; while (usedNames.has(nm)); usedNames.add(nm); return nm; };
  const mk = (role: Role, insecure: boolean): H => { const ports = portsFor(role, insecure); return { role, name: nameFor(role), ip: `${net}.${nums[ni++]}`, ports, approved: ports.map(svc) }; };
  // Core hosts: the database, an insecure printer, a Linux server with a distribution banner, and a file server at L2+.
  const linux = f.pick<Role>(['web', 'mail']);
  // L1 keeps the scan short: the database and a Linux server whose clear-text service is the insecure one.
  const hosts: H[] = [mk('db', false), mk(linux, level === 1 || f.chance(0.6))];
  if (level >= 2) hosts.push(mk('printer', true), mk('file', f.chance(0.6)));
  const bannerIdx = 1;
  // The flagged new service, on any core host but the printer.
  const newHost = f.pick([0, 1, ...(level >= 2 ? [3] : [])]);
  const news = { hostIdx: newHost, port: f.pick(NEWSVC) };
  hosts[newHost].ports.push(news.port);
  // A filtered, approved management port on a host other than the database and the new service's host.
  const filtIdx = [1, 2, 3, 0].filter((i) => i < hosts.length && i !== newHost)[0];
  const fh = hosts[filtIdx];
  const fport = [3389, 22, 443].find((x) => !fh.ports.some((p) => p.port === x))!;
  fh.ports.push(P(fport, 'tcp', '', 'filtered'));
  fh.approved.push(`${fport}/tcp`);
  // Fill to an exam-sized exhibit with ordinary hosts (each approved as scanned).
  const [lo, hi] = k.targets.logLines;
  const goal = level === 1 ? f.int(lo + 2, hi - 3) : level === 2 ? f.int(lo + 14, hi - 4) : f.int(lo + 18, hi - 6);
  const csv = fmt === 'csv' || fmt === 'mixed-csv';
  // At L3 the first filler host goes to the grepable second run, so it does not count toward the main exhibit.
  let grepHost: H | undefined;
  const fmtLines = (hs: H[]) => (csv ? 1 : 2) + hs.reduce((s, h) => s + (h === grepHost ? 0 : linesOf(h, fmt)), 0);
  const fillers: Role[] = ['ws', 'app', 'web', 'printer', 'ws', 'app', 'mail', 'web', 'ws', 'app', 'printer', 'web', 'ws', 'app', 'mail', 'ws', 'app', 'web'];
  for (const role of f.shuffle(fillers)) {
    if (fmtLines(hosts) >= goal) break;
    const h = mk(role, false);
    if (level === 3 && !grepHost && role !== 'file') { grepHost = h; hosts.push(h); continue; }
    // Room for the decoy and change ports added below.
    if (fmtLines([...hosts, h]) > hi - (level === 3 ? 6 : 4)) continue;
    hosts.push(h);
  }
  // Mixed output: the last host comes from a second run saved as grepable output, which has no script lines.
  if (grepHost) hosts.push(hosts.splice(hosts.indexOf(grepHost), 1)[0]);
  // Unusual-but-approved ports on servers other than the new service's host.
  const nDecoy = f.int(Math.max(1, k.falsePositives[0]), k.falsePositives[1]);
  const decoyHosts = f.sample(hosts.map((_, i) => i).filter((i) => i !== newHost && hosts[i].role !== 'printer' && i !== filtIdx), nDecoy);
  const decoys = decoyHosts.map((hi2, j) => ({ hostIdx: hi2, port: DECOYS[j] }));
  for (const d of decoys) { hosts[d.hostIdx].ports.push(d.port); hosts[d.hostIdx].approved.push(svc(d.port)); }
  // L2+: another host runs a service opened by an implemented change the baseline has not absorbed yet.
  let chg: Facts['chg'];
  if (level >= 2) {
    const free = hosts.map((_, i) => i).filter((i) => i !== newHost && hosts[i].role !== 'printer');
    const ci = f.pick(free.filter((i) => !decoyHosts.includes(i)).length ? free.filter((i) => !decoyHosts.includes(i)) : free);
    chg = { hostIdx: ci, port: f.pick(CHGSVC) };
    hosts[ci].ports.push(chg.port);
  }
  for (const h of hosts) h.ports.sort((a, b) => a.proto.localeCompare(b.proto) || a.port - b.port);
  const base = core?.baseTime ?? drawBaseTime(f);
  const scanAt = base;
  const exportAt = scanAt - f.int(30, 60) * DAY;
  const dIn = () => day(exportAt + f.int(3, 25) * DAY);
  const dAfter = () => day(scanAt + f.int(2, 12) * DAY);
  // Change ids are unique: a repeated id would make two records answer for one change.
  const usedChg = new Set<number>();
  const chgId = () => { let x = f.int(4100, 4999); while (usedChg.has(x)) x = x === 4999 ? 4100 : x + 1; usedChg.add(x); return `CHG-${x}`; };
  const nh = hosts[newHost];
  const otherHost = hosts.find((h, i) => i !== newHost && h.role !== 'printer' && !h.ports.some((p) => p.port === news.port.port))!;
  // Change rows: the cover (benign) or a near-miss (malicious) for the new service, a near-miss for another service,
  // the second service's change, the banner host's patch and an unrelated change.
  const nearKinds: ChgStatus[] = ['rejected', 'scheduled', 'late', 'other'];
  const near = f.pick(level === 1 ? (['rejected', 'scheduled'] as ChgStatus[]) : nearKinds);
  const row = (kind: ChgStatus, host: H, port: Port & { purpose: string }): Chg => ({
    id: chgId(), host: host.name, port: port.port, summary: `Open ${svc(port)} for the ${port.purpose}`, kind,
    status: kind === 'rejected' ? 'Rejected' : kind === 'scheduled' ? 'Scheduled' : 'Implemented',
    date: kind === 'scheduled' || kind === 'late' ? dAfter() : kind === 'rejected' ? dIn() : dIn(),
  });
  const changes: Chg[] = [];
  if (kind === 'benign') {
    changes.push(row('cover', nh, news.port));
    // The near-miss row goes to another service so the row count matches the malicious case.
    const alt = f.pick(NEWSVC.filter((x) => x.port !== news.port.port));
    changes.push(row(near === 'other' ? 'scheduled' : near, otherHost, alt));
  } else {
    changes.push(near === 'other' ? row('other', otherHost, news.port) : row(near, nh, news.port));
    const alt = f.pick(NEWSVC.filter((x) => x.port !== news.port.port));
    changes.push(row(f.pick<ChgStatus>(['rejected', 'scheduled']), otherHost, alt));
  }
  if (chg) changes.push(row('cover', hosts[chg.hostIdx], chg.port));
  const bh = hosts[bannerIdx];
  changes.push({ id: chgId(), host: bh.name, summary: 'Apply vendor security updates (OpenSSH, nginx, OpenSSL)', status: 'Implemented', date: dIn(), kind: 'patch' });
  if (level >= 2) changes.push({ id: chgId(), host: hosts.find((h) => h.role === 'printer')!.name, summary: 'Replace printer firmware and disable Telnet', status: 'Scheduled', date: dAfter(), kind: 'misc' });
  const retiredRole = f.pick<Role>(['web', 'app', 'ws']);
  const retired = { name: nameFor(retiredRole), ip: `${net}.${nums[ni++]}`, role: retiredRole, retiredOn: day(exportAt - f.int(10, 90) * DAY) };
  const gapRole = f.pick<Role>(['app', 'web', 'file']);
  const gapHost = kind === 'gap' ? { name: nameFor(gapRole), ip: `${net}.${nums[ni++]}`, role: gapRole } : undefined;
  return {
    level, org: core?.org ?? f.pick(ORGS), net, kind, fmt, hosts, news, chg, decoys, filt: { hostIdx: filtIdx, port: fport }, bannerIdx,
    scanAt, exportAt, changes: f.shuffle(changes), retired, gapHost, refFirst: level >= 2 && f.chance(0.25),
  };
}

/** Clear-text or deprecated protocol (by port) -> the secure replacement offered in the dropdown. */
const REPLACEMENT: Record<number, string> = { 21: 'SFTP or FTPS', 23: 'SSH', 69: 'SFTP or FTPS', 161: 'SNMPv3 with authPriv', 445: 'SMBv3 only (disable SMBv1)' };
const REP_CHOICES = [{ id: 'rp-ssh', text: 'SSH' }, { id: 'rp-sftp', text: 'SFTP or FTPS' }, { id: 'rp-snmp3', text: 'SNMPv3 with authPriv' }, { id: 'rp-smb3', text: 'SMBv3 only (disable SMBv1)' }, { id: 'rp-tls', text: 'Add TLS 1.0 in front of it' }];
const repId = (port: number) => REP_CHOICES.find((c) => c.text === REPLACEMENT[port])!.id;
const SECURE_WHY: Record<number, string> = {
  22: 'SSH encrypts the session and the credentials',
  443: 'HTTPS wraps the traffic in TLS',
  1433: 'SQL Server encrypts the login exchange and supports TLS for the whole session',
  3389: 'RDP sessions are encrypted (TLS with Network Level Authentication on current Windows)',
  8443: 'the Tomcat connector on 8443 serves HTTPS',
};

/** smb-protocols is a host script: Nmap prints it under "Host script results:" after the port table. */
function hostScripts(lines: string[], hosts: readonly ScanHost[]): string[] {
  const out = [...lines];
  for (const h of hosts) {
    const script = h.ports.flatMap((p) => p.script ?? []);
    if (!script.length) continue;
    const start = out.findIndex((l) => l === `Nmap scan report for ${h.name} (${h.ip})`);
    let end = start + 1;
    while (end < out.length && out[end] !== '') end++;
    const block = out.slice(start, end).filter((l) => !l.startsWith('|'));
    out.splice(start, end - start, ...block, 'Host script results:', ...script);
  }
  return out;
}

const CLASS_CHOICES = (b: string, c: string) => [
  { id: 'cl-base', text: `Open; approved in the baseline (Exhibit ${b})` },
  { id: 'cl-chg', text: `Open; approved by an implemented change (Exhibit ${c})` },
  { id: 'cl-none', text: 'Open; approved by neither reference exhibit' },
  { id: 'cl-filt', text: 'Filtered; the scan cannot tell whether it is open' },
  { id: 'cl-closed', text: 'Closed; the host answered the probes with a reset' },
];
const NONE_TEXT = 'None: the two reference exhibits approve every open service';
const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the change record, and update the baseline' },
  { id: 'escalate-contain', text: 'Escalate as an incident: isolate the host and remove the unapproved service' },
  { id: 'close-no-note', text: 'Close without a note, because the scan itself recorded no exploit attempts at all' },
  { id: 'disable-rule', text: 'Disable the detection rule that compares each weekly scan with the CMDB baseline' },
  { id: 'suppress-host', text: 'Suppress all scan findings for every flagged host for the next thirty days or so' },
  { id: 'keep-open', text: 'Keep the alert open and wait for the next weekly scan before acting' },
];
const NEXT_WHY: Record<string, (benign: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-3): implemented changes cover every service the baseline does not list; record the change numbers and bring the baseline up to date.' : 'Violates BN-3: one open service is approved by neither the baseline nor an implemented change, so closing would dismiss a live finding.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: services opened by implemented changes are approved; isolating the host disrupts it and fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): an unapproved listening service may be an unauthorized install or persistence; contain the host and remove the service.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the change records cited.' : 'Violates BN-3: the absence of exploit attempts in a scan says nothing about an unapproved service.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: fix the baseline, not the detection; disabling the comparison hides the next rogue service.' : 'Violates BN-5: the comparison found a real unapproved service; disabling it hides this one and the next.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every finding for a host hides unrelated changes; update the baseline entry instead.' : 'Violates BN-5: suppressing the host hides an unapproved, reachable service.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the change records already explain the finding; waiting adds nothing.' : 'Violates BN-3: the service is reachable now; waiting a week leaves it exposed.'),
};
const GAP_TEXT = {
  unknown: 'Unknown: with no results for it, nothing about it can be concluded yet',
  retired: 'Retired: it is missing from the scan, so its active status is out of date',
  clean: 'Compliant: the scan found none of its services open, so none is unapproved',
  hard: 'Hardened: its host firewall filters every port that the scan probed',
  owned: 'Compromised: an attacker took it offline to hide the services it runs',
  scope: 'Out of scope: its address is outside the range that the scan covered',
} as const;
const FILT_TEXT = {
  fw: 'Probes got no usable reply, so its state cannot be determined',
  rogue: 'An attacker hid the port, so the host should be treated as hostile',
  closed: 'The host answered with a reset, so nothing is listening there',
  auth: 'The service is running but asks for authentication before use',
  down: 'The host itself was down during that part of the scan run',
  gone: 'The approved service was removed, so the baseline is outdated',
} as const;
const CRED_TEXT = {
  cred: 'Run a credentialed scan that reads the installed package versions',
  fast: 'Repeat the same network scan much faster with -T5 to cut the noise',
  banner: 'Trust the version banners, since a patched service updates them',
  passive: 'Search public DNS and certificate logs for the host instead',
  reopen: 'Reopen the change, because old banners prove the updates failed',
  reboot: 'Reboot the server, then repeat the same unauthenticated scan',
} as const;

const INTROS = [
  'The weekly scan diff raised an alert: the server subnet has open services that the CMDB baseline does not list.',
  'An automated comparison of last night’s authorized Nmap scan with the CMDB baseline flagged services the baseline does not list.',
  'The audit team asked you to confirm that only approved services are exposed on the server subnet; the scan diff flagged services the baseline does not list.',
];
const CONTEXTS = [
  '%ORG% approves a service when the CMDB baseline lists it for that host, or when an implemented change opened it on that host on or before the scan date. Scheduled, rejected or later changes approve nothing.',
  'At %ORG% the CMDB baseline is exported monthly; an implemented change dated on or before the scan approves the service it opened on its host until the next export. Nothing else approves a service.',
];
const TITLES = ['Server subnet service review', 'Nmap results versus the baseline', 'Scan diff alert on the server VLAN', 'Unexpected services on the server VLAN'];

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const k = DIFFICULTY[level];
  const benign = fa.kind === 'benign';
  const csv = fa.fmt === 'csv' || fa.fmt === 'mixed-csv';
  const mixed = fa.fmt === 'mixed' || fa.fmt === 'mixed-csv';
  // Nmap reports a subnet in address order; the grepable second run (mixed) holds the last host of the facts.
  const byIp = (a: H, b: H) => Number(a.ip.split('.').pop()) - Number(b.ip.split('.').pop());
  const shown = mixed ? [...fa.hosts.slice(0, -1).sort(byIp), fa.hosts[fa.hosts.length - 1]] : [...fa.hosts].sort(byIp);
  const scan: ScanHost[] = shown.map((h) => ({ name: h.name, ip: h.ip, latency: `0.00${n.int(10, 99)}`, ports: h.ports, notShown: 65535 - h.ports.filter((p) => p.proto === 'tcp').length }));
  const inGrep = (h: H) => mixed && h === fa.hosts[fa.hosts.length - 1];
  const normalHosts = mixed ? scan.slice(0, -1) : scan;
  const cmd = `Nmap 7.94 scan initiated ${dt(fa.scanAt)} UTC as: nmap -sS -sU -sV --script smb-protocols -p T:1-65535,U:69,161 ${fa.net}.0/24`;
  const scanArt: Artifact = csv
    ? { id: '', kind: 'table', title: `Scanner export of the Nmap run started ${dt(fa.scanAt)} UTC (${fa.net}.0/24)`, source: 'Nmap XML converted to CSV',
        lines: [...table(['host', 'ip', 'port', 'state', 'service', 'version', 'script'], (mixed ? shown.slice(0, -1) : shown).flatMap((h) => h.ports.map((p) => [h.name, h.ip, svc(p), p.state, p.service, p.version || '-', p.script?.length ? `smb-protocols: ${p.script.filter((s) => /^\|_?\s{4,}/.test(s)).map((s) => s.replace(/^\|_?\s+/, '').replace(' [dangerous, but default]', '')).join(', ')}` : '-']))), `# Nmap done: 256 IP addresses (${normalHosts.length} hosts up)`] }
    : { id: '', kind: 'log', title: 'Nmap service scan of the server subnet', source: 'Nmap (normal output)', lines: hostScripts(nmapNormal(normalHosts, cmd, 256, `${n.int(300, 900)}.${n.int(10, 99)}`), normalHosts).filter((l) => l !== '') };
  const grepArt: Artifact | undefined = mixed ? { id: '', kind: 'terminal', title: 'Second run of the same scan, saved as grepable output (-oG)', source: 'Nmap (grepable output)', lines: [`# Nmap 7.94 scan initiated ${dt(fa.scanAt)} UTC as: nmap -sS -sV -oG - ${fa.hosts[fa.hosts.length - 1].ip}`, ...nmapGrepable(scan.slice(-1))] } : undefined;
  const bRows = [...fa.hosts.map((h) => [h.name, h.ip, ROLE_LABEL[h.role], h.approved.join(', '), 'Active']),
    [fa.retired.name, fa.retired.ip, ROLE_LABEL[fa.retired.role], portsFor(fa.retired.role, false).map(svc).join(', '), `Retired ${fa.retired.retiredOn}`],
    ...(fa.gapHost ? [[fa.gapHost.name, fa.gapHost.ip, ROLE_LABEL[fa.gapHost.role], portsFor(fa.gapHost.role, false).map(svc).join(', '), 'Active']] : [])];
  const base = referenceExhibit({ id: '', title: `Approved service baseline (CMDB export of ${day(fa.exportAt)})`, source: 'CMDB export', columns: ['Host', 'IP', 'Role', 'Approved services', 'Status'], rows: n.shuffle(bRows) });
  const chgArt = referenceExhibit({ id: '', title: `Change records for the server subnet since the baseline export (scan date ${day(fa.scanAt)})`, source: 'Change management', columns: ['Change', 'Host', 'Summary', 'Status', 'Date'], rows: fa.changes.map((c) => [c.id, c.host, c.summary, c.status, c.date]) });
  const order = (fa.refFirst ? [base, scanArt, grepArt, chgArt] : [scanArt, grepArt, base, chgArt]).filter((x): x is Artifact => !!x);
  order.forEach((a, i) => { a.id = 'ABCDE'[i]; });
  const S = scanArt.id; const G = grepArt?.id; const B = base.id; const C = chgArt.id;
  const scanIds = G ? [S, G] : [S];
  const bLine = (pred: (c: string[]) => boolean) => base.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  const cLine = (pred: (c: string[]) => boolean) => chgArt.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  // Evidence for a host's port: the port line (and the SMBv1 dialect line), the CSV row, or the grepable Ports line.
  const evFor = (h: H, port?: number, bare = false) => {
    if (inGrep(h)) return ev(G!, [grepArt!.lines.findIndex((l) => l.includes(`${h.ip} `) && l.includes('Ports:')) + 1]);
    if (csv) return ev(S, scanArt.lines.flatMap((l, i) => { const c = cells(l); return i >= 2 && c[1] === h.ip && (port === undefined || c[2].startsWith(`${port}/`)) ? [i + 1] : []; }).slice(0, port === undefined ? 1 : 9));
    const idx = scanArt.lines.findIndex((l) => l.startsWith('Nmap scan report') && l.includes(`(${h.ip})`));
    if (port === undefined) return ev(S, [idx + 1]);
    let end = idx + 1;
    const lines: number[] = bare ? [] : [idx + 1];
    while (end < scanArt.lines.length && !scanArt.lines[end].startsWith('Nmap scan report') && !scanArt.lines[end].startsWith('Nmap done')) end++;
    for (let i = idx + 1; i < end; i++) if (scanArt.lines[i].startsWith(`${port}/`) || (port === 445 && scanArt.lines[i].includes('SMBv1'))) lines.push(i + 1);
    return ev(S, lines);
  };
  const bOf = (h: { ip: string }) => bLine((c) => c[1] === h.ip);
  // Six options from L2 up (one above the L2 minimum) keep a blind guess near one in six.
  const nOpts = (min: number) => Math.max(min, level >= 2 ? 6 : k.targets.minSingleOptions);
  const tag = { topic: 'recon' as const };
  const tasks: Task[] = [];
  const nh = fa.hosts[fa.news.hostIdx];
  const newLabel = `${nh.ip} ${svc(fa.news.port)}`;
  const newChg = fa.changes.find((c) => c.port === fa.news.port.port && (c.host === nh.name || c.kind === 'other'));
  const newCRows = newChg ? cLine((c) => c[0] === newChg.id) : [];
  const chgH = fa.chg ? fa.hosts[fa.chg.hostIdx] : undefined;
  const chgCRows = fa.chg ? cLine((c) => c[1] === chgH!.name && c[2].includes(svc(fa.chg!.port))) : [];
  const nearWhy = !newChg ? '' : newChg.kind === 'rejected' ? `change ${newChg.id} for it was rejected` : newChg.kind === 'scheduled' ? `change ${newChg.id} for it is only scheduled, for ${newChg.date}` : newChg.kind === 'late' ? `change ${newChg.id} for it is dated ${newChg.date}, after the scan` : newChg.kind === 'other' ? `change ${newChg.id} opens that port on ${newChg.host}, another host` : `change ${newChg.id} opened it on ${newChg.date}, before the scan`;

  // 1. the unapproved service (anchor)
  const svcOpt = (h: H, p: Port, why: string): Opt => ({ id: `u-${h.ip}-${p.port}`, text: `${h.ip} ${svc(p)}`, why });
  const decoyList = fa.decoys.map((d) => ({ h: fa.hosts[d.hostIdx], p: d.port }));
  // Ordinary approved services from hosts other than the database (whose address answers another task).
  const fillerSvc = o.shuffle(fa.hosts.filter((h) => h.role !== 'db').flatMap((h) => h.ports.filter((p) => p.state === 'open' && !INSECURE(p) && p !== fa.news.port && p !== fa.chg?.port && !fa.decoys.some((d) => d.port === p)).map((p) => ({ h, p }))));
  const uKeyId = benign ? 'u-none' : `u-${nh.ip}-${fa.news.port.port}`;
  const uCands: Opt[] = [
    svcOpt(nh, fa.news.port, benign ? `Exhibit ${B} does not list it, but implemented change ${newChg!.id} opened it on ${nh.name} on ${newChg!.date}, before the scan.` : `Correct: Exhibit ${B} does not list ${svc(fa.news.port)} for ${nh.ip}, and ${nearWhy}, so nothing approves it.`),
    { id: 'u-none', text: NONE_TEXT, why: benign ? `Correct (BN-1, BN-3): every open service is in Exhibit ${B} for its host, or was opened by a change Exhibit ${C} shows implemented before the scan.` : `${newLabel} is approved by neither: ${nearWhy}.` },
    ...(fa.chg ? [svcOpt(chgH!, fa.chg.port, `Not in Exhibit ${B}, but implemented change ${fa.changes.find((c) => c.port === fa.chg!.port.port)!.id} opened it on ${chgH!.name} before the scan.`)] : []),
    ...decoyList.map((x) => svcOpt(x.h, x.p, `Unusual, but Exhibit ${B} lists ${svc(x.p)} for ${x.h.ip}.`)),
    ...fillerSvc.map((x) => svcOpt(x.h, x.p, `Exhibit ${B} lists ${svc(x.p)} for ${x.h.ip}.`)),
  ].filter((x, i, a) => a.findIndex((y) => y.id === x.id) === i);
  const uOpts = uCands.slice(0, nOpts(4));
  tasks.push(single({ ...tag, id: 'unapproved', exhibitRefs: [...scanIds, B, C], concept: 'rogue-service', rules: benign ? ['BN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    prompt: `Compare the scan with Exhibit ${B} and Exhibit ${C}. Which open service is not approved?`, options: o.shuffle(uOpts), correct: uKeyId,
    reason: benign ? `Every service the baseline does not list was opened by an implemented change dated on or before the scan: ${newLabel} by ${newChg!.id}${fa.chg ? ', and the other unlisted service by its own change' : ''}. Nothing open is unapproved.`
      : `${newLabel} is open, Exhibit ${B} does not list it for that host, and ${nearWhy}. Unusual ports that the baseline lists, or that an implemented change opened, are approved.`,
    takeaway: 'Approved means listed for that host in the baseline, or opened there by a change implemented before the scan.',
    hints: [`Diff each host’s open ports against its row in Exhibit ${B}.`, `For each port the baseline lacks, look for a change in Exhibit ${C}: same host, implemented, dated on or before the scan.`],
    evidence: [evFor(nh, fa.news.port.port, true), ev(B, bOf(nh)), ...(newCRows.length ? [ev(C, newCRows)] : [])],
    plausible: [benign ? `u-${nh.ip}-${fa.news.port.port}` : fa.chg ? `u-${chgH!.ip}-${fa.chg.port.port}` : uOpts.find((x) => x.id !== uKeyId && x.id !== 'u-none')!.id] }, o));

  // 2. anchor 2 at L3 gap: a baseline host with no scan results.
  if (fa.gapHost) {
    const g = fa.gapHost;
    const why: Record<keyof typeof GAP_TEXT, string> = {
      unknown: `Correct (AN-1): Exhibit ${B} lists ${g.ip} as active, and it lies inside the scanned ${fa.net}.0/24, but no host block or row for it exists; confirm it is up and rescan it with -Pn before judging its services.`,
      retired: `Violates AN-1: Exhibit ${B} marks ${fa.retired.ip} as retired, not ${g.ip}; a missing scan result is a gap, not proof of retirement.`,
      clean: 'Violates AN-1: no results is not the same as no open services; nothing was observed either way.',
      hard: 'A host that filters every port still answers or is reported; and the baseline approves services on it, so it is not expected to be silent.',
      owned: 'Violates AN-3: nothing in the exhibits shows why the host did not answer; the most alarming explanation is not evidence.',
      scope: `${g.ip} is inside ${fa.net}.0/24, the range the scan covered.`,
    };
    const opts: Opt[] = (Object.keys(GAP_TEXT) as (keyof typeof GAP_TEXT)[]).map((id) => ({ id: `g-${id}`, text: GAP_TEXT[id], why: why[id] }));
    const done = [scanArt.lines.findIndex((l) => /^(# )?Nmap done/.test(l)) + 1];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: [...scanIds, B], concept: 'collection-gap', rules: ['AN-1', 'AN-3'],
      prompt: `Exhibit ${B} lists ${g.name} as an active host. Which statement about its services is best supported by the scan?`, options: o.shuffle(opts), correct: 'g-unknown',
      reason: `${g.ip} is in the scanned range and active in the baseline, yet the scan reports nothing for it: it did not answer host discovery, or the run missed it. That is a collection gap: its services are unknown until a rescan (for example with -Pn, which skips host discovery) returns results.`,
      takeaway: 'A host missing from a scan is unknown, not clean; rescan before you sign it off.',
      hints: [`Is ${g.ip} inside the scanned range?`, `Search the scan for ${g.ip}.`],
      evidence: [...(done.length ? [ev(S, done)] : []), ev(B, bOf(g))], plausible: ['g-retired', 'g-clean'] }, o));
  }

  // 3. classify services (dropdown; more rows than distinct answers)
  const fh = fa.hosts[fa.filt.hostIdx];
  const db = fa.hosts.find((h) => h.role === 'db')!;
  const ins = fa.hosts.flatMap((h) => h.ports.filter(INSECURE).map((p) => ({ h, p })));
  const clCands: { h: H; p: Port; c: string; why: string }[] = [
    { h: nh, p: fa.news.port, c: benign ? 'cl-chg' : 'cl-none', why: benign ? `Not in Exhibit ${B}; ${newChg!.id} opened it before the scan.` : `Not in Exhibit ${B}; ${nearWhy}.` },
    ...(fa.chg ? [{ h: chgH!, p: fa.chg.port, c: 'cl-chg', why: `Not in Exhibit ${B}; an implemented change opened it before the scan.` }] : []),
    { h: fh, p: fh.ports.find((p) => p.port === fa.filt.port)!, c: 'cl-filt', why: 'Filtered: no usable reply, so the scan cannot say whether it is open.' },
    ...decoyList.slice(0, 1).map((x) => ({ h: x.h, p: x.p, c: 'cl-base', why: `Unusual, but Exhibit ${B} lists it for this host.` })),
    ...fillerSvc.slice(0, 3).map((x) => ({ h: x.h, p: x.p, c: 'cl-base', why: `Exhibit ${B} lists ${svc(x.p)} for this host.` })),
  ].filter((x, i, a) => a.findIndex((y) => y.h === x.h && y.p.port === x.p.port) === i);
  const clRows = clCands.slice(0, level === 1 ? 4 : 5);
  const clChoices = CLASS_CHOICES(B, C);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: [...scanIds, B, C], concept: 'rogue-service',
    prompt: `Classify each service from the scan against Exhibit ${B} and Exhibit ${C}.`, choices: clChoices,
    rows: clRows.map((x, i) => ({ id: `row-${i}`, label: `${x.h.ip} ${svc(x.p)}`, correct: x.c, why: x.why })),
    reason: `A service is approved by its host's baseline row, or by a change implemented on that host on or before the scan date. A filtered port has no known state. ${benign ? 'Here every open service the baseline lacks is covered by a change.' : 'One open service is covered by neither, which is the finding.'}`,
    takeaway: 'Check the state first, then the baseline row, then the change records.',
    hints: ['Read the STATE of each port first.', `Then look for the port in the host's Exhibit ${B} row, and for a matching implemented change in Exhibit ${C}.`],
    evidence: [...clRows.map((x) => evFor(x.h, x.p.port, true)), ev(B, [...new Set(clRows.flatMap((x) => bOf(x.h)))].sort((a, b) => a - b)), ...(newCRows.length || chgCRows.length ? [ev(C, [...newCRows, ...chgCRows].sort((a, b) => a - b))] : [])],
    plausible: ['cl-chg'] }, o));

  // 4. disposition
  const d = bestDisposition(NEXT.map((x) => x.id), { benign });
  const nShown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
  tasks.push(single({ ...tag, id: 'next', exhibitRefs: [...scanIds, B, C], concept: benign ? 'alert-tuning' : 'rogue-service', rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
    prompt: `Use the scan, Exhibit ${B} and Exhibit ${C}. What should the analyst do with the scan-diff alert?`, options: o.shuffle(nShown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) }))), correct: `n-${d.best}`,
    reason: benign ? 'Every flagged service was opened by an implemented change, so the alert is a false positive: close it with the change numbers recorded and bring the baseline up to date.' : `${newLabel} is approved by neither reference exhibit. An unapproved listening service is treated as an incident: isolate the host and remove the service.`,
    takeaway: benign ? 'Close with the evidence recorded, then fix the baseline that caused the alert.' : 'An unapproved, reachable service is contained, not tuned away.',
    hints: ['Decide first whether anything open is unapproved.', 'Which option follows the triage rules for that verdict?'],
    evidence: [evFor(nh, fa.news.port.port, true), ev(B, bOf(nh)), ...(newCRows.length ? [ev(C, newCRows)] : [])], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));

  // 5. a filtered, approved port
  const fWhy: Record<keyof typeof FILT_TEXT, string> = {
    fw: 'Correct: filtered means probes got no answer (or an ICMP unreachable), so Nmap cannot tell open from closed; the approved service may still listen behind a filter.',
    auth: 'Authentication happens after a connection is made; Nmap would report the port as open.',
    closed: 'A reset means closed, which Nmap reports separately from filtered.',
    down: `The same host block reports other ports, so ${fh.name} was up.`,
    gone: 'Filtered does not show the service is absent; the baseline cannot be called outdated on that basis.',
    rogue: 'Filtering a management port is normal hardening; it is no evidence of an attacker.',
  };
  tasks.push(single({ ...tag, id: 'filtered', exhibitRefs: [...scanIds, B], concept: 'nmap-reading',
    prompt: `Exhibit ${B} approves ${fa.filt.port}/tcp on ${fh.name}, but the scan reports that port as filtered. What does that tell the analyst?`,
    options: o.shuffle((Object.keys(FILT_TEXT) as (keyof typeof FILT_TEXT)[]).slice(0, nOpts(4)).map((id) => ({ id: `f-${id}`, text: FILT_TEXT[id], why: fWhy[id] }))), correct: 'f-fw',
    reason: `Nmap reports ${fa.filt.port}/tcp on ${fh.name} as filtered: probes were dropped or rejected by a filter, so the state is unknown. The approved service may still be listening behind a host firewall.`,
    takeaway: 'Filtered = no answer (blocked), not closed and not proven absent.',
    hints: [`Find ${fa.filt.port}/tcp in ${fh.name}’s results.`, 'How do closed and filtered differ in what the scanner received?'],
    evidence: [evFor(fh, fa.filt.port, true), ev(B, bOf(fh))], plausible: ['f-closed', 'f-gone'] }, o));

  // 6. a patched server whose banner still looks old (two explanations; the credentialed scan decides)
  const bh = fa.hosts[fa.bannerIdx];
  const patch = fa.changes.find((c) => c.kind === 'patch')!;
  const crWhy: Record<keyof typeof CRED_TEXT, string> = {
    cred: 'Correct (AN-3): two explanations fit (a backported fix that left the upstream version string, or an update that failed); only the installed package versions tell them apart, and a credentialed scan reads them.',
    fast: 'Timing changes speed, not what the banner says; the result would be the same.',
    banner: 'Banners often keep the upstream version number after a distribution backports a fix.',
    passive: 'Passive sources do not show installed package versions on an internal server.',
    reopen: 'Violates AN-3: the banner fits both explanations, so it cannot prove the update failed.',
    reboot: 'The same unauthenticated scan reads the same banner; it cannot see the installed packages.',
  };
  tasks.push(single({ ...tag, id: 'cred', exhibitRefs: [...scanIds, C], concept: 'vuln-false-positive', domain: 'Vulnerability Management', rules: ['AN-3'],
    prompt: `Exhibit ${C} shows security updates implemented on ${bh.name} before the scan, yet its version banners look old. What is the best way to confirm whether it is patched?`,
    options: o.shuffle((Object.keys(CRED_TEXT) as (keyof typeof CRED_TEXT)[]).slice(0, nOpts(4)).map((id) => ({ id: `c-${id}`, text: CRED_TEXT[id], why: crWhy[id] }))), correct: 'c-cred',
    reason: `The scan of ${bh.name} only shows version banners (its SSH banner reads ${bh.ports.find((p) => p.port === 22)!.version.split(' (')[0]}). Linux distributions often backport security fixes without changing the upstream version number, so an old-looking banner fits both a patched and an unpatched server. A credentialed (authenticated) scan reads the installed packages and settles it.`,
    takeaway: 'Banner says old, change says patched: run a credentialed scan.',
    hints: ['What can an authenticated scan see that a network scan cannot?', 'Does a service banner always change when a fix is installed?'],
    evidence: [evFor(bh, 22, true), ev(C, cLine((c) => c[0] === patch.id))], plausible: ['c-banner', 'c-reopen'] }, o));

  // 7. the database server
  const DB_PORTS = [1433, 1521, 3306, 5432, 27017];
  const dbNote = (h: H) => { const p = h.ports.find((x) => x.state === 'open' && DB_PORTS.includes(x.port)); return p ? `; its ${svc(p)} ${p.service} is a supporting database on that host, while ${db.ip} is built around SQL Server` : ''; };
  const dOthers = o.shuffle(fa.hosts.filter((h) => h !== db));
  const decoyDb = dOthers.filter((h) => h.ports.some((p) => [3306, 5432].includes(p.port)));
  const dOpts: Opt[] = [db, ...decoyDb, ...dOthers.filter((h) => !decoyDb.includes(h))].slice(0, nOpts(4)).map((h) => ({ id: `h-${h.ip}`, text: h.ip, why: h === db ? `Correct: ${h.ip} exposes 1433/tcp with a Microsoft SQL Server version string.` : `${h.ip} shows ${joinList(h.ports.filter((p) => p.state === 'open').slice(0, 3).map((p) => `${svc(p)} ${p.service}`))}, typical of ${withArticle(ROLE_LABEL[h.role])}${dbNote(h)}.` }));
  if (dOpts.length < nOpts(4)) dOpts.push({ id: `h-${fa.retired.ip}`, text: fa.retired.ip, why: `${fa.retired.ip} is not in the scan at all; Exhibit ${B} marks it retired.` });
  if (level < 3 && dOpts.length >= nOpts(4)) tasks.push(single({ ...tag, id: 'db', exhibitRefs: scanIds, concept: 'nmap-reading', prompt: 'Based on the scan output alone, which host is the database server?',
    options: o.shuffle(dOpts), correct: `h-${db.ip}`,
    reason: `Port 1433/tcp with a SQL Server version banner identifies ${db.ip} as the database server. Read the open ports and the version column, not the hostname.`,
    takeaway: 'Identify roles from open ports and version banners.',
    hints: ['Which well-known port belongs to Microsoft SQL Server?', 'Check the version column for each host.'],
    evidence: [evFor(db, 1433)], plausible: decoyDb.length ? [`h-${decoyDb[0].ip}`] : undefined }, o));

  // 8. insecure protocols
  const secureCands = o.shuffle(fa.hosts.flatMap((h) => h.ports.filter((p) => !INSECURE(p) && p.state === 'open' && SECURE_WHY[p.port] !== undefined).map((p) => ({ h, p }))));
  const pick2 = secureCands.slice(0, Math.max(2, 6 - ins.length));
  const svcLabel = (x: { h: H; p: Port }) => `${x.h.ip} ${svc(x.p)} (${x.p.port === 445 ? 'SMB' : x.p.service})`;
  if (level === 1) tasks.push(multi({ ...tag, id: 'insecure', exhibitRefs: scanIds, concept: 'insecure-protocols', prompt: `Which services use insecure protocols that should be replaced or disabled? Select ${ins.length}.`,
    options: [...ins, ...pick2].map((x) => ({ id: `s-${x.h.ip}-${x.p.port}`, text: svcLabel(x), why: INSECURE(x.p) ? `Correct: ${x.p.port === 445 ? 'the smb-protocols output offers the SMBv1 dialect' : portInfo(x.p.port)?.insecure}.` : `${x.p.service} on ${svc(x.p)} at ${x.h.ip} is not a clear-text protocol: ${SECURE_WHY[x.p.port]}.` })),
    correct: ins.map((x) => `s-${x.h.ip}-${x.p.port}`),
    reason: `${joinList(ins.map((x) => `${x.p.port === 445 ? 'SMBv1' : x.p.service.toUpperCase()} on ${x.h.ip}`))} send credentials or data without protection or rely on deprecated protocol versions. Being in the baseline does not make them safe.`,
    takeaway: 'Telnet, FTP, TFTP, SNMP v1/v2c and SMBv1 are the classic insecure protocols.',
    hints: ['Look for well-known clear-text services in the port column.', 'Read the smb-protocols output for the dialects offered.'],
    evidence: ins.map((x) => evFor(x.h, x.p.port)), plausible: pick2.length ? [`s-${pick2[0].h.ip}-${pick2[0].p.port}`] : undefined }, o));

  // 9. replacements (dropdown; the TLS 1.0 choice is a near-miss)
  const repLabel = (x: { h: H; p: Port }) => `${x.p.port === 445 ? 'SMBv1' : x.p.service} on ${svc(x.p)}`;
  const repRows = ins.filter((x, i, arr) => arr.findIndex((y) => y.p.port === x.p.port) === i).sort((a, b) => Number(a.p.port === 445) - Number(b.p.port === 445)).slice(0, level === 1 ? 3 : 2);
  if (repRows.length >= 2) tasks.push(rowsTask('dropdown', { ...tag, id: 'replace', exhibitRefs: scanIds, concept: 'insecure-protocols', prompt: 'Choose the secure replacement for each insecure service.', choices: REP_CHOICES,
    rows: repRows.map((x, i) => ({ id: `rr-${i}`, label: repLabel(x), correct: repId(x.p.port), why: `${x.p.port === 445 ? 'SMBv1' : x.p.service} → ${REPLACEMENT[x.p.port]}: ${x.p.port === 445 ? 'SMBv1 is deprecated and lacks the protections of SMB 2 and 3 (SMB 3 adds encryption)' : portInfo(x.p.port)?.insecure}.` })),
    reason: 'Each clear-text protocol has an encrypted, authenticated successor: SSH for Telnet, SFTP/FTPS for FTP and TFTP, SNMPv3 with authentication and privacy, and SMBv3 instead of SMBv1. TLS 1.0 is itself deprecated.',
    takeaway: 'Replace, do not just filter, clear-text management protocols.',
    hints: ['Think about which protocol encrypts the same job.', 'SNMP has a version with authentication and privacy.'],
    evidence: repRows.map((x) => evFor(x.h, x.p.port, true)), plausible: ['rp-tls'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org);
  const ph = r.phrase;
  return {
    templateId: 'recon-nmap', title: ph.pick(TITLES), intro: ph.pick(INTROS), context: sub(ph.pick(CONTEXTS)),
    variant: `${fa.fmt === 'mixed' ? 'mixed-output' : fa.fmt}${fa.kind === 'plain' ? '' : `-${fa.kind}`}`, artifacts: order, tasks,
    walkthrough: [
      { text: 'Skim each host for open ports and the version column to assign roles.', evidenceRefs: [evFor(db, 1433)] },
      { text: `Diff the scan against Exhibit ${B}, then check every unlisted port against Exhibit ${C}: ${benign ? `implemented changes cover ${newLabel}${fa.chg ? ' and the other unlisted service' : ''}` : `${newLabel} is unapproved (${nearWhy})`}.`, evidenceRefs: [evFor(nh, fa.news.port.port), ...(newCRows.length ? [ev(C, newCRows)] : [])] },
      ...(fa.gapHost ? [{ text: `${fa.gapHost.ip} is active in Exhibit ${B} but missing from the scan: a gap to rescan, not a clean result (AN-1).` }] : []),
      { text: `Flag clear-text protocols: ${joinList(ins.map((x) => svcLabel(x)))}. Approval does not make them safe.`, evidenceRefs: ins.map((x) => evFor(x.h, x.p.port)) },
      { text: 'Common traps: an unusual port can be approved, a scheduled or rejected change approves nothing, "filtered" is not closed, and a banner is not an installed version.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], fa.decoys.length + (fa.chg ? 1 : 0))), mixedFormat: mixed,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : fa.kind === 'gap' ? 'gap' : undefined,
      verdict: benign ? `The services the baseline lacks were opened by implemented changes (${newChg!.id} for ${newLabel}) before the scan; nothing open is unapproved.` : undefined,
    },
    fingerprint: [`recon-nmap:${fa.fmt}:${fa.kind}`, fa.net, nh.name, String(fa.news.port.port)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver: reads the exhibit text, the context and the public task text only                             */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const arts = seg.artifacts;
  const B = arts.find((a) => cells(a.lines[0] ?? '').includes('Approved services'));
  const C = arts.find((a) => cells(a.lines[0] ?? '').includes('Change'));
  const N = arts.find((a) => a.lines.some((l) => l.startsWith('Nmap scan report')));
  const X = arts.find((a) => cells(a.lines[0] ?? '').includes('state') && cells(a.lines[0] ?? '').includes('ip'));
  const G = arts.find((a) => a.lines.some((l) => /^Host: .*\tPorts:/.test(l)));
  if (!B || !C || (!N && !X)) return { keys, problems: ['missing exhibits'] };
  const bRows = B.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  const cRows = C.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  if (!bRows.length) return { keys, problems: [`Exhibit ${B.id} has no rows`] };
  if (!cRows.length) return { keys, problems: [`Exhibit ${C.id} has no rows`] };
  const hosts: ScanHost[] = [...(N ? parseNmapNormal(N.lines) : []), ...(G ? parseNmapGrepable(G.lines) : [])];
  if (X) {
    const by = new Map<string, ScanHost>();
    for (const c of X.lines.slice(2).filter((l) => !l.startsWith('#')).map(cells)) {
      const h = by.get(c[1]) ?? { name: c[0], ip: c[1], latency: '', ports: [], notShown: 0 };
      const [port, proto] = c[2].split('/');
      h.ports.push({ port: Number(port), proto: proto as Port['proto'], state: c[3] as Port['state'], service: c[4], version: c[5], script: c[6] !== '-' ? [c[6]] : undefined });
      by.set(c[1], h);
    }
    hosts.push(...by.values());
  }
  const scanDay = /(\d{4}-\d\d-\d\d) \d\d:\d\d:\d\d UTC/.exec([...arts.map((a) => a.title), ...(N?.lines.slice(0, 1) ?? [])].join('\n'))?.[1];
  if (!scanDay) return { keys, problems: ['no scan date'] };
  const nameOf = new Map(hosts.map((h) => [h.ip, h.name]));
  const approvedB = (ip: string, s: string) => bRows.some((c) => c[1] === ip && c[4] === 'Active' && c[3].split(', ').includes(s));
  const approvedC = (ip: string, s: string) => cRows.some((c) => c[1] === nameOf.get(ip) && c[3] === 'Implemented' && c[4] <= scanDay && new RegExp(`\\b${s.replace('/', '\\/')}\\b`).test(c[2]));
  const openSvcs = hosts.flatMap((h) => h.ports.filter((p) => p.state === 'open').map((p) => ({ ip: h.ip, s: `${p.port}/${p.proto}` })));
  const unapproved = openSvcs.filter((x) => !approvedB(x.ip, x.s) && !approvedC(x.ip, x.s));
  const benign = unapproved.length === 0;
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  if (unapproved.length > 1) problems.push(`unapproved: ${unapproved.length} services`);
  else byText('unapproved', benign ? NONE_TEXT : `${unapproved[0].ip} ${unapproved[0].s}`);
  const gt = seg.tasks.find((x) => x.id === 'gap');
  if (gt) {
    const nm = /lists (\S+) as an active host/.exec(gt.prompt)?.[1];
    const row = bRows.find((c) => c[0] === nm);
    const net = /(\d+\.\d+\.\d+)\.0\/24/.exec(arts.map((a) => `${a.title}\n${a.lines[0]}`).join('\n'))?.[1];
    if (!row || row[4] !== 'Active' || !net) problems.push('gap: host not active in the baseline');
    else if (hosts.some((h) => h.ip === row[1])) problems.push('gap: host is in the scan');
    // AN-1: an in-range host with no results is unknown, not clean, retired or out of scope.
    else byText('gap', row[1].startsWith(`${net}.`) ? GAP_TEXT.unknown : GAP_TEXT.scope);
  }
  const cls = seg.tasks.find((x) => x.id === 'class');
  if (cls) {
    const bId = /Exhibit (\w) and Exhibit (\w)/.exec(cls.prompt);
    keys.class = { rows: Object.fromEntries((cls.rows ?? []).map((row) => {
      const [ip, s] = row.label.split(' ');
      const p = hosts.find((h) => h.ip === ip)?.ports.find((x) => `${x.port}/${x.proto}` === s);
      if (!p || !bId) { problems.push(`class: no port ${row.label}`); return [row.id, '?']; }
      const ch = CLASS_CHOICES(bId[1], bId[2]);
      const c = p.state === 'filtered' ? ch[3] : approvedB(ip, s) ? ch[0] : approvedC(ip, s) ? ch[1] : ch[2];
      return [row.id, choiceByLabel(cls, c.text) ?? '?'];
    })) };
  }
  const next = seg.tasks.find((x) => x.id === 'next');
  if (next) {
    const acts = next.options.map((x) => ({ id: x.id, a: classifyTriage(x.text) }));
    if (acts.some((x) => !x.a)) problems.push('next: an option does not read as a disposition');
    const dd = bestDisposition(acts.flatMap((x) => (x.a ? [x.a] : [])), { benign });
    const hit = acts.filter((x) => x.a === dd.best);
    if (hit.length === 1) keys.next = { ids: [hit[0].id] }; else problems.push('next: rules do not give exactly one answer');
  }
  const ft = seg.tasks.find((x) => x.id === 'filtered');
  if (ft) {
    const m = /approves (\d+)\/tcp on (\S+), but/.exec(ft.prompt);
    const h = m ? hosts.find((x) => x.name === m[2]) : undefined;
    if (!m || !h || !h.ports.some((p) => p.port === Number(m[1]) && p.state === 'filtered') || !approvedB(h.ip, `${m[1]}/tcp`)) problems.push('filtered: claim does not hold');
    // Nmap's state definitions: filtered = no response or an ICMP unreachable, so open or closed cannot be told.
    else byText('filtered', FILT_TEXT.fw);
  }
  const ct = seg.tasks.find((x) => x.id === 'cred');
  if (ct) {
    const nm = /updates implemented on (\S+) before the scan/.exec(ct.prompt)?.[1];
    if (!nm || !cRows.some((c) => c[1] === nm && /security updates/.test(c[2]) && c[3] === 'Implemented' && c[4] <= scanDay)) problems.push('cred: no implemented update');
    // Only an authenticated check reads what is installed rather than what the service announces.
    else byText('cred', CRED_TEXT.cred);
  }
  const dbs = hosts.filter((h) => h.ports.some((p) => p.port === 1433 && p.state === 'open' && /SQL Server/.test(p.version)));
  if (dbs.length !== 1) problems.push(`db: ${dbs.length} SQL Server hosts`); else byText('db', dbs[0].ip);
  const smb1 = (h: ScanHost) => h.ports.some((p) => (p.script ?? []).some((s) => /SMBv1/.test(s)));
  const insSet = new Set(hosts.flatMap((h) => h.ports.filter((p) => p.state === 'open' && ([21, 23, 69, 161].includes(p.port) || (p.port === 445 && smb1(h)))).map((p) => `${h.ip} ${p.port}/${p.proto}`)));
  const it = seg.tasks.find((x) => x.id === 'insecure');
  if (it) keys.insecure = { ids: it.options.filter((o) => insSet.has(o.text.split(' (')[0])).map((o) => o.id) };
  const rp = seg.tasks.find((x) => x.id === 'replace');
  if (rp) keys.replace = { rows: Object.fromEntries((rp.rows ?? []).map((row) => { const port = Number(/ (\d+)\//.exec(row.label)![1]); return [row.id, choiceByLabel(rp, REPLACEMENT[port]) ?? '?']; })) };
  return { keys, problems };
}

export const nmapBaseline: PbqTemplate<Facts> = {
  id: 'recon-nmap', version: 9, topic: 'recon', domain: 'Security Operations', name: 'Nmap scan versus the baseline and change records',
  concepts: ['nmap-reading', 'insecure-protocols', 'rogue-service', 'vuln-false-positive', 'alert-tuning', 'collection-gap'],
  variants: ['normal', 'csv', 'mixed-output', 'mixed-csv', 'normal-benign', 'csv-benign', 'mixed-output-benign', 'mixed-csv-benign', 'mixed-output-gap', 'mixed-csv-gap'],
  provides: ['host-inventory'], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
