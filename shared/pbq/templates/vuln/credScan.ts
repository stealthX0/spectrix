/**
 * Vulnerability 3 (review 3): credentialed vs non-credentialed scans. Exhibit A is the unauthenticated network scan
 * (banner-based findings among service-detection results), Exhibit B the credentialed scan's installed packages, and
 * the reference exhibit is the distribution's security notices (fixed revision per package and release, with notices
 * for another release and for packages that are not installed). Backported fixes make some banner findings false
 * positives; vulnerable local packages only show up with credentials.
 *
 * The server team disputes the findings on one host. Kinds, with the same title, intro, context and task list:
 *  - plain: one of that host's network findings is real, the other a backport;
 *  - benign (L2 about 10%, L3 about 17%): every network finding on that host is a backport (VM-1, BN-1);
 *  - gap (L3): the credentialed login failed on another host, so its findings can be neither confirmed nor ruled out
 *    (AN-1); they are not false positives.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import type { Streams } from '../../rng';
import { joinList, table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, referenceExhibit, single, type Opt } from '../helpers';

interface Soft { finding: string; port: number; banner: string; pkg: string; base: string; base20?: string }
const NET: Soft[] = [
  { finding: 'OpenSSH outdated', port: 22, banner: 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0', pkg: 'openssh-server', base: '1:8.9p1-3ubuntu0', base20: '1:8.2p1-4ubuntu0' },
  { finding: 'Apache httpd outdated', port: 443, banner: 'Server: Apache/2.4.52 (Ubuntu)', pkg: 'apache2', base: '2.4.52-1ubuntu4', base20: '2.4.41-4ubuntu3' },
  { finding: 'OpenSSL outdated', port: 443, banner: 'TLS stack reports OpenSSL/3.0.2', pkg: 'libssl3', base: '3.0.2-0ubuntu1' },
  // Banners must carry an upstream version for a banner check to fire: Postfix's default banner has none, and a PHP
  // X-Powered-By header may carry the distribution revision, so neither is used (first audit, finding VULN-A8; docs/pbq-content.md).
  { finding: 'nginx outdated', port: 80, banner: 'Server: nginx/1.18.0 (Ubuntu)', pkg: 'nginx-core', base: '1.18.0-6ubuntu14', base20: '1.18.0-0ubuntu1' },
  { finding: 'Exim outdated', port: 25, banner: '220 ESMTP Exim 4.95 Ubuntu', pkg: 'exim4-daemon-light', base: '4.95-4ubuntu2', base20: '4.93-13ubuntu1' },
  { finding: 'Samba outdated', port: 445, banner: 'SMB: Samba 4.15.13-Ubuntu', pkg: 'samba', base: '2:4.15.13+dfsg-0ubuntu1', base20: '2:4.13.17~dfsg-0ubuntu1' },
  { finding: 'ProFTPD outdated', port: 21, banner: '220 ProFTPD 1.3.7c Server (Debian)', pkg: 'proftpd-core', base: '1.3.7c+dfsg-1ubuntu0', base20: '1.3.6c-2ubuntu0' },
];
/** Network finding -> package, used by the solver to join the exhibits. */
export const FINDING_PKG: Record<string, string> = Object.fromEntries(NET.map((s) => [s.finding, s.pkg]));
const LOCAL = [
  { pkg: 'sudo', base: '1.9.9-1ubuntu2', base20: '1.8.31-1ubuntu1', note: 'local privilege escalation' },
  { pkg: 'linux-image-generic', base: '5.15.0-91', base20: '5.4.0-150', note: 'kernel local privilege escalation' },
  { pkg: 'policykit-1', base: '0.105-33ubuntu0', base20: '0.105-26ubuntu1', note: 'local privilege escalation' },
  { pkg: 'libc6', base: '2.35-0ubuntu3', base20: '2.31-0ubuntu9', note: 'local privilege escalation via loader' },
  { pkg: 'vim', base: '2:8.2.3995-1ubuntu2', base20: '2:8.1.2269-1ubuntu5', note: 'code execution when opening a crafted file' },
];
/** Packages with no notice this month: installed and current. */
const QUIET = [['bash', '5.1-6ubuntu1.1'], ['coreutils', '8.32-4.1ubuntu1.2'], ['curl', '7.81.0-1ubuntu1.16'], ['tzdata', '2024a-0ubuntu1'], ['ca-certificates', '20230311ubuntu1'],
  ['python3.10', '3.10.12-1ubuntu3'], ['systemd', '249.11-0ubuntu3.12'], ['util-linux', '2.37.2-4ubuntu3.4'], ['gzip', '1.10-4ubuntu4.1'], ['tar', '1.34+dfsg-1ubuntu2'],
  ['rsyslog', '8.2112.0-2ubuntu2.2'], ['cron', '3.0pl1-137ubuntu3'], ['openssh-client', '1:8.9p1-3ubuntu0.6'], ['git', '1:2.34.1-1ubuntu1.10'], ['less', '590-1ubuntu2']] as const;
/** Notices for packages none of the hosts has installed. */
const OTHER_NOTICES = [['bind9', '1:9.18.18-0ubuntu2.2'], ['squid', '5.7-0ubuntu2.3'], ['postgresql-14', '14.11-0ubuntu1.1'], ['dnsmasq-base', '2.90-0ubuntu1.1']] as const;
const INFO_ROWS: [number, string, string][] = [
  [22, 'SSH server detection', 'SSH-2.0 service on 22/tcp'], [0, 'OS identification', 'Linux kernel 5.x (TCP/IP fingerprint)'], [0, 'TCP timestamps', 'Timestamps enabled'],
  [0, 'Traceroute information', '3 hops'], [443, 'TLS certificate information', 'Valid until 2026-01-14'], [80, 'HTTP server detection', 'HTTP service on 80/tcp'],
  [443, 'TLS versions supported', 'TLSv1.2, TLSv1.3'], [0, 'ICMP timestamp request', 'Remote clock readable'], [123, 'NTP server detection', 'ntpd responds'],
  [22, 'SSH algorithms supported', 'curve25519-sha256, ssh-ed25519'], [443, 'TLS cipher suites supported', 'ECDHE-RSA-AES256-GCM-SHA384'], [80, 'HTTP methods allowed', 'GET, HEAD, POST, OPTIONS'],
  [445, 'SMB version detection', 'SMB 3.1.1 dialect'], [0, 'Host FQDN resolution', 'Reverse DNS matches'], [0, 'Ethernet MAC vendor', 'VMware, Inc.'], [80, 'Web server robots.txt', 'robots.txt present'],
  [22, 'Open port', '22/tcp open'], [80, 'Open port', '80/tcp open'], [443, 'Open port', '443/tcp open'], [25, 'Open port', '25/tcp open'], [21, 'Open port', '21/tcp open'],
  [445, 'Open port', '445/tcp open'], [0, 'Scan information', 'Unauthenticated policy, safe checks'], [0, 'Device type', 'general-purpose server'],
];

type Kind = 'plain' | 'benign' | 'gap';
interface NetF { host: string; soft: number; fp: boolean; inst: number; fix: number }
interface LocF { host: string; loc: number; vuln: boolean; inst: number; fix: number }
interface Facts { hosts: string[]; net: NetF[]; loc: LocF[]; level: Level; org: string; scanner: string; kind: Kind; disputed: string; failed?: string; quiet: string[][] }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  // A chained segment (core facts) is always plain: a benign or gap segment cannot hand a compromised host on.
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const names = f.sample(['web01', 'web02', 'app01', 'mail01', 'api01', 'ftp01', 'intra01', 'files01'], kind === 'gap' ? 4 : 3).map((h) => `${h}.corp.example`);
  const disputed = names[0];
  const failed = kind === 'gap' ? names[3] : undefined;
  // False positives in the level's range; a benign PBQ has two on the disputed host.
  const nFp = kind === 'benign' ? Math.max(2, k.falsePositives[0]) : Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]));
  const nOther = level === 1 ? 2 : level === 2 ? f.int(2, 3) : f.int(3, 4);
  const softs = f.shuffle([0, 1, 2, 3, 4, 5, 6]);
  const net: NetF[] = [];
  const mk = (host: string, soft: number, fp: boolean): NetF => {
    const fix = f.int(3, 9);
    // Backported fixes: installed revision at or above the fixed one. Two-digit installed numbers make string compares wrong.
    return { host, soft, fp, inst: fp ? f.pick([fix, fix + f.int(1, 3), 10 + f.int(0, 4)]) : f.int(1, fix - 1), fix };
  };
  net.push(mk(disputed, softs[0], true), mk(disputed, softs[1], kind === 'benign'));
  const restFp = nFp - (kind === 'benign' ? 2 : 1);
  const others = names.slice(1, 3);
  for (let i = 0; i < nOther; i++) net.push(mk(others[i % 2], softs[2 + i], i < restFp));
  if (failed) for (const s of f.sample([0, 1, 2, 3, 4, 5, 6], 2)) net.push(mk(failed, s, false));
  // One fixed revision per package: findings that share a package share the notice; re-derive each status from it.
  const fixOf = new Map<number, number>();
  for (const x of net) { if (!fixOf.has(x.soft)) fixOf.set(x.soft, x.fix); else x.fix = fixOf.get(x.soft)!; }
  for (const x of net) {
    if (x.fp && x.inst < x.fix) x.inst = x.fix + f.int(0, 2);
    if (!x.fp && x.inst >= x.fix) x.inst = Math.max(1, x.fix - 1);
  }
  const nVuln = f.int(1, 2);
  const locs = f.sample([0, 1, 2, 3, 4], nVuln + 2);
  const lHosts = names.slice(0, 3);
  const loc: LocF[] = locs.map((l, i) => { const fix = f.int(4, 9); const vuln = i < nVuln; return { host: f.pick(lHosts), loc: l, vuln, inst: vuln ? f.int(1, fix - 1) : f.pick([fix, f.int(fix, fix + 4), 10 + f.int(0, 3)]), fix }; });
  const quiet = f.sample(QUIET.map((q) => [...q]), level === 1 ? 5 : level === 2 ? 8 : 14);
  return { hosts: names, net: f.shuffle(net), loc, level, org: f.pick(['Arcadia Software', 'Northwind Health', 'Brightwater Credit Union', 'Hollis Manufacturing']), scanner: f.pick(['svc_vulnscan', 'scan_ro', 'vmscan']), kind, disputed, failed, quiet };
}

const short = (h: string) => h.split('.')[0];
const MISS = {
  local: 'They need a login to read the installed packages',
  ports: 'The scan policy skipped the high port range',
  icmp: 'The hosts block ICMP echo requests from the scanner',
  web: 'Unauthenticated scans test web applications only',
  fingerprint: 'The kernel hides its version from TCP fingerprinting',
  window: 'The scan ran outside the servers’ maintenance window',
} as const;
const WHYFP = {
  backport: 'The installed package already contains the fix',
  port: 'The scanner probed the wrong port for that service',
  down: 'The service is not running on that host at all',
  spoof: 'An administrator spoofed the version banner',
  host: 'The credentialed scan read another host’s packages',
  withdrawn: 'The vendor withdrew the notice after the scan ran',
} as const;
const ACCOUNT = {
  least: 'Dedicated account, least privilege, vaulted secret',
  domain: 'Reuse a Domain Admins account the help desk also uses',
  personal: 'Each analyst scans with their own personal login',
  notes: 'Store the password in the scan policy notes field',
  root: 'Use root, with its password in the scanner config file',
  sudo: 'Give it interactive login and full sudo on every host',
} as const;
const AGENT = {
  agent: 'Agent-based scanning on each laptop',
  more: 'More frequent network scans of the office',
  passive: 'Passive monitoring of office network traffic',
  external: 'An external scan of the company from the internet',
  cred: 'A credentialed scan from the office scanner',
  audit: 'A quarterly manual audit of a sample of laptops',
} as const;
const GAP = {
  unknown: 'They can be neither confirmed nor ruled out until a credentialed check runs',
  fp: 'They are false positives, because the credentialed scan did not confirm them',
  real: 'They are confirmed, because the banners show an old upstream version',
  clean: 'The host is clean, because the credentialed scan listed no old packages',
  drop: 'They can be closed, because the host refused the scanner’s login',
  decom: 'The host is decommissioned, because it no longer answers credentialed scans',
} as const;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const nf = (x: NetF) => NET[x.soft];
  // Exhibit A: banner findings among service-detection results.
  const goal = level === 1 ? n.int(17, 23) : level === 2 ? n.int(36, 46) : n.int(64, 73);
  interface ARow { host: string; port: string; finding: string; sev: string; evid: string; f?: NetF }
  const aRows: ARow[] = fa.net.map((x) => ({ host: x.host, port: `${nf(x).port}/tcp`, finding: nf(x).finding, sev: 'Medium', evid: nf(x).banner, f: x }));
  const infoSeen = new Set<string>();
  for (const h of fa.hosts) { infoSeen.add(`${h}|OS identification|-`); aRows.push({ host: h, port: '-', finding: 'OS identification', sev: 'Info', evid: 'Linux kernel 5.x (TCP/IP fingerprint)' }); }
  let guard = 0;
  while (aRows.length < goal && guard++ < 500) {
    const host = n.pick(fa.hosts); const [port, name, evid] = n.pick(INFO_ROWS);
    if (infoSeen.has(`${host}|${name}|${port}`)) continue;
    infoSeen.add(`${host}|${name}|${port}`);
    aRows.push({ host, port: port ? `${port}/tcp` : '-', finding: name, sev: 'Info', evid });
  }
  aRows.sort((a, b) => (a.host < b.host ? -1 : a.host > b.host ? 1 : (parseInt(a.port, 10) || 0) - (parseInt(b.port, 10) || 0)));
  const A = { id: 'A', kind: 'table' as const, title: 'Network scan (no credentials): findings and service detection', source: 'Vulnerability scanner, unauthenticated policy', ordered: false,
    lines: table(['Host', 'Port', 'Finding', 'Severity', 'Evidence'], aRows.map((x) => [x.host, x.port, x.finding, x.sev, x.evid])) };

  // Exhibit B: installed packages (credentialed); the failed host has only its login error.
  interface BRow { host: string; pkg: string; inst: string; kind: string }
  const bRows: BRow[] = [
    ...fa.net.filter((x) => x.host !== fa.failed).map((x) => ({ host: x.host, pkg: nf(x).pkg, inst: `${nf(x).base}.${x.inst}`, kind: x.fp ? 'fp' : 'confirmed' })),
    ...fa.loc.map((x) => ({ host: x.host, pkg: LOCAL[x.loc].pkg, inst: `${LOCAL[x.loc].base}.${x.inst}`, kind: x.vuln ? 'local' : 'local-ok' })),
  ];
  const bHosts = fa.hosts.filter((h) => h !== fa.failed);
  for (const [pkg, ver] of fa.quiet) bRows.push({ host: n.pick(bHosts), pkg, inst: ver, kind: 'quiet' });
  if (fa.failed) bRows.push({ host: fa.failed, pkg: '-', inst: `login failed for ${fa.scanner} (permission denied); no package list`, kind: 'failed' });
  const shown = o.shuffle(bRows).sort((a, b) => (a.host < b.host ? -1 : a.host > b.host ? 1 : 0));
  const B = { id: '', kind: 'table' as const, title: `Credentialed scan: installed packages (Ubuntu 22.04 LTS${level === 3 ? ', Debian version strings' : ''})`, source: `Vulnerability scanner, authenticated as ${fa.scanner}`, ordered: false,
    lines: table(['Host', 'Package', 'Installed'], shown.map((x) => [x.host, x.pkg, x.inst])) };

  // Reference: the distribution's security notices this month.
  const usn = () => `USN-${n.int(6100, 6999)}-1`;
  interface RRow { pkg: string; notice: string; rel: string; fixed: string; key?: string }
  const rRows: RRow[] = [];
  const noticed = new Set<string>();
  const addNotice = (pkg: string, base: string, fix: number, base20?: string) => {
    if (noticed.has(pkg)) return;
    noticed.add(pkg);
    const id = usn();
    rRows.push({ pkg, notice: id, rel: '22.04 LTS', fixed: `${base}.${fix}`, key: pkg });
    if (base20) rRows.push({ pkg, notice: id, rel: '20.04 LTS', fixed: `${base20}.${fix + n.int(2, 6)}` });
  };
  for (const x of fa.net) addNotice(nf(x).pkg, nf(x).base, x.fix, level >= 2 ? nf(x).base20 : undefined);
  for (const x of fa.loc) addNotice(LOCAL[x.loc].pkg, LOCAL[x.loc].base, x.fix, level >= 2 ? LOCAL[x.loc].base20 : undefined);
  for (const [pkg, fixed] of n.sample(OTHER_NOTICES.map((q) => [...q]), level === 1 ? 1 : 2)) rRows.push({ pkg, notice: usn(), rel: '22.04 LTS', fixed });
  const refRows = o.shuffle(rRows).sort((a, b) => (a.pkg < b.pkg ? -1 : a.pkg > b.pkg ? 1 : a.rel < b.rel ? 1 : -1));
  const R = referenceExhibit({ id: '', title: 'Ubuntu security notices this month: fixed package revisions', source: 'Distribution security notices', columns: ['Package', 'Notice', 'Release', 'Fixed in'], rows: refRows.map((x) => [x.pkg, x.notice, x.rel, x.fixed]) });
  const instOf = (x: NetF) => `${nf(x).base}.${x.inst}`;

  const arts = [A, B, R];
  arts.forEach((a, i) => { a.id = 'ABC'[i]; });
  const BI = B.id; const RI = R.id;
  const aL = (pred: (x: ARow) => boolean) => aRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bL = (pred: (x: BRow) => boolean) => shown.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const rL = (pkgs: string[]) => refRows.flatMap((x, i) => (x.key && pkgs.includes(x.key) ? [i + 3] : []));
  const tag = { topic: 'vuln' as const };
  const tasks: Task[] = [];
  const fps = fa.net.filter((x) => x.fp);
  const label = (x: NetF) => `${short(x.host)}: ${nf(x).finding}`;
  const pk = (x: NetF) => nf(x).pkg;
  const D = fa.disputed;
  const dNet = fa.net.filter((x) => x.host === D);
  const dReal = dNet.find((x) => !x.fp);

  // 1. the disputed host (anchor)
  const vOpts: Opt[] = [
    ...dNet.map((x) => ({ id: `v-${x.soft}`, text: `No: ${pk(x)} on ${short(D)} is below its fixed revision`, why: x.fp ? `${pk(x)} on ${short(D)} is ${instOf(x)}, at or above the fixed ${nf(x).base}.${x.fix} for 22.04: a backport.` : `Correct: ${pk(x)} on ${short(D)} is ${instOf(x)}, below the fixed ${nf(x).base}.${x.fix} for 22.04, so the finding is real.` })),
    { id: 'v-yes', text: `Yes: each network finding on ${short(D)} is a backported fix`, why: benign ? `Correct (VM-1, BN-1): both packages behind the findings are at or above the 22.04 fixed revisions in Exhibit ${RI}.` : `${dReal ? `${pk(dReal)} is below its fixed revision.` : ''}` },
    ...fa.quiet.map(([p]) => ({ id: `v-q-${p}`, text: `No: ${p} on ${short(D)} is below its fixed revision`, why: shown.some((x) => x.host === D && x.pkg === p) ? `${p} has no security notice this month, so there is no fixed revision to be below.` : `Exhibit ${BI} does not list ${p} on ${short(D)}, and it has no notice this month.` })),
  ];
  const vPool = vOpts;
  const vKey = benign ? 'v-yes' : `v-${dReal!.soft}`;
  const vRest = vPool.filter((x) => x.id !== vKey);
  const vShown = [vPool.find((x) => x.id === vKey)!, ...vRest.filter((x) => !x.id.startsWith('v-q-')), ...o.shuffle(vRest.filter((x) => x.id.startsWith('v-q-')))].slice(0, nOpts);
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: 'vuln-false-positive', rules: benign ? ['VM-1', 'BN-1'] : ['VM-1'],
    prompt: `The server team says ${D} is fully patched against its network-scan findings. Is that right?`,
    options: o.shuffle(vShown), correct: vKey,
    reason: benign ? `Both network findings on ${short(D)} come from banners. Exhibit ${BI} shows ${joinList(dNet.map((x) => `${pk(x)} ${instOf(x)}`))}, each at or above the 22.04 fixed revision in Exhibit ${RI}: the fixes were backported and the banners kept the upstream version.`
      : `${pk(dReal!)} on ${short(D)} is ${instOf(dReal!)}, below the fixed ${nf(dReal!).base}.${dReal!.fix} for 22.04 in Exhibit ${RI}, so that finding is real; the other one is a backport. Compare the last revision number as a number, and use the 22.04 row.`,
    takeaway: 'Settle a disputed banner finding with the installed revision and the notice for that release.',
    hints: [`List ${short(D)}’s findings in Exhibit A and its packages in Exhibit ${BI}.`, `Compare each with the 22.04 row in Exhibit ${RI}.`],
    evidence: [ev('A', aL((x) => x.host === D && !!x.f)), ev(BI, bL((x) => x.host === D && (x.kind === 'fp' || x.kind === 'confirmed'))), ev(RI, rL(dNet.map(pk)))],
    plausible: vShown.filter((x) => x.id !== vKey && !x.id.startsWith('v-q-')).map((x) => x.id).slice(0, 2) }, o));

  // 2. the failed login (L3 gap anchor 2)
  const G = fa.failed;
  if (G) {
    const gNet = fa.net.filter((x) => x.host === G);
    const gWhy: Record<keyof typeof GAP, string> = {
      unknown: `Correct (AN-1): the login failed, so ${short(G)}’s installed revisions are unknown; a banner alone cannot tell a backport from a real flaw.`,
      fp: 'Violates AN-1: a check that did not run confirms nothing either way.',
      real: 'Banners keep the upstream version after backports; without the installed revision the finding is unconfirmed.',
      clean: 'Violates AN-1: the scan listed no packages at all for that host, which is a gap, not a clean result.',
      drop: 'Violates VM-8: a refused login is a scan problem to fix, not a reason to close findings.',
      decom: 'The host answered the network scan in Exhibit A, so it is still running.',
    };
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1'],
      prompt: `What can be concluded about the network-scan findings on ${G}?`,
      options: o.shuffle((Object.keys(GAP) as (keyof typeof GAP)[]).map((id) => ({ id: `g-${id}`, text: GAP[id], why: gWhy[id] }))), correct: 'g-unknown',
      reason: `Exhibit ${BI} records "login failed" for ${short(G)}, so its installed revisions were never read. The notices in Exhibit ${RI} give fixed revisions for ${joinList(gNet.map(pk))}, but there is nothing to compare them with: report the gap and fix the scan account’s access.`,
      takeaway: 'No credentialed result is a gap to report, not a clean or a dirty result.',
      hints: [`What does Exhibit ${BI} show for ${short(G)}?`, 'Can a banner alone tell a backport from a real flaw?'],
      evidence: [ev('A', aL((x) => x.host === G && !!x.f)), ev(BI, bL((x) => x.kind === 'failed')), ev(RI, rL(gNet.map(pk)))], plausible: ['g-real', 'g-fp'] }, o));
  }

  // 3. false positives across hosts (the disputed host's are settled in task 1)
  const fpO = fps;
  const fpPool = fa.net;
  tasks.push(multi({ ...tag, id: 'falsepos', exhibitRefs: ['A', BI, RI], concept: 'vuln-false-positive', prompt: `Which network-scan findings are false positives? Select ${fpO.length}.`,
    options: fpPool.map((x) => ({ id: `f-${x.host}-${x.soft}`, text: label(x), why: x.fp ? `Correct: ${pk(x)} on ${short(x.host)} is ${instOf(x)}, at or above the fixed ${nf(x).base}.${x.fix}; the banner did not change when the fix was backported.` : x.host === G ? `The credentialed login failed on ${short(G)}, so nothing shows whether ${pk(x)} has the backport: it is unconfirmed, not a false positive (AN-1).` : `${pk(x)} on ${short(x.host)} is ${instOf(x)}, below the fixed ${nf(x).base}.${x.fix}: the finding is real.` })),
    correct: fpO.map((x) => `f-${x.host}-${x.soft}`),
    reason: 'Distributions backport security fixes without changing the upstream version in the banner. Only the installed package revision, which a credentialed scan can read, shows whether the fix is present.',
    takeaway: 'Banner findings need confirming with installed package versions.',
    hints: [`Find each finding’s package in Exhibit ${BI} and its 22.04 notice in Exhibit ${RI}.`, 'Compare the last number of the revision numerically: 10 is higher than 4.'],
    evidence: [ev(BI, bL((x) => x.kind === 'fp')), ev(RI, rL(fpO.map(pk)))], plausible: fpPool.filter((x) => !x.fp).map((x) => `f-${x.host}-${x.soft}`).slice(0, 2) }, o));

  // 4. why the banner findings were wrong
  const fp0 = fps[0];
  const wWhy: Record<keyof typeof WHYFP, string> = {
    backport: `Correct: ${instOf(fp0)} is at or above the fixed revision, so the fix was backported.`,
    port: 'The finding’s port matches the service; the problem is how the version was judged.',
    down: 'The scanner read a live banner, so the service is running.',
    spoof: 'Nothing suggests a modified banner; distribution banners keep the upstream version.',
    host: `Exhibit ${BI} lists packages per host, and the host names match the network findings.`,
    withdrawn: `The notice is still in Exhibit ${RI}, with the fixed revision.`,
  };
  tasks.push(single({ ...tag, id: 'why-fp', exhibitRefs: ['A', BI, RI], concept: 'vuln-false-positive', prompt: `The credentialed results in Exhibit ${BI} contradict some network-scan findings in Exhibit A, such as ${nf(fp0).finding} on ${fp0.host}. Why are those findings false positives?`,
    options: o.shuffle([{ id: 'w-backport', text: WHYFP.backport, why: wWhy.backport }, ...o.shuffle((Object.keys(WHYFP) as (keyof typeof WHYFP)[]).filter((x) => x !== 'backport').map((id) => ({ id: `w-${id}`, text: WHYFP[id], why: wWhy[id] })))].slice(0, nOpts)), correct: 'w-backport',
    reason: 'The banner shows the upstream version the distribution started from. The package revision shows the security fixes applied since, which is what decides whether the flaw is present.',
    takeaway: 'Backports fix the flaw without changing the banner.',
    hints: [`What does the banner show, and what does Exhibit ${BI} show?`, `Compare installed with the fixed revision in Exhibit ${RI}.`],
    evidence: [ev('A', aL((x) => x.f === fp0)), ev(BI, bL((x) => x.kind === 'fp' && x.host === fp0.host && x.pkg === pk(fp0))), ev(RI, rL([pk(fp0)]))], plausible: ['w-spoof', 'w-host'] }, o));

  // 5. credentialed-only findings
  const localV = fa.loc.filter((x) => x.vuln);
  const localOk = fa.loc.filter((x) => !x.vuln);
  const conf = fa.net.find((x) => !x.fp && x.host !== G)!;
  const lOpts: Opt[] = [
    ...localV.map((x) => ({ id: `l-${x.loc}`, text: `${short(x.host)}: ${LOCAL[x.loc].pkg}`, why: `Correct: ${LOCAL[x.loc].pkg} is below the fixed revision (${LOCAL[x.loc].note}) and has no network banner to detect.` })),
    ...localOk.map((x) => ({ id: `l-${x.loc}`, text: `${short(x.host)}: ${LOCAL[x.loc].pkg}`, why: `${LOCAL[x.loc].pkg} is at or above its fixed revision, so it is not vulnerable.` })),
    { id: 'l-conf', text: label(conf), why: 'The network scan found this one too (Exhibit A); credentials only confirmed it.' },
    ...fps.slice(0, 1).map((x) => ({ id: 'l-fp', text: label(x), why: 'This is a banner false positive, not a real vulnerability.' })),
    ...fa.quiet.slice(0, 2).map(([p]) => { const row = shown.find((x) => x.pkg === p)!; return { id: `l-q-${p}`, text: `${short(row.host)}: ${p}`, why: `${p} has no security notice this month.` }; }),
  ];
  tasks.push(multi({ ...tag, id: 'localonly', exhibitRefs: [BI, RI], concept: 'credentialed-scan', prompt: `Which real vulnerabilities did only the credentialed scan find? Select ${localV.length}.`,
    options: [...lOpts.slice(0, localV.length), ...o.shuffle(lOpts.slice(localV.length))].slice(0, Math.max(nOpts, localV.length + 3)), correct: localV.map((x) => `l-${x.loc}`),
    reason: 'Local packages such as sudo, the kernel or libc do not listen on the network, so an unauthenticated scan cannot see them. A credentialed scan reads the installed versions directly.',
    takeaway: 'Credentialed scans find local vulnerabilities that network scans cannot.',
    hints: [`Which Exhibit ${BI} packages have no matching Exhibit A finding?`, `Of those, which are below the fixed revision in Exhibit ${RI}?`],
    evidence: [ev(BI, bL((x) => x.kind === 'local')), ev(RI, rL(localV.map((x) => LOCAL[x.loc].pkg)))], plausible: localOk.slice(0, 1).map((x) => `l-${x.loc}`) }, o));

  // 6. why the network scan misses them
  const nonWeb = [...new Set(fa.net.filter((x) => nf(x).port !== 80 && nf(x).port !== 443).map((x) => `${nf(x).finding.replace(/ outdated$/, '')} (${nf(x).port}/tcp)`))];
  const mWhy: Record<keyof typeof MISS, string> = {
    local: 'Correct: the packages expose nothing on the network, so only an authenticated check can read their versions.',
    ports: 'The packages do not listen on any port, high or low.',
    icmp: 'The network scan clearly reached the hosts and read their banners.',
    web: nonWeb.length ? `Exhibit A also shows ${joinList(nonWeb)}, so web applications are not the limit.` : 'Exhibit A shows service and OS results too, so web applications are not the limit.',
    fingerprint: 'Exhibit A even shows an OS fingerprint; the package revision is what no network probe can read.',
    window: 'The scan reached every host and read banners; timing did not hide anything.',
  };
  tasks.push(single({ ...tag, id: 'whymiss', exhibitRefs: ['A', BI], concept: 'credentialed-scan', prompt: 'Why can the network scan in Exhibit A not find vulnerable local packages such as the kernel or libc?',
    options: o.shuffle([{ id: 'm-local', text: MISS.local, why: mWhy.local }, ...o.shuffle((Object.keys(MISS) as (keyof typeof MISS)[]).filter((x) => x !== 'local').map((id) => ({ id: `m-${id}`, text: MISS[id], why: mWhy[id] })))].slice(0, nOpts)), correct: 'm-local',
    reason: 'An unauthenticated scan can only judge what services reveal over the network. Local software needs a login (or an agent) to inventory.',
    takeaway: 'No credentials, no view of local software.',
    hints: ['Do sudo or the kernel listen on a port?', 'What does a credentialed scan add?'],
    evidence: [ev('A', aL((x) => x.finding === 'OS identification').slice(0, 1)), ev(BI, bL((x) => x.kind === 'local'))], plausible: ['m-ports'] }, o));

  // 7. scan account hygiene
  const acWhy: Record<keyof typeof ACCOUNT, string> = {
    least: 'Correct: a dedicated, minimal account stored in the scanner’s vault limits the damage if it leaks and is easy to audit.',
    domain: 'Shared, highly privileged credentials are a prime target and impossible to audit.',
    personal: 'Scans then depend on people, break when staff leave and mix personal and automated activity.',
    notes: 'Anyone who can read the policy would see the password in clear text.',
    root: 'A root password in a config file is a single leak away from owning every server.',
    sudo: 'The checks only need to read package lists; interactive login and full sudo add risk for nothing.',
  };
  tasks.push(single({ ...tag, id: 'account', exhibitRefs: [BI], concept: 'credentialed-scan', prompt: `How should the ${fa.scanner} scan account be managed?`,
    options: o.shuffle([{ id: 'a-least', text: ACCOUNT.least, why: acWhy.least }, ...o.shuffle((Object.keys(ACCOUNT) as (keyof typeof ACCOUNT)[]).filter((x) => x !== 'least').map((id) => ({ id: `a-${id}`, text: ACCOUNT[id], why: acWhy[id] })))].slice(0, nOpts)), correct: 'a-least',
    reason: 'Scan credentials reach every host, so they must be dedicated, limited to what the checks need, stored securely and monitored for use outside scan windows.',
    takeaway: 'Scan accounts: dedicated, least privilege, vaulted, monitored.',
    hints: ['What happens if the scan password leaks?', 'Which option can be audited?'],
    evidence: [], plausible: ['a-personal'] }, o));

  // 8. laptops away from the office
  const agWhy: Record<keyof typeof AGENT, string> = {
    agent: 'Correct: an agent on the laptop checks locally and reports when it next has a connection.',
    more: 'More office scans still miss devices that are not in the office.',
    passive: 'Passive monitoring sees only devices on the monitored network.',
    external: 'Laptops on home networks are behind routers an external scan cannot see through.',
    cred: 'Credentials do not help when the scanner cannot reach the laptop at all.',
    audit: 'A sample audit a few times a year leaves most laptops unchecked most of the time.',
  };
  tasks.push(single({ ...tag, id: 'agent', exhibitRefs: ['A'], concept: 'credentialed-scan', prompt: 'Laptops are often away from the office when scans run. Which approach still covers them?',
    options: o.shuffle([{ id: 'g-agent', text: AGENT.agent, why: agWhy.agent }, ...o.shuffle((Object.keys(AGENT) as (keyof typeof AGENT)[]).filter((x) => x !== 'agent').map((id) => ({ id: `ag-${id}`, text: AGENT[id], why: agWhy[id] })))].slice(0, nOpts)), correct: 'g-agent',
    reason: 'Agents run on the endpoint, so coverage does not depend on the device being reachable from a scanner during a scan window.',
    takeaway: 'Agents cover devices that network scans cannot reach.',
    hints: ['Where would the check have to run?', 'Which option does not need the laptop on the office network?'],
    // A coverage question from the prompt's premise: no exhibit line holds the answer (the table header is not evidence).
    evidence: [], plausible: ['ag-passive'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'vuln-cred', title: ph.pick(['Credentialed vs non-credentialed results', 'Confirming banner findings', 'Two scans, different answers']),
    intro: ph.pick([`The server team disputes the latest scan and says ${short(D)} is fully patched.`, `You ran a credentialed scan to settle the server team’s dispute about ${short(D)}.`]),
    context: ph.pick([`${fa.org} runs Ubuntu 22.04 LTS servers patched from the distribution’s repositories.`, `${fa.org} scans its servers weekly, with and without credentials.`]),
    variant: `${kind}-loc-${localV.length}`, artifacts: arts, tasks,
    walkthrough: [
      { text: `Join each Exhibit A finding to its package in Exhibit ${BI} and the 22.04 notice in Exhibit ${RI}; compare the revisions numerically.`, evidenceRefs: [ev(BI, bL((x) => x.kind === 'fp' || x.kind === 'confirmed'))] },
      { text: benign ? `Both findings on ${short(D)} are backports: the server team is right (VM-1).` : `${short(D)}: ${pk(dReal!)} is below its fixed revision, so the server team is wrong about one finding.`, evidenceRefs: [ev(BI, bL((x) => x.host === D && (x.kind === 'fp' || x.kind === 'confirmed')))] },
      ...(G ? [{ text: `${short(G)} refused the scan login: its findings are unconfirmed, not false positives (AN-1).`, evidenceRefs: [ev(BI, bL((x) => x.kind === 'failed'))] }] : []),
      { text: `Exhibit ${BI} packages with no network counterpart and an old revision are credentialed-only findings.`, evidenceRefs: [ev(BI, bL((x) => x.kind === 'local'))] },
      { text: 'Candidates lose points by comparing revisions as text (so .10 looks lower than .4), or by using the 20.04 row.' },
    ],
    meta: { falsePositives: Math.min(DIFFICULTY[level].falsePositives[1], fps.length), mixedFormat: level === 3, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `Every network finding on ${short(D)} is a backported fix.` : undefined },
    fingerprint: ['vuln-cred', kind, fa.hosts.join(','), fa.net.map((x) => `${x.soft}${x.fp ? 'f' : 't'}`).join('')],
  };
}

const rev = (v: string) => { const m = /^(.*)\.(\d+)$/.exec(v); return m ? { base: m[1], n: Number(m[2]) } : undefined; };

function solve(seg: SolverView): SolverResult {
  const keys: SolverResult['keys'] = {};
  const problems: string[] = [];
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Evidence'));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Installed'));
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Fixed in'));
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  if (R.lines.length <= 2) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const net = A.lines.slice(2).map(cells).filter((c) => FINDING_PKG[c[2]]).map((c) => ({ host: c[0], finding: c[2], pkg: FINDING_PKG[c[2]] }));
  const inst = B.lines.slice(2).map(cells).map((c) => ({ host: c[0], pkg: c[1], v: c[2] }));
  const failed = new Set(inst.filter((x) => /login failed/.test(x.v)).map((x) => x.host));
  const fixed = new Map(R.lines.slice(2).map(cells).filter((c) => c[2] === '22.04 LTS').map((c) => [c[0], c[3]]));
  /** 'fp' | 'real' | 'unknown' | 'none' (no notice). */
  const status = (host: string, pkg: string) => {
    if (failed.has(host)) return 'unknown';
    const i = inst.find((x) => x.host === host && x.pkg === pkg); const fx = fixed.get(pkg);
    if (!i || !fx) return 'none';
    const a = rev(i.v); const b = rev(fx);
    if (!a || !b || a.base !== b.base) { problems.push(`${pkg} base mismatch`); return 'none'; }
    return a.n >= b.n ? 'fp' : 'real';
  };
  const hostOf = (s: string) => [...new Set([...net.map((x) => x.host), ...inst.map((x) => x.host)])].find((h) => h.startsWith(`${s}.`)) ?? s;
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const v = t('verdict');
  if (v) {
    const d = hostOf(/says (\S+) is fully patched/.exec(v.prompt)?.[1] ?? '');
    const dn = net.filter((x) => x.host === d);
    const real = dn.filter((x) => status(d, x.pkg) === 'real');
    const want = real.length ? `No: ${real[0].pkg} on ${d.split('.')[0]} is below its fixed revision` : `Yes: each network finding on ${d.split('.')[0]} is a backported fix`;
    const op = v.options.find((x) => x.text === want);
    if (real.length > 1) problems.push('verdict: more than one real finding');
    if (op) keys.verdict = { ids: [op.id] }; else problems.push('verdict: no option for the answer');
  }
  const g = t('gap');
  if (g) { const h = hostOf(/findings on (\S+)\?/.exec(g.prompt)?.[1] ?? ''); const op = g.options.find((x) => x.text === GAP.unknown); if (failed.has(h) && op) keys.gap = { ids: [op.id] }; else problems.push('gap: host did not fail'); }
  const parse = (text: string) => { const i = text.indexOf(': '); return { h: hostOf(text.slice(0, i)), rest: text.slice(i + 2) }; };
  const fp = t('falsepos'); if (fp) keys.falsepos = { ids: fp.options.filter((op) => { const { h, rest } = parse(op.text); return status(h, FINDING_PKG[rest]) === 'fp'; }).map((op) => op.id) };
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = task.options.find((x) => x.text === text); if (op) keys[id] = { ids: [op.id] }; else problems.push(`${id}: no option "${text}"`); };
  byText('why-fp', WHYFP.backport);
  const lo = t('localonly');
  if (lo) keys.localonly = { ids: lo.options.filter((op) => { const { h, rest } = parse(op.text); if (FINDING_PKG[rest]) return false; return status(h, rest) === 'real' && !net.some((x) => x.host === h && x.pkg === rest); }).map((op) => op.id) };
  byText('whymiss', MISS.local);
  byText('account', ACCOUNT.least);
  byText('agent', AGENT.agent);
  return { keys, problems };
}

export const credScan: PbqTemplate<Facts> = {
  id: 'vuln-cred', version: 8, topic: 'vuln', domain: 'Vulnerability Management', name: 'Credentialed vs non-credentialed scan results: real, backported or unknown',
  concepts: ['vuln-false-positive', 'credentialed-scan', 'false-positive-triage', 'collection-gap'],
  variants: ['plain-loc-1', 'plain-loc-2', 'benign-loc-1', 'benign-loc-2', 'gap-loc-1', 'gap-loc-2'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
