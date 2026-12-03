/**
 * Vulnerability 3: credentialed vs non-credentialed scans. Banner-based network findings are checked against package
 * versions from a credentialed scan: backported fixes make some of them false positives, and some vulnerable local
 * packages only show up with credentials. Also scan account hygiene and agent-based coverage.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import type { Streams } from '../../rng';
import { joinList, table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, multi, single } from '../helpers';

interface Soft { finding: string; port: number; banner: string; pkg: string; base: string }
const NET: Soft[] = [
  { finding: 'OpenSSH outdated', port: 22, banner: 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0', pkg: 'openssh-server', base: '1:8.9p1-3ubuntu0' },
  { finding: 'Apache httpd outdated', port: 443, banner: 'Server: Apache/2.4.52 (Ubuntu)', pkg: 'apache2', base: '2.4.52-1ubuntu4' },
  { finding: 'OpenSSL outdated', port: 443, banner: 'TLS stack reports OpenSSL/3.0.2', pkg: 'libssl3', base: '3.0.2-0ubuntu1' },
  // Banners must carry an upstream version for a banner check to fire: Postfix's default banner has none, and a PHP
  // X-Powered-By header may carry the distribution revision, so neither is used (see docs/audit/vuln.md).
  { finding: 'nginx outdated', port: 80, banner: 'Server: nginx/1.18.0 (Ubuntu)', pkg: 'nginx-core', base: '1.18.0-6ubuntu14' },
  { finding: 'Exim outdated', port: 25, banner: '220 ESMTP Exim 4.95 Ubuntu', pkg: 'exim4-daemon-light', base: '4.95-4ubuntu2' },
];
/** Network finding -> package, used by the solver to join the two exhibits. */
export const FINDING_PKG: Record<string, string> = Object.fromEntries(NET.map((s) => [s.finding, s.pkg]));
const LOCAL = [
  { pkg: 'sudo', base: '1.9.9-1ubuntu2', note: 'local privilege escalation' },
  { pkg: 'linux-image-generic', base: '5.15.0-91', note: 'kernel local privilege escalation' },
  { pkg: 'policykit-1', base: '0.105-33ubuntu0', note: 'local privilege escalation' },
  { pkg: 'libc6', base: '2.35-0ubuntu3', note: 'local privilege escalation via loader' },
  { pkg: 'vim', base: '2:8.2.3995-1ubuntu2', note: 'code execution when opening a crafted file' },
];

interface NetF { host: string; soft: number; fp: boolean; inst: number; fix: number }
interface LocF { host: string; loc: number; vuln: boolean; inst: number; fix: number }
interface Facts { hosts: string[]; net: NetF[]; loc: LocF[]; fps: number; level: Level; org: string; scanner: string }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const fps = Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]));
  const nNet = level === 3 ? 5 : 4;
  const hosts = f.sample(['web01', 'web02', 'app01', 'mail01', 'api01', 'ftp01', 'intra01'], 3).map((h) => `${h}.corp.example`);
  const softs = f.sample([0, 1, 2, 3, 4], nNet);
  const fpIdx = new Set(f.sample(softs.map((_, i) => i), fps));
  const net: NetF[] = softs.map((s, i) => {
    const fix = f.int(3, 9);
    // Backported fixes: installed revision at or above the fixed one. Two-digit installed numbers make string compares wrong.
    const inst = fpIdx.has(i) ? f.pick([fix, fix + f.int(1, 3), 10 + f.int(0, 4)]) : f.int(1, fix - 1);
    return { host: hosts[i % hosts.length], soft: s, fp: fpIdx.has(i), inst, fix };
  });
  const nVuln = f.int(1, 2);
  const locs = f.sample([0, 1, 2, 3, 4], nVuln + 1);
  const loc: LocF[] = locs.map((l, i) => { const fix = f.int(4, 9); const vuln = i < nVuln; return { host: f.pick(hosts), loc: l, vuln, inst: vuln ? f.int(1, fix - 1) : f.int(fix, fix + 4), fix }; });
  return { hosts, net, loc, fps, level, org: core?.org ?? f.pick(['Arcadia Software', 'Northwind Health', 'Brightwater Credit Union', 'Hollis Manufacturing']), scanner: f.pick(['svc_vulnscan', 'scan_ro', 'vmscan']) };
}

const short = (h: string) => h.split('.')[0];

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order;
  const nf = (x: NetF) => NET[x.soft];
  const A = { id: 'A', kind: 'table' as const, title: 'Network scan (no credentials): banner-based findings', source: 'Vulnerability scanner, unauthenticated policy', ordered: false,
    lines: table(['Host', 'Port', 'Finding', 'Evidence'], fa.net.map((x) => [x.host, `${nf(x).port}/tcp`, nf(x).finding, nf(x).banner])) };
  const pkgRows = [
    ...fa.net.map((x) => ({ host: x.host, pkg: nf(x).pkg, inst: `${nf(x).base}.${x.inst}`, fix: `${nf(x).base}.${x.fix}`, kind: x.fp ? 'fp' : 'confirmed' })),
    ...fa.loc.map((x) => ({ host: x.host, pkg: LOCAL[x.loc].pkg, inst: `${LOCAL[x.loc].base}.${x.inst}`, fix: `${LOCAL[x.loc].base}.${x.fix}`, kind: x.vuln ? 'local' : 'local-ok' })),
  ];
  const shown = o.shuffle(pkgRows).sort((a, b) => (a.host < b.host ? -1 : a.host > b.host ? 1 : 0));
  const B = { id: 'B', kind: 'table' as const, title: level === 3 ? 'Credentialed scan: installed packages (Debian version strings) against vendor fixed versions' : 'Credentialed scan: installed package versions against vendor fixed versions', source: `Vulnerability scanner, authenticated as ${fa.scanner}`, ordered: false,
    lines: table(['Host', 'Package', 'Installed', 'Fixed in'], shown.map((x) => [x.host, x.pkg, x.inst, x.fix])) };
  const bL = (pred: (x: (typeof pkgRows)[number]) => boolean) => shown.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const aL = (pred: (x: NetF) => boolean) => fa.net.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const tag = { topic: 'vuln' as const };
  const tasks = [];
  const fps = fa.net.filter((x) => x.fp);
  const label = (x: NetF) => `${short(x.host)}: ${nf(x).finding}`;

  tasks.push(multi({ ...tag, id: 'falsepos', exhibitRefs: ['A', 'B'], concept: 'vuln-false-positive', prompt: `Which network-scan findings are false positives? Select ${fps.length}.`,
    options: fa.net.map((x) => ({ id: `f-${x.soft}`, text: label(x), why: x.fp ? `Correct: ${nf(x).pkg} on ${short(x.host)} is ${nf(x).base}.${x.inst}, at or above the fixed ${nf(x).base}.${x.fix}; the banner did not change when the fix was backported.` : `${nf(x).pkg} on ${short(x.host)} is ${nf(x).base}.${x.inst}, below the fixed ${nf(x).base}.${x.fix}: the finding is real.` })),
    correct: fps.map((x) => `f-${x.soft}`),
    reason: 'Distributions backport security fixes without changing the upstream version in the banner. Only the installed package revision, which a credentialed scan can read, shows whether the fix is present.',
    takeaway: 'Banner findings need confirming with installed package versions.',
    hints: ['Find each finding’s package in Exhibit B.', 'Compare the last number of the revision numerically: 10 is higher than 4.'],
    evidence: [ev('B', bL((x) => x.kind === 'fp'))], plausible: fa.net.filter((x) => !x.fp && x.inst >= 10).map((x) => `f-${x.soft}`).concat(fa.net.filter((x) => !x.fp).map((x) => `f-${x.soft}`)).slice(0, 1) }, o));

  const fp0 = fps[0];
  tasks.push(single({ ...tag, id: 'why-fp', exhibitRefs: ['A', 'B'], concept: 'vuln-false-positive', prompt: 'The credentialed results in Exhibit B contradict some network-scan findings in Exhibit A. Why are those findings false positives?',
    options: [
      { id: 'w-backport', text: 'The installed package already contains the fix', why: `Correct: ${nf(fp0).base}.${fp0.inst} is at or above the fixed revision, so the fix was backported.` },
      { id: 'w-port', text: 'The scanner probed the wrong port for that service', why: `The finding’s port matches the service; the problem is how the version was judged.` },
      { id: 'w-down', text: 'The service is not running on the host', why: 'The scanner read a live banner, so the service is running.' },
      { id: 'w-spoof', text: 'An administrator spoofed the version banner', why: 'Nothing suggests a modified banner; distribution banners keep the upstream version.' },
    ], correct: 'w-backport',
    reason: 'The banner shows the upstream version the distribution started from. The package revision shows the security fixes applied since, which is what decides whether the flaw is present.',
    takeaway: 'Backports fix the flaw without changing the banner.',
    hints: ['What does the banner show, and what does Exhibit B show?', 'Compare installed with fixed.'],
    evidence: [ev('A', aL((x) => x === fp0)), ev('B', bL((x) => x.kind === 'fp' && x.pkg === nf(fp0).pkg))], plausible: ['w-spoof'] }, o));

  const localV = fa.loc.filter((x) => x.vuln);
  const localOk = fa.loc.find((x) => !x.vuln)!;
  const conf = fa.net.find((x) => !x.fp)!;
  tasks.push(multi({ ...tag, id: 'localonly', exhibitRefs: ['A', 'B'], concept: 'credentialed-scan', prompt: `Which real vulnerabilities did only the credentialed scan find? Select ${localV.length}.`,
    options: [
      ...localV.map((x) => ({ id: `l-${x.loc}`, text: `${short(x.host)}: ${LOCAL[x.loc].pkg}`, why: `Correct: ${LOCAL[x.loc].pkg} is below the fixed revision (${LOCAL[x.loc].note}) and has no network banner to detect.` })),
      { id: `l-ok`, text: `${short(localOk.host)}: ${LOCAL[localOk.loc].pkg}`, why: `${LOCAL[localOk.loc].pkg} is at or above its fixed revision, so it is not vulnerable.` },
      { id: 'l-conf', text: label(conf), why: 'The network scan found this one too (Exhibit A); credentials only confirmed it.' },
      ...fps.slice(0, 1).map((x) => ({ id: 'l-fp', text: label(x), why: 'This is a banner false positive, not a real vulnerability.' })),
    ], correct: localV.map((x) => `l-${x.loc}`),
    reason: 'Local packages such as sudo, the kernel or libc do not listen on the network, so an unauthenticated scan cannot see them. A credentialed scan reads the installed versions directly.',
    takeaway: 'Credentialed scans find local vulnerabilities that network scans cannot.',
    hints: ['Which Exhibit B packages have no matching Exhibit A finding?', 'Of those, which are below the fixed revision?'],
    evidence: [ev('B', bL((x) => x.kind === 'local'))], plausible: ['l-ok'] }, o));

  const nonWeb = [...new Set(fa.net.filter((x) => nf(x).port !== 80 && nf(x).port !== 443).map((x) => `${nf(x).finding.replace(/ outdated$/, '')} (${nf(x).port}/tcp)`))];
  tasks.push(single({ ...tag, id: 'whymiss', exhibitRefs: ['A', 'B'], concept: 'credentialed-scan', prompt: 'Why can the network scan in Exhibit A not find vulnerable local packages such as the kernel or libc?',
    options: [
      { id: 'm-local', text: 'They need a login to read installed packages', why: 'Correct: the packages expose nothing on the network, so only an authenticated check can read their versions.' },
      { id: 'm-ports', text: 'The scan policy skipped the high port range', why: 'The packages do not listen on any port, high or low.' },
      { id: 'm-icmp', text: 'The hosts block ICMP echo requests', why: 'The network scan clearly reached the hosts and read their banners.' },
      { id: 'm-web', text: 'Unauthenticated scans test web applications only', why: `Exhibit A also shows ${joinList(nonWeb)}, so web applications are not the limit.` },
    ], correct: 'm-local',
    reason: 'An unauthenticated scan can only judge what services reveal over the network. Local software needs a login (or an agent) to inventory.',
    takeaway: 'No credentials, no view of local software.',
    hints: ['Do sudo or the kernel listen on a port?', 'What does a credentialed scan add?'],
    evidence: [ev('B', bL((x) => x.kind === 'local'))], plausible: ['m-ports'] }, o));

  tasks.push(single({ ...tag, id: 'account', exhibitRefs: ['B'], concept: 'credentialed-scan', prompt: `How should the ${fa.scanner} scan account be managed?`,
    options: [
      { id: 'a-least', text: 'Dedicated account, least privilege, vaulted secret', why: 'Correct: a dedicated, minimal account stored in the scanner’s vault limits the damage if it leaks and is easy to audit.' },
      { id: 'a-domain', text: 'Reuse a Domain Admins account that the help desk also uses', why: 'Shared, highly privileged credentials are a prime target and impossible to audit.' },
      { id: 'a-personal', text: 'Each analyst scans with their own login', why: 'Scans then depend on people, break when staff leave and mix personal and automated activity.' },
      { id: 'a-notes', text: 'Store the password in the scan policy notes field', why: 'Anyone who can read the policy would see the password in clear text.' },
    ], correct: 'a-least',
    reason: 'Scan credentials reach every host, so they must be dedicated, limited to what the checks need, stored securely and monitored for use outside scan windows.',
    takeaway: 'Scan accounts: dedicated, least privilege, vaulted, monitored.',
    hints: ['What happens if the scan password leaks?', 'Which option can be audited?'],
    evidence: [], plausible: ['a-personal'] }, o));

  tasks.push(single({ ...tag, id: 'agent', exhibitRefs: ['A'], concept: 'credentialed-scan', prompt: 'Laptops are often away from the office when scans run. Which approach still covers them?',
    options: [
      { id: 'g-agent', text: 'Agent-based scanning', why: 'Correct: an agent on the laptop checks locally and reports when it next has a connection.' },
      { id: 'g-more', text: 'More frequent network scans of the office', why: 'More office scans still miss devices that are not in the office.' },
      { id: 'g-passive', text: 'Passive monitoring of office network traffic', why: 'Passive monitoring sees only devices on the monitored network.' },
      { id: 'g-external', text: 'An external scan from the internet', why: 'Laptops on home networks are behind routers an external scan cannot see through.' },
    ], correct: 'g-agent',
    reason: 'Agents run on the endpoint, so coverage does not depend on the device being reachable from a scanner during a scan window.',
    takeaway: 'Agents cover devices that network scans cannot reach.',
    hints: ['Where would the check have to run?', 'Which option does not need the laptop on the office network?'],
    // A coverage question from the prompt's premise: no exhibit line holds the answer (the table header is not evidence).
    evidence: [], plausible: ['g-passive'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'vuln-cred', title: ph.pick(['Credentialed vs non-credentialed results', 'Confirming banner findings', 'Two scans, different answers', 'Scan result validation']),
    intro: ph.pick(['The network scan raised several version findings on the Linux servers.', 'The server team disputes the latest scan and says the packages are patched.', 'You ran a credentialed scan to validate last week’s unauthenticated results.', 'An audit asked why credentialed scanning is worth the extra effort.']),
    context: ph.pick([`${fa.org} runs Ubuntu LTS servers patched from the distribution’s repositories.`, `${fa.org} scans its servers weekly, with and without credentials.`, `${fa.org} has many staff laptops that rarely visit the office.`]),
    variant: `fp-${fps.length}-loc-${localV.length}`, artifacts: [A, B], tasks,
    walkthrough: [
      { text: 'Join each Exhibit A finding to its package in Exhibit B and compare installed with fixed numerically.', evidenceRefs: [ev('B', bL((x) => x.kind === 'fp' || x.kind === 'confirmed'))] },
      { text: `False positives (backports): ${fps.map(label).join(', ')}.`, evidenceRefs: [ev('B', bL((x) => x.kind === 'fp'))] },
      { text: 'Exhibit B packages with no network counterpart and an old revision are credentialed-only findings.', evidenceRefs: [ev('B', bL((x) => x.kind === 'local'))] },
      { text: 'Candidates lose points by comparing revisions as text (so .10 looks lower than .4).' },
    ],
    meta: { falsePositives: fps.length, mixedFormat: level === 3 },
    fingerprint: ['vuln-cred', fa.hosts.join(','), fa.net.map((x) => `${x.soft}${x.fp ? 'f' : 't'}`).join('')],
  };
}

const rev = (v: string) => { const m = /^(.*)\.(\d+)$/.exec(v)!; return { base: m[1], n: Number(m[2]) }; };

function solve(seg: SolverView): SolverResult {
  const [A, B] = seg.artifacts;
  const net = A.lines.slice(2).map(cells).map((c) => ({ host: c[0], finding: c[2] }));
  const pk = B.lines.slice(2).map(cells).map((c) => ({ host: c[0], pkg: c[1], ok: rev(c[2]).n >= rev(c[3]).n, sameBase: rev(c[2]).base === rev(c[3]).base }));
  const problems = pk.filter((x) => !x.sameBase).map((x) => `${x.pkg} base mismatch`);
  const status = (host: string, pkg: string) => pk.find((x) => x.host.startsWith(`${host}.`) && x.pkg === pkg);
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const parse = (text: string) => { const [h, rest] = text.split(': '); return { h, rest }; };
  const fp = t('falsepos'); if (fp) keys.falsepos = { ids: fp.options.filter((op) => { const { h, rest } = parse(op.text); return status(h, FINDING_PKG[rest])?.ok; }).map((op) => op.id) };
  const wf = t('why-fp'); if (wf) keys['why-fp'] = { ids: [wf.options.find((op) => /already contains the fix/.test(op.text))!.id] };
  const lo = t('localonly');
  if (lo) keys.localonly = { ids: lo.options.filter((op) => { const { h, rest } = parse(op.text); if (FINDING_PKG[rest]) return false; const s = status(h, rest); return !!s && !s.ok && !net.some((x) => x.host.startsWith(`${h}.`) && FINDING_PKG[x.finding] === rest); }).map((op) => op.id) };
  const wm = t('whymiss'); if (wm) keys.whymiss = { ids: [wm.options.find((op) => /installed packages/.test(op.text))!.id] };
  const ac = t('account'); if (ac) keys.account = { ids: [ac.options.find((op) => /least privilege/.test(op.text))!.id] };
  const ag = t('agent'); if (ag) keys.agent = { ids: [ag.options.find((op) => op.text === 'Agent-based scanning')!.id] };
  return { keys, problems };
}

export const credScan: PbqTemplate<Facts> = {
  id: 'vuln-cred', version: 7, topic: 'vuln', domain: 'Vulnerability Management', name: 'Credentialed vs non-credentialed scan results',
  concepts: ['vuln-false-positive', 'credentialed-scan'],
  variants: ['fp-1-loc-1', 'fp-1-loc-2', 'fp-2-loc-1', 'fp-2-loc-2', 'fp-3-loc-1', 'fp-3-loc-2'], provides: [], accepts: [],
  drawFacts, build, solve,
};
