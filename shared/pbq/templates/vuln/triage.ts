/**
 * Vulnerability 1 (review 3): triage a scanner export with asset context. Exhibit A is the scanner export (real
 * findings among many informational rows), Exhibit C the credentialed re-check of banner-based findings and the
 * remediation policy, and the reference exhibit is the CMDB asset inventory (with hosts that are not in the scan).
 * The ranking policy varies by seed (exposure-first, criticality-first or known-exploited-first) and is stated in
 * Exhibit C; ranking is computed by the policy table in rules/vuln.ts, CVSS by the v3.1 calculator. A local-only finding
 * never outranks a remote finding with a higher base score unless it is itself exploited in the wild.
 *
 * The alert names a headline finding: a banner-based finding marked exploited in the wild on an internet-facing host.
 * Kinds, with the same title, intro, context and task list:
 *  - plain: the credentialed re-check confirms the headline finding (VULNERABLE): emergency process (VM-2);
 *  - benign (L2 about 10%, L3 about 17%): the re-check shows the backported fix: a false positive (VM-1, BN-1);
 *  - gap (L3): the re-check could not log in to the headline host. The policy in Exhibit C states that a banner finding
 *    whose check did not complete is treated as vulnerable (AN-3), so it still takes the emergency process.
 */
import { DIFFICULTY } from '../../difficulty';
import { baseScore, parseVector, vectorString, type CvssVector } from '../../engines/cvss';
import { distinct } from '../../engines/pools';
import { cells } from '../../engines/log';
import { RANK_POLICIES, classifyInterim, interimVerdict, priorityScore, type Criticality, type Exposure, type FindingRisk, type InterimAction, type RankPolicy } from '../../rules/vuln';
import type { Streams } from '../../rng';
import { joinList, table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { optionByText } from '../../solverView';
import { ev, multi, ordering, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

/** det: how the scanner detected it when not from a version banner (a local kernel flaw needs an agent or credentials). */
interface Kind { title: string; v: string; banner?: boolean; det?: string }
const KINDS: Kind[] = [
  { title: 'Remote code execution in web framework', v: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  { title: 'SQL injection in admin portal', v: 'AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N' },
  { title: 'Weak TLS protocol versions enabled', v: 'AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N' },
  { title: 'Local privilege escalation in kernel', v: 'AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', det: 'Agent check' },
  { title: 'Stored cross-site scripting in web application', v: 'AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N' },
  { title: 'SMB signing not required', v: 'AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N' },
  { title: 'Unauthenticated arbitrary file read', v: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' },
  { title: 'Remote denial of service in network service', v: 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' },
  { title: 'Insecure deserialization in application server', v: 'AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' },
  { title: 'Default credentials on management web UI', v: 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N' },
  { title: 'Outdated OpenSSL library (version banner)', v: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', banner: true },
  { title: 'Outdated OpenSSH server (version banner)', v: 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', banner: true },
  { title: 'Outdated Apache httpd (version banner)', v: 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L', banner: true },
  { title: 'Outdated nginx (version banner)', v: 'AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H', banner: true },
  { title: 'Outdated PHP runtime (version banner)', v: 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', banner: true },
];
/** Informational scanner output: no vector, not ranked. */
const INFO = ['TCP timestamps supported', 'SSL certificate expires within 60 days', 'HTTP server type and version', 'ICMP timestamp request',
  'SSH algorithms and languages supported', 'OS identification', 'Traceroute information', 'DNS server detection', 'SMB version detection',
  'Web server robots.txt present', 'Service detection', 'TLS cipher suites supported', 'NTP server detection', 'HTTP methods allowed'];
const ROLES: readonly (readonly [string, string, readonly Exposure[]])[] = [
  ['Customer web portal', 'WEB', ['internet']], ['Payment API', 'API', ['internet', 'internal']], ['HR file server', 'FS', ['internal']],
  ['Build server', 'BLD', ['internal', 'isolated']], ['Lab test VM', 'LAB', ['isolated']], ['Print server', 'PRN', ['internal']],
  ['VPN gateway', 'VPN', ['internet']], ['Internal wiki', 'WIKI', ['internal']], ['Mail relay', 'MAIL', ['internet', 'internal']],
  ['Database server', 'DB', ['internal']], ['Partner SFTP server', 'SFTP', ['internet']], ['Staging web server', 'STG', ['internal', 'isolated']],
];
const EXPOSURE_TEXT: Record<Exposure, string> = { internet: 'Internet-facing', internal: 'Internal only', isolated: 'Isolated lab' };
const CRIT_TEXT: Record<Criticality, string> = { critical: 'Critical', high: 'High', low: 'Low' };
/** The ranking policy is stated in Exhibit C, so the key never rests on an unstated assumption. */
const POLICY = 'Apply the remediation policy in Exhibit C.';
const POLICY_REASON: Record<RankPolicy, string> = {
  exposure: 'Under the stated policy, exposure comes first: an internet-facing finding outranks any internal or isolated one, whatever the base score.',
  criticality: 'Under the stated policy, asset criticality comes first: a finding on a Critical asset outranks findings on High or Low assets, whatever the base score.',
  kev: 'Under the stated policy, known exploitation comes first: a finding exploited in the wild outranks any that is not, whatever the base score.',
};
const POLICY_HEAD: Record<RankPolicy, string> = { exposure: 'Rank by exposure', criticality: 'Rank by asset criticality', kev: 'Rank by known exploitation' };
const PLAN = { patch: 'Remediate now (patch or fix the configuration)', comp: 'Compensating control until it can be fixed', fp: 'False positive: document and suppress' };
const UNCHECKED_RULE = 'A banner-based finding whose credentialed check did not complete is treated as vulnerable until a check succeeds.';
const VERDICT = {
  emergency: 'Yes: it is a real exposure, so patch it through the emergency process',
  fp: 'No: the installed package has the fix, so document and suppress it',
  wait: 'Not yet: leave it open and look at it again after the next monthly scan',
  rescore: 'No: lower its score in the scanner, since a firewall sits in front of it',
  accept: 'No: mark it accepted and close it without an exception record for now',
  rescan: 'Not yet: rerun the unauthenticated scan to see whether the banner changed',
} as const;
const GAP = {
  treat: 'Treat it as vulnerable, as the policy says, and fix the credential',
  fp: 'Treat it as a false positive, because the re-check did not confirm it',
  drop: 'Remove it from the queue until a later scan can log in to the server',
  banner: 'Trust the banner alone from now on, and stop credentialed checks there',
  rescore: 'Halve its CVSS score in the scanner until the re-check succeeds again',
  info: 'Reclassify it as informational, since no package version was read',
} as const;

/**
 * Rankings a senior analyst would reject whatever the stated policy, so no draw may produce them: a local-only (AV:L)
 * finding not exploited in the wild above a remote finding with a higher base score; an isolated-lab finding above an
 * internet-facing one with a higher score; a low-severity finding (below 4.0) above a critical one (9.0 or more).
 */
interface RankItem { id: string; av: string; exploited: boolean; exposure: Exposure; score: number }
function rankingConflict(sorted: readonly RankItem[]): string | undefined {
  for (let i = 0; i < sorted.length; i++) for (const y of sorted.slice(i + 1)) {
    const x = sorted[i];
    if (x.av === 'L' && !x.exploited && y.av === 'N' && y.score > x.score) return `${x.id} (local only) outranks ${y.id} (remote, higher score)`;
    if (x.exposure === 'isolated' && y.exposure === 'internet' && y.score > x.score) return `${x.id} (isolated lab) outranks ${y.id} (internet-facing, higher score)`;
    if (x.score < 4 && y.score >= 9) return `${x.id} (low severity) outranks ${y.id} (critical score)`;
  }
  return undefined;
}
const detection = (k: Kind) => (k.banner ? 'Version banner' : k.det ?? 'Remote check');
const severity = (s: number) => (s >= 9 ? 'Critical' : s >= 7 ? 'High' : s >= 4 ? 'Medium' : s > 0 ? 'Low' : 'Info');

type TKind = 'plain' | 'benign' | 'gap';
interface Finding { n: number; id: string; host: string; kind: Kind; vector: CvssVector; score: number; exploited: boolean; exposure: Exposure; criticality: Criticality; role: string; fp: boolean; checked: boolean; failed: boolean; freeze: boolean; source: 'Nessus' | 'OpenVAS' }
interface Host { host: string; role: string; exposure: Exposure; criticality: Criticality; window: string }
interface Facts { findings: Finding[]; org: string; hidden: string; headline: string; policy: RankPolicy; level: Level; kind: TKind; decoys: Host[]; extraHosts: Host[] }

const risk = (f: Finding): FindingRisk => ({ cvss: f.score, exploited: f.exploited, exposure: f.exposure, criticality: f.criticality, falsePositive: f.fp });

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const policy = f.pick<RankPolicy>(['exposure', 'criticality', 'kev']);
  // A chained segment (core facts) is always plain: a benign or gap segment cannot hand a compromised host on.
  const drawn: TKind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<TKind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: TKind = core ? 'plain' : drawn;
  const org = f.pick(['Calder Freight', 'Brightwater Credit Union', 'Northwind Health', 'Arcadia Software']);
  for (let attempt = 0; ; attempt++) {
    if (attempt > 4000) throw new Error('vuln-triage: no valid draw');
    const n = 4 + level;
    // False positives other than the headline; in benign PBQs the headline is one more, within the level's range.
    const nFp = kind === 'benign' ? Math.max(1, k.falsePositives[1] - 1) : f.int(Math.max(1, k.falsePositives[0]), k.falsePositives[1]);
    // Banner findings: the headline, the other false positives and one confirmed finding.
    const banners = f.sample(KINDS.filter((x) => x.banner), nFp + 2);
    const kinds = f.shuffle([...f.sample(KINDS.filter((x) => !x.banner), n - banners.length), ...banners]);
    const roles = f.sample(ROLES, n + 4);
    const nums = distinct(n + 4, () => f.int(1, 20));
    const hostNames = roles.map((ro, i) => `SRV-${ro[1]}-${String(nums[i]).padStart(2, '0')}`);
    const bannerIdx = kinds.flatMap((x, i) => (x.banner ? [i] : []));
    const hIdx = f.pick(bannerIdx);
    const fpSet = new Set([...(kind === 'benign' ? [hIdx] : []), ...f.sample(bannerIdx.filter((i) => i !== hIdx), nFp)]);
    const findings: Finding[] = kinds.map((kd, i) => {
      const vector = parseVector(kd.v)!;
      const head = i === hIdx;
      const expo = head ? 'internet' : f.pick(roles[i][2]);
      return {
        n: 0, id: '', host: head && roles[i][2][0] !== 'internet' ? hostNames[i].replace(/^SRV-[A-Z]+-/, 'SRV-WEB-') : hostNames[i], kind: kd, vector, score: baseScore(vector),
        exploited: head || f.chance(0.35), exposure: expo as Exposure, criticality: roles[i][2][0] === 'isolated' && !head ? 'low' : f.pick(['critical', 'high', 'low'] as Criticality[]),
        role: head && roles[i][2][0] !== 'internet' ? 'Customer web portal' : roles[i][0], fp: fpSet.has(i), checked: kd.banner === true, failed: kind === 'gap' && head, freeze: false,
        source: level === 3 && f.chance(0.5) ? 'OpenVAS' : 'Nessus',
      };
    });
    if (new Set(findings.map((x) => x.host)).size !== findings.length) continue;
    const real = findings.filter((x) => !x.fp);
    const scores = real.map((x) => priorityScore(risk(x), policy));
    if (new Set(scores).size !== scores.length || real.length < 4) continue;
    const sorted = [...real].sort((a, b) => priorityScore(risk(b), policy) - priorityScore(risk(a), policy));
    if (rankingConflict(sorted.map((x) => ({ id: String(findings.indexOf(x)), av: x.vector.AV, exploited: x.exploited, exposure: x.exposure, score: x.score })))) continue;
    const headF = findings[hIdx];
    // The headline is never the top of the queue, so the alert does not give away the first task.
    if (sorted[0] === headF) continue;
    if (!(attempt > 60 || sorted[0].score < Math.max(...real.map((x) => x.score)) || level === 1)) continue;
    const freezeCand = sorted.slice(1).find((x) => x.exposure !== 'isolated' && x !== headF);
    const patchable = real.filter((x) => x !== headF && x !== freezeCand);
    if (!freezeCand || patchable.length < 2) continue;
    freezeCand.freeze = true;
    // IDs: real findings are numbered among the informational rows.
    const total = level === 1 ? f.int(17, 23) : level === 2 ? f.int(36, 46) : f.int(59, 71);
    const slots = f.sample(Array.from({ length: total }, (_, i) => i + 1), n).sort((a, b) => a - b);
    f.shuffle(findings).forEach((x, i) => { x.n = slots[i]; x.id = `F-${String(slots[i]).padStart(3, '0')}`; });
    findings.sort((a, b) => a.n - b.n);
    const hidCands = sorted.slice(1).filter((x) => x !== headF);
    const hidden = f.pick(hidCands).id;
    const extra: Host[] = roles.slice(n).map((ro, i) => ({ host: hostNames[n + i], role: ro[0], exposure: f.pick(ro[2]) as Exposure, criticality: f.pick(['critical', 'high', 'low'] as Criticality[]), window: 'Available now' }));
    const decoys: Host[] = ([
      { host: headF.host.replace(/-(\d\d)$/, (_, d) => `-${String((Number(d) % 20) + 1).padStart(2, '0')}`), role: headF.role, exposure: 'internet', criticality: 'critical', window: 'Decommissioned' },
      { host: freezeCand.host.replace(/-(\d\d)$/, (_, d) => `-${String(((Number(d) + 5) % 20) + 1).padStart(2, '0')}`), role: freezeCand.role, exposure: freezeCand.exposure, criticality: freezeCand.criticality, window: 'Available now' },
    ] as Host[]).filter((d) => !findings.some((x) => x.host === d.host) && !extra.some((x) => x.host === d.host));
    return { findings, org, hidden, headline: headF.id, policy, level, kind, decoys, extraHosts: extra.slice(0, 2) };
  }
}

const CONTEXTS = ['%ORG% patches internet-facing systems within 7 days of a known exploit.', '%ORG% is in a quarterly change freeze for some production systems.', '%ORG% had an auditor flag stale findings that were never verified.'];

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const hx0 = fa.findings.find((x) => x.id === fa.headline)!;
  // Exhibit A: the scanner export, with informational rows on the scanned hosts and two more.
  const lastN = Math.max(...fa.findings.map((x) => x.n));
  const want = level === 1 ? n.int(Math.max(lastN, 17), 23) : level === 2 ? n.int(Math.max(lastN, 36), 46) : n.int(Math.max(lastN, 59), 71);
  const hostsAll = [...fa.findings.map((x) => x.host), ...fa.extraHosts.map((x) => x.host)];
  interface Row { n: number; cells: string[]; f?: Finding }
  const head = level === 3 ? ['ID', 'Host', 'Finding', 'Source', 'CVSS vector', 'Score', 'Severity', 'Detection', 'Exploited in wild'] : ['ID', 'Host', 'Finding', 'CVSS v3.1 vector', 'Score', 'Severity', 'Detection', 'Exploited in wild'];
  const rowOf = (x: Finding) => {
    const vec = x.source === 'OpenVAS' ? vectorString(x.vector).replace('CVSS:3.1/', '') : vectorString(x.vector);
    return [x.id, x.host, x.kind.title, ...(level === 3 ? [x.source] : []), vec, x.id === fa.hidden ? '?' : x.score.toFixed(1), x.id === fa.hidden ? '?' : severity(x.score), detection(x.kind), x.exploited ? 'Yes' : 'No'];
  };
  const rows: Row[] = [];
  const used = new Set(fa.findings.map((x) => x.n));
  for (let i = 1; i <= want; i++) {
    const fd = fa.findings.find((x) => x.n === i);
    if (fd) { rows.push({ n: i, cells: rowOf(fd), f: fd }); continue; }
    if (used.has(i)) continue;
    const id = `F-${String(i).padStart(3, '0')}`;
    rows.push({ n: i, cells: [id, n.pick(hostsAll), n.pick(INFO), ...(level === 3 ? [n.pick(['Nessus', 'OpenVAS'])] : []), '-', '0.0', 'Info', n.pick(['Remote check', 'Version banner', 'Remote check']), 'No'] });
  }
  const A = { id: 'A', kind: 'table' as const, title: 'Scanner export: findings and informational results (network scan, plus endpoint agents where installed)', source: level === 3 ? 'Nessus and OpenVAS exports' : 'Nessus-style export', ordered: false, lines: table(head, rows.map((x) => x.cells)) };

  // Reference: the CMDB inventory, with hosts that are not in the scan.
  const invRows: Host[] = [
    ...fa.findings.map((x) => ({ host: x.host, role: x.role, exposure: x.exposure, criticality: x.criticality, window: x.freeze ? 'Change freeze (2 weeks)' : 'Available now' })),
    ...fa.extraHosts, ...fa.decoys,
  ].sort((a, b) => (a.host < b.host ? -1 : 1));
  const B = referenceExhibit({ id: '', title: 'Asset inventory', source: 'CMDB export', columns: ['Host', 'Role', 'Exposure', 'Criticality', 'Patch window'], rows: invRows.map((x) => [x.host, x.role, EXPOSURE_TEXT[x.exposure], CRIT_TEXT[x.criticality], x.window]) });

  const checked = fa.findings.filter((x) => x.checked);
  const pol = RANK_POLICIES[fa.policy];
  const checkLine = (x: Finding) => `${x.id} ${x.host}: ${x.failed ? 'login failed (credential rejected); package versions not read. Result: NOT CHECKED' : x.fp ? 'installed package includes the vendor backported fix. Result: NOT VULNERABLE' : 'installed version is affected and unpatched. Result: VULNERABLE'}`;
  const policyLines = [
    '1. False positives (a credentialed check shows the fix) are not remediated: document and suppress them.',
    ...pol.lines.map((l, i) => `${i + 2}. ${l}`),
    '5. Then the CVSS base score, highest first.',
    `6. ${UNCHECKED_RULE}`,
    '7. Emergency process: a confirmed finding exploited in the wild on an internet-facing host is patched within 7 days.',
    '8. Informational results (no CVSS vector) are reported only and are not ranked.',
  ];
  const C = { id: '', kind: 'report' as const, title: 'Credentialed re-check of banner-based findings, and the remediation policy', source: 'Authenticated scan; vulnerability management standard', lines: [
    `Authenticated scan of ${checked.length} hosts; package versions read locally.`,
    ...checked.map(checkLine),
    '',
    'Remediation priority policy (vulnerability management standard):',
    ...policyLines,
  ] };
  const arts = [A, C, B];
  arts.forEach((a, i) => { a.id = 'ABC'[i]; });
  const BI = B.id; const CI = C.id;
  const pLine = (k: number) => checked.length + 3 + k;
  const aLine = (id: string) => rows.findIndex((x) => x.cells[0] === id) + 3;
  const bLine = (host: string) => invRows.findIndex((x) => x.host === host) + 3;
  const cLine = (id: string) => checked.findIndex((x) => x.id === id) + 2;
  const real = fa.findings.filter((x) => !x.fp).sort((a, b) => priorityScore(risk(b), fa.policy) - priorityScore(risk(a), fa.policy));
  const top = real[0];
  const label = (x: Finding) => `${x.id} ${x.kind.title.replace(/ \(version banner\)$/, '')} on ${x.host}`;
  const tag = { topic: 'vuln' as const };
  const why = (x: Finding) => `${x.id}: ${EXPOSURE_TEXT[x.exposure].toLowerCase()}, asset criticality ${CRIT_TEXT[x.criticality]}, CVSS ${x.score.toFixed(1)}${x.exploited ? ', exploited in the wild' : ''}`;
  const tasks: Task[] = [];
  const hx = hx0;

  // 1. the headline finding (anchor)
  const vKey = benign ? 'fp' : 'emergency';
  const vWhy: Record<keyof typeof VERDICT, string> = {
    emergency: benign ? `Violates VM-1: the credentialed re-check in Exhibit ${CI} shows the backported fix, so there is nothing to patch.` : gapK ? `Correct (AN-3, VM-2): the check could not log in, and the policy treats an unchecked banner finding as vulnerable; it is exploited in the wild on an internet-facing host.` : `Correct (VM-2): the credentialed re-check confirms it, and it is exploited in the wild on an internet-facing host.`,
    fp: benign ? `Correct (VM-1, BN-1): the credentialed re-check reads the installed package and shows the vendor backported fix; the banner still shows the old upstream version.` : gapK ? 'Violates AN-3: the check did not complete, and the policy treats the finding as vulnerable until one succeeds.' : `Violates VM-1: the credentialed re-check confirms it is VULNERABLE.`,
    wait: 'Violates VM-8: a month with no decision leaves the question, and any real exposure, open.',
    rescore: 'Violates VM-7: the score describes the vulnerability; editing it hides the risk.',
    accept: 'Violates VM-8: accepting risk needs a documented, approved exception, not silence.',
    rescan: 'A banner cannot settle it: distributions backport fixes and keep the upstream version string. Only a credentialed check reads the package.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', CI, BI], concept: 'vuln-false-positive', rules: benign ? ['VM-1', 'BN-1'] : gapK ? ['AN-3', 'VM-2'] : ['VM-2'],
    prompt: `The alert headline is ${hx.id} on ${hx.host}. Using Exhibit A, Exhibit ${CI} and Exhibit ${BI}, what should the team do about it?`,
    options: o.shuffle([vKey, ...o.shuffle((Object.keys(VERDICT) as (keyof typeof VERDICT)[]).filter((x) => x !== vKey))].slice(0, nOpts).map((id) => ({ id: `v-${id}`, text: VERDICT[id as keyof typeof VERDICT], why: vWhy[id as keyof typeof VERDICT] }))), correct: `v-${vKey}`,
    reason: benign ? `Exhibit A detected ${hx.id} from a version banner. The credentialed re-check in Exhibit ${CI} reads the installed package and finds the vendor backported fix: NOT VULNERABLE. It is a false positive to document and suppress, whatever the banner says.`
      : gapK ? `The credentialed re-check could not log in to ${hx.host}, so nothing disproves the banner. Policy rule 6 treats an unchecked banner finding as vulnerable, and ${hx.id} is exploited in the wild on an internet-facing host, so rule 7 applies: emergency patching.`
        : `The credentialed re-check confirms ${hx.id} is VULNERABLE, and Exhibit A marks it exploited in the wild on an internet-facing host: policy rule 7 sends it through the emergency process.`,
    takeaway: 'A version banner is a hint; the credentialed check (or the policy for when it fails) decides.',
    hints: [`Find ${hx.id} in Exhibit A: how was it detected?`, `What does the re-check in Exhibit ${CI} say about it?`],
    evidence: [ev('A', [aLine(hx.id)]), ev(CI, [cLine(hx.id), ...(gapK ? [pLine(6)] : benign ? [] : [pLine(7)])]), ev(BI, [bLine(hx.host)])], plausible: [benign ? 'v-emergency' : gapK ? 'v-fp' : 'v-rescan'].filter((x) => x !== `v-${vKey}`) }, o));

  // 2. the failed check (L3 gap anchor 2)
  if (gapK) {
    const gWhy: Record<keyof typeof GAP, string> = {
      treat: `Correct (AN-3, AN-1): policy rule 6 settles it: an unchecked banner finding counts as vulnerable. The rejected credential is a collection gap to fix.`,
      fp: 'Violates AN-1: a check that did not run proves nothing either way.',
      drop: 'Violates VM-8: dropping a finding exploited in the wild leaves a known risk open.',
      banner: 'Banners keep the upstream version after backports; dropping the credentialed check removes the only way to tell.',
      rescore: 'Violates VM-7: the score describes the vulnerability; the check failing does not change it.',
      info: 'It has a CVSS vector and an exploited-in-the-wild flag; informational results have neither.',
    };
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', CI], concept: 'collection-gap', rules: ['AN-1', 'AN-3'],
      prompt: `The credentialed re-check of ${hx.host} did not complete. How should ${hx.id} be handled?`,
      options: o.shuffle((Object.keys(GAP) as (keyof typeof GAP)[]).map((id) => ({ id: `g-${id}`, text: GAP[id], why: gWhy[id] }))), correct: 'g-treat',
      reason: `Exhibit ${CI} records "login failed" for ${hx.host}: the package version was never read, so the evidence fits both a real flaw and a backport. Policy rule 6 states the assumption that decides it: treat the finding as vulnerable until a check succeeds, and fix the credential so the next check runs.`,
      takeaway: 'When the evidence cannot decide, apply the stated assumption, and repair the collection.',
      hints: [`What does Exhibit ${CI} say for ${hx.host}?`, 'Which policy rule covers a check that did not complete?'],
      evidence: [ev('A', [aLine(hx.id)]), ev(CI, [cLine(hx.id), pLine(6)])], plausible: ['g-fp', 'g-drop'] }, o));
  }

  // 3. first to remediate
  const fps = fa.findings.filter((x) => x.fp);
  const highestCvss = real.slice(1).sort((a, b) => b.score - a.score || (a.id < b.id ? -1 : 1))[0];
  const firstPool: Opt[] = [
    ...real.map((x, i) => ({ id: `first-${x.id}`, text: label(x), why: i === 0 ? `Correct (the policy in Exhibit ${CI}): ${why(x)}.` : `${why(x)}; it ranks below ${top.id} under the priority rules.` })),
    ...fps.map((x) => ({ id: `first-${x.id}`, text: label(x), why: `${x.id} is a false positive: the credentialed re-check in Exhibit ${CI} shows the backported fix (VM-1).` })),
  ];
  // Distractors: the longest labels first, so the key is not given away by its length.
  const firstOpts = [firstPool[0], ...o.shuffle(firstPool.slice(1)).sort((x, y) => y.text.length - x.text.length)].slice(0, nOpts);
  tasks.push(single({ ...tag, id: 'first', exhibitRefs: ['A', BI, CI], concept: 'risk-prioritization', prompt: `${POLICY} Using Exhibit A, Exhibit ${BI} and Exhibit ${CI}, which finding should be remediated first?`, options: firstOpts, correct: `first-${top.id}`, rules: ['VM-1'],
    reason: `${why(top)}. ${POLICY_REASON[fa.policy]} The base score only breaks ties at the end.`,
    takeaway: 'Priority = severity + exploitability + exposure + asset criticality, in the order your policy states, not CVSS alone.',
    hints: [`Look up each finding’s host in Exhibit ${BI}.`, `The policy in Exhibit ${CI} ranks by ${pol.lead} first.`],
    evidence: [ev('A', [aLine(top.id)]), ev(BI, [bLine(top.host)]), ev(CI, [pLine(2)])], plausible: [...new Set([highestCvss, real[1]].filter((x) => x !== top && firstOpts.some((y) => y.id === `first-${x.id}`)).map((x) => `first-${x.id}`))] }, o));

  // 4. rank four real findings
  const rankSet = real.slice(0, 4);
  tasks.push(ordering({ ...tag, id: 'rank', exhibitRefs: ['A', BI, CI], concept: 'risk-prioritization', prompt: `${POLICY} Put these findings in remediation order, highest priority first.`,
    items: rankSet.map((x, i) => ({ id: `rk-${x.id}`, text: label(x), why: `Position ${i + 1}: ${why(x)}.` })), correctOrder: rankSet.map((x) => `rk-${x.id}`),
    reason: `Apply the policy’s rules in order: ${pol.lines.map((l) => l.replace(/\.$/, '').toLowerCase()).join('; ')}; then the CVSS base score. That gives ${joinList(rankSet.map((x) => x.id))}.`,
    takeaway: 'Rank with an explicit, repeatable rule order so the list is defensible.',
    hints: [`Start with the policy’s first ranking rule in Exhibit ${CI}: ${pol.lead}.`, 'Break ties with the next rules in order, and the score last.'],
    evidence: [ev('A', rankSet.map((x) => aLine(x.id))), ev(BI, rankSet.map((x) => bLine(x.host))), ev(CI, [2, 3, 4, 5].map(pLine))] }, o));

  // 5. false positives
  const fpsO = fps.filter((x) => x !== hx);
  const fpOpts: Opt[] = fa.findings.filter((x) => x !== hx).map((x) => ({
    id: `fp-${x.id}`, text: label(x),
    why: x.fp ? `Correct: Exhibit ${CI} shows ${x.id} has the vendor backported fix, so the banner-based detection is wrong.` : x.failed ? `${x.id}’s check did not complete; policy rule 6 treats it as vulnerable.` : x.checked ? `${x.id} was re-checked and confirmed VULNERABLE, so it is a true positive.` : `${x.id} came from ${x.kind.det ? 'an agent check on the host' : 'a remote check'}, not a version banner, and nothing contradicts it.`,
  }));
  const fpShown = [...fpOpts.filter((x) => fpsO.some((y) => `fp-${y.id}` === x.id)), ...o.shuffle(fpOpts.filter((x) => !fpsO.some((y) => `fp-${y.id}` === x.id))).sort((x, y) => Number(checked.some((c) => `fp-${c.id}` === y.id)) - Number(checked.some((c) => `fp-${c.id}` === x.id)))].slice(0, Math.max(nOpts, fpsO.length + 3));
  const confirmed = checked.find((x) => !x.fp && fpShown.some((y) => y.id === `fp-${x.id}`));
  tasks.push(multi({ ...tag, id: 'fp', exhibitRefs: ['A', CI], concept: 'vuln-false-positive', prompt: `Apart from the alert headline, which ${fpsO.length === 1 ? 'finding is a false positive' : 'findings are false positives'}? Select ${fpsO.length}.`, options: fpShown, correct: fpsO.map((x) => `fp-${x.id}`), rules: ['VM-1'],
    reason: `The unauthenticated scan inferred ${joinList(fpsO.map((x) => x.id))} from version banners. The credentialed re-check reads installed packages and shows the backported fix, so these are false positives to document and suppress.`,
    takeaway: 'Banner-based findings need a credentialed check before you spend remediation effort.',
    hints: ['Which findings were detected from a version banner?', `Compare them with the results in Exhibit ${CI}.`],
    evidence: [ev(CI, fpsO.map((x) => cLine(x.id))), ev('A', fpsO.map((x) => aLine(x.id)))], plausible: confirmed ? [`fp-${confirmed.id}`] : undefined }, o));

  // 6. CVSS calculation for the hidden score
  const hd = fa.findings.find((x) => x.id === fa.hidden)!;
  const v0 = hd.vector;
  const flips: [string, CvssVector][] = [
    [`attack vector ${v0.AV === 'N' ? 'Local' : 'Network'}`, { ...v0, AV: v0.AV === 'N' ? 'L' : 'N' }],
    [`attack vector ${v0.AV === 'A' ? 'Network' : 'Adjacent'}`, { ...v0, AV: v0.AV === 'A' ? 'N' : 'A' }],
    [`privileges required ${v0.PR === 'N' ? 'Low' : 'None'}`, { ...v0, PR: v0.PR === 'N' ? 'L' : 'N' }],
    [`privileges required ${v0.PR === 'H' ? 'Low' : 'High'}`, { ...v0, PR: v0.PR === 'H' ? 'L' : 'H' }],
    [`scope ${v0.S === 'U' ? 'Changed' : 'Unchanged'}`, { ...v0, S: v0.S === 'U' ? 'C' : 'U' }],
    [`user interaction ${v0.UI === 'N' ? 'Required' : 'None'}`, { ...v0, UI: v0.UI === 'N' ? 'R' : 'N' }],
    [`attack complexity ${v0.AC === 'L' ? 'High' : 'Low'}`, { ...v0, AC: v0.AC === 'L' ? 'H' : 'L' }],
    [`confidentiality ${v0.C === 'H' ? 'Low' : 'High'}`, { ...v0, C: v0.C === 'H' ? 'L' : 'H' }],
    [`availability ${v0.A === 'H' ? 'Low' : 'High'}`, { ...v0, A: v0.A === 'H' ? 'L' : 'H' }],
    [`integrity ${v0.I === 'H' ? 'Low' : 'High'}`, { ...v0, I: v0.I === 'H' ? 'L' : 'H' }],
    [`integrity ${v0.I === 'N' ? 'Low' : 'None'}`, { ...v0, I: v0.I === 'N' ? 'L' : 'N' }],
    [`confidentiality ${v0.C === 'N' ? 'Low' : 'None'}`, { ...v0, C: v0.C === 'N' ? 'L' : 'N' }],
    [`attack vector Physical`, { ...v0, AV: v0.AV === 'P' ? 'L' : 'P' }],
  ];
  const seen = new Set([hd.score]);
  const alts = flips.map(([m, v]) => ({ m, s: baseScore(v) })).filter((x) => x.s > 0 && !seen.has(x.s) && (seen.add(x.s), true)).slice(0, nOpts - 1);
  tasks.push(single({ ...tag, id: 'cvss', exhibitRefs: ['A'], concept: 'cvss-base', prompt: `The score for ${hd.id} is missing in Exhibit A. What is its CVSS v3.1 base score?`,
    options: [{ id: 'cv-ok', text: hd.score.toFixed(1), why: `Correct: ${vectorString(v0)} computes to ${hd.score.toFixed(1)} with the CVSS v3.1 formula.` },
      ...alts.map((a, i) => ({ id: `cv-${i}`, text: a.s.toFixed(1), why: `${a.s.toFixed(1)} is what the vector would score with ${a.m}, which is not what ${hd.id} states.` }))], correct: 'cv-ok',
    reason: `${hd.id} has the vector ${vectorString(v0)}. Exploitability and impact sub-scores combine to ${hd.score.toFixed(1)}; changing any one metric gives one of the other values.`,
    takeaway: 'Read the vector metric by metric; one changed metric moves the score noticeably.',
    hints: [`Find ${hd.id}’s vector in Exhibit A.`, 'Compare it with similar vectors whose scores are shown.'],
    evidence: [ev('A', [aLine(hd.id)])], plausible: alts.slice(0, 1).map((_, i) => `cv-${i}`) }, o));

  // 7. interim action for the frozen host (rule table)
  const frozen = fa.findings.find((x) => x.freeze)!;
  const actText: [InterimAction, string][] = [
    ['compensate', `Restrict network access to ${frozen.id}’s host until the fix lands`],
    ['rescore', `Lower ${frozen.id}’s score in the scanner to Low to match the freeze`],
    ['wait', `Leave ${frozen.id} open and check it again in the next monthly scan`],
    ['accept-silent', `Mark ${frozen.id} as accepted and close it without an exception record`],
    ['wait', `Leave ${frozen.id} unpatched until the freeze ends, with no other change`],
    ['accept-silent', `Close ${frozen.id} as risk accepted without approval, as the freeze is planned`],
  ];
  const actWhy2: string[] = [
    'Correct (VM-6): a compensating control reduces the risk while the freeze blocks the patch, and it is tracked until the fix lands.',
    'Violates VM-7: editing the score hides the risk instead of reducing it.',
    'Violates VM-8: a month with no control leaves a known, reachable vulnerability open.',
    'Violates VM-6: risk acceptance needs a documented, approved exception, not a silent close.',
    'Violates VM-8: two weeks with no control is still a known risk left open; the freeze blocks the patch, not other controls.',
    'Violates VM-6: a planned freeze is not an approved exception; acceptance needs one on record.',
  ];
  const verdict = interimVerdict(actText.map((x) => x[0]));
  const iaOpts = actText.map(([, text], i) => ({ id: `ia-${i}`, text, why: actWhy2[i] }));
  tasks.push(single({ ...tag, id: 'interim', exhibitRefs: ['A', BI], concept: 'compensating-control', prompt: `${frozen.host} (${frozen.id}) is in a change freeze according to Exhibit ${BI}. What should the team do now?`,
    options: o.shuffle([iaOpts[0], ...o.shuffle(iaOpts.slice(1))].slice(0, nOpts)), correct: verdict.best === 'compensate' ? 'ia-0' : '?', rules: ['VM-6', 'VM-7', 'VM-8'],
    reason: `The fix cannot be applied for two weeks, so the team applies a compensating control (restricting access and filtering traffic to ${frozen.host}) and tracks it. That reduces exposure without breaking the freeze.`,
    takeaway: 'Cannot patch yet? Compensate and track; never hide or ignore the finding.',
    hints: [`Find ${frozen.host}’s patch window in Exhibit ${BI}.`, 'Which option reduces risk without changing the frozen system itself?'],
    evidence: [ev('A', [aLine(frozen.id)]), ev(BI, [bLine(frozen.host)])], plausible: ['ia-2', 'ia-4'] }, o));

  // 8. treatment per finding (dropdown; more rows than choices)
  const patchable = real.filter((x) => !x.freeze && x !== hx);
  const fpRow = fps.find((x) => x !== hx) ?? fps[0];
  const planRows = [patchable[0], frozen, fpRow, patchable[1]];
  const choices = [{ id: 'cl-patch', text: PLAN.patch }, { id: 'cl-comp', text: PLAN.comp }, { id: 'cl-fp', text: PLAN.fp }, { id: 'cl-accept', text: 'Risk acceptance under a documented exception' }];
  const planOf = (x: Finding) => (x.fp ? 'cl-fp' : x.freeze ? 'cl-comp' : 'cl-patch');
  const planWhy = (x: Finding) => (x.fp ? `${x.id} is not vulnerable per the credentialed re-check, so document and suppress it (VM-1).` : x.freeze ? `${x.id} is real but ${x.host} is frozen for two weeks, so compensate until it can be fixed (VM-6).` : `${x.id} is real and ${x.host}’s patch window is open now (Exhibit ${BI}), so remediate it.`);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'plan', exhibitRefs: ['A', BI, CI], concept: 'compensating-control', prompt: 'Choose the right treatment for each finding.', choices,
    rows: planRows.map((x, i) => ({ id: `pl-${i}`, label: label(x), correct: planOf(x), why: planWhy(x) })),
    reason: 'Treatment follows the evidence: real with an open patch window means remediate, real but frozen means a compensating control, and a disproved banner finding is a false positive to document.',
    takeaway: 'Remediate, compensate or suppress, each with evidence.',
    hints: [`Check Exhibit ${CI} first for findings that are not real.`, `Then use the patch window column in Exhibit ${BI}.`],
    evidence: [ev('A', planRows.map((x) => aLine(x.id)).sort((x, y) => x - y)), ev(BI, planRows.filter((x) => !x.fp).map((x) => bLine(x.host))), ev(CI, [cLine(fpRow.id)])], plausible: ['cl-patch'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'vuln-triage', title: ph.pick(['Scanner findings triage', 'Remediation priority review', 'Vulnerability queue for this week']),
    intro: ph.pick([`The scanner flagged ${hx.id} on ${hx.host} as exploited in the wild, and the remediation queue needs an order.`, `An alert from the scanner headlines ${hx.id} on ${hx.host} (exploited in the wild); the board wants a defensible priority list.`, `This week’s scan export is in, with ${hx.id} on ${hx.host} marked as exploited in the wild. Decide what gets fixed first.`]),
    context: ph.pick(CONTEXTS).replace('%ORG%', fa.org), variant: `${fa.policy}-${kind}`,
    artifacts: arts, tasks,
    walkthrough: [
      { text: `Read Exhibit ${CI} first: it removes the false positives before you rank anything.`, evidenceRefs: [ev(CI, fps.map((x) => cLine(x.id)))] },
      { text: benign ? `${hx.id} is one of them: the backported fix makes the headline a false positive (VM-1).` : gapK ? `${hx.id}’s check failed to log in: policy rule 6 treats it as vulnerable (AN-3).` : `${hx.id} is confirmed: exploited in the wild on an internet-facing host, so it takes the emergency process.`, evidenceRefs: [ev(CI, [cLine(hx.id)])] },
      { text: `Join each remaining finding to its host in Exhibit ${BI} for exposure and criticality. Top priority: ${why(top)}.`, evidenceRefs: [ev(BI, [bLine(top.host)])] },
      { text: `Apply the policy in Exhibit ${CI}: ${pol.lead} first, then the next rules, then CVSS.`, evidenceRefs: [ev(CI, [2, 3, 4, 5].map(pLine))] },
      { text: `Candidates often pick the highest CVSS first (${highestCvss.id}, ${highestCvss.score.toFixed(1)}) and lose the ranking points.` },
      { text: `${frozen.host} is frozen: compensate and track rather than wait or rescore.`, evidenceRefs: [ev(BI, [bLine(frozen.host)])] },
    ],
    meta: { falsePositives: fps.length, mixedFormat: level === 3, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${hx.id} is a false positive: the installed package has the backported fix.` : undefined },
    fingerprint: ['vuln-triage', fa.policy, kind, ...fa.findings.slice(0, 3).map((x) => x.host), top.kind.title],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Detection'));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Patch window'));
  const C = seg.artifacts.find((a) => a.lines.some((l) => /Remediation priority policy/.test(l)));
  if (!A || !B || !C) return { keys, problems: ['missing exhibits'] };
  if (B.lines.length <= 2) return { keys, problems: [`Exhibit ${B.id} has no rows`] };
  const cText = C.lines.join('\n');
  const policy = (Object.keys(POLICY_HEAD) as RankPolicy[]).find((p) => cText.includes(POLICY_HEAD[p]));
  if (!policy) problems.push('no ranking policy in Exhibit C');
  const uncheckedVuln = cText.includes(UNCHECKED_RULE);
  const aHead = cells(A.lines[0]);
  const col = (name: string) => aHead.findIndex((h) => h.startsWith(name));
  const rows = A.lines.slice(2).map(cells).filter((c) => c[col('CVSS')] !== '-');
  const hosts = new Map(B.lines.slice(2).map(cells).map((c) => [c[0], { exposure: ({ 'Internet-facing': 'internet', 'Internal only': 'internal', 'Isolated lab': 'isolated' } as Record<string, Exposure>)[c[2]], criticality: c[3].toLowerCase() as Criticality, freeze: /freeze/i.test(c[4]) }]));
  const status = new Map(C.lines.flatMap((l) => { const m = /^(F-\d+) \S+: .*Result: (NOT VULNERABLE|VULNERABLE|NOT CHECKED)$/.exec(l); return m ? [[m[1], m[2]] as const] : []; }));
  const f = rows.map((c) => {
    const vec = parseVector(c[col('CVSS')])!;
    const h = hosts.get(c[1]);
    if (!h) problems.push(`${c[0]}: host ${c[1]} not in the inventory`);
    const st = status.get(c[0]);
    return { id: c[0], host: c[1], score: baseScore(vec), av: vec.AV, shown: c[col('Score')], exploited: c[col('Exploited')] === 'Yes', exposure: (h?.exposure ?? 'internal') as Exposure, criticality: (h?.criticality ?? 'low') as Criticality, freeze: h?.freeze ?? false,
      fp: st === 'NOT VULNERABLE' || (st === 'NOT CHECKED' && !uncheckedVuln), st };
  });
  for (const x of f) if (x.shown !== '?' && Number(x.shown) !== x.score) problems.push(`${x.id} shown score ${x.shown} != ${x.score}`);
  const ps = (x: (typeof f)[number]) => priorityScore({ cvss: x.score, exploited: x.exploited, exposure: x.exposure, criticality: x.criticality, falsePositive: false }, policy ?? 'exposure');
  const real = f.filter((x) => !x.fp).sort((a, b) => ps(b) - ps(a));
  const conflict = rankingConflict(real.map((x) => ({ id: x.id, av: x.av, exploited: x.exploited, exposure: x.exposure, score: x.score })));
  if (conflict) problems.push(`ranking: ${conflict}`);
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const optFor = (taskId: string, fid: string) => t(taskId)?.options.find((o) => o.text.startsWith(`${fid} `))?.id;
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = optionByText(task, text); if (op) keys[id] = { ids: [op] }; else problems.push(`${id}: no option "${text}"`); };
  const vt = t('verdict');
  if (vt) {
    const hid = /headline is (F-\d+)/.exec(vt.prompt)?.[1];
    const h = f.find((x) => x.id === hid);
    if (!h) problems.push('verdict: headline not found');
    else if (h.fp) byText('verdict', VERDICT.fp);
    else if (h.exploited && h.exposure === 'internet') byText('verdict', VERDICT.emergency);
    else problems.push('verdict: headline neither false positive nor emergency');
  }
  if (t('gap')) {
    const hid = /re-check of (\S+) did not complete/.exec(t('gap')!.prompt)?.[1];
    const h = f.find((x) => x.host === hid);
    if (h?.st === 'NOT CHECKED' && uncheckedVuln) byText('gap', GAP.treat); else problems.push('gap: no unchecked finding with a stated rule');
  }
  const first = real[0] && optFor('first', real[0].id);
  if (first) keys.first = { ids: [first] }; else problems.push('first: top finding not offered');
  const rank = t('rank');
  if (rank) keys.rank = { ids: real.filter((x) => rank.options.some((o) => o.text.startsWith(`${x.id} `))).map((x) => optFor('rank', x.id)!) };
  keys.fp = { ids: f.filter((x) => x.fp).map((x) => optFor('fp', x.id)!).filter(Boolean) };
  const cv = t('cvss');
  if (cv) {
    const hidden = f.find((x) => x.shown === '?');
    const o = hidden && cv.options.find((x) => x.text === hidden.score.toFixed(1));
    if (o) keys.cvss = { ids: [o.id] }; else problems.push('cvss: no option matches the computed score');
  }
  const ia = t('interim');
  if (ia) {
    const acts = ia.options.map((o) => ({ id: o.id, a: classifyInterim(o.text) }));
    if (acts.some((x) => !x.a)) problems.push('interim: an option does not read as a known action');
    const v = interimVerdict(acts.flatMap((x) => (x.a ? [x.a as InterimAction] : [])));
    const hit = acts.filter((x) => x.a === v.best);
    if (hit.length === 1) keys.interim = { ids: [hit[0].id] }; else problems.push('interim: no single acceptable action');
  }
  const plan = t('plan');
  if (plan) {
    const choice = (text: string) => optionByText(plan, text)!;
    keys.plan = { rows: Object.fromEntries((plan.rows ?? []).map((row) => {
      const x = f.find((y) => row.label.startsWith(`${y.id} `));
      if (!x) { problems.push(`plan: no finding for ${row.label}`); return [row.id, '?']; }
      return [row.id, choice(x.fp ? PLAN.fp : x.freeze ? PLAN.comp : PLAN.patch)];
    })) };
  }
  return { keys, problems };
}

export const triage: PbqTemplate<Facts> = {
  id: 'vuln-triage', version: 6, topic: 'vuln', domain: 'Vulnerability Management', name: 'Scanner findings triage: real exposure or banner false positive',
  concepts: ['risk-prioritization', 'vuln-false-positive', 'cvss-base', 'compensating-control', 'false-positive-triage', 'collection-gap'],
  variants: ['exposure-plain', 'criticality-plain', 'kev-plain', 'exposure-benign', 'criticality-benign', 'kev-benign', 'exposure-gap', 'criticality-gap', 'kev-gap'], provides: ['vuln-host'], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
