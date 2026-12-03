/**
 * Vulnerability 1: triage scanner findings with asset context. The ranking policy varies by seed (exposure-first,
 * criticality-first or known-exploited-first) and is stated in Exhibit C; ranking is computed by the policy table in
 * rules/vuln.ts, CVSS by the v3.1 calculator, false positives come from a credentialed re-check. A local-only finding
 * never outranks a remote finding with a higher base score unless it is itself exploited in the wild.
 */
import { DIFFICULTY } from '../../difficulty';
import { baseScore, parseVector, vectorString, type CvssVector } from '../../engines/cvss';
import { distinct } from '../../engines/pools';
import { cells } from '../../engines/log';
import { RANK_POLICIES, classifyInterim, interimVerdict, priorityScore, type Criticality, type Exposure, type FindingRisk, type InterimAction, type RankPolicy } from '../../rules/vuln';
import type { Streams } from '../../rng';
import { joinList, table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { optionByText } from '../../solverView';
import { ev, multi, ordering, rowsTask, single, type Opt } from '../helpers';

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
  { title: 'Outdated OpenSSL library (version banner)', v: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', banner: true },
  { title: 'Outdated OpenSSH server (version banner)', v: 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', banner: true },
  { title: 'Outdated Apache httpd (version banner)', v: 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L', banner: true },
  { title: 'Default credentials on management web UI', v: 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N' },
];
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

interface Finding { id: string; host: string; kind: Kind; vector: CvssVector; score: number; exploited: boolean; exposure: Exposure; criticality: Criticality; role: string; fp: boolean; checked: boolean; freeze: boolean; source: 'Nessus' | 'OpenVAS' }
interface Facts { findings: Finding[]; org: string; hidden: string; policy: RankPolicy; level: Level }

const risk = (f: Finding): FindingRisk => ({ cvss: f.score, exploited: f.exploited, exposure: f.exposure, criticality: f.criticality, falsePositive: f.fp });

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const policy = f.pick<RankPolicy>(['exposure', 'criticality', 'kev']);
  for (let attempt = 0; ; attempt++) {
    if (attempt > 2000) throw new Error('vuln-triage: no valid draw');
    const n = 4 + level;
    const nonBanner = f.sample(KINDS.filter((x) => !x.banner), n - 3);
    const banners = f.sample(KINDS.filter((x) => x.banner), 3);
    const kinds = f.shuffle([...nonBanner, ...banners]);
    const roles = f.sample(ROLES, n);
    const nums = distinct(n, () => f.int(1, 20));
    const hostNames = roles.map((ro, i) => `SRV-${ro[1]}-${String(nums[i]).padStart(2, '0')}`);
    const nFp = f.int(Math.max(1, k.falsePositives[0]), k.falsePositives[1]);
    const bannerIdx = kinds.flatMap((x, i) => (x.banner ? [i] : []));
    const fpSet = new Set(f.sample(bannerIdx, nFp));
    const findings: Finding[] = kinds.map((kind, i) => {
      const vector = parseVector(kind.v)!;
      return {
        id: `F-${String(i + 1).padStart(2, '0')}`, host: hostNames[i], kind, vector, score: baseScore(vector),
        exploited: f.chance(0.35), exposure: f.pick(roles[i][2]), criticality: roles[i][2][0] === 'isolated' ? 'low' : f.pick(['critical', 'high', 'low'] as Criticality[]),
        role: roles[i][0], fp: fpSet.has(i), checked: kind.banner === true, freeze: false, source: level === 3 && f.chance(0.5) ? 'OpenVAS' : 'Nessus',
      };
    });
    const real = findings.filter((x) => !x.fp);
    const scores = real.map((x) => priorityScore(risk(x), policy));
    const unique = new Set(scores).size === scores.length;
    const sorted = [...real].sort((a, b) => priorityScore(risk(b), policy) - priorityScore(risk(a), policy));
    if (rankingConflict(sorted.map((x) => ({ id: x.id, av: x.vector.AV, exploited: x.exploited, exposure: x.exposure, score: x.score })))) continue;
    // One finding (not the top) is in a change freeze; the top must be patchable now so "first" is unambiguous.
    if (unique && sorted.length >= 4 && (attempt > 30 || sorted[0].score < Math.max(...real.map((x) => x.score)) || level === 1)) {
      sorted[0].freeze = false;
      const freezeCand = sorted.slice(1).find((x) => x.exposure !== 'isolated') ?? sorted[1];
      freezeCand.freeze = true;
      // The hidden-score finding: a real finding that is not the top.
      const hidden = sorted[f.int(1, sorted.length - 1)].id;
      return { findings, org: core?.org ?? f.pick(['Calder Freight', 'Brightwater Credit Union', 'Northwind Health', 'Arcadia Software']), hidden, policy, level };
    }
  }
}

const INTROS = ['The monthly vulnerability scan finished overnight and the remediation queue needs an order.', 'Your manager asks which scanner findings the team should fix first this week.', 'A new authenticated scan was run after last week’s findings were disputed by the server team.', 'The vulnerability management board meets in an hour and needs a defensible priority list.'];
const CONTEXTS = ['%ORG% patches internet-facing systems within 7 days of a known exploit.', '%ORG% is in a quarterly change freeze for some production systems.', '%ORG% had an auditor flag stale findings that were never verified.'];

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order;
  const rowsOrder = fa.findings; // stable by id
  const head = level === 3 ? ['ID', 'Host', 'Finding', 'Source', 'CVSS vector', 'Score', 'Detection', 'Exploited in wild'] : ['ID', 'Host', 'Finding', 'CVSS v3.1 vector', 'Score', 'Detection', 'Exploited in wild'];
  const rowA = (x: Finding) => {
    const vec = x.source === 'OpenVAS' ? vectorString(x.vector).replace('CVSS:3.1/', '') : vectorString(x.vector);
    const base = [x.id, x.host, x.kind.title, ...(level === 3 ? [x.source] : []), vec, x.id === fa.hidden ? '?' : x.score.toFixed(1), detection(x.kind), x.exploited ? 'Yes' : 'No'];
    return base;
  };
  const A = { id: 'A', kind: 'table' as const, title: 'Scanner findings (network scan, plus endpoint agents where installed)', source: level === 3 ? 'Nessus and OpenVAS exports' : 'Nessus-style export', lines: table(head, rowsOrder.map(rowA)) };
  const hostsSorted = [...fa.findings].sort((a, b) => (a.host < b.host ? -1 : 1));
  const B = { id: 'B', kind: 'table' as const, title: 'Asset inventory', source: 'CMDB export', lines: table(['Host', 'Role', 'Exposure', 'Criticality', 'Patch window'], hostsSorted.map((x) => [x.host, x.role, EXPOSURE_TEXT[x.exposure], CRIT_TEXT[x.criticality], x.freeze ? 'Change freeze (2 weeks)' : 'Available now'])) };
  const checked = fa.findings.filter((x) => x.checked);
  const pol = RANK_POLICIES[fa.policy];
  const policyLines = [
    '1. False positives (a credentialed check shows the fix) are not remediated: document and suppress them.',
    ...pol.lines.map((l, i) => `${i + 2}. ${l}`),
    '5. Then the CVSS base score, highest first.',
  ];
  const C = { id: 'C', kind: 'report' as const, title: 'Credentialed re-check of banner-based findings, and the remediation policy', source: 'Authenticated scan; vulnerability management standard', lines: [
    `Authenticated scan of ${checked.length} hosts; package versions read locally.`,
    ...checked.map((x) => `${x.id} ${x.host}: ${x.fp ? 'installed package includes the vendor backported fix. Result: NOT VULNERABLE' : 'installed version is affected and unpatched. Result: VULNERABLE'}`),
    '',
    'Remediation priority policy (vulnerability management standard):',
    ...policyLines,
  ] };
  /** Line numbers of policy rules 1..5 in Exhibit C. */
  const pLine = (n: number) => checked.length + 3 + n;
  const aLine = (id: string) => fa.findings.findIndex((x) => x.id === id) + 3;
  const bLine = (id: string) => hostsSorted.findIndex((x) => x.id === id) + 3;
  const cLine = (id: string) => checked.findIndex((x) => x.id === id) + 2;
  const real = fa.findings.filter((x) => !x.fp).sort((a, b) => priorityScore(risk(b), fa.policy) - priorityScore(risk(a), fa.policy));
  const top = real[0];
  const label = (x: Finding) => `${x.id} ${x.kind.title.replace(/ \(version banner\)$/, '')} on ${x.host}`;
  const tag = { topic: 'vuln' as const };
  const why = (x: Finding) => `${x.id}: ${EXPOSURE_TEXT[x.exposure].toLowerCase()}, asset criticality ${CRIT_TEXT[x.criticality]}, CVSS ${x.score.toFixed(1)}${x.exploited ? ', exploited in the wild' : ''}`;
  const tasks = [];

  // 1. first to remediate
  const fpX = fa.findings.find((x) => x.fp)!;
  const highestCvss = real.slice(1).sort((a, b) => b.score - a.score || (a.id < b.id ? -1 : 1))[0];
  const pool = [top, highestCvss, ...real.slice(1).filter((x) => x !== highestCvss)].slice(0, 3);
  const firstOpts: Opt[] = [...pool.map((x, i) => ({ id: `first-${x.id}`, text: label(x), why: i === 0 ? `Correct (the policy in Exhibit C): ${why(x)}.` : `${why(x)}; it ranks below ${top.id} under the priority rules.` })),
    { id: `first-${fpX.id}`, text: label(fpX), why: `${fpX.id} is a false positive: the credentialed re-check in Exhibit C shows the backported fix (VM-1).` }];
  tasks.push(single({ ...tag, id: 'first', exhibitRefs: ['A', 'B', 'C'], concept: 'risk-prioritization', prompt: `${POLICY} Using Exhibits A, B and C, which finding should be remediated first?`, options: firstOpts, correct: `first-${top.id}`, rules: ['VM-1'],
    reason: `${why(top)}. ${POLICY_REASON[fa.policy]} The base score only breaks ties at the end.`,
    takeaway: 'Priority = severity + exploitability + exposure + asset criticality, in the order your policy states, not CVSS alone.',
    hints: ['Look up each finding’s host in Exhibit B.', `The policy in Exhibit C ranks by ${pol.lead} first.`],
    evidence: [ev('A', [aLine(top.id)]), ev('B', [bLine(top.id)]), ev('C', [pLine(2)])], plausible: highestCvss.score > top.score ? [`first-${highestCvss.id}`] : undefined }, o));

  // 2. rank four real findings
  const rankSet = real.slice(0, 4);
  tasks.push(ordering({ ...tag, id: 'rank', exhibitRefs: ['A', 'B', 'C'], concept: 'risk-prioritization', prompt: `${POLICY} Put these findings in remediation order, highest priority first.`,
    items: rankSet.map((x, i) => ({ id: `rk-${x.id}`, text: label(x), why: `Position ${i + 1}: ${why(x)}.` })), correctOrder: rankSet.map((x) => `rk-${x.id}`),
    reason: `Apply the policy’s rules in order: ${pol.lines.map((l) => l.replace(/\.$/, '').toLowerCase()).join('; ')}; then the CVSS base score. That gives ${joinList(rankSet.map((x) => x.id))}.`,
    takeaway: 'Rank with an explicit, repeatable rule order so the list is defensible.',
    hints: [`Start with the policy’s first ranking rule in Exhibit C: ${pol.lead}.`, 'Break ties with the next rules in order, and the score last.'],
    evidence: [ev('A', rankSet.map((x) => aLine(x.id))), ev('B', rankSet.map((x) => bLine(x.id))), ev('C', [2, 3, 4, 5].map(pLine))] }, o));

  // 3. false positives
  const fps = fa.findings.filter((x) => x.fp);
  const confirmed = checked.find((x) => !x.fp);
  const fpOpts: Opt[] = fa.findings.slice(0, Math.min(fa.findings.length, 6)).concat(fa.findings.slice(6).filter((x) => x.fp || x.checked)).filter((x, i, arr) => arr.indexOf(x) === i).map((x) => ({
    id: `fp-${x.id}`, text: label(x),
    why: x.fp ? `Correct: Exhibit C shows ${x.id} has the vendor backported fix, so the banner-based detection is wrong.` : x.checked ? `${x.id} was re-checked and confirmed VULNERABLE, so it is a true positive.` : `${x.id} came from ${x.kind.det ? 'an agent check on the host' : 'a remote check'}, not a version banner, and nothing contradicts it.`,
  }));
  tasks.push(multi({ ...tag, id: 'fp', exhibitRefs: ['A', 'C'], concept: 'vuln-false-positive', prompt: `Which ${fps.length === 1 ? 'finding is a false positive' : 'findings are false positives'}? Select ${fps.length}.`, options: fpOpts, correct: fps.map((x) => `fp-${x.id}`), rules: ['VM-1'],
    reason: `The unauthenticated scan inferred ${joinList(fps.map((x) => x.id))} from version banners. The credentialed re-check reads installed packages and shows the backported fix, so these are false positives to document and suppress.`,
    takeaway: 'Banner-based findings need a credentialed check before you spend remediation effort.',
    hints: ['Which findings were detected from a version banner?', 'Compare them with the results in Exhibit C.'],
    evidence: [ev('C', fps.map((x) => cLine(x.id))), ev('A', fps.map((x) => aLine(x.id)))], plausible: confirmed ? [`fp-${confirmed.id}`] : undefined }, o));

  // 4. CVSS calculation for the hidden score
  const hx = fa.findings.find((x) => x.id === fa.hidden)!;
  const variants: CvssVector[] = [{ ...hx.vector, AV: hx.vector.AV === 'N' ? 'L' : 'N' }, { ...hx.vector, PR: hx.vector.PR === 'N' ? 'L' : 'N' }, { ...hx.vector, S: hx.vector.S === 'U' ? 'C' : 'U' }, { ...hx.vector, UI: hx.vector.UI === 'N' ? 'R' : 'N' }, { ...hx.vector, AC: hx.vector.AC === 'L' ? 'H' : 'L' }];
  const seenScores = new Set([hx.score]);
  const alts = variants.map((v) => ({ v, s: baseScore(v) })).filter((x) => x.s > 0 && !seenScores.has(x.s) && (seenScores.add(x.s), true)).slice(0, 3);
  const metricName = (v: CvssVector) => (v.AV !== hx.vector.AV ? `attack vector ${v.AV === 'N' ? 'Network' : 'Local'}` : v.PR !== hx.vector.PR ? `privileges required ${v.PR === 'N' ? 'None' : 'Low'}` : v.S !== hx.vector.S ? `scope ${v.S === 'C' ? 'Changed' : 'Unchanged'}` : v.UI !== hx.vector.UI ? `user interaction ${v.UI === 'R' ? 'Required' : 'None'}` : `attack complexity ${v.AC === 'H' ? 'High' : 'Low'}`);
  const cvOpts: Opt[] = [{ id: 'cv-ok', text: hx.score.toFixed(1), why: `Correct: ${vectorString(hx.vector)} computes to ${hx.score.toFixed(1)} with the CVSS v3.1 formula.` },
    ...alts.map((a, i) => ({ id: `cv-${i}`, text: a.s.toFixed(1), why: `${a.s.toFixed(1)} is what the vector would score with ${metricName(a.v)}, which is not what ${hx.id} states.` }))];
  if (cvOpts.length >= 3) tasks.push(single({ ...tag, id: 'cvss', exhibitRefs: ['A'], concept: 'cvss-base', prompt: `The score for ${hx.id} is missing in Exhibit A. What is its CVSS v3.1 base score?`, options: cvOpts, correct: 'cv-ok',
    reason: `${hx.id} has the vector ${vectorString(hx.vector)}. Exploitability and impact sub-scores combine to ${hx.score.toFixed(1)}; changing any one metric gives one of the other values.`,
    takeaway: 'Read the vector metric by metric; one changed metric moves the score noticeably.',
    hints: [`Find ${hx.id}’s vector in Exhibit A.`, 'Compare it with similar vectors whose scores are shown.'],
    evidence: [ev('A', [aLine(hx.id)])], plausible: [cvOpts[1].id] }, o));

  // 5. interim action for the frozen host (rule table)
  const frozen = fa.findings.find((x) => x.freeze)!;
  const acts: InterimAction[] = ['compensate', 'rescore', 'wait', 'accept-silent'];
  const verdict = interimVerdict(acts);
  const actText: Record<InterimAction, string> = {
    compensate: `Restrict network access to ${frozen.host} until the fix is applied`,
    rescore: `Lower ${frozen.id}’s score in the scanner to match the freeze`,
    wait: `Leave ${frozen.id} open and check it again in the next monthly scan`,
    'accept-silent': `Mark ${frozen.id} as accepted and close it without an exception record`,
  };
  const actWhy: Record<InterimAction, string> = {
    compensate: 'Correct (VM-6): a compensating control reduces the risk while the freeze blocks the patch, and it is tracked until the fix lands.',
    rescore: 'Violates VM-7: editing the score hides the risk instead of reducing it.',
    wait: 'Violates VM-8: a month with no action leaves a known, reachable vulnerability open.',
    'accept-silent': 'Violates VM-6: risk acceptance needs a documented, approved exception and usually a compensating control.',
  };
  tasks.push(single({ ...tag, id: 'interim', exhibitRefs: ['B'], concept: 'compensating-control', prompt: `${frozen.host} (${frozen.id}) is in a change freeze according to Exhibit B. What should the team do now?`,
    options: acts.map((a) => ({ id: `ia-${a}`, text: actText[a], why: actWhy[a] })), correct: `ia-${verdict.best}`, rules: ['VM-6', 'VM-7', 'VM-8'],
    reason: `The fix cannot be applied for two weeks, so the team applies a compensating control (restricting access and filtering traffic to ${frozen.host}) and tracks it. That reduces exposure without breaking the freeze. A change freeze is one of the usual inhibitors to remediation, along with business process interruption, degraded functionality, legacy or proprietary systems, and MOUs or SLAs that limit maintenance windows.`,
    takeaway: 'Cannot patch yet? Compensate and track; never hide or ignore the finding.',
    hints: [`Find ${frozen.host}’s patch window in Exhibit B.`, 'Which option reduces risk without changing the frozen system itself?'],
    evidence: [ev('B', [bLine(frozen.id)])], plausible: ['ia-wait'] }, o));

  // 6. classify three findings
  const patchable = real.find((x) => !x.freeze && x !== frozen)!;
  const choices = [{ id: 'cl-patch', text: PLAN.patch }, { id: 'cl-comp', text: PLAN.comp }, { id: 'cl-fp', text: PLAN.fp }];
  tasks.push(rowsTask('dropdown', { ...tag, id: 'plan', exhibitRefs: ['A', 'B', 'C'], concept: 'compensating-control', prompt: 'Choose the right treatment for each finding.', choices,
    rows: [
      { id: 'pl-a', label: label(patchable), correct: 'cl-patch', why: `${patchable.id} is real and its host’s patch window is open now (Exhibit B), so remediate it.` },
      { id: 'pl-b', label: label(frozen), correct: 'cl-comp', why: `${frozen.id} is real but ${frozen.host} is frozen for two weeks, so compensate until it can be fixed (VM-6).` },
      { id: 'pl-c', label: label(fpX), correct: 'cl-fp', why: `${fpX.id} is not vulnerable per the credentialed re-check, so document and suppress it (VM-1).` },
    ],
    reason: `Treatment follows the evidence: real with an open patch window means remediate, real but frozen means a compensating control, and a disproved banner finding is a false positive to document.`,
    takeaway: 'Remediate, compensate or suppress, each with evidence.',
    hints: ['Check Exhibit C first for findings that are not real.', 'Then use the patch window column in Exhibit B.'],
    evidence: [ev('A', [aLine(patchable.id), aLine(frozen.id), aLine(fpX.id)].sort((x, y) => x - y)), ev('B', [bLine(patchable.id), bLine(frozen.id)]), ev('C', [cLine(fpX.id)])], plausible: ['cl-patch'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'vuln-triage', title: ph.pick(['Scanner findings triage', 'Remediation priority review', 'Vulnerability queue for this week', 'Disputed scan results']),
    intro: ph.pick(INTROS), context: ph.pick(CONTEXTS).replace('%ORG%', fa.org), variant: `${fa.policy}-first${level === 3 ? '-mixed' : ''}`,
    artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: 'Read Exhibit C first: it removes the false positives before you rank anything.', evidenceRefs: [ev('C', fps.map((x) => cLine(x.id)))] },
      { text: `Join each remaining finding to its host in Exhibit B for exposure and criticality. Top priority: ${why(top)}.`, evidenceRefs: [ev('B', [bLine(top.id)])] },
      { text: `Apply the policy in Exhibit C: ${pol.lead} first, then the next rules, then CVSS.`, evidenceRefs: [ev('C', [2, 3, 4, 5].map(pLine))] },
      { text: `Candidates often pick the highest CVSS first (${highestCvss.id}, ${highestCvss.score.toFixed(1)}) and lose the ranking points.` },
      { text: `${frozen.host} is frozen: compensate and track rather than wait or rescore.`, evidenceRefs: [ev('B', [bLine(frozen.id)])] },
    ],
    meta: { falsePositives: fps.length, mixedFormat: level === 3 },
    fingerprint: ['vuln-triage', fa.policy, ...fa.findings.slice(0, 3).map((x) => x.host), top.kind.title],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const [A, B, C] = seg.artifacts;
  const cText = C.lines.join('\n');
  const policy = (Object.keys(POLICY_HEAD) as RankPolicy[]).find((p) => cText.includes(POLICY_HEAD[p]));
  if (!policy) problems.push('no ranking policy in Exhibit C');
  const aHead = cells(A.lines[0]);
  const col = (name: string) => aHead.findIndex((h) => h.startsWith(name));
  const rows = A.lines.slice(2).map(cells);
  const hosts = new Map(B.lines.slice(2).map(cells).map((c) => [c[0], { exposure: ({ 'Internet-facing': 'internet', 'Internal only': 'internal', 'Isolated lab': 'isolated' } as const)[c[2] as 'Internet-facing'], criticality: c[3].toLowerCase() as Criticality, freeze: /freeze/i.test(c[4]) }]));
  const notVuln = new Set(C.lines.flatMap((l) => (/NOT VULNERABLE/.test(l) ? [l.split(' ')[0]] : [])));
  const f = rows.map((c) => {
    const vec = parseVector(c[col('CVSS')])!;
    const h = hosts.get(c[1])!;
    return { id: c[0], host: c[1], score: baseScore(vec), shown: c[col('Score')], exploited: c[col('Exploited')] === 'Yes', ...h, fp: notVuln.has(c[0]) };
  });
  for (const x of f) if (x.shown !== '?' && Number(x.shown) !== x.score) problems.push(`${x.id} shown score ${x.shown} != ${x.score}`);
  const ps = (x: (typeof f)[number]) => priorityScore({ cvss: x.score, exploited: x.exploited, exposure: x.exposure, criticality: x.criticality, falsePositive: false }, policy ?? 'exposure');
  const real = f.filter((x) => !x.fp).sort((a, b) => ps(b) - ps(a));
  const av = new Map(rows.map((c) => [c[0], parseVector(c[col('CVSS')])!.AV]));
  const conflict = rankingConflict(real.map((x) => ({ id: x.id, av: av.get(x.id)!, exploited: x.exploited, exposure: x.exposure, score: x.score })));
  if (conflict) problems.push(`ranking: ${conflict}`);
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const optFor = (taskId: string, fid: string) => t(taskId)?.options.find((o) => o.text.startsWith(`${fid} `))?.id;
  keys.first = { ids: [optFor('first', real[0].id)!] };
  const rank = t('rank');
  if (rank) {
    const inTask = real.filter((x) => rank.options.some((o) => o.text.startsWith(`${x.id} `)));
    keys.rank = { ids: inTask.map((x) => optFor('rank', x.id)!) };
  }
  keys.fp = { ids: f.filter((x) => x.fp).map((x) => optFor('fp', x.id)!).filter(Boolean) };
  const cv = t('cvss');
  if (cv) {
    const hidden = f.find((x) => x.shown === '?')!;
    const o = cv.options.find((x) => x.text === hidden.score.toFixed(1));
    if (o) keys.cvss = { ids: [o.id] }; else problems.push('cvss: no option matches the computed score');
  }
  const ia = t('interim');
  if (ia) {
    // Read each interim option's wording as an action and apply VM-6..VM-8 to it.
    const acts = ia.options.map((o) => ({ id: o.id, a: classifyInterim(o.text) }));
    if (acts.some((x) => !x.a)) problems.push('interim: an option does not read as a known action');
    const v = interimVerdict(acts.flatMap((x) => (x.a ? [x.a as InterimAction] : [])));
    const hit = acts.filter((x) => x.a === v.best);
    if (hit.length === 1) keys.interim = { ids: [hit[0].id] };
  }
  const plan = t('plan');
  if (plan) {
    const choice = (text: string) => optionByText(plan, text)!;
    const fix = choice(PLAN.patch); const comp = choice(PLAN.comp); const sup = choice(PLAN.fp);
    keys.plan = { rows: Object.fromEntries((plan.rows ?? []).map((row) => {
      const x = f.find((y) => row.label.startsWith(`${y.id} `))!;
      return [row.id, x.fp ? sup : x.freeze ? comp : fix];
    })) };
  }
  return { keys, problems };
}

export const triage: PbqTemplate<Facts> = {
  id: 'vuln-triage', version: 5, topic: 'vuln', domain: 'Vulnerability Management', name: 'Scanner findings triage with asset context',
  concepts: ['risk-prioritization', 'vuln-false-positive', 'cvss-base', 'compensating-control'],
  variants: ['exposure-first', 'criticality-first', 'kev-first', 'exposure-first-mixed', 'criticality-first-mixed', 'kev-first-mixed'], provides: ['vuln-host'], accepts: [],
  drawFacts, build, solve,
};
