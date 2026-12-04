/**
 * Vuln 5: cloud posture findings (objective 2.2 cloud infrastructure assessment; 2.3 validation of findings, context
 * awareness), three structures (review 3, phase 4):
 *  - storage: a bucket allows anonymous public read. Exhibit B is the storage access log: who listed or read what.
 *  - network: a security group allows internet access to an admin port. Exhibit B is the network flow log.
 *  - identity: an access key older than 90 days is in use. Exhibit B is the cloud audit log of API calls.
 * Exhibit A is a generic posture findings export (no vendor format); the reference is the exception register (account,
 * resource, check, what each exception allows and when it expires), with a lookalike, an expired and an unrelated
 * exception as decoys. The policy in the intro names the check under triage; exactly one resource fails it.
 * Kinds: plain (no exception names the check), other (an exception names the check for another resource or account),
 * expired (the resource's exception expired before the scan), benign (a current exception covers the resource and its
 * use in Exhibit B stays inside what the exception allows: BN-1/BN-3), and at L3 gap (the exception matches, but
 * Exhibit B's delivery paused for part of the day: AN-1; an independent source fills it, AN-2).
 * Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { DOC_NETS, PRIVATE_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, dt, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Family = 'storage' | 'network' | 'identity';
type Kind = 'plain' | 'other' | 'expired' | 'benign' | 'gap';
interface Finding { id: string; account: string; region: string; resource: string; check: string; severity: string; status: 'FAIL' | 'PASS'; role: 'key' | 'pass' | 'similar' | 'noise' }
interface Exception { id: string; account: string; resource: string; check: string; allows: string; expires: string }

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; offset: number; scanDate: string;
  findings: Finding[];
  /** 0 the exception the kinds turn on (absent in plain), then the similar finding's, an expired one, an unrelated one. */
  exceptions: Exception[];
  /** The resource that fails the check, its account. */
  key: Finding;
  /** Allowed use (benign) and the client behind the resource's use in Exhibit B. */
  allowed: { prefix: string; net: string; ip: string; port: number };
  client: string;
  /** Other resources of the same type that appear in Exhibit B. */
  others: string[];
  gapAt?: number;
  refFirst: boolean;
}

const p2 = (n: number) => String(n).padStart(2, '0');
const ORGS: [string, string][] = [['Calder Freight', 'cal'], ['Hollis Manufacturing', 'hol'], ['Pinecrest University', 'pcu'], ['Meridian Retail Group', 'mrg'], ['Northwind Health', 'nwh'], ['Arcadia Software', 'arc'], ['Larkspur County Services', 'lcs']];
const CHECK: Record<Family, { key: string; similar: string }> = {
  storage: { key: 'Bucket allows anonymous public read', similar: 'Bucket allows cross-account read' },
  network: { key: 'Security group allows internet access to an admin port', similar: 'Security group allows internet access to a web port' },
  identity: { key: 'Access key older than 90 days and in use', similar: 'Access key older than 90 days and unused' },
};
const NOISE_CHECKS: [string, Family][] = [
  ['Bucket encryption at rest disabled', 'storage'], ['Bucket versioning disabled', 'storage'], ['Bucket access logging disabled', 'storage'],
  ['Volume not encrypted', 'network'], ['Flow logs disabled for a subnet', 'network'], ['Instance metadata service v1 enabled', 'network'],
  ['Console user without MFA', 'identity'], ['Password policy below 14 characters', 'identity'], ['Role trust allows any account in the organization', 'identity'],
];
const NAMES: Record<Family, string[]> = {
  storage: ['site-assets', 'finance-exports', 'hr-archive', 'build-artifacts', 'media-uploads', 'report-drop', 'partner-share', 'log-archive', 'docs-public', 'data-lake-raw', 'billing-exports', 'design-files'],
  network: ['vm-bastion-01', 'vm-web-01', 'vm-app-02', 'vm-jump-03', 'vm-ftp-01', 'vm-vpn-01', 'vm-db-01', 'vm-build-02', 'vm-web-02', 'vm-report-01', 'vm-mail-01', 'vm-api-03'],
  identity: ['svc-backup', 'svc-deploy', 'svc-reports', 'svc-etl', 'ci-runner', 'svc-sync', 'svc-billing', 'svc-monitor', 'svc-export', 'svc-mailer', 'svc-archive', 'svc-search'],
};
const ACCOUNTS = ['prod-web', 'prod-data', 'shared-svc', 'dev-sandbox', 'corp-it'];
const REGIONS = ['eu-west', 'us-east', 'ap-south', 'us-west'];
const SEV = ['high', 'medium', 'low'];

function drawKind(f: Rng, level: Level): Kind {
  if (level === 1) return f.chance(0.5) ? 'plain' : f.pick<Kind>(['other', 'expired']);
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['plain', 0.4], ['other', 0.25], ['expired', 0.25]]);
  return f.weighted<Kind>([['benign', 0.16], ['gap', 0.28], ['plain', 0.24], ['other', 0.16], ['expired', 0.16]]);
}

const addDays = (date: string, d: number) => dt(Date.UTC(+date.slice(0, 4), +date.slice(5, 7) - 1, +date.slice(8, 10)) + d * 86_400_000).slice(0, 10);

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const family = f.pick<Family>(['storage', 'network', 'identity']);
  const drawn = drawKind(f, level);
  // A Mixed chain passes core facts: a benign segment cannot hand on a finding, so it is never drawn then.
  const kind: Kind = core && drawn === 'benign' ? 'plain' : drawn;
  const [org, code] = f.pick(ORGS);
  const base = drawBaseTime(f);
  const scanDate = addDays(dt(base).slice(0, 10), 1);
  const goal = level === 1 ? f.int(15, 18) : level === 2 ? f.int(32, 38) : f.int(46, 54);
  const nm = (fam: Family) => { const x = f.pick(NAMES[fam]); return fam === 'storage' ? `${code}-${x}` : x; };
  const own = f.shuffle(NAMES[family]).map((x) => (family === 'storage' ? `${code}-${x}` : x));
  const [keyRes, passRes, similarRes, look, ...rest] = own;
  const ids = distinct(goal + 2, () => `F-${f.int(1000, 9999)}`);
  const acct = () => f.pick(ACCOUNTS);
  const keyAcct = f.pick(ACCOUNTS.filter((a) => a !== 'dev-sandbox'));
  const findings: Finding[] = [
    { id: ids[0], account: keyAcct, region: f.pick(REGIONS), resource: keyRes, check: CHECK[family].key, severity: 'high', status: 'FAIL', role: 'key' },
    { id: ids[1], account: acct(), region: f.pick(REGIONS), resource: passRes, check: CHECK[family].key, severity: 'high', status: 'PASS', role: 'pass' },
    { id: ids[2], account: acct(), region: f.pick(REGIONS), resource: similarRes, check: CHECK[family].similar, severity: f.pick(['high', 'medium']), status: 'FAIL', role: 'similar' },
  ];
  for (let i = 3; i < goal; i++) {
    const [check, fam] = f.pick(NOISE_CHECKS);
    findings.push({ id: ids[i], account: acct(), region: f.pick(REGIONS), resource: fam === family && f.chance(0.5) ? f.pick(rest) : nm(fam), check, severity: f.pick(SEV), status: f.chance(0.8) ? 'FAIL' : 'PASS', role: 'noise' });
  }
  // Allowed use for the key resource's exception and for the lookalike or expired one.
  const net = `${f.pick(DOC_NETS)}`;
  const nat = `${f.pick(PRIVATE_NETS)}.${f.int(10, 250)}`;
  const allowed = { prefix: f.pick(['site/', 'public/', 'static/']), net, ip: nat, port: f.pick([22, 3389]) };
  const allows = family === 'storage' ? `anonymous GET of ${allowed.prefix} objects` : family === 'network' ? `port ${allowed.port} from ${net}.0/24 only` : `API calls from ${nat} only`;
  const exIds = distinct(5, () => `EX-${f.int(100, 999)}`);
  const future = addDays(scanDate, f.int(30, 300));
  const past = addDays(scanDate, -f.int(5, 120));
  const exceptions: Exception[] = [];
  if (kind === 'benign' || kind === 'gap') exceptions.push({ id: exIds[0], account: keyAcct, resource: keyRes, check: CHECK[family].key, allows, expires: future });
  if (kind === 'expired') exceptions.push({ id: exIds[0], account: keyAcct, resource: keyRes, check: CHECK[family].key, allows, expires: past });
  if (kind === 'other') {
    const sameName = f.chance(0.5);
    exceptions.push({ id: exIds[0], account: sameName ? f.pick(ACCOUNTS.filter((a) => a !== keyAcct)) : keyAcct, resource: sameName ? keyRes : look, check: CHECK[family].key, allows, expires: future });
  }
  const sim = findings[2];
  exceptions.push({ id: exIds[1], account: sim.account, resource: sim.resource, check: sim.check, allows: family === 'storage' ? 'read by the partner account only' : family === 'network' ? 'port 443 from any address' : 'none: the key is disabled at the next rotation', expires: future });
  const noiseFail = findings.filter((x) => x.role === 'noise' && x.status === 'FAIL');
  const nx = f.pick(noiseFail);
  exceptions.push({ id: exIds[2], account: nx.account, resource: nx.resource, check: nx.check, allows: 'documented risk acceptance', expires: addDays(scanDate, f.int(20, 200)) });
  const old = f.pick(NOISE_CHECKS.filter(([c]) => c !== nx.check));
  exceptions.push({ id: exIds[3], account: acct(), resource: nm(old[1]), check: old[0], allows: 'documented risk acceptance', expires: addDays(scanDate, -f.int(30, 400)) });
  const client = kind === 'benign' || kind === 'gap'
    ? (family === 'storage' ? `${f.pick(DOC_NETS.filter((x) => x !== net))}.${f.int(2, 254)}` : family === 'network' ? `${net}.${f.int(2, 254)}` : nat)
    : `${f.pick(DOC_NETS.filter((x) => x !== net))}.${f.int(2, 254)}`;
  return {
    family, kind, level, org, base, offset: level === 3 ? f.pick([60, 120, -300, -240, 330]) : 0, scanDate, findings, exceptions,
    key: findings[0], allowed, client, others: [passRes, similarRes, ...rest.slice(0, 3)], gapAt: kind === 'gap' ? f.int(2, 4) : undefined,
    refFirst: level >= 2 && f.chance(0.25),
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface BRow { t: number; seq: number; res: string; cols: string[]; tag: 'key' | 'noise' | 'pause' }
interface Built { A: Artifact; B: Artifact; R: Artifact; aRows: Finding[]; bRows: BRow[] }

const B_HEAD: Record<Family, string[]> = {
  storage: ['time', 'bucket', 'client', 'operation', 'object', 'status'],
  network: ['time', 'interface', 'src', 'dport', 'action', 'bytes'],
  identity: ['time', 'principal', 'source_ip', 'api_call', 'result'],
};
const B_TITLE: Record<Family, string> = { storage: 'Storage access log', network: 'Network flow log, inbound', identity: 'Cloud audit log, API calls' };

function exhibits(fa: Facts, n: Rng): Built {
  const fam = fa.family;
  const aRows = n.shuffle(fa.findings);
  const A: Artifact = { id: 'A', kind: 'table', title: `Cloud posture findings, scan of ${fa.scanDate}`, source: 'Posture tool export',
    lines: table(['finding', 'account', 'region', 'resource', 'check', 'severity', 'status'], aRows.map((x) => [x.id, x.account, x.region, x.resource, x.check, x.severity, x.status])) };

  let seq = 0;
  const goal = fa.level === 1 ? n.int(11, 13) : fa.level === 2 ? n.int(22, 27) : n.int(30, 36);
  const t0 = fa.base; const span = 7 * 60 * MIN;
  const between = (a: number, b: number) => a + n.int(0, Math.max(0, Math.floor((b - a) / SEC))) * SEC;
  const inside = ['10.10.20', '10.40.12', '172.16.8'];
  const row = (t: number, res: string, tag: BRow['tag'], who: string, what: 'allowed' | 'rogue' | 'noise'): BRow => {
    let cols: string[];
    if (fam === 'storage') {
      const obj = what === 'allowed' ? `${fa.allowed.prefix}${n.pick(['index.html', 'logo.png', 'styles.css', 'app.js', 'banner.jpg'])}`
        : what === 'rogue' ? `exports/${n.pick(['customers', 'invoices', 'staff', 'orders'])}-2025-${p2(n.int(1, 12))}.csv`
          : `${n.pick(['reports', 'data', 'archive'])}/${n.pick(['q1', 'q2', 'daily', 'batch'])}-${n.int(10, 99)}.${n.pick(['csv', 'json', 'gz'])}`;
      cols = [res, who, what === 'rogue' && n.chance(0.35) ? 'LIST' : 'GET', what === 'rogue' && n.chance(0.35) ? 'exports/' : obj, '200'];
    } else if (fam === 'network') {
      const port = what === 'noise' ? n.pick([443, 443, 80]) : fa.allowed.port;
      cols = [res, who, String(port), 'ACCEPT', String(what === 'noise' ? n.int(900, 90_000) : n.int(4_000, 600_000))];
    } else {
      const call = what === 'allowed' ? n.pick(['PutObject', 'PutObject', 'ListObjects']) : what === 'rogue' ? n.pick(['ListUsers', 'CreateAccessKey', 'GetObject', 'ListBuckets', 'AttachUserPolicy']) : n.pick(['GetObject', 'PutObject', 'DescribeInstances', 'GetMetricData']);
      cols = [res, who, call, 'success'];
    }
    return { t, seq: seq++, res, cols, tag };
  };
  const rows: BRow[] = [];
  const nKey = fa.level === 1 ? 2 : n.int(3, 4);
  const keyUse: 'allowed' | 'rogue' = fa.kind === 'benign' || fa.kind === 'gap' ? 'allowed' : 'rogue';
  // The gap kind: the resource's rows fall before the delivery pause.
  const pauseAt = fa.gapAt !== undefined ? t0 + fa.gapAt * 60 * MIN + n.int(1, 50) * MIN + n.int(0, 59) * SEC : undefined;
  const keyEnd = pauseAt ?? t0 + span;
  for (let i = 0; i < nKey; i++) rows.push(row(between(t0 + 10 * MIN, keyEnd - 10 * MIN), fa.key.resource, 'key', fa.client, keyUse));
  // Other resources: internal or ordinary clients, spread evenly so the key resource is not the busiest.
  const per = Math.max(2, Math.floor((goal - nKey) / fa.others.length));
  // Each other resource has one or two regular clients, so a client's row count does not single out the key one.
  const regulars = new Map(fa.others.map((res) => [res, distinct(n.int(1, 2), () => (n.chance(fam === 'network' ? 0.6 : 0.5) ? `${n.pick(DOC_NETS)}.${n.int(2, 254)}` : `${n.pick(inside)}.${n.int(10, 250)}`)).filter((x) => x !== fa.client)]));
  const addOther = (res: string) => { const w = regulars.get(res)!; rows.push(row(between(t0, t0 + span), res, 'noise', w.length ? n.pick(w) : `${n.pick(inside)}.${n.int(10, 250)}`, 'noise')); };
  for (const res of fa.others) for (let i = 0; i < per + n.int(0, 1); i++) addOther(res);
  while (rows.length < goal) addOther(n.pick(fa.others));
  let bRows = rows;
  if (pauseAt !== undefined) {
    const pe = pauseAt + n.int(70, 160) * MIN;
    bRows = rows.filter((x) => x.t < pauseAt || x.t > pe);
    const mk = (t: number, text: string): BRow => ({ t, seq: seq++, res: '-', cols: fam === 'identity' ? ['-', '-', text, '-'] : ['-', '-', text, '-', '-'], tag: 'pause' });
    bRows.push(mk(pauseAt, '[delivery] log delivery paused'), mk(pe, '[delivery] log delivery resumed'));
  }
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmt = (t: number) => (off ? iso(t, off) : dt(t));
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const B: Artifact = { id: logId, kind: 'table', title: `${B_TITLE[fam]}, day before the scan (${zone})`, source: fam === 'identity' ? 'Audit log export' : `${B_TITLE[fam]} export`,
    lines: table(B_HEAD[fam], bRows.map((x) => [fmt(x.t), ...x.cols])) };
  const R = referenceExhibit({ id: refId, title: 'Cloud exception register: approved deviations from posture checks', source: 'Risk register export',
    columns: ['Exception', 'Account', 'Resource', 'Check', 'Allows', 'Expires'], rows: n.shuffle(fa.exceptions.map((e) => [e.id, e.account, e.resource, e.check, e.allows, e.expires])) });
  return { A, B, R, aRows, bRows };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  unlisted: 'The register has no exception for this check: remediate the exposure',
  unscoped: 'An exception names this check, but expired or not for this resource',
  approved: 'A current exception covers it, and its use stays within it: accept it',
  unknown: 'The exception matches, but its use during the log gap is unknown now',
  scanner: 'A scanner false positive: a rescan would show the resource passing',
  sandbox: 'Low priority: the resource sits in a sandbox account with no real data',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  in: 'A current exception names this account, this resource and this check',
  none: 'No exception in the register mentions this check for any resource',
  other: 'An exception names this check, but for another resource or account',
  expired: 'The exception for this resource and check expired before the scan',
  check: 'The exception for this resource covers a different check than this one',
  pass: 'The resource passed this check in the scan, so it needs no exception',
} as const;
type ScopeId = keyof typeof SCOPE;

const FOLLOW: Record<Family, { listed: string; unlisted: string }> = {
  storage: { listed: 'Only anonymous reads of the objects the exception allows for it', unlisted: 'An outside client listed the bucket and read exported data files' },
  network: { listed: 'Only connections from the address range that the exception allows', unlisted: 'Accepted admin-port connections from an outside unlisted address' },
  identity: { listed: 'Only calls from the address that the exception allows for the key', unlisted: 'Calls from an outside address, including account and key changes' },
};
const FOLLOW_COMMON = {
  gap: 'Log delivery paused for part of the day: its use then is unknown',
  none: 'No use of the resource at all appears in the log for that day',
  other: 'The log shows the use came from a resource other than this one',
  normal: 'The same routine use that every other resource in the log shows',
} as const;
type FollowId = 'listed' | 'unlisted' | keyof typeof FOLLOW_COMMON;

const GAP_FILL: Record<Family, string> = {
  storage: 'Pull the bucket’s server access records for the paused hours',
  network: 'Pull the instance’s own firewall log for the paused hours',
  identity: 'Pull the key’s last-used records and the trail for those hours',
};
const GAP_OTHER = {
  close: 'Accept it now: no rows during the pause means no use at all then',
  contain: 'Delete the resource now: a paused log proves someone hid activity',
  wait: 'Wait for next week’s scan and decide on the finding after that',
  tune: 'Extend the exception’s expiry so that the finding stops recurring',
  reread: 'Rebuild the paused hours from Exhibit A, which records the use too',
} as const;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the exception, and tune the check for it' },
  { id: 'escalate-contain', text: 'Escalate as an incident: block the exposure and review what was reached' },
  { id: 'close-no-note', text: 'Close it without a note, because the scan runs again next week anyway' },
  { id: 'disable-rule', text: 'Disable the detection rule, because these findings are mostly accepted' },
  { id: 'suppress-host', text: 'Suppress all findings for the resource for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for the next scan before taking any action' },
];
const NEXT_WHY: Record<string, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): a current exception covers the account, resource and check, and the log shows only the use it allows; record it and scope the check for that resource only.' : 'Violates BN-3: no current exception covers the finding for this resource, so closing it leaves a live exposure.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: approved, documented exposure inside its exception is not an incident; blocking it breaks the approved use.' : 'Correct (BN-3, BN-5, IR-1): nothing approves the exposure and the log shows use beyond any exception, so block it and review what was reached.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: an accepted finding is closed with the exception recorded.' : 'Violates BN-3: the next scan will show the same exposure; nothing has explained it.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: scope the check narrowly for the excepted resource; disabling it hides every future exposure.' : 'Violates BN-5: this finding is a real exposure; disabling the check hides it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing every finding for the resource hides unrelated problems; except only this check.' : 'Violates BN-5: suppressing the resource hides an exposure that is still being used.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already settles the finding; waiting adds nothing.' : 'Violates BN-3: the log already shows outside use; waiting a week leaves the exposure open.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-key-no', text: `Fails the policy check; no current exception in Exhibit ${r}` },
  { id: 'cl-key-yes', text: `Fails the policy check; a current exception in Exhibit ${r}` },
  { id: 'cl-oth-yes', text: `Fails another check; a current exception in Exhibit ${r}` },
  { id: 'cl-oth-no', text: `Fails another check; no current exception in Exhibit ${r}` },
];

const POLICY = (c: string, r: string) => `policy CLD-12 requires a FAIL on the check "${c}" to be remediated within 7 days unless a current exception in Exhibit ${r} covers that exact account, resource and check`;
const INTROS = [
  'The weekly cloud posture scan finished. Under %POLICY%, triage the result.',
  'A cloud posture finding needs triage: %POLICY%.',
  'Your queue holds this week’s posture scan; %POLICY%.',
  'An engineer asks for a second opinion on the posture scan: %POLICY%.',
];
const CONTEXTS = [
  '%ORG% approves deviations only through the risk register. Exhibit %R% is authoritative and complete: an account, resource, check, use or date not listed for an exception is not approved.',
  '%ORG% runs its cloud estate under change control. Exhibit %R% is the authoritative, complete list of approved exceptions, what each allows and when it expires.',
  'At %ORG%, the cloud team keeps the exception register (Exhibit %R%) authoritative and complete; anything outside an exception’s scope is not approved.',
];
const TITLES = ['Cloud posture finding', 'CLD-12: exposure or exception?', 'Weekly cloud posture triage', 'Posture scan: real exposure or approved?'];

/* ------------------------------------------------------------------------------------------------------------------ */
/* Build                                                                                                              */
/* ------------------------------------------------------------------------------------------------------------------ */

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const X = exhibits(fa, n);
  const { A, B, R, aRows, bRows } = X;
  const fam = fa.family; const kind = fa.kind;
  const benign = kind === 'benign'; const gapK = kind === 'gap';
  const RI = R.id; const BI = B.id;
  const K = fa.key; const chk = CHECK[fam].key;
  const E0 = fa.exceptions.find((e) => e.check === chk);
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const aLine = (pred: (x: Finding) => boolean) => aRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  const keyA = aLine((x) => x.role === 'key');
  const passA = aLine((x) => x.role === 'pass');
  const keyB = bLine((x) => x.tag === 'key');
  const pauseB = bLine((x) => x.tag === 'pause');
  const e0Ref = E0 ? rLine((c) => c[0] === E0.id) : [];
  const allRef = rLine(() => true);
  const exIds = fa.exceptions.map((e) => e.id);
  const idList = `${exIds.slice(0, -1).join(', ')} and ${exIds[exIds.length - 1]}`;
  const noEx = `Exhibit ${RI} holds ${idList}, and none of them names "${chk}"`;
  const scopeWhy = kind === 'expired' ? `${E0!.id} covers ${K.resource} for this check, but it expired on ${E0!.expires}, before the ${fa.scanDate} scan`
    : kind === 'other' ? `${E0!.id} names this check for ${E0!.resource} in ${E0!.account}, not for ${K.resource} in ${K.account}` : '';
  const what = fam === 'storage' ? 'client' : fam === 'network' ? 'source address' : 'source address';
  const tag = { topic: 'vuln' as const };
  const tasks: Task[] = [];
  const firstB = keyB.slice(0, 1);

  // 1. verdict (anchor)
  const vKey: VerdictId = kind === 'plain' ? 'unlisted' : kind === 'other' || kind === 'expired' ? 'unscoped' : benign ? 'approved' : 'unknown';
  const vWhy: Record<VerdictId, string> = {
    unlisted: vKey === 'unlisted' ? `Correct (BN-3): ${noEx}; the exposure stands and Exhibit ${BI} shows ${fa.client} using it.` : `${E0!.id} does name this check; the question is whether it covers this finding.`,
    unscoped: vKey === 'unscoped' ? `Correct (BN-5): ${scopeWhy}.` : vKey === 'unlisted' ? 'No exception names this check at all, so none can be expired or misdirected.' : `${E0!.id} names ${K.account}, ${K.resource} and this check, and expires on ${E0!.expires}, after the scan.`,
    approved: vKey === 'approved' ? `Correct (BN-1, BN-3): ${E0!.id} covers ${K.resource} in ${K.account} for this check until ${E0!.expires}, and Exhibit ${BI} shows only the use it allows.` : vKey === 'unknown' ? `The exception matches, but Exhibit ${BI} paused for part of the day, so BN-3's last condition (nothing indicates misuse) cannot be checked.` : vKey === 'unlisted' ? 'No exception names this check, so nothing accepts the exposure.' : `The acceptance does not cover this finding: ${scopeWhy}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${E0!.id} covers the finding, but Exhibit ${BI} paused and resumed hours later, so the resource’s use during that gap is unknown.` : `Exhibit ${BI} has no delivery pause; its rows already settle the resource’s use.`,
    scanner: `Exhibit A shows ${K.id} as FAIL, and nothing in the exhibits shows a rescan or a scanner error.`,
    sandbox: `${K.resource} is in ${K.account}, not in the sandbox account.`,
  };
  const vPl: VerdictId = benign ? 'unscoped' : vKey === 'unscoped' || vKey === 'unknown' ? 'approved' : 'unscoped';
  const vRest: VerdictId[] = [vPl, ...n.shuffle((['unscoped', 'approved', 'unlisted', 'unknown', 'scanner', 'sandbox'] as VerdictId[]).filter((x) => x !== vKey && x !== vPl))];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: benign ? 'risk-responses' : 'cloud-posture',
    prompt: 'Correlate the exhibits. What is the best-supported verdict for this finding?',
    options: cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] })), correct: `v-${vKey}`,
    rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'BN-3'] : ['BN-3', 'BN-5'],
    reason: vKey === 'unlisted' ? `${K.id} is the only FAIL on "${chk}" (${K.resource}). ${noEx}, so under the complete-register statement the exposure is not approved, and Exhibit ${BI} shows ${fa.client} using it.`
      : vKey === 'unscoped' ? `${K.id} fails "${chk}" on ${K.resource}. ${scopeWhy[0].toUpperCase()}${scopeWhy.slice(1)}. An exception covers only its stated scope and dates (BN-5).`
        : vKey === 'approved' ? `${K.id} fails "${chk}" on ${K.resource}, and ${E0!.id} covers that account, resource and check until ${E0!.expires}. Exhibit ${BI} shows only ${fa.client} using it as the exception allows, so the exposure is accepted.`
          : `${E0!.id} covers ${K.resource} for this check, but Exhibit ${BI} paused log delivery and resumed hours later. Without that period, BN-3's last condition cannot be checked: report the gap.`,
    takeaway: 'A failed check is accepted only when a current exception covers the exact account, resource and check, and the use stays within it.',
    hints: ['Find the FAIL on the policy check in Exhibit A.', `Look that resource up in Exhibit ${RI}, then check its use in Exhibit ${BI}.`],
    evidence: [ev('A', keyA), ev(BI, gapK ? pauseB : firstB), ev(RI, vKey === 'unlisted' ? allRef : e0Ref)],
    plausible: [`v-${vPl}`] }, o));

  // 2. gap (L3 gap anchor 2)
  if (gapK) {
    const opts: Opt[] = [
      { id: 'g-fill', text: GAP_FILL[fam], why: 'Correct (AN-2): that record covers the same hours independently of the paused delivery.' },
      { id: 'g-close', text: GAP_OTHER.close, why: 'Violates AN-1: no rows while delivery was paused means nothing was collected, not that nothing happened.' },
      { id: 'g-contain', text: GAP_OTHER.contain, why: 'Violates AN-3: nothing shows who or what paused delivery; the most alarming explanation is not evidence, and BN-4 warns against breaking approved use.' },
      { id: 'g-wait', text: GAP_OTHER.wait, why: 'Violates AN-2: the gap can be filled now from an independent record; waiting leaves it open.' },
      { id: 'g-tune', text: GAP_OTHER.tune, why: `Violates BN-2: ${E0!.id} is already current; changing its date does not fill the gap.` },
      { id: 'g-reread', text: GAP_OTHER.reread, why: 'Exhibit A is a point-in-time posture result; it records no use at all.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `Exhibit ${BI} paused for part of the day. What should the analyst do before deciding the finding?`,
      options: cap(opts[0], opts.slice(1), 4), correct: 'g-fill',
      reason: `The rows where Exhibit ${BI} paused and resumed${fa.offset ? ' (in local time)' : ''} leave hours with no record. ${E0!.id} covers ${K.resource} for this check, so only its use in that period is unknown; fill it from a record of the same hours.`,
      takeaway: 'Missing log hours are unknown, not clean; fill the gap from an independent record.',
      hints: [`Find the paused and resumed rows in Exhibit ${BI}.`, 'Which other record covers the same resource for those hours?'],
      evidence: [ev('A', keyA), ev(BI, pauseB), ev(RI, e0Ref)], plausible: ['g-close', 'g-contain'] }, o));
  }

  // 3. resource: which resource fails the policy check (Exhibit A)
  {
    const sim = fa.findings[2]; const pass = fa.findings[1];
    const pool = [K, pass, sim, ...n.shuffle(fa.findings.filter((x) => x.role === 'noise' && x.resource !== K.resource && x.resource !== pass.resource && x.resource !== sim.resource))];
    const seenRes = new Set<string>(); const picks: Finding[] = [];
    for (const x of pool) if (!seenRes.has(x.resource)) { seenRes.add(x.resource); picks.push(x); }
    const why = (x: Finding) => x === K ? `Correct: ${K.id} is the only FAIL on "${chk}".`
      : x === pass ? `${pass.resource} was checked for "${chk}" too, but its status is PASS.`
        : x === sim ? `${sim.resource} fails "${sim.check}", a different check.` : `${x.resource} fails only other checks, if any.`;
    tasks.push(single({ ...tag, id: 'resource', exhibitRefs: ['A'], concept: 'cloud-posture',
      prompt: 'Apply the policy in the scenario to Exhibit A. Which resource does it require you to triage?',
      options: picks.slice(0, nOpts(4)).map((x) => ({ id: x === K ? 'r-key' : `r-${x.id}`, text: x.resource, why: why(x) })), correct: 'r-key',
      reason: `Only ${K.id} (${K.resource}) is a FAIL on "${chk}"; ${pass.resource} passed the same check, and ${sim.resource} fails "${sim.check}".`,
      takeaway: 'Match the exact check and the status; a similar check or a PASS is not the finding.',
      hints: ['Filter Exhibit A on the check named in the policy.', 'Keep only the rows whose status is FAIL.'],
      evidence: [ev('A', [...keyA, ...passA, ...aLine((x) => x.role === 'similar')].sort((a, b) => a - b))], plausible: [`r-${pass.id}`] }, o));
  }

  // 4. scope statement
  const sKey: ScopeId = kind === 'plain' ? 'none' : kind === 'other' ? 'other' : kind === 'expired' ? 'expired' : 'in';
  const sWhy: Record<ScopeId, string> = {
    in: sKey === 'in' ? `Correct: ${E0!.id} names ${K.account}, ${K.resource} and "${chk}", and expires on ${E0!.expires}.` : sKey === 'none' ? 'No exception names this check.' : `${scopeWhy}.`,
    none: sKey === 'none' ? `Correct: ${noEx}.` : `${E0!.id} names "${chk}".`,
    other: sKey === 'other' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? 'No exception names this check, for any resource.' : `${E0!.id} names this very resource and account.`,
    expired: sKey === 'expired' ? `Correct (BN-5): ${scopeWhy}.` : sKey === 'none' ? 'No exception names this check, so none can have expired.' : sKey === 'other' ? `${E0!.id} is current; it is the resource or account that differs.` : `${E0!.id} expires on ${E0!.expires}, after the scan.`,
    check: `Every exception that names ${K.resource} names "${chk}"${sKey === 'none' ? ', and there is none' : ''}.`,
    pass: `Exhibit A shows ${K.id} on ${K.resource} as FAIL.`,
  };
  const sRest = (['other', 'in', 'none', 'expired', 'check', 'pass'] as ScopeId[]).filter((x) => x !== sKey);
  tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', RI], concept: 'risk-responses', rules: ['BN-3', 'BN-5'],
    prompt: `Use Exhibit ${RI}. Which statement about this finding is accurate?`,
    options: cap(sKey, sRest, 4).map((id) => ({ id: `s-${id}`, text: SCOPE[id], why: sWhy[id] })), correct: `s-${sKey}`,
    reason: `Exhibit ${RI} is authoritative and complete. ${sKey === 'none' ? `Its exceptions are ${idList}; none names "${chk}", so nothing accepts ${K.resource}.` : sKey === 'other' ? `The ${E0!.id} row applies to ${E0!.resource} in ${E0!.account}; ${K.resource} in ${K.account} is a different resource or account.` : sKey === 'expired' ? `The ${E0!.id} row ended on ${E0!.expires}; the scan ran on ${fa.scanDate}.` : `The ${E0!.id} row lists ${K.account}, ${K.resource} and "${chk}" until ${E0!.expires}.`}`,
    takeaway: 'An exception covers one account, one resource and one check until its expiry date; check all four.',
    hints: ['Read the account, resource and check of the FAIL in Exhibit A.', `Find an exception in Exhibit ${RI} that matches all three, then check its date.`],
    evidence: [ev('A', keyA), ev(RI, sKey === 'none' ? allRef : e0Ref)], plausible: [sKey === 'in' ? 's-expired' : sKey === 'none' ? 's-check' : 's-in'] }, o));

  // 5. trace: who used the resource (Exhibit B)
  if (!gapK) {
    const clients = [...new Set(bRows.filter((x) => x.tag !== 'pause').map((x) => x.cols[1]))];
    const decoy = fam === 'network' ? `${fa.allowed.net}.${n.int(2, 254)}` : fam === 'identity' ? fa.allowed.ip : undefined;
    const pool = [fa.client, ...(decoy && decoy !== fa.client && clients.includes(decoy) ? [decoy] : []), ...n.shuffle(clients.filter((x) => x !== fa.client))];
    const uniq = [...new Set(pool)];
    const tWhy = (c: string) => c === fa.client ? `Correct: every Exhibit ${BI} row for ${K.resource} names ${c}.` : `${c} appears only with other resources in Exhibit ${BI}.`;
    tasks.push(single({ ...tag, id: 'trace', exhibitRefs: ['A', BI], concept: 'log-correlation',
      prompt: `Join Exhibit A to Exhibit ${BI}. Which ${what} used the resource that fails the policy check?`,
      options: cap(fa.client, uniq.slice(1), 4).map((c, i) => ({ id: i === 0 ? 't-key' : `t-${i}`, text: c, why: tWhy(c) })), correct: 't-key',
      reason: `Exhibit A names ${K.resource}; its rows in Exhibit ${BI} all name ${fa.client}.`,
      takeaway: 'Join on the resource name; the other clients in the log used other resources.',
      hints: ['Note the resource of the FAIL in Exhibit A.', `Filter Exhibit ${BI} on that resource.`],
      evidence: [ev('A', keyA), ev(BI, keyB.slice(0, 2))], plausible: ['t-1'] }, o));
  }

  // 6. follow: the use against the exception
  const fKey: FollowId = gapK ? 'gap' : benign ? 'listed' : 'unlisted';
  const fText = (id: FollowId) => (id === 'listed' || id === 'unlisted' ? FOLLOW[fam][id] : FOLLOW_COMMON[id]);
  const allowTxt = E0 ? `"${E0.allows}"` : '';
  const fWhy: Record<FollowId, string> = {
    listed: fKey === 'listed' ? `Correct (BN-3): every row for ${K.resource} fits ${E0!.id}'s ${allowTxt}.` : fKey === 'gap' ? `The rows before the pause fit ${allowTxt}, but the paused hours are unknown.` : `The rows for ${K.resource} show use that ${E0 ? `${allowTxt} does not cover` : 'no exception allows'}.`,
    unlisted: fKey === 'unlisted' ? `Correct: the rows for ${K.resource} show use that ${E0 ? `${E0.id}'s ${allowTxt} does not cover` : 'no exception allows'}.` : `Every row for ${K.resource} fits ${allowTxt}.`,
    gap: fKey === 'gap' ? `Correct (AN-1): Exhibit ${BI} paused log delivery and resumed hours later.` : `Exhibit ${BI} has no delivery pause.`,
    none: `Exhibit ${BI} has rows for ${K.resource}.`,
    other: `The rows that matter name ${K.resource} itself.`,
    normal: `${fa.client} uses no other resource in Exhibit ${BI}.`,
  };
  const fRest = (['listed', 'unlisted', 'gap', 'none', 'other', 'normal'] as FollowId[]).filter((x) => x !== fKey);
  tasks.push(single({ ...tag, id: 'follow', exhibitRefs: ['A', BI, RI], concept: 'cloud-posture', rules: gapK ? ['AN-1'] : ['BN-3'],
    prompt: `What does Exhibit ${BI} show about the use of that resource, measured against Exhibit ${RI}?`,
    options: cap(fKey, fRest, 4).map((id) => ({ id: `f-${id}`, text: fText(id), why: fWhy[id] })), correct: `f-${fKey}`,
    reason: gapK ? `Exhibit ${BI} paused log delivery and resumed hours later, so the use of ${K.resource} during that time is a collection gap (AN-1), whatever the earlier rows show.`
      : benign ? `The rows for ${K.resource} name ${fa.client} and fit ${E0!.id}: ${E0!.allows}.`
        : `The rows for ${K.resource} name ${fa.client}, and that use is outside ${E0 ? `${E0.id} (${E0.allows})` : 'any exception'}.`,
    takeaway: 'An exposure is accepted for a stated use; use beyond it is a finding of its own.',
    hints: [`Filter Exhibit ${BI} on the resource.`, `Compare each row with what Exhibit ${RI} allows for it.`],
    evidence: [ev('A', keyA), ev(BI, gapK ? pauseB : keyB.slice(0, 2)), ...(e0Ref.length ? [ev(RI, e0Ref)] : [])], plausible: [fKey === 'listed' ? 'f-normal' : 'f-listed'] }, o));

  // 7. disposition
  if (!gapK) {
    const d = bestDisposition(NEXT.map((x) => x.id), { benign });
    const shown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI, RI], concept: benign ? 'risk-responses' : 'risk-prioritization',
      prompt: `Use the exhibits and Exhibit ${RI}. What should the analyst do with this finding?`, options: shown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) })), correct: `n-${d.best}`,
      rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
      reason: benign ? `${E0!.id} covers ${K.resource} for this check until ${E0!.expires}, and its use stays within it: close as a false positive with that exception as the reason, scoped to that resource only.`
        : `${kind === 'plain' ? noEx : scopeWhy}. Nothing accepts the exposure and Exhibit ${BI} shows outside use, so escalate it: block the exposure and review what was reached.`,
      takeaway: benign ? 'Close accepted findings with the exception recorded, then scope the check narrowly.' : 'An unaccepted exposure that is being used is escalated and closed off, not waited out.',
      hints: [`Decide first whether Exhibit ${RI} covers the finding in its scope.`, 'Which option follows the triage rules for that verdict?'],
      evidence: [ev('A', keyA), ev(RI, kind === 'plain' ? allRef : e0Ref)], plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));
  }

  // 8. classify failing resources (dropdown)
  const current = (x: Finding) => fa.exceptions.some((e) => e.account === x.account && e.resource === x.resource && e.check === x.check && e.expires > fa.scanDate);
  const fails = fa.findings.filter((x) => x.status === 'FAIL');
  const nx = fa.findings.find((x) => x.role === 'noise' && x.status === 'FAIL' && current(x));
  const clPool = [K, fa.findings[2], ...(nx ? [nx] : []), ...n.shuffle(fails.filter((x) => x.role === 'noise' && x !== nx))];
  const seenR = new Set<string>(); const clRows: Finding[] = [];
  for (const x of clPool) if (!seenR.has(x.resource)) { seenR.add(x.resource); clRows.push(x); }
  const cl = clRows.slice(0, level === 1 ? 4 : level === 2 ? 5 : 6);
  const clWhy = (x: Finding) => `${x.resource} (${x.id}) fails "${x.check}"; ${current(x) ? `a current exception in Exhibit ${RI} names it for that check` : `no current exception in Exhibit ${RI} names it for that check`}.`;
  const clRef = rLine((c) => cl.some((x) => c[2] === x.resource && c[3] === x.check));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', RI], concept: 'risk-responses',
    prompt: `Classify each failed finding: is it the policy check, and does a current exception in Exhibit ${RI} cover it?`, choices: CLASS_CHOICES(RI),
    rows: cl.map((x, i) => ({ id: `row-${i}`, label: x.id, correct: x.check === chk ? (current(x) ? 'cl-key-yes' : 'cl-key-no') : current(x) ? 'cl-oth-yes' : 'cl-oth-no', why: clWhy(x) })),
    reason: `The policy names one check; coverage needs a current exception for the exact account, resource and check. ${current(K) ? 'Here the policy finding is covered.' : 'The policy finding is not covered, which is what makes it the exposure.'}`,
    takeaway: 'Two separate questions: which check failed, and is it excepted for that exact resource?',
    hints: ['Read each finding’s check and resource in Exhibit A.', `Look for a matching, unexpired row in Exhibit ${RI}.`],
    evidence: [ev('A', cl.map((x) => aLine((y) => y === x)[0])), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-oth-yes'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%POLICY%/g, POLICY(chk, RI)).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = benign ? `${K.resource} fails the check, but ${E0!.id} covers it until ${E0!.expires} and its use stayed within the exception: accepted.`
    : gapK ? `${E0!.id} covers ${K.resource}, but Exhibit ${BI} paused log delivery for hours, so its use then is unknown until another record fills the gap.`
      : kind === 'plain' ? `No exception names the check; ${K.resource} is exposed and ${fa.client} used it: remediate.`
        : `${scopeWhy}; ${K.resource} is not accepted and ${fa.client} used it: remediate.`;
  return {
    templateId: 'vuln-cloud', title: ph.pick(TITLES), intro: sub(ph.pick(INTROS)), context: sub(ph.pick(CONTEXTS)),
    variant: `${fam}-${kind}`, artifacts: fa.refFirst ? [A, R, B] : [A, B, R], tasks,
    walkthrough: [
      { text: `Apply the policy to Exhibit A: only ${K.id} (${K.resource}) is a FAIL on "${chk}".`, evidenceRefs: [ev('A', keyA)] },
      { text: `Look it up in Exhibit ${RI}: ${kind === 'plain' ? 'no exception names that check' : kind === 'other' ? 'the exception names another resource or account' : kind === 'expired' ? 'its exception has expired' : 'a current exception covers it'}.`, evidenceRefs: e0Ref.length ? [ev(RI, e0Ref)] : undefined },
      { text: gapK ? `Exhibit ${BI} paused log delivery: report the gap and fill it from another record (AN-1, AN-2).` : `Exhibit ${BI} shows how it was used: ${benign ? 'only as the exception allows' : 'by an outside client, beyond any exception'}.`, evidenceRefs: [ev(BI, gapK ? pauseB : firstB)] },
      { text: 'Common traps: a PASS on the same check, a similar check that failed, a lookalike or expired exception, and a sandbox account.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined, verdict: verdictLine,
    },
    fingerprint: [`vuln-cloud:${fam}:${kind}`, K.resource, K.id, String(fa.base)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('finding'));
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Expires'));
  const B = seg.artifacts.find((a) => a !== A && a !== R);
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const pm = /the check "([^"]+)"/.exec(seg.intro);
  if (!pm) return { keys, problems: ['intro states no policy'] };
  const chk = pm[1];
  const scan = /scan of (\d{4}-\d\d-\d\d)/.exec(A.title)?.[1] ?? '';
  const ah = cells(A.lines[0]);
  const fRows = A.lines.slice(2).map(cells).map((c) => Object.fromEntries(ah.map((h, i) => [h, c[i]])) as Record<string, string>);
  const fail = fRows.filter((x) => x.check === chk && x.status === 'FAIL');
  if (fail.length !== 1) return { keys, problems: [`expected one FAIL on the check, found ${fail.length}`] };
  const K = fail[0];
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 6).map((c) => ({ id: c[0], account: c[1], resource: c[2], check: c[3], allows: c[4], expires: c[5] }));
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const exact = rRows.find((e) => e.account === K.account && e.resource === K.resource && e.check === chk);
  const sameCheck = rRows.filter((e) => e.check === chk);
  const current = !!exact && exact.expires > scan;
  const bh = cells(B.lines[0]);
  const fam: Family = bh.includes('bucket') ? 'storage' : bh.includes('interface') ? 'network' : 'identity';
  const bRows = B.lines.slice(2).map(cells);
  const pauses = bRows.filter((c) => c.some((v) => /delivery (paused|resumed)/.test(v)));
  const gap = pauses.length > 0;
  const mine = bRows.filter((c) => c[1] === K.resource);
  const fits = (c: string[], allows: string) => {
    if (fam === 'storage') { const m = /^anonymous GET of (\S+) objects$/.exec(allows); return !!m && c[bh.indexOf('operation')] === 'GET' && c[bh.indexOf('object')].startsWith(m[1]); }
    if (fam === 'network') { const m = /^port (\d+) from (\d+\.\d+\.\d+)\.0\/24 only$/.exec(allows); return !!m && c[bh.indexOf('dport')] === m[1] && c[bh.indexOf('src')].startsWith(`${m[2]}.`); }
    const m = /^API calls from (\S+) only$/.exec(allows); return !!m && c[bh.indexOf('source_ip')] === m[1];
  };
  const allFit = !!exact && mine.length > 0 && mine.every((c) => fits(c, exact.allows));
  const vId: VerdictId = !sameCheck.length ? 'unlisted' : !current ? 'unscoped' : gap ? 'unknown' : allFit ? 'approved' : 'unscoped';
  if (current && !gap && !allFit) problems.push('verdict: a current exception, but use beyond it');
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  byText('resource', K.resource);
  byText('scope', SCOPE[!sameCheck.length ? 'none' : !exact ? 'other' : !current ? 'expired' : 'in']);
  const clients = [...new Set(mine.map((c) => c[2]))];
  if (seg.tasks.some((x) => x.id === 'trace')) { if (clients.length === 1) byText('trace', clients[0]); else problems.push(`trace: ${clients.length} clients`); }
  byText('follow', gap ? FOLLOW_COMMON.gap : allFit && current ? FOLLOW[fam].listed : FOLLOW[fam].unlisted);
  if (seg.tasks.some((x) => x.id === 'gap')) { if (gap) byText('gap', GAP_FILL[fam]); else problems.push('gap: no pause'); }
  const next = seg.tasks.find((x) => x.id === 'next');
  if (next) {
    const acts = next.options.map((x) => ({ id: x.id, a: classifyTriage(x.text) }));
    if (acts.some((x) => !x.a)) problems.push('next: an option does not read as a disposition');
    const dd = bestDisposition(acts.flatMap((x) => (x.a ? [x.a] : [])), { benign: vId === 'approved' });
    const hit = acts.filter((x) => x.a === dd.best);
    if (hit.length === 1) keys.next = { ids: [hit[0].id] }; else problems.push('next: rules do not give exactly one answer');
  }
  const cls = seg.tasks.find((x) => x.id === 'class');
  if (cls) keys.class = { rows: Object.fromEntries((cls.rows ?? []).map((row) => {
    const x = fRows.find((y) => y.finding === row.label);
    if (!x) { problems.push(`class: no finding ${row.label}`); return [row.id, '?']; }
    const cov = rRows.some((e) => e.account === x.account && e.resource === x.resource && e.check === x.check && e.expires > scan);
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[x.check === chk ? (cov ? 1 : 0) : cov ? 2 : 3].text) ?? '?'];
  })) };
  return { keys, problems };
}

export const cloud: PbqTemplate<Facts> = {
  id: 'vuln-cloud', version: 1, topic: 'vuln', domain: 'Vulnerability Management', name: 'Cloud posture findings: real exposure or approved exception',
  concepts: ['cloud-posture', 'risk-responses', 'risk-prioritization', 'log-correlation', 'false-positive-triage', 'collection-gap'],
  variants: ['storage-plain', 'storage-other', 'storage-expired', 'storage-benign', 'storage-gap', 'network-plain', 'network-other', 'network-expired', 'network-benign', 'network-gap', 'identity-plain', 'identity-other', 'identity-expired', 'identity-benign', 'identity-gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
