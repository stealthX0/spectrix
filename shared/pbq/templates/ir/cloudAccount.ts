/**
 * IR 2: compromised cloud account. The identity provider flagged one user for impossible travel; the sign-in log shows
 * that alert among documented look-alikes (VPN egress, a cloud proxy, approved travel with a home sync client), a
 * blocked password spray and a mistyped MFA prompt, and one real takeover by MFA push fatigue. The identity register
 * (reference) lists egress points, offices, approved travel (and how far its export runs) and approved apps. Decide
 * whether the flagged alert holds up (compromise, explained, or unknowable until travel is confirmed), which other alerts
 * are explained, the attacker's first access, what to reverse in the tenant audit log, the response order, the
 * attacker's goal and the control that would have stopped it.
 */
import { cells } from '../../engines/log';
import { DOC_NETS, distinct, username } from '../../engines/pools';
import { drawBaseTime, iso, parseIso, MIN, SEC } from '../../engines/time';
import { classifyAction, lifecycleOrder, type ActionId } from '../../rules/ir';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, ordering, referenceExhibit, single, type Opt } from '../helpers';

/** City, latitude, longitude (for the impossible-travel speed check). */
export const CITIES: Record<string, [number, number]> = {
  'London, GB': [51.5, -0.1], 'Chicago, US': [41.9, -87.6], 'Toronto, CA': [43.7, -79.4], 'Sydney, AU': [-33.9, 151.2], 'Singapore, SG': [1.35, 103.8],
  'Frankfurt, DE': [50.1, 8.7], 'Sao Paulo, BR': [-23.5, -46.6], 'Lagos, NG': [6.5, 3.4], 'Mumbai, IN': [19.1, 72.9], 'Tokyo, JP': [35.7, 139.7], 'Madrid, ES': [40.4, -3.7],
  'Nairobi, KE': [-1.3, 36.8], 'Buenos Aires, AR': [-34.6, -58.4], 'Johannesburg, ZA': [-26.2, 28.0],
};
export function km(a: string, b: string): number {
  const [la1, lo1] = CITIES[a].map((x) => (x * Math.PI) / 180); const [la2, lo2] = CITIES[b].map((x) => (x * Math.PI) / 180);
  const h = Math.sin((la2 - la1) / 2) ** 2 + Math.cos(la1) * Math.cos(la2) * Math.sin((lo2 - lo1) / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.sqrt(h));
}
const HOMES = ['London, GB', 'Chicago, US', 'Toronto, CA', 'Madrid, ES'];
/** Cities used only in unexplained options: never a home, egress, travel or attacker location. */
const PHANTOMS = ['Buenos Aires, AR', 'Nairobi, KE', 'Johannesburg, ZA'];
// Not Singapore or Frankfurt (egress points) or Tokyo (travel).
const FAR = ['Sydney, AU', 'Sao Paulo, BR', 'Lagos, NG', 'Mumbai, IN'];

type Kind = 'plain' | 'benign' | 'gap';
type Decoy = 'vpn' | 'proxy' | 'travel';
type Persist = 'rule' | 'mfa' | 'key' | 'oauth';
const APPS = ['SignDesk', 'ExpenseFlow', 'RoomBook', 'PayrollView'];
const BAD_APPS = ['MailSync Pro', 'InboxHelper', 'QuickArchive'];
const NORMAL_ACTS = ['Viewed calendar', 'Opened a shared spreadsheet', 'Sent mail to a colleague', 'Joined a video meeting', 'Updated profile photo', 'Shared a folder with a colleague'];
const VERDICT = {
  comp: 'Right: nothing explains it, and MFA was pushed until it was approved',
  benign: 'Wrong: the far sign-in matches an egress point or trip in the register',
  unknown: 'Cannot tell: this week’s travel approvals are not in the register yet',
  any: 'Right: two places that far apart within an hour always mean a takeover',
  mfa: 'Wrong: that sign-in passed MFA, so the real account owner must have made it',
  vpn: 'Wrong: every foreign location here is one of the company’s egress points',
} as const;
const GOAL: Opt[] = [
  { id: 'gl-bec', text: 'Payment fraud: redirect supplier invoice payments', why: 'Correct: the attacker searched for “invoice” and “payment” and forwards mail out, the pattern of business email compromise.' },
  { id: 'gl-ransom', text: 'Ransomware: encrypt the file shares from the mailbox', why: 'Nothing in Exhibit B touches files or shares; the activity is all mail.' },
  { id: 'gl-creds', text: 'Credential theft: harvest the address book for phishing', why: 'The searches target invoices and payments, not contacts.' },
  { id: 'gl-ip', text: 'Espionage: copy engineering designs out of shared drives', why: 'No access to drives or design files appears in Exhibit B.' },
  { id: 'gl-dos', text: 'Disruption: lock the user out of their own account', why: 'The attacker kept the account working and hid in it; nothing locks the user out.' },
  { id: 'gl-spam', text: 'Spam: send bulk mail from a trusted company address', why: 'No bulk sending appears in Exhibit B.' },
];

interface Facts {
  level: Level; kind: Kind; org: string; users: string[]; home: string[]; officeIp: Record<string, string>; victim: number; flagged: number; far: string; spray: string;
  decoys: Decoy[]; dUser: Record<Decoy, number>; fat: number; persist: Persist[]; ips: string[]; base: number; offset: number; denies: number; apps: string[]; bad: string; ext: string;
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  // A chained segment (core facts) is always plain.
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const nU = level === 1 ? 6 : level === 2 ? 8 : 10;
  const users = core ? [core.users[0].name, ...distinct(nU, () => username(f)).filter((u) => u !== core.users[0].name).slice(0, nU - 1)] : distinct(nU, () => username(f));
  const home = users.map(() => f.pick(HOMES));
  const net = f.pick(DOC_NETS);
  const ips = distinct(12, () => `${net}.${f.int(2, 254)}`);
  const officeIp = Object.fromEntries(HOMES.map((h, i) => [h, ips[i]]));
  let decoys = level === 1 ? f.sample<Decoy>(['vpn', 'proxy', 'travel'], 2) : (['vpn', 'proxy', 'travel'] as Decoy[]);
  if (kind === 'gap' && !decoys.includes('travel')) decoys = [decoys[0], 'travel'];
  const dUser: Record<Decoy, number> = { vpn: 1, proxy: 2, travel: 3 };
  // The flagged alert: the takeover itself (plain), an explained look-alike (benign), or the trip nobody has confirmed (gap).
  const flagged = kind === 'plain' ? 0 : kind === 'gap' ? dUser.travel : dUser[f.pick(decoys)];
  return {
    level, kind, org: core?.org ?? f.pick(['Meridian Retail Group', 'Larkspur County Services', 'Northwind Health', 'Arcadia Software']), users, home, officeIp, victim: 0, flagged,
    far: f.pick(FAR), spray: '', decoys, dUser, fat: 4, persist: f.sample<Persist>(['rule', 'mfa', 'key', 'oauth'], level === 1 ? 2 : 3), ips, base: core?.baseTime ?? drawBaseTime(f),
    offset: level === 3 ? f.pick([60, 120, -300, -240]) : 0, denies: f.int(3, 6), apps: f.sample(APPS, 3), bad: f.pick(BAD_APPS), ext: f.pick(['relay-mail.example', 'fwd-box.test', 'inbox-copy.invalid']),
  };
}

interface S { t: number; seq: number; user: number; ip: string; loc: string; app: string; result: string; kind: string }
interface Au { t: number; seq: number; user: number; ip: string; act: string; kind: string }
const day = (t: number) => iso(t).slice(0, 10);

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const jit = () => n.int(0, 59) * SEC;
  const S: S[] = [];
  let seq = 0;
  const v = fa.victim; const U = fa.users;
  const ofc = (i: number) => fa.officeIp[fa.home[i]];
  const [vpnIp, proxyIp, atkIp, tokyoIp, sprayIp] = [fa.ips[4], fa.ips[5], fa.ips[6], fa.ips[7], fa.ips[8]];
  const sprayLoc = FAR.filter((x) => x !== fa.far)[n.int(0, 2)];
  const t0 = fa.base;
  const add = (x: Omit<S, 'seq'>) => S.push({ ...x, seq: seq++ });
  // Victim: normal office sign-in, then MFA push denials and an approved push from far away.
  add({ t: t0, user: v, ip: ofc(v), loc: fa.home[v], app: 'Web mail', result: 'Success (MFA)', kind: 'victim-home' });
  const ta = t0 + n.int(30, 80) * MIN;
  for (let i = 0; i < fa.denies; i++) add({ t: ta + i * n.int(20, 50) * SEC, user: v, ip: atkIp, loc: fa.far, app: 'Web mail', result: 'MFA denied', kind: 'deny' });
  const tOk = ta + (fa.denies + 1) * 45 * SEC;
  add({ t: tOk, user: v, ip: atkIp, loc: fa.far, app: 'Web mail', result: 'Success (MFA push approved)', kind: 'attack' });
  // Look-alikes.
  const { dUser } = fa;
  if (fa.decoys.includes('vpn')) { const u = dUser.vpn; const t = t0 + n.int(-60, 20) * MIN + jit(); add({ t, user: u, ip: ofc(u), loc: fa.home[u], app: 'Web mail', result: 'Success (MFA)', kind: 'd-home' }); add({ t: t + n.int(20, 40) * MIN + jit(), user: u, ip: vpnIp, loc: 'Frankfurt, DE', app: 'File storage', result: 'Success (MFA)', kind: 'vpn' }); }
  if (fa.decoys.includes('proxy')) { const u = dUser.proxy; const t = t0 + n.int(-50, 30) * MIN + jit(); add({ t, user: u, ip: ofc(u), loc: fa.home[u], app: 'Chat', result: 'Success (MFA)', kind: 'd-home' }); add({ t: t + n.int(15, 40) * MIN + jit(), user: u, ip: proxyIp, loc: 'Singapore, SG', app: 'Web mail', result: 'Success (MFA)', kind: 'proxy' }); }
  if (fa.decoys.includes('travel')) { const u = dUser.travel; const t = t0 + n.int(-60, 20) * MIN + jit(); add({ t, user: u, ip: tokyoIp, loc: 'Tokyo, JP', app: 'Web mail', result: 'Success (MFA)', kind: 'travel' }); add({ t: t + n.int(20, 50) * MIN + jit(), user: u, ip: ofc(u), loc: fa.home[u], app: 'Sync client (desktop)', result: 'Success (token refresh)', kind: 'd-sync' }); }
  // A blocked password spray from far away (no success) and a mistyped MFA prompt at the office: near-misses of the takeover.
  const sprayed = n.sample(U.map((_, i) => i).filter((i) => i !== v && i !== fa.dUser.travel), level === 1 ? 2 : 3);
  const tsp = t0 + n.int(-150, -40) * MIN;
  sprayed.forEach((u, i) => add({ t: tsp + i * n.int(5, 30) * SEC, user: u, ip: sprayIp, loc: sprayLoc, app: 'Web mail', result: 'Failure (bad password)', kind: 'spray' }));
  const tf = t0 + n.int(-30, 90) * MIN + jit();
  add({ t: tf, user: fa.fat, ip: ofc(fa.fat), loc: fa.home[fa.fat], app: 'Chat', result: 'MFA denied', kind: 'fat' });
  add({ t: tf + n.int(20, 50) * SEC, user: fa.fat, ip: ofc(fa.fat), loc: fa.home[fa.fat], app: 'Chat', result: 'Success (MFA)', kind: 'fat' });
  const target = level === 1 ? n.int(18, 23) : level === 2 ? n.int(38, 46) : n.int(58, 68);
  // Ordinary office sign-ins; the travelling user only signs in from Tokyo or through the home sync client.
  const quiet = U.map((_, i) => i).filter((i) => !(fa.decoys.includes('travel') && i === dUser.travel));
  while (S.length < target) { const u = n.pick(quiet); add({ t: t0 + n.int(-180, 180) * MIN + jit(), user: u, ip: ofc(u), loc: fa.home[u], app: n.pick(['Web mail', 'Chat', 'File storage', 'Calendar']), result: 'Success (MFA)', kind: 'noise' }); }
  S.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A = { id: '', kind: 'table' as const, title: 'Cloud sign-in log (UTC)', source: 'Identity provider sign-in export',
    lines: table(['time', 'user', 'ip', 'location', 'app', 'result'], S.map((x) => [iso(x.t), U[x.user], x.ip, x.loc, x.app, x.result])) };
  const aL = (pred: (x: S) => boolean) => S.flatMap((x, i) => (pred(x) ? [i + 3] : []));

  // Tenant audit log (every user): the attacker's changes among ordinary admin and user activity.
  const PT: Record<Persist, string> = {
    rule: `New inbox rule: forward all mail to relay@${fa.ext}`,
    mfa: 'Registered a new MFA authenticator device',
    key: 'Created an API access key for the account',
    oauth: `Granted consent to ${fa.bad} with mail read access`,
  };
  const Au: Au[] = [];
  let s2 = 0;
  const addB = (x: Omit<Au, 'seq'>) => Au.push({ ...x, seq: s2++ });
  for (const a of n.sample(NORMAL_ACTS, 2)) addB({ t: t0 + n.int(2, 25) * MIN + jit(), user: v, ip: ofc(v), act: a, kind: 'normal' });
  addB({ t: t0 - n.int(60, 600) * MIN, user: v, ip: ofc(v), act: `Granted consent to ${fa.apps[0]} with calendar access`, kind: 'legit-app' });
  fa.persist.forEach((p, i) => addB({ t: tOk + (i + 1) * n.int(2, 6) * MIN + jit(), user: v, ip: atkIp, act: PT[p], kind: p }));
  addB({ t: tOk + 30 * MIN + jit(), user: v, ip: atkIp, act: 'Searched mailbox for "invoice" and "payment"', kind: 'search' });
  // Others: a new phone registered at the office, consents to approved apps, an internal rule.
  const others = U.map((_, i) => i).filter((i) => i !== v);
  const otherActs = [
    (u: number) => ({ ip: ofc(u), act: 'Registered a new MFA authenticator device', kind: 'o-mfa' }),
    (u: number) => ({ ip: ofc(u), act: `Granted consent to ${n.pick(fa.apps)} with ${n.pick(['calendar', 'files', 'profile'])} access`, kind: 'o-app' }),
    (u: number) => ({ ip: ofc(u), act: 'New inbox rule: move newsletters to a folder', kind: 'o-rule' }),
    (u: number) => ({ ip: ofc(u), act: n.pick(NORMAL_ACTS), kind: 'o-normal' }),
    (u: number) => ({ ip: ofc(u), act: n.pick(NORMAL_ACTS), kind: 'o-normal' }),
  ];
  const nB = level === 1 ? n.int(14, 17) : level === 2 ? n.int(18, 22) : n.int(22, 26);
  while (Au.length < nB) { const u = n.pick(others.filter((x) => !(fa.decoys.includes('travel') && x === dUser.travel))); addB({ t: t0 + n.int(-200, 200) * MIN + jit(), user: u, ...n.pick(otherActs)(u) }); }
  Au.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const B = { id: '', kind: 'table' as const, title: fa.offset ? 'Tenant audit log (tenant local time, offset shown)' : 'Tenant audit log (UTC)', source: 'Cloud tenant audit log',
    lines: table(['time', 'user', 'ip', 'action'], Au.map((x) => [iso(x.t, fa.offset), U[x.user], x.ip, x.act])) };
  const bL = (pred: (x: Au) => boolean) => Au.flatMap((x, i) => (pred(x) ? [i + 3] : []));

  // Identity register (reference).
  const evDay = day(t0);
  const loaded = gapK ? day(t0 - n.int(3, 6) * 86_400_000) : day(t0 + n.int(1, 4) * 86_400_000);
  const ordRef: string[][] = [
    [vpnIp, 'Egress', 'Corporate VPN egress (Frankfurt, DE)'],
    [proxyIp, 'Egress', 'Cloud security proxy egress (Singapore, SG)'],
    ...HOMES.map((h) => [fa.officeIp[h], 'Office', `${h.split(',')[0]} office network`]),
    ...U.map((u, i) => [u, 'User', `Works from the ${fa.home[i].split(',')[0]} office`]).sort((x, y) => (x[0] < y[0] ? -1 : 1)),
    ...(fa.decoys.includes('travel') && !gapK ? [[U[dUser.travel], 'Travel', `Approved trip to Tokyo, ${day(t0 - 2 * 86_400_000)} to ${day(t0 + 3 * 86_400_000)}; home desktop runs the sync client`]] : []),
    ['Travel approvals', 'Note', `Approvals loaded through ${loaded}`],
    ...fa.apps.map((a) => [a, 'Approved app', 'Third-party app approved by IT']),
  ];
  const R = referenceExhibit({ id: '', title: 'Identity register: egress points, offices, approved travel and apps', source: 'Network, HR and IT records', columns: ['Item', 'Type', 'Note'], rows: ordRef });
  const arts = [A, B, R];
  arts.forEach((a, i) => { a.id = 'ABC'[i]; });
  const RI = R.id;
  const rL = (item: string) => { const i = ordRef.findIndex((x) => x[0] === item); return i < 0 ? [] : [i + 3]; };
  const tag = { topic: 'ir' as const };
  const tasks: Task[] = [];
  const pickOpts = (key: Opt, rest: Opt[]) => o.shuffle([key, ...o.shuffle(rest)].slice(0, nOpts));
  const victim = U[v];
  const F = U[fa.flagged];
  const fDecoy = (Object.keys(dUser) as Decoy[]).find((d) => dUser[d] === fa.flagged && fa.decoys.includes(d));
  const dist = Math.round(km(fa.home[v], fa.far) / 100) * 100;
  const gapMin = Math.round((tOk - t0) / MIN);
  const explain: Record<Decoy, string> = { vpn: `${vpnIp} is the corporate VPN egress`, proxy: `${proxyIp} is the cloud security proxy egress`, travel: `the trip to Tokyo is approved and the home sign-in is the desktop sync client` };

  // 1. the flagged alert (anchor)
  const vKey: keyof typeof VERDICT = benign ? 'benign' : gapK ? 'unknown' : 'comp';
  const vWhy: Record<keyof typeof VERDICT, string> = {
    comp: vKey === 'comp' ? `Correct: ${F} signs in from ${fa.home[v]} and then from ${fa.far}, about ${dist} km away ${gapMin} minutes later, after ${fa.denies} denied pushes; nothing in Exhibit ${RI} explains ${atkIp}.` : benign ? `Violates BN-3: ${explain[fDecoy!]} (Exhibit ${RI}).` : `No pushes were denied, and the pattern fits a trip; it cannot be called a takeover until the trip is checked (AN-1).`,
    benign: vKey === 'benign' ? `Correct (BN-1, BN-3): ${explain[fDecoy!]} in Exhibit ${RI}.` : gapK ? `No approval for ${F}’s trip is in Exhibit ${RI}: approvals are loaded only through ${loaded}, before this week.` : `${atkIp} and ${fa.far} appear nowhere in Exhibit ${RI}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${F}’s Tokyo sign-in and home sync refresh fit a trip, but approvals are loaded only through ${loaded}, so Exhibit ${RI} cannot confirm or rule it out.` : `Approvals are loaded through ${loaded}, after these sign-ins, so the register is complete for them.`,
    any: 'Violates BN-3: egress points and sync clients produce exactly that pattern without any takeover.',
    mfa: 'An approved push proves only that someone tapped Approve; MFA fatigue gets exactly that from the real user.',
    vpn: `Only ${vpnIp} and ${proxyIp} are egress points in Exhibit ${RI}; other addresses are not.`,
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', RI], concept: 'impossible-travel', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-2'] : ['BN-3'],
    prompt: `The identity provider raised an impossible-travel alert for ${F}. Does that alert hold up?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as (keyof typeof VERDICT)[]).filter((x) => x !== vKey).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] }))), correct: `v-${vKey}`,
    reason: benign ? `${F}’s second location is explained: ${explain[fDecoy!]} (Exhibit ${RI}). The alert is a false positive.`
      : gapK ? `${F} signs in from Tokyo while the home desktop refreshes its sync token: that is what an approved trip looks like, and also what a stolen session would look like. Exhibit ${RI} has approvals only through ${loaded}, so the trip can be neither confirmed nor ruled out from these exhibits.`
        : `About ${dist} km in ${gapMin} minutes is far faster than any flight, ${atkIp} is no egress point in Exhibit ${RI}, and ${fa.denies} denied pushes before the approval point to MFA fatigue.`,
    takeaway: 'An impossible-travel alert holds up only when no egress point or confirmed trip explains it.',
    hints: [`Pair ${F}’s consecutive sign-ins and compare distance with time.`, `What does Exhibit ${RI} say about those addresses and about travel?`],
    evidence: [ev('A', aL((x) => x.user === fa.flagged && ['attack', 'vpn', 'proxy', 'travel', 'd-sync'].includes(x.kind))), ev(RI, benign ? (fDecoy === 'travel' ? rL(F) : rL(fDecoy === 'vpn' ? vpnIp : proxyIp)) : rL('Travel approvals'))],
    plausible: benign ? ['v-any', 'v-comp'] : gapK ? ['v-comp', 'v-benign'] : ['v-mfa', 'v-vpn'] }, o));

  // 2. how to settle the unconfirmed trip (L3 gap)
  if (gapK) {
    const G: Opt[] = [
      { id: 'g-travel', text: `Confirm ${F}’s trip with the travel desk before deciding`, why: 'Correct (AN-2): the travel desk is an independent record of the same fact, and it does not go through the account in question.' },
      { id: 'g-comp', text: `Treat ${F} as taken over, since the register lists no trip`, why: `Violates AN-1: approvals are loaded only through ${loaded}; a missing entry is a gap, not evidence.` },
      { id: 'g-close', text: `Close the alert, since the home sync client proves ${F} is genuine`, why: 'A sync client keeps refreshing at home whether or not the Tokyo sign-in is genuine.' },
      { id: 'g-mail', text: `Ask ${F} by replying to the alert email whether it was them`, why: 'If the account is taken over, the attacker reads that email and answers it; ask out of band.' },
      { id: 'g-wipe', text: `Delete ${F}’s mailbox and rebuild the account from scratch`, why: 'Destroys evidence and disrupts the user before anything is known.' },
      { id: 'g-wait', text: `Wait for next week’s travel export before looking again`, why: 'If this is a takeover, a week of access is far too long; the travel desk can answer now.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the team settle the alert for ${F}?`,
      options: o.shuffle(G), correct: 'g-travel',
      reason: `Exhibit ${RI} holds travel approvals only through ${loaded}, so it cannot show whether ${F} is in Tokyo. The travel desk recorded the same fact independently and can be asked without going through ${F}’s mailbox.`,
      takeaway: 'Fill a records gap from an independent source, out of band.',
      hints: [`How far do the travel approvals in Exhibit ${RI} run?`, 'Who else would know about the trip, without using the account?'],
      evidence: [ev('A', aL((x) => x.user === fa.flagged && (x.kind === 'travel' || x.kind === 'd-sync'))), ev(RI, rL('Travel approvals'))], plausible: ['g-comp', 'g-mail'] }, o));
  }

  // 3. other alerts that are explained (multi)
  const keepD = fa.decoys.filter((d) => dUser[d] !== fa.flagged);
  const shownD = kind === 'plain' ? keepD.slice(0, keepD.length - 1) : keepD;
  const dText: Record<Decoy, string> = { vpn: `${U[dUser.vpn]}: sign-in from Frankfurt, DE`, proxy: `${U[dUser.proxy]}: sign-in from Singapore, SG`, travel: `${U[dUser.travel]}: sign-in from Tokyo, JP` };
  const spU = sprayed[0];
  const wrongs: Opt[] = [
    ...(fa.flagged !== v ? [{ id: 'b-victim', text: `${victim}: sign-in from ${fa.far}`, why: `Nothing in Exhibit ${RI} explains ${atkIp} or ${fa.far}.` }] : []),
    { id: 'b-spray', text: `${U[spU]}: sign-in from ${sprayLoc}`, why: `Nothing in Exhibit ${RI} explains ${sprayIp}; the attempts failed, but they are not explained.` },
    ...U.map((u, i) => i).filter((i) => i !== v && i !== fa.flagged && i !== spU && !fa.decoys.some((d) => dUser[d] === i)).slice(0, 3).map((i, k) => ({ id: `b-ph${k}`, text: `${U[i]}: sign-in from ${PHANTOMS[k]}`, why: `Nothing in Exhibit ${RI} explains ${PHANTOMS[k]} for ${U[i]}, and Exhibit A shows no such sign-in.` })),
  ];
  const bOpts = [...shownD.map((d) => ({ id: `b-${d}`, text: dText[d], why: `Correct: ${explain[d]} (Exhibit ${RI}).` })), ...wrongs].slice(0, nOpts);
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', RI], concept: 'false-positive-triage', rules: ['BN-1', 'BN-3'],
    prompt: `The impossible-travel rule also fired on other users. Which of these alerts are explained? Select ${shownD.length}.`,
    options: o.shuffle(bOpts), correct: shownD.map((d) => `b-${d}`),
    reason: 'VPN and proxy egress points move a user’s apparent location, and sync clients keep signing in from home while the user travels. Documented egress and approved travel explain those alerts; an address the register does not list explains nothing, even if the sign-in failed.',
    takeaway: 'Check egress points and approved travel before calling impossible travel.',
    hints: [`Look up each address in Exhibit ${RI}.`, 'Check the app column for a travelling user.'],
    evidence: [ev('A', aL((x) => shownD.some((d) => dUser[d] === x.user) && ['vpn', 'proxy', 'travel'].includes(x.kind))), ev(RI, shownD.flatMap((d) => (d === 'travel' ? rL(U[dUser.travel]) : rL(d === 'vpn' ? vpnIp : proxyIp))))],
    plausible: ['b-spray'] }, o));

  // 4. first attacker access
  const deny0 = S.find((x) => x.kind === 'deny')!;
  const attack = S.find((x) => x.kind === 'attack')!;
  const home = S.find((x) => x.kind === 'victim-home')!;
  const lab = (x: S) => `${iso(x.t).slice(11, 19)} from ${x.ip}`;
  const dRow = S.find((x) => ['vpn', 'proxy', 'travel'].includes(x.kind))!;
  const spRow = S.find((x) => x.kind === 'spray')!;
  const fatRow = S.filter((x) => x.kind === 'fat')[1];
  const lastDeny = [...S].reverse().find((x) => x.kind === 'deny')!;
  const fOpts: Opt[] = [
    { id: 'f-attack', text: lab(attack), why: 'Correct: the first success from the remote address, right after the run of MFA denials.' },
    { id: 'f-deny', text: lab(deny0), why: 'This attempt was denied at MFA, so it did not give access.' },
    { id: 'f-home', text: lab(home), why: `This is ${victim}’s own sign-in from the ${fa.home[v].split(',')[0]} office.` },
    { id: 'f-decoy', text: lab(dRow), why: `This sign-in belongs to ${U[dRow.user]}, and Exhibit ${RI} explains it.` },
    { id: 'f-spray', text: lab(spRow), why: 'A failed password attempt from the spray: no access at all.' },
    { id: 'f-last', text: lab(lastDeny), why: 'The last denial: still no access until the next push was approved.' },
    { id: 'f-fat', text: lab(fatRow), why: `${U[fa.fat]} mistyped one prompt at the office and then signed in normally.` },
  ];
  tasks.push(single({ ...tag, id: 'first', exhibitRefs: ['A'], concept: 'impossible-travel', prompt: 'Which sign-in is the attacker’s first successful access to the account that was taken over?',
    options: pickOpts(fOpts[0], fOpts.slice(1)), correct: 'f-attack',
    reason: 'The attacker tried repeatedly until the user approved a push. Scoping starts at the first successful sign-in from the attacker’s address, which is when access began.',
    takeaway: 'Scope from the first successful unauthorized sign-in.',
    hints: ['Look for the change from denied to success on the same address.', 'Denied and failed attempts gave no access.'],
    evidence: [ev('A', [...aL((x) => x === deny0 || x === attack)])], plausible: ['f-last', 'f-deny'] }, o));

  // 5. what to reverse (multi)
  const allP: Persist[] = ['rule', 'mfa', 'key', 'oauth'];
  // Options describe each change in the analyst's words (none quotes a log line), so only the evidence tells them apart.
  const OT: Record<Persist | 'legit', string> = {
    rule: 'An inbox rule forwarding all mail outside the company',
    mfa: 'A new MFA authenticator device registered on it',
    key: 'A new API access key created for the account',
    oauth: 'Consent granted to an unapproved app to read mail',
    legit: 'Consent granted to an approved app to read the calendar',
  };
  tasks.push(multi({ ...tag, id: 'eradicate', exhibitRefs: ['B', RI], concept: 'containment-vs-eradication', rules: ['IR-2'],
    prompt: `Which changes on the account that was taken over must be reversed during eradication? Select ${fa.persist.length}.`,
    options: [
      ...fa.persist.map((p) => ({ id: `p-${p}`, text: OT[p], why: `Correct: made from the attacker’s address ${atkIp}; it ${p === 'rule' ? 'keeps leaking mail' : p === 'mfa' ? 'lets the attacker pass MFA again' : p === 'key' ? 'gives access without the password' : `lets ${fa.bad}, which Exhibit ${RI} does not approve, read mail without the password`}.` })),
      ...allP.filter((p) => !fa.persist.includes(p)).map((p) => ({ id: `p-${p}`, text: OT[p], why: `Exhibit B shows no ${({ rule: 'forwarding rule', mfa: 'new MFA device', key: 'new API key', oauth: 'consent to an unapproved app' } as Record<Persist, string>)[p]} on ${victim}’s account, so there is nothing to reverse.` })),
      { id: 'p-legit', text: OT.legit, why: `${victim} granted it from the office network before the attack, and ${fa.apps[0]} is approved in Exhibit ${RI}.` },
    ], correct: fa.persist.map((p) => `p-${p}`),
    reason: 'A password reset alone does not remove what the attacker added. Rules, registered MFA devices, keys and app consents each keep access or data flowing, so each change made from the attacker’s address must be removed; the user’s own earlier consent to an approved app stays.',
    takeaway: 'Reset the password and remove every persistence the attacker added.',
    hints: [`Filter Exhibit B by the compromised account and the attacker’s address ${atkIp}.`, `Which apps does Exhibit ${RI} approve?`],
    evidence: [ev('B', bL((x) => allP.includes(x.kind as Persist) || x.kind === 'legit-app')), ev(RI, rL(fa.apps[0]))], plausible: ['p-legit'] }, o));

  // 6. response order
  const steps = lifecycleOrder(['memory', 'disable-account', 'remove-persist', 'restore', 'lessons']);
  const st: Record<string, string> = { memory: 'Export the compromised account’s sign-in and audit logs', 'disable-account': 'Revoke all sessions, reset the password and block sign-in', 'remove-persist': 'Remove everything the attacker added to the account', restore: 'Re-enable the account with new MFA and watch it', lessons: 'Review push-MFA approvals and update the policy' };
  tasks.push(ordering({ ...tag, id: 'order', exhibitRefs: ['A', 'B'], concept: 'ir-lifecycle', prompt: 'The attacker still holds a valid session, and revoking it changes nothing in the sign-in or audit logs. Put the response steps in order.', rules: ['IR-4', 'IR-3', 'IR-2', 'IR-6'],
    items: steps.map((s, i) => ({ id: `o-${s}`, text: st[s], why: `Step ${i + 1}: ${({ 'disable-account': 'contain: cut the attacker’s sessions now (IR-4)', memory: 'preserve the logs before remediation adds noise or they age out', 'remove-persist': 'eradicate the persistence (IR-2)', restore: 'recover the account once it is clean', lessons: 'lessons learned last (IR-6)' } as Record<string, string>)[s]}.` })),
    correctOrder: steps.map((s) => `o-${s}`),
    reason: 'The attacker is active, so revoking sessions and blocking sign-in come first; that changes no log entries. Export the logs next, before remediation adds noise or they age out, then remove persistence, restore the account and improve the process.',
    takeaway: 'Contain, preserve, eradicate, recover, learn.',
    hints: ['Does cutting the attacker’s sessions destroy any evidence?', 'Re-enabling before removing persistence lets the attacker back in.'],
    evidence: [ev('B', bL((x) => x.ip === atkIp).slice(0, 1))] }, o));

  // 7. the attacker's goal
  const search = Au.find((x) => x.kind === 'search')!;
  tasks.push(single({ ...tag, id: 'goal', exhibitRefs: ['B'], concept: 'impossible-travel', prompt: 'What does the attacker’s activity in the tenant audit log point to?',
    options: pickOpts(GOAL[0], GOAL.slice(1)), correct: 'gl-bec',
    reason: `From ${atkIp} the attacker searched the mailbox for “invoice” and “payment”${fa.persist.includes('rule') ? ' and set a rule forwarding all mail outside' : ''}: preparation for business email compromise, redirecting payments to the attacker.`,
    takeaway: 'Searches for invoices and payments in a taken-over mailbox mean payment fraud.',
    hints: [`What did ${atkIp} search for?`, 'Which goal needs only mail access?'],
    evidence: [ev('B', bL((x) => x === search))], plausible: ['gl-creds'] }, o));

  // 8. preventive control
  const CTRL: Opt[] = [
    { id: 'c-fido', text: 'Phishing-resistant MFA (FIDO2 keys)', why: 'Correct: there is no push to approve, and the key will not authenticate to a site or session the user did not start.' },
    { id: 'c-expiry', text: 'Shorter password expiry for all users', why: 'The attacker already had the password; expiry would not have stopped the approved push.' },
    { id: 'c-geo', text: 'Block sign-ins from every country except the home office’s', why: `It would break the travel and egress points in Exhibit ${RI}, and attackers can use local addresses.` },
    { id: 'c-logs', text: 'Keep sign-in logs for longer than 90 days', why: 'Longer retention helps investigations but prevents nothing.' },
    { id: 'c-lockout', text: 'Lock accounts after five failed password attempts', why: 'The attacker’s password was right; only MFA prompts were denied, and a lockout counts password failures.' },
    { id: 'c-report', text: 'Send each user a weekly report of their sign-ins', why: 'A report after the fact detects at best; it would not have stopped the sign-in.' },
  ];
  tasks.push(single({ ...tag, id: 'control', exhibitRefs: ['A', RI], concept: 'impossible-travel', prompt: `Which control would most directly have stopped the takeover without blocking the travel and egress points documented in Exhibit ${RI}?`,
    options: pickOpts(CTRL[0], CTRL.slice(1)), correct: 'c-fido',
    reason: 'The repeated denials then an approval show MFA fatigue. Phishing-resistant MFA removes the blind push approval that let the attacker in, and it does not depend on where the user is.',
    takeaway: 'MFA fatigue is beaten by phishing-resistant MFA.',
    hints: ['How did the attacker get past MFA?', 'Which option removes that weakness without geography?'],
    evidence: [ev('A', aL((x) => x === attack)), ev(RI, [...rL(vpnIp), ...rL(proxyIp)])], plausible: ['c-geo'] }, o));

  const order = level === 1 ? ['verdict', 'benign', 'first', 'eradicate', 'control', 'goal']
    : level === 2 ? ['verdict', 'benign', 'eradicate', 'first', 'order', 'control', 'goal']
      : gapK ? ['verdict', 'gap', 'benign', 'eradicate', 'first', 'control', 'order'] : ['verdict', 'benign', 'eradicate', 'control', 'first', 'order'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'ir-cloud', title: ph.pick(['Cloud account takeover', 'Impossible travel investigation', 'Suspicious sign-ins after MFA prompts', 'Mailbox compromise response']),
    intro: ph.pick([`The identity provider raised several impossible-travel alerts this morning, including one for ${F}.`, `The SOC escalated an impossible-travel alert for ${F} along with the sign-in and audit exports.`, `Overnight the identity provider flagged ${F} for impossible travel; the queue holds other alerts too.`]),
    context: ph.pick([`${fa.org} uses push-notification MFA for all cloud apps.`, `${fa.org} routes some traffic through a VPN and a cloud security proxy abroad.`, `${fa.org} has staff in several offices and some on travel this week.`]),
    variant: `far-${fa.far.split(',')[0].toLowerCase().replace(/ /g, '')}-${kind}`, artifacts: arts, tasks: ordered,
    walkthrough: [
      { text: 'Pair each user’s consecutive sign-ins and check distance against time.', evidenceRefs: [ev('A', aL((x) => x.kind === 'victim-home' || x.kind === 'attack'))] },
      { text: `Rule out documented egress points and approved travel with Exhibit ${RI}; note how far its travel approvals run (${loaded}, events on ${evDay}).` },
      { text: `${victim}: MFA denials then an approved push from ${atkIp} in ${fa.far}.`, evidenceRefs: [ev('A', aL((x) => x === deny0 || x === attack))] },
      { text: benign ? `${F}’s alert is explained by the register: a false positive.` : gapK ? `${F}’s trip is not in the register’s loaded approvals: confirm it with the travel desk.` : `${F}’s alert is the takeover.` },
      { text: `In Exhibit B, everything from ${atkIp} on ${victim}’s account must be reversed.`, evidenceRefs: [ev('B', bL((x) => x.ip === atkIp))] },
      { text: 'Candidates lose points by flagging VPN or proxy egress, by trusting a register that stops before the event, or by resetting the password without removing persistence.' },
    ],
    meta: { falsePositives: level === 1 ? 1 : level === 2 ? 2 : 3, mixedFormat: fa.offset !== 0, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${F}’s impossible-travel alert is explained by the identity register: a false positive.` : undefined },
    fingerprint: ['ir-cloud', victim, atkIp, fa.far, kind, F],
  };
}

/* ---------- independent solver: reads the exhibit text and the rule table only ---------- */
function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const head = (a: { lines: readonly string[] }) => cells(a.lines[0] ?? '');
  const A = seg.artifacts.find((a) => head(a).includes('location'));
  const B = seg.artifacts.find((a) => head(a).includes('action'));
  const R = seg.artifacts.find((a) => head(a).includes('Note') && head(a).includes('Type'));
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const reg = R.lines.slice(2).map(cells);
  if (!reg.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const rows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0])!, user: c[1], ip: c[2], loc: c[3], app: c[4], result: c[5] }));
  const egress = new Set(reg.filter((c) => c[1] === 'Egress').map((c) => c[0]));
  const loaded = /loaded through (\d{4}-\d\d-\d\d)/.exec(reg.find((c) => c[0] === 'Travel approvals')?.[2] ?? '')?.[1] ?? '';
  const trips = new Map(reg.filter((c) => c[1] === 'Travel').map((c) => { const m = /trip to (\S+), (\S+) to (\S+);/.exec(c[2]); return [c[0], m ? { city: m[1], from: m[2], to: m[3] } : undefined]; }));
  const approvedApps = new Set(reg.filter((c) => c[1] === 'Approved app').map((c) => c[0]));
  const ok = rows.filter((x) => x.result.startsWith('Success'));
  /** Unexplained impossible-travel pairs per user: 'explained', 'unknown' (a trip the register cannot cover) or the far row. */
  const judge = (u: string): 'none' | 'explained' | 'unknown' | 'unexplained' => {
    const xs = ok.filter((x) => x.user === u);
    let out: 'none' | 'explained' | 'unknown' | 'unexplained' = 'none';
    for (let i = 1; i < xs.length; i++) {
      const hours = (xs[i].t - xs[i - 1].t) / 3600_000;
      if (xs[i].loc === xs[i - 1].loc || km(xs[i].loc, xs[i - 1].loc) / Math.max(hours, 0.01) < 900) continue;
      if (egress.has(xs[i].ip) || egress.has(xs[i - 1].ip)) { if (out === 'none') out = 'explained'; continue; }
      const far = xs[i].app.startsWith('Sync client') ? xs[i - 1] : xs[i];
      const near = far === xs[i] ? xs[i - 1] : xs[i];
      const d = iso(far.t).slice(0, 10);
      const trip = trips.get(u);
      if (near.app.startsWith('Sync client') && trip && far.loc.startsWith(trip.city) && d >= trip.from && d <= trip.to) { if (out === 'none') out = 'explained'; continue; }
      if (near.app.startsWith('Sync client') && !trip && loaded && d > loaded) { out = out === 'unexplained' ? out : 'unknown'; continue; }
      out = 'unexplained';
    }
    return out;
  };
  const users = [...new Set(rows.map((x) => x.user))];
  // The takeover: denied pushes then an approved push from the same unexplained address.
  const taken = users.filter((u) => judge(u) === 'unexplained' && rows.some((x) => x.user === u && x.result === 'MFA denied' && rows.some((y) => y.user === u && y.ip === x.ip && y.result === 'Success (MFA push approved)')));
  if (taken.length !== 1) return { keys, problems: [`expected one takeover, found ${taken.length}`] };
  const victim = taken[0];
  const atk = rows.find((x) => x.user === victim && x.result === 'Success (MFA push approved)')!;
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = task.options.find((x) => x.text === text); if (op) keys[id] = { ids: [op.id] }; else problems.push(`${id}: no option "${text}"`); };
  const vt = t('verdict');
  const F = vt ? /alert for (\S+)\. Does/.exec(vt.prompt)?.[1] ?? '' : '';
  if (vt) { const j = judge(F); byText('verdict', F === victim ? VERDICT.comp : j === 'unknown' ? VERDICT.unknown : j === 'explained' ? VERDICT.benign : '?'); }
  const gp = t('gap');
  if (gp) { const op = gp.options.filter((x) => /travel desk/.test(x.text) && /^Confirm/.test(x.text)); if (judge(F) === 'unknown' && op.length === 1) keys.gap = { ids: [op[0].id] }; else problems.push('gap: trip is not unknown'); }
  const be = t('benign');
  if (be) keys.benign = { ids: be.options.filter((op) => { const [u, rest] = op.text.split(': '); if (judge(u) !== 'explained') return false; const mine = ok.filter((x) => x.user === u); const loc = /from (.+)$/.exec(rest)?.[1]; return mine.some((x) => x.loc === loc && (egress.has(x.ip) || (trips.get(u)?.city === loc.split(',')[0]))); }).map((op) => op.id) };
  const fi = t('first'); if (fi) byText('first', `${iso(atk.t).slice(11, 19)} from ${atk.ip}`);
  const audit = B.lines.slice(2).map(cells).map((c) => ({ user: c[1], ip: c[2], act: c[3] }));
  const er = t('eradicate');
  if (er) {
    // Each option names a kind of change; it is reversed when the attacker's address made that change on the account.
    const KIND: [RegExp, (act: string) => boolean][] = [
      [/^An inbox rule forwarding all mail outside/, (a) => /^New inbox rule: forward all mail to \S+@/.test(a)],
      [/^A new MFA authenticator device/, (a) => a === 'Registered a new MFA authenticator device'],
      [/^A new API access key/, (a) => a === 'Created an API access key for the account'],
      [/^Consent granted to an unapproved app/, (a) => { const m = /^Granted consent to (.+) with/.exec(a); return !!m && !approvedApps.has(m[1]); }],
      [/^Consent granted to an approved app/, (a) => { const m = /^Granted consent to (.+) with/.exec(a); return !!m && approvedApps.has(m[1]); }],
    ];
    keys.eradicate = { ids: er.options.filter((op) => { const k = KIND.find(([re]) => re.test(op.text)); if (!k) { problems.push(`eradicate: cannot read "${op.text}"`); return false; } return audit.some((x) => x.user === victim && x.ip === atk.ip && k[1](x.act)); }).map((op) => op.id) };
  }
  const od = t('order');
  // Read each step's wording as an IR action and apply the lifecycle order (contain, preserve, eradicate, recover, learn).
  if (od) { const steps = od.options.map((op) => ({ id: op.id, a: classifyAction(op.text) })); if (steps.some((s) => !s.a)) problems.push('unreadable response step wording'); else keys.order = { ids: lifecycleOrder(steps.map((s) => s.a as ActionId)).map((a) => steps.find((s) => s.a === a)!.id) }; }
  // Searching a taken-over mailbox for invoices and payments is business email compromise.
  const gl = t('goal');
  if (gl) { const bec = audit.some((x) => x.ip === atk.ip && /invoice/.test(x.act) && /payment/.test(x.act)); const op = gl.options.filter((x) => /^Payment fraud/.test(x.text)); if (bec && op.length === 1) keys.goal = { ids: [op[0].id] }; else problems.push('goal: no payment-fraud reading'); }
  // The sign-in was let through by an approved push (MFA fatigue): only a phishing-resistant factor removes the push.
  const co = t('control'); if (co) keys.control = { ids: co.options.filter((op) => /phishing-resistant MFA/i.test(op.text)).map((op) => op.id) };
  return { keys, problems };
}

export const cloudAccount: PbqTemplate<Facts> = {
  id: 'ir-cloud', version: 10, topic: 'ir', domain: 'Incident Response and Management', name: 'Cloud account takeover and impossible travel',
  concepts: ['impossible-travel', 'false-positive-triage', 'collection-gap', 'containment-vs-eradication', 'ir-lifecycle'],
  variants: ['far-sydney-plain', 'far-saopaulo-plain', 'far-lagos-plain', 'far-mumbai-plain', 'far-sydney-benign', 'far-lagos-gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
