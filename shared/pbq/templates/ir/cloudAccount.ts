/**
 * IR 2: compromised cloud account. Sign-in log with impossible travel after MFA push fatigue, among documented
 * look-alikes (VPN egress, a cloud proxy, approved travel with a home sync client), then the account's audit log:
 * what the attacker changed, the response order and the control that would have prevented it.
 */
import { DIFFICULTY, LEGACY_LOG_CAP } from '../../difficulty';
import { cells } from '../../engines/log';
import { DOC_NETS, EXT_DOMAINS, distinct, username } from '../../engines/pools';
import { drawBaseTime, iso, parseIso, MIN, SEC } from '../../engines/time';
import { classifyAction, lifecycleOrder, type ActionId } from '../../rules/ir';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, multi, ordering, single } from '../helpers';

/** City, latitude, longitude (for the impossible-travel speed check). */
export const CITIES: Record<string, [number, number]> = {
  'London, GB': [51.5, -0.1], 'Chicago, US': [41.9, -87.6], 'Toronto, CA': [43.7, -79.4], 'Sydney, AU': [-33.9, 151.2], 'Singapore, SG': [1.35, 103.8],
  'Frankfurt, DE': [50.1, 8.7], 'Sao Paulo, BR': [-23.5, -46.6], 'Lagos, NG': [6.5, 3.4], 'Mumbai, IN': [19.1, 72.9], 'Tokyo, JP': [35.7, 139.7], 'Madrid, ES': [40.4, -3.7],
};
export function km(a: string, b: string): number {
  const [la1, lo1] = CITIES[a].map((x) => (x * Math.PI) / 180); const [la2, lo2] = CITIES[b].map((x) => (x * Math.PI) / 180);
  const h = Math.sin((la2 - la1) / 2) ** 2 + Math.cos(la1) * Math.cos(la2) * Math.sin((lo2 - lo1) / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.sqrt(h));
}
const HOMES = ['London, GB', 'Chicago, US', 'Toronto, CA', 'Madrid, ES'];
/** Cities used only in unexplained distractor alerts: never a home, egress, travel or attacker location. */
const PHANTOM_CITY: Record<'vpn' | 'proxy' | 'travel', string> = { vpn: 'Nairobi, KE', proxy: 'Lima, PE', travel: 'Jakarta, ID' };
// Not Singapore: Exhibit C always lists the cloud proxy egress there (second audit E-2).
const FAR = ['Sydney, AU', 'Sao Paulo, BR', 'Lagos, NG', 'Mumbai, IN'];

type Decoy = 'vpn' | 'proxy' | 'travel';
type Persist = 'rule' | 'mfa' | 'key' | 'oauth';
const PERSIST_TEXT: Record<Persist, string> = {
  rule: 'New inbox rule: forward all mail to an external address',
  mfa: 'Registered a new MFA authenticator device',
  key: 'Created an API access key for the account',
  oauth: 'Granted consent to a third-party app with mail read access',
};
const NORMAL_ACTS = ['Viewed calendar', 'Opened a shared spreadsheet', 'Sent mail to a colleague', 'Joined a video meeting'];

interface Facts { users: string[]; home: string[]; victim: number; far: string; decoys: Decoy[]; persist: Persist[]; ips: string[]; base: number; offset: number; level: Level; org: string; ext: string; denies: number }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const net = f.pick(DOC_NETS);
  return {
    users: core ? [core.users[0].name, ...distinct(3, () => username(f))] : distinct(4, () => username(f)), home: f.shuffle(HOMES), victim: core ? 0 : f.int(0, 3), far: f.pick(FAR),
    decoys: f.sample<Decoy>(['vpn', 'proxy', 'travel'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]))), persist: f.sample<Persist>(['rule', 'mfa', 'key', 'oauth'], level === 1 ? 2 : 3),
    ips: distinct(8, () => `${net}.${f.int(2, 254)}`), base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120, -300, -240]) : 0, level,
    org: core?.org ?? f.pick(['Meridian Retail Group', 'Larkspur County Services', 'Northwind Health', 'Arcadia Software']), ext: f.pick(EXT_DOMAINS), denies: f.int(3, 6),
  };
}

interface S { t: number; seq: number; user: string; ip: string; loc: string; app: string; result: string; kind: string }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  /** Seconds within the minute, so minute-granular events do not all share the base time's seconds (a giveaway). */
  const jit = () => n.int(0, 59) * SEC;
  const k = DIFFICULTY[level];
  const S: S[] = [];
  let seq = 0;
  const v = fa.victim;
  const others = [0, 1, 2, 3].filter((i) => i !== v);
  const homeIp = (i: number) => fa.ips[i];
  const [vpnIp, proxyIp, atkIp] = [fa.ips[4], fa.ips[5], fa.ips[6]];
  const t0 = fa.base;
  // Victim: normal home sign-in, then MFA push denials and a success from far away.
  S.push({ t: t0, seq: seq++, user: fa.users[v], ip: homeIp(v), loc: fa.home[v], app: 'Web mail', result: 'Success (MFA)', kind: 'victim-home' });
  const ta = t0 + n.int(30, 80) * MIN;
  for (let i = 0; i < fa.denies; i++) S.push({ t: ta + i * n.int(20, 50) * SEC, seq: seq++, user: fa.users[v], ip: atkIp, loc: fa.far, app: 'Web mail', result: 'MFA denied', kind: 'deny' });
  const tOk = ta + (fa.denies + 1) * 45 * SEC;
  S.push({ t: tOk, seq: seq++, user: fa.users[v], ip: atkIp, loc: fa.far, app: 'Web mail', result: 'Success (MFA push approved)', kind: 'attack' });
  // Decoys.
  const dUser: Record<Decoy, number> = { vpn: others[0], proxy: others[1], travel: others[2] };
  if (fa.decoys.includes('vpn')) { const u = dUser.vpn; const t = t0 + n.int(-60, 20) * MIN + jit(); S.push({ t, seq: seq++, user: fa.users[u], ip: homeIp(u), loc: fa.home[u], app: 'Web mail', result: 'Success (MFA)', kind: 'd-home' }); S.push({ t: t + n.int(20, 40) * MIN + jit(), seq: seq++, user: fa.users[u], ip: vpnIp, loc: 'Frankfurt, DE', app: 'File storage', result: 'Success (MFA)', kind: 'vpn' }); }
  if (fa.decoys.includes('proxy')) { const u = dUser.proxy; const t = t0 + n.int(-50, 30) * MIN + jit(); S.push({ t, seq: seq++, user: fa.users[u], ip: homeIp(u), loc: fa.home[u], app: 'Chat', result: 'Success (MFA)', kind: 'd-home' }); S.push({ t: t + n.int(15, 40) * MIN + jit(), seq: seq++, user: fa.users[u], ip: proxyIp, loc: 'Singapore, SG', app: 'Web mail', result: 'Success (MFA)', kind: 'proxy' }); }
  if (fa.decoys.includes('travel')) { const u = dUser.travel; const t = t0 + n.int(-60, 20) * MIN + jit(); S.push({ t, seq: seq++, user: fa.users[u], ip: fa.ips[7], loc: 'Tokyo, JP', app: 'Web mail', result: 'Success (MFA)', kind: 'travel' }); S.push({ t: t + n.int(20, 50) * MIN + jit(), seq: seq++, user: fa.users[u], ip: homeIp(u), loc: fa.home[u], app: 'Sync client (desktop)', result: 'Success (token refresh)', kind: 'd-sync' }); }
  const nNoise = Math.max(2, Math.min(LEGACY_LOG_CAP[level] - S.length - 3, n.int(k.noise[0], k.noise[1])));
  const quiet = others.filter((x) => !fa.decoys.some((d) => dUser[d] === x));
  for (let i = 0; i < nNoise; i++) { const u = quiet.length ? n.pick(quiet) : n.pick(others.filter((x) => x !== dUser.travel)); S.push({ t: t0 + n.int(-90, 90) * MIN + jit(), seq: seq++, user: fa.users[u], ip: homeIp(u), loc: fa.home[u], app: n.pick(['Web mail', 'Chat', 'File storage']), result: 'Success (MFA)', kind: 'noise' }); }
  S.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A = { id: 'A', kind: 'table' as const, title: 'Cloud sign-in log (UTC)', source: 'Identity provider sign-in export',
    lines: table(['time', 'user', 'ip', 'location', 'app', 'result'], S.map((x) => [iso(x.t), x.user, x.ip, x.loc, x.app, x.result])) };
  // Audit log of the victim.
  interface Au { t: number; seq: number; ip: string; act: string; kind: string }
  const Au: Au[] = [];
  let s2 = 0;
  for (const a of n.sample(NORMAL_ACTS, 2)) Au.push({ t: t0 + n.int(2, 25) * MIN + jit(), seq: s2++, ip: homeIp(v), act: a, kind: 'normal' });
  fa.persist.forEach((p, i) => Au.push({ t: tOk + (i + 1) * n.int(2, 6) * MIN + jit(), seq: s2++, ip: atkIp, act: p === 'rule' ? `${PERSIST_TEXT[p]} (relay@${fa.ext})` : PERSIST_TEXT[p], kind: p }));
  Au.push({ t: tOk + 30 * MIN + jit(), seq: s2++, ip: atkIp, act: 'Searched mailbox for "invoice" and "payment"', kind: 'search' });
  Au.push({ t: tOk + 35 * MIN + jit(), seq: s2++, ip: homeIp(v), act: n.pick(NORMAL_ACTS.filter((x) => !Au.some((y) => y.act === x))), kind: 'normal' });
  Au.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const B = { id: 'B', kind: 'table' as const, title: fa.offset ? 'Tenant audit log for the account under review (tenant local time, offset shown)' : 'Tenant audit log for the account under review (UTC)', source: 'Cloud tenant audit log',
    lines: table(['time', 'ip', 'action'], Au.map((x) => [iso(x.t, fa.offset), x.ip, x.act])) };
  const C = { id: 'C', kind: 'table' as const, title: 'Known egress points and travel', source: 'Network and HR notes', ordered: false, lines: table(['Item', 'Note'], [
    [vpnIp, 'Corporate VPN egress (Frankfurt, DE)'], [proxyIp, 'Cloud security proxy egress (Singapore, SG)'],
    [fa.users[dUser.travel], 'Approved travel to Tokyo this week; home desktop runs the sync client'],
    ...fa.users.map((u, i) => [u, `Works from ${fa.home[i]} office`]),
  ]) };
  const aL = (pred: (x: S) => boolean) => S.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bL = (pred: (x: Au) => boolean) => Au.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const tag = { topic: 'ir' as const };
  const tasks = [];
  const victim = fa.users[v];
  const dist = Math.round(km(fa.home[v], fa.far) / 100) * 100;
  const gapMin = Math.round((tOk - t0) / MIN);

  tasks.push(single({ ...tag, id: 'account', exhibitRefs: ['A', 'C'], concept: 'impossible-travel', prompt: 'Which account shows impossible travel that nothing in Exhibit C explains?',
    options: fa.users.map((u, i) => ({ id: `u-${u}`, text: u, why: i === v ? `Correct: ${u} signs in from ${fa.home[i]} and then from ${fa.far}, about ${dist} km away, ${gapMin} minutes later.` : fa.decoys.some((d) => dUser[d] === i) ? `${u}’s second location is ${fa.decoys.find((d) => dUser[d] === i) === 'travel' ? 'explained by approved travel and the home sync client' : 'a documented egress point'} in Exhibit C.` : `${u} only signs in from the ${fa.home[i]} office.` })),
    correct: `u-${victim}`,
    reason: `About ${dist} km in ${gapMin} minutes is far faster than any commercial flight, and neither address is a documented egress point. The MFA denials just before the success point to push fatigue.`,
    takeaway: 'Impossible travel + undocumented location = likely account takeover.',
    hints: ['For each user, compare consecutive locations and times.', 'Remove pairs explained by Exhibit C.'],
    evidence: [ev('A', aL((x) => x.kind === 'victim-home' || x.kind === 'attack'))], plausible: fa.decoys.map((d) => `u-${fa.users[dUser[d]]}`).slice(0, 1) }, o));

  const deny0 = S.find((x) => x.kind === 'deny')!;
  const attack = S.find((x) => x.kind === 'attack')!;
  const home = S.find((x) => x.kind === 'victim-home')!;
  const lab = (x: S) => `${iso(x.t).slice(11, 19)} from ${x.ip}`;
  const decoyRow = S.find((x) => ['vpn', 'proxy', 'travel'].includes(x.kind))!;
  tasks.push(single({ ...tag, id: 'first', exhibitRefs: ['A'], concept: 'impossible-travel', prompt: 'Which sign-in is the attacker’s first successful access to the compromised account?',
    options: [
      { id: 'f-attack', text: lab(attack), why: 'Correct: the first success from the remote address, right after the run of MFA denials.' },
      { id: 'f-deny', text: lab(deny0), why: 'This attempt was denied at MFA, so it did not give access.' },
      { id: 'f-home', text: lab(home), why: `This is ${victim}’s own sign-in from the ${fa.home[v]} office.` },
      { id: 'f-decoy', text: lab(decoyRow), why: `This sign-in belongs to ${decoyRow.user}, not to the compromised account (${victim}).` },
    ], correct: 'f-attack',
    reason: 'The attacker tried repeatedly until the user approved a push. Scoping starts at the first successful sign-in from the attacker’s address, which is when access began.',
    takeaway: 'Scope from the first successful unauthorized sign-in.',
    hints: ['Look for the change from denied to success on the same address.', 'Denied attempts gave no access.'],
    evidence: [ev('A', aL((x) => x.kind === 'deny' || x.kind === 'attack'))], plausible: ['f-deny'] }, o));

  const allP: Persist[] = ['rule', 'mfa', 'key', 'oauth'];
  tasks.push(multi({ ...tag, id: 'eradicate', exhibitRefs: ['A', 'B'], concept: 'containment-vs-eradication', prompt: `Which changes must be reversed during eradication? Select ${fa.persist.length}.`,
    options: [
      ...fa.persist.map((p) => ({ id: `p-${p}`, text: PERSIST_TEXT[p], why: `Correct: made from the attacker’s address ${atkIp}; it ${p === 'rule' ? 'keeps leaking mail' : p === 'mfa' ? 'lets the attacker pass MFA again' : p === 'key' ? 'gives access without the password' : 'lets the app read mail without the password'}.` })),
      ...allP.filter((p) => !fa.persist.includes(p)).map((p) => ({ id: `p-${p}`, text: PERSIST_TEXT[p], why: `Exhibit B shows no “${PERSIST_TEXT[p].toLowerCase()}” entry, so there is nothing to reverse.` })),
      { id: 'p-normal', text: Au.find((x) => x.kind === 'normal')!.act, why: `${victim} did this from the office address; it is normal activity.` },
    ], correct: fa.persist.map((p) => `p-${p}`),
    reason: 'A password reset alone does not remove what the attacker added. Rules, registered MFA devices, keys and app consents each keep access or data flowing, so each must be removed.',
    takeaway: 'Reset the password and remove every persistence the attacker added.',
    hints: [`Filter Exhibit B by the attacker’s address ${atkIp}.`, 'Which changes survive a password reset?'],
    evidence: [ev('B', bL((x) => allP.includes(x.kind as Persist)))], plausible: ['p-normal'] }, o));

  const allD: Decoy[] = ['vpn', 'proxy', 'travel'];
  const dText: Record<Decoy, string> = { vpn: `${fa.users[dUser.vpn]}: sign-in from Frankfurt, DE`, proxy: `${fa.users[dUser.proxy]}: sign-in from Singapore, SG`, travel: `${fa.users[dUser.travel]}: Tokyo and home office within an hour` };
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', 'C'], concept: 'false-positive-triage', prompt: `The impossible-travel rule also fired on other users. Which alerts are explained? Select ${fa.decoys.length}.`,
    options: [
      ...fa.decoys.map((d) => ({ id: `b-${d}`, text: dText[d], why: `Correct: ${d === 'vpn' ? 'the address is the corporate VPN egress' : d === 'proxy' ? 'the address is the cloud security proxy egress' : 'the user is on approved travel and the home sign-in is the desktop sync client'} (Exhibit C).` })),
      { id: 'b-victim', text: `${victim}: sign-in from ${fa.far}`, why: 'Nothing in Exhibit C explains this address or location.' },
      // Unused decoy users get an alert that nothing explains (second audit E: the old "Tokyo and home office" text was
      // explained by Exhibit C's travel note, so it was wrong only because the alert never fired: a technicality).
      ...allD.filter((d) => !fa.decoys.includes(d)).slice(0, 3 - fa.decoys.length).map((d) => ({ id: `b-${d}`, text: `${fa.users[dUser[d]]}: sign-in from ${PHANTOM_CITY[d]}`, why: `Nothing in Exhibit C explains ${PHANTOM_CITY[d]} for ${fa.users[dUser[d]]}, and Exhibit A shows no such sign-in.` })),
    ], correct: fa.decoys.map((d) => `b-${d}`),
    reason: 'VPN and proxy egress points move a user’s apparent location, and sync clients keep signing in from home while the user travels. Documented egress and travel explain those alerts.',
    takeaway: 'Check egress points and travel before calling impossible travel.',
    hints: ['Look up each address in Exhibit C.', fa.decoys.includes('travel') ? 'Check the app column for the travelling user.' : 'An address listed as an egress point explains the location it shows.'],
    evidence: [ev('A', aL((x) => ['vpn', 'proxy', 'travel', 'd-sync'].includes(x.kind)))], plausible: ['b-victim'] }, o));

  const steps = lifecycleOrder(['memory', 'disable-account', 'remove-persist', 'restore', 'lessons']);
  const st: Record<string, string> = { memory: 'Export the compromised account’s sign-in and audit logs', 'disable-account': 'Revoke all sessions, reset the password and block sign-in', 'remove-persist': 'Remove everything the attacker added to the account', restore: 'Re-enable the account with new MFA and watch it', lessons: 'Review push-MFA approvals and update the policy' };
  tasks.push(ordering({ ...tag, id: 'order', exhibitRefs: ['A', 'B'], concept: 'ir-lifecycle', prompt: 'The attacker still holds a valid session, and revoking it changes nothing in the sign-in or audit logs. Put the response steps in order.', rules: ['IR-4', 'IR-3', 'IR-2', 'IR-6'],
    items: steps.map((s, i) => ({ id: `o-${s}`, text: st[s], why: `Step ${i + 1}: ${({ 'disable-account': 'contain: cut the attacker’s sessions now (IR-4)', memory: 'preserve the logs before remediation adds noise or they age out', 'remove-persist': 'eradicate the persistence (IR-2)', restore: 'recover the account once it is clean', lessons: 'lessons learned last (IR-6)' } as Record<string, string>)[s]}.` })),
    correctOrder: steps.map((s) => `o-${s}`),
    reason: 'The attacker is active, so revoking sessions and blocking sign-in come first; that changes no log entries. Export the logs next, before remediation adds noise or they age out, then remove persistence, restore the account and improve the process.',
    takeaway: 'Contain, preserve, eradicate, recover, learn.',
    hints: ['Does cutting the attacker’s sessions destroy any evidence?', 'Re-enabling before removing persistence lets the attacker back in.'],
    evidence: [ev('B', bL((x) => x.ip === atkIp))] }, o));

  tasks.push(single({ ...tag, id: 'control', exhibitRefs: ['A', 'C'], concept: 'impossible-travel', prompt: 'Which control would most directly have stopped this sign-in without blocking the travel and egress points documented in Exhibit C?',
    options: [
      { id: 'c-fido', text: 'Phishing-resistant MFA (FIDO2 keys)', why: 'Correct: there is no push to approve, and the key will not authenticate to a site or session the user did not start.' },
      { id: 'c-expiry', text: 'Shorter password expiry for all users', why: 'The attacker already had the password; expiry would not have stopped the approved push.' },
      { id: 'c-geo', text: 'Block sign-ins from every country except the home office’s', why: 'It would break travel, VPN and proxy access, and attackers can use local addresses.' },
      { id: 'c-logs', text: 'Keep sign-in logs for longer than 90 days', why: 'Longer retention helps investigations but prevents nothing.' },
    ], correct: 'c-fido',
    reason: 'The repeated denials then an approval show MFA fatigue. Phishing-resistant MFA, or at least number matching, removes the blind push approval that let the attacker in.',
    takeaway: 'MFA fatigue is beaten by phishing-resistant MFA.',
    hints: ['How did the attacker get past MFA?', 'Which option removes that weakness?'],
    evidence: [ev('A', aL((x) => x.kind === 'deny' || x.kind === 'attack'))], plausible: ['c-geo'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'ir-cloud', title: ph.pick(['Cloud account takeover', 'Impossible travel investigation', 'Suspicious sign-in after MFA prompts', 'Mailbox compromise response']),
    intro: ph.pick([`${victim} reported a burst of MFA prompts they did not expect.`, 'The identity provider raised several impossible-travel alerts this morning.', 'Finance noticed a supplier email asking to change bank details.', 'A user said mail they never saw was answered from their account.']),
    context: ph.pick([`${fa.org} uses push-notification MFA for all cloud apps.`, `${fa.org} routes some traffic through a VPN and a cloud security proxy abroad.`, `${fa.org} has staff in several offices and some on travel this week.`]),
    variant: `far-${fa.far.split(',')[0].toLowerCase().replace(/ /g, '')}`, artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: 'Pair each user’s consecutive sign-ins and check distance against time.', evidenceRefs: [ev('A', aL((x) => x.kind === 'victim-home' || x.kind === 'attack'))] },
      { text: 'Rule out documented egress points and approved travel with Exhibit C.' },
      { text: `${victim}: MFA denials then an approved push from ${atkIp} in ${fa.far}.`, evidenceRefs: [ev('A', aL((x) => x.kind === 'deny' || x.kind === 'attack'))] },
      { text: `In Exhibit B, everything from ${atkIp} must be reversed.`, evidenceRefs: [ev('B', bL((x) => x.ip === atkIp))] },
      { text: 'Candidates lose points by flagging VPN or proxy egress, or by resetting the password without removing persistence.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: fa.offset !== 0 },
    fingerprint: ['ir-cloud', victim, atkIp, fa.far],
  };
}

function solve(seg: SolverView): SolverResult {
  const [A, B, C] = seg.artifacts;
  const rows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0])!, user: c[1], ip: c[2], loc: c[3], app: c[4], result: c[5] }));
  const notes = C.lines.slice(2).map(cells);
  const egress = new Set(notes.filter((c) => /egress/.test(c[1])).map((c) => c[0]));
  const travel = new Set(notes.filter((c) => /Approved travel/.test(c[1])).map((c) => c[0]));
  const ok = rows.filter((x) => x.result.startsWith('Success'));
  const flagged: { user: string; ip: string; t: number }[] = [];
  for (const u of new Set(ok.map((x) => x.user))) {
    const xs = ok.filter((x) => x.user === u);
    for (let i = 1; i < xs.length; i++) {
      const hours = (xs[i].t - xs[i - 1].t) / 3600_000;
      if (xs[i].loc === xs[i - 1].loc || km(xs[i].loc, xs[i - 1].loc) / Math.max(hours, 0.01) < 900) continue;
      if (egress.has(xs[i].ip) || egress.has(xs[i - 1].ip) || travel.has(u)) continue;
      flagged.push({ user: u, ip: xs[i].ip, t: xs[i].t });
    }
  }
  if (flagged.length !== 1) return { keys: {}, problems: [`expected one unexplained impossible-travel pair, found ${flagged.length}`] };
  const bad = flagged[0];
  const audit = B.lines.slice(2).map(cells).map((c) => ({ ip: c[1], act: c[2] }));
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const ac = t('account'); if (ac) keys.account = { ids: [ac.options.find((op) => op.text === bad.user)!.id] };
  const fi = t('first'); if (fi) keys.first = { ids: [fi.options.find((op) => op.text === `${iso(bad.t).slice(11, 19)} from ${bad.ip}`)!.id] };
  const er = t('eradicate'); if (er) keys.eradicate = { ids: er.options.filter((op) => audit.some((x) => x.ip === bad.ip && x.act.startsWith(op.text))).map((op) => op.id) };
  const be = t('benign');
  if (be) keys.benign = { ids: be.options.filter((op) => { const [u, rest] = op.text.split(': '); if (u === bad.user) return false; const mine = ok.filter((x) => x.user === u); if (travel.has(u)) return /Tokyo/.test(rest) && mine.some((x) => x.loc === 'Tokyo, JP'); const loc = /from (.+)$/.exec(rest)?.[1]; return mine.some((x) => x.loc === loc && egress.has(x.ip)); }).map((op) => op.id) };
  const od = t('order');
  // Read each step's wording as an IR action and apply the lifecycle order (contain, preserve, eradicate, recover, learn).
  if (od) { const steps = od.options.map((op) => ({ id: op.id, a: classifyAction(op.text) })); if (steps.some((s) => !s.a)) return { keys: {}, problems: ['unreadable response step wording'] }; keys.order = { ids: lifecycleOrder(steps.map((s) => s.a as ActionId)).map((a) => steps.find((s) => s.a === a)!.id) }; }
  // The sign-in was let through by an approved push (MFA fatigue): only a phishing-resistant factor removes the push.
  const co = t('control'); if (co) keys.control = { ids: co.options.filter((op) => /phishing-resistant MFA/i.test(op.text)).map((op) => op.id) };
  return { keys, problems: [] };
}

export const cloudAccount: PbqTemplate<Facts> = {
  id: 'ir-cloud', version: 9, topic: 'ir', domain: 'Incident Response and Management', name: 'Cloud account takeover and impossible travel',
  concepts: ['impossible-travel', 'false-positive-triage', 'containment-vs-eradication', 'ir-lifecycle'],
  variants: ['far-sydney', 'far-saopaulo', 'far-lagos', 'far-mumbai'], provides: [], accepts: [],
  drawFacts, build, solve,
};
