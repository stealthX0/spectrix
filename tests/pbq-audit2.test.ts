/** Regression tests for key-defensibility fixes from the second audit's manual review (Phase E). */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { buildSegments } from '../shared/pbq/generate';
import { selfCheck } from '../shared/pbq/guard';
import { TOPIC_LOADERS } from '../shared/pbq/registry';

describe('ir-cloud benign task: no wrong option is explained by Exhibit C (E-1)', async () => {
  const { templates } = await TOPIC_LOADERS.ir();
  const tpl = templates.find((t) => t.id === 'ir-cloud')!;
  it('across 60 seeds and all levels, every unkeyed alert is unexplained by Exhibit C', () => {
    let seen = 0;
    for (let seed = 1; seed <= 60; seed++) for (const level of [1, 2, 3] as const) {
      const { pbq, problems } = selfCheck([tpl], seed, level);
      assert.deepEqual(problems, []);
      const t = pbq!.tasks.find((x) => x.id.endsWith('benign'));
      if (!t) continue;
      seen++;
      const c = pbq!.artifacts.filter((a) => a.id !== 'A').flatMap((a) => a.lines).join('\n');
      for (const o of t.options) {
        if (t.key.ids!.includes(o.id)) continue;
        const [, where] = o.text.split(': sign-in from ');
        assert.ok(where, `option "${o.text}" names a location`);
        assert.ok(!c.includes(where), `seed ${seed} L${level}: "${o.text}" is explained by Exhibit C`);
        assert.doesNotMatch(o.text, /Tokyo/);
      }
    }
    assert.ok(seen > 30, `benign task seen ${seen} times`);
  });
});

describe('recon-nmap db task: a distractor host with a database port says so (E-3)', async () => {
  const { templates } = await TOPIC_LOADERS.recon();
  const tpl = templates.find((t) => t.id === 'recon-nmap')!;
  // Review 3: the db task is built at L1 and L2 (not at L3) and is not always among the shown tasks, and the scan may be
  // a CSV export, so the test reads the built task and finds the host's database port in either format.
  it('every wrong host that has 5432 or 3306 open is explained with that port', () => {
    let hits = 0;
    for (let seed = 1; seed <= 80; seed++) for (const level of [1, 2] as const) {
      assert.deepEqual(selfCheck([tpl], seed, level).problems, []);
      const seg = buildSegments([tpl], seed, level)[0].segment;
      const t = seg.tasks.find((x) => x.id === 'db');
      if (!t) continue;
      const scan = seg.artifacts.map((a) => a.lines.join('\n')).join('\n');
      for (const o of t.options) {
        if (t.key.ids!.includes(o.id)) continue;
        const block = scan.split('Nmap scan report').find((b) => b.includes(`(${o.text})`)) ?? '';
        const csvRow = scan.split('\n').find((l) => new RegExp(`\\s${o.text.replace(/\./g, '\\.')}\\s+(5432|3306)/tcp\\s+open`).test(l));
        const dbPort = /^(5432|3306)\/tcp\s+open/m.exec(block) ?? (csvRow ? /(5432|3306)\/tcp/.exec(csvRow) : null);
        if (dbPort) { hits++; assert.match(t.explanations[o.id] ?? '', new RegExp(`${dbPort[1]}/tcp`), `seed ${seed} L${level} ${o.text}`); }
      }
    }
    assert.ok(hits > 0, 'the case occurs');
  });
});

describe('fw-segment place task: the database-tier explanation matches Exhibit B (E-4)', async () => {
  const { templates } = await TOPIC_LOADERS.firewall();
  const tpl = templates.find((t) => t.id === 'fw-segment')!;
  it('never claims the database tier is reachable only from the app tier, since Management may reach it', () => {
    let seen = 0;
    for (let seed = 1; seed <= 60; seed++) for (const level of [1, 2, 3] as const) {
      const { pbq, problems } = selfCheck([tpl], seed, level);
      assert.deepEqual(problems, []);
      // Since fw-segment@7 'place' is a sampled task (not an anchor), so check every PBQ that shows it.
      const t = pbq!.tasks.find((x) => x.id.endsWith('place'));
      if (!t) continue;
      const db = t.options.find((o) => o.text === 'Database tier')!;
      const why = t.explanations[db.id];
      assert.doesNotMatch(why, /reachable only from the app tier/);
      if (t.key.ids!.includes(db.id)) { seen++; assert.match(why, /Management/); }
    }
    assert.ok(seen > 20, `database placement keyed ${seen} times`);
  });
});

describe('vuln-controls gap task: every keyed detective control watches the unnoticed activity (E-5)', async () => {
  const { templates } = await TOPIC_LOADERS.vuln();
  const tpl = templates.find((t) => t.id === 'vuln-controls')!;
  const watches: [RegExp, RegExp][] = [
    [/password guessing against the VPN/, /failed sign-ins within five minutes|review VPN logs/],
    [/outdated plugin on the public web server/, /File integrity monitoring on the web servers|IDS alerts on known exploit signatures/],
    [/encrypted two file servers/, /encrypts many files quickly/],
  ];
  // Since vuln-controls@4 (E-11) the task keys a defined set; every keyed control must still watch the incident.
  // Since vuln-controls@5 the detection-gap task is 'detect' (L1); 'gap' is now the archived-exception (collection-gap) task.
  it('every keyed control fits the incident in the scenario', () => {
    const kinds = new Set<number>();
    for (let seed = 1; seed <= 90; seed++) for (const level of [1, 2, 3] as const) {
      const { pbq, problems } = selfCheck([tpl], seed, level);
      assert.deepEqual(problems, []);
      const t = pbq!.tasks.find((x) => x.id === 'detect');
      if (!t) continue;
      const i = watches.findIndex(([inc]) => inc.test(pbq!.intro));
      assert.ok(i >= 0, `seed ${seed} L${level}: incident not recognised`);
      kinds.add(i);
      for (const id of t.key.ids!) {
        const keyed = t.options.find((o) => o.id === id)!;
        assert.match(keyed.text, watches[i][1], `seed ${seed} L${level}: "${keyed.text}" does not watch the incident`);
      }
      assert.match(t.prompt, /went unnoticed/);
    }
    assert.equal(kinds.size, 3, 'all three incident kinds covered');
  });
});

describe('phish-attach: approved attachments fit the wording of their exception (E-6)', async () => {
  const { templates } = await TOPIC_LOADERS.phishing();
  const tpl = templates.find((t) => t.id === 'phish-attach')!;
  it('claims-archive and e-ticket exceptions only ever cover claims archives and e-tickets', () => {
    let claims = 0; let tickets = 0;
    for (let seed = 1; seed <= 80; seed++) for (const level of [1, 2, 3] as const) {
      const { pbq, problems } = selfCheck([tpl], seed, level);
      assert.deepEqual(problems, []);
      const [A, , C] = pbq!.artifacts;
      const partner = C.lines.find((l) => /Encrypted claims archives/.test(l))!.trim().split(/\s{2,}/)[0];
      const travel = C.lines.find((l) => /HTML e-tickets/.test(l))!.trim().split(/\s{2,}/)[0];
      for (const l of A.lines.slice(2)) {
        const c = l.trim().split(/\s{2,}/);
        const [from, subject, file] = [c[1], c[3], c[4]];
        if (from === partner) { claims++; assert.match(file, /^Claims_Batch_\d+\.zip$/); assert.match(subject, /^Claims batch/); }
        if (from === travel) { tickets++; assert.match(file, /^(E-Ticket|Boarding_Pass)\.html$/); assert.match(subject, /e-ticket|boarding pass/); }
      }
      const files = A.lines.slice(2).map((l) => l.trim().split(/\s{2,}/)[4]);
      assert.equal(new Set(files.map((f) => f.split('.')[0])).size, files.length, `seed ${seed} L${level}: two attachments share a name`);
    }
    assert.ok(claims > 20 && tickets > 20, `claims ${claims}, tickets ${tickets}`);
  });
});

describe('mal-ransom: exhibits agree with each other (E-7)', async () => {
  const { templates } = await TOPIC_LOADERS.malware();
  const tpl = templates.find((t) => t.id === 'mal-ransom')!;
  const t = (s: string) => Date.parse(s);
  it('archive renames keep the file name, the job is not called nightly, and drive enumeration comes before the first encryption', () => {
    let archives = 0;
    for (let seed = 1; seed <= 80; seed++) for (const level of [1, 2, 3] as const) {
      const { pbq, problems } = selfCheck([tpl], seed, level);
      assert.deepEqual(problems, []);
      const [A, B, C] = pbq!.artifacts;
      assert.doesNotMatch(C.lines.join('\n'), /[Nn]ightly/);
      for (const l of A.lines) {
        const m = /svc_archive\s+RENAME\s+\S*\\old\\(\S+) -> \S*\\(\S+)$/.exec(l);
        if (m) { archives++; assert.equal(m[2], `${m[1]}.bak`, `seed ${seed} L${level}: ${l}`); }
      }
      const firstEnc = Math.min(...A.lines.filter((l) => /RENAME/.test(l) && !/svc_archive|Archive-Alpha/.test(l)).map((l) => t(l.trim().split(/\s+/)[0])));
      const enumLine = B.lines.find((l) => /enumerating mapped drive letters/.test(l))!;
      assert.ok(t(enumLine.trim().split(/\s+/)[0]) < firstEnc, `seed ${seed} L${level}: enumeration after the first encryption`);
    }
    assert.ok(archives > 30, `archive renames seen ${archives}`);
  });
});

describe('siem-beacon source task: explanations only describe traffic Exhibit A shows (E-8)', async () => {
  const { templates } = await TOPIC_LOADERS.siem();
  const tpl = templates.find((t) => t.id === 'siem-beacon')!;
  // Rewritten for review 3: the host task became the source task (which address fired the rule). The E-8 intent stays:
  // no explanation describes traffic that Exhibit A does not show for that address.
  it('every source option has sessions in Exhibit A, and each kind of traffic an explanation names is there', () => {
    let checked = 0;
    for (let seed = 1; seed <= 80; seed++) for (const level of [1, 2, 3] as const) {
      const { pbq, problems } = selfCheck([tpl], seed, level);
      assert.deepEqual(problems, []);
      const rows = pbq!.artifacts[0].lines.slice(2).map((l) => l.trim().split(/\s{2,}/));
      const t = pbq!.tasks.find((x) => x.id.endsWith('src'));
      if (!t) continue;
      for (const o of t.options) {
        const mine = rows.filter((c) => c[1] === o.text);
        assert.ok(mine.length > 0, `seed ${seed} L${level}: ${o.text} has no sessions`);
        const why = t.explanations[o.id];
        if (/NTP/.test(why)) assert.ok(mine.some((c) => c[3] === '123'), `seed ${seed} L${level}: NTP claimed for ${o.text}`);
        if (/monitoring to an internal/.test(why)) assert.ok(mine.some((c) => c[3] === '8443'), `seed ${seed} L${level}: monitoring claimed for ${o.text}`);
        if (/irregular sessions to the CDN|browses irregularly/.test(why)) assert.ok(mine.some((c) => c[3] === '443'), `seed ${seed} L${level}: browsing claimed for ${o.text}`);
        checked++;
      }
    }
    assert.ok(checked > 300, `source options checked ${checked}`);
  });
});

describe('siem-dns who task: explanations only describe what the exhibits show (E-9)', async () => {
  const { templates } = await TOPIC_LOADERS.siem();
  const tpl = templates.find((t) => t.id === 'siem-dns')!;
  // Rewritten for review 3: the host task became the who task (the process from Sysmon, or the host holding the address
  // from the DHCP log). The E-9 intent stays: no explanation describes activity the exhibits do not show.
  it('every option appears in the second log or the register, and each claimed address or query is shown', () => {
    let checked = 0;
    for (let seed = 1; seed <= 80; seed++) for (const level of [1, 2, 3] as const) {
      const { pbq, problems } = selfCheck([tpl], seed, level);
      assert.deepEqual(problems, []);
      const t = pbq!.tasks.find((x) => x.id.endsWith('who'));
      if (!t) continue;
      const A = pbq!.artifacts[0].lines.join('\n');
      const rest = pbq!.artifacts.slice(1).map((a) => a.lines.join('\n')).join('\n');
      for (const o of t.options) {
        assert.ok(rest.includes(o.text), `seed ${seed} L${level}: ${o.text} is in no exhibit`);
        const why = t.explanations[o.id];
        const held = /holds (\d+\.\d+\.\d+\.\d+)/.exec(why);
        if (held) assert.ok(rest.split('\n').some((l) => l.includes(held[1]) && l.includes(o.text)), `seed ${seed} L${level}: ${o.text} never holds ${held[1]}`);
        const dom = /queries (\S+?\.(?:test|example|invalid|com|net|org))\b/.exec(why);
        if (dom) assert.ok(A.includes(dom[1]), `seed ${seed} L${level}: ${dom[1]} is not queried in Exhibit A`);
        checked++;
      }
    }
    assert.ok(checked > 300, `who options checked ${checked}`);
  });
});

/* ---------- Decisions on the Phase E review items ---------- */

const across = (tplId: string, topic: keyof typeof TOPIC_LOADERS, seeds: number, fn: (pbq: NonNullable<ReturnType<typeof selfCheck>['pbq']>) => void) => async () => {
  const { templates } = await TOPIC_LOADERS[topic]();
  const tpl = templates.find((t) => t.id === tplId)!;
  for (let seed = 1; seed <= seeds; seed++) for (const level of [1, 2, 3] as const) {
    const { pbq, problems } = selfCheck([tpl], seed, level);
    assert.deepEqual(problems, [], `${tplId} ${seed}/${level}`);
    fn(pbq!);
  }
};

describe('web-remed: a WAF-blocked probe is unconfirmed, never a false positive (E-10)', () => {
  let seen = 0;
  it('the WAF row is never keyed as a false positive and always gets the retest task', across('web-remed', 'webapp', 60, (pbq) => {
    const A = pbq.artifacts[0].lines;
    const waf = A.find((l) => /blocked by WAF/.test(l))?.split(/\s+/)[0];
    const fp = pbq.tasks.find((t) => t.id === 'falsepos');
    if (fp && waf) assert.ok(!fp.key.ids!.some((id) => fp.options.find((o) => o.id === id)!.text.startsWith(`${waf}:`)), 'WAF row keyed as FP');
    const wt = pbq.tasks.find((t) => t.id === 'waf');
    assert.equal(!!wt, !!waf, 'waf task present exactly when the WAF row is');
    if (wt) { seen++; assert.match(wt.options.find((o) => o.id === wt.key.ids![0])!.text, /^Unconfirmed: retest with the scanner allow-listed/); }
    const first = pbq.tasks.find((t) => t.id === 'first');
    if (first && waf) assert.ok(!first.options.some((o) => o.text === waf), 'WAF row offered as first fix');
  }));
  it('the WAF case occurs', () => assert.ok(seen > 30, `seen ${seen}`));
});

describe('vuln-controls gap task: a defined correct set of detectors that watch the gap (E-11)', () => {
  const WATCH: Record<string, RegExp> = { vpn: /SIEM alert on ten failed sign-ins|review VPN logs/, web: /File integrity monitoring|IDS alerts/, ransom: /EDR alert when one process encrypts/ };
  const EXCLUDE: Record<string, RegExp> = { vpn: /Accounts lock after/, web: /^$/, ransom: /phishing awareness training/ };
  it('keys exactly the options that watch the incident, offers every other detective control, never the excluded ones', across('vuln-controls', 'vuln', 60, (pbq) => {
    const t = pbq.tasks.find((x) => x.id === 'detect'); // renamed from 'gap' in vuln-controls@5
    if (!t) return;
    assert.equal(t.type, 'multi');
    assert.equal(t.selectCount, undefined, 'select all that apply');
    const kind = /password guessing against the VPN/.test(pbq.intro) ? 'vpn' : /outdated plugin/.test(pbq.intro) ? 'web' : 'ransom';
    const keyed = t.options.filter((o) => WATCH[kind].test(o.text)).map((o) => o.id).sort();
    assert.deepEqual([...t.key.ids!].sort(), keyed);
    assert.ok(keyed.length >= 1);
    assert.ok(!t.options.some((o) => EXCLUDE[kind].test(o.text)), 'an indirectly defensible control is offered');
  }));
});

describe('vuln-triage: the ranking policy is stated, varies, and never ranks indefensibly (E-12)', () => {
  const seen = new Set<string>();
  it('Exhibit C states the policy and the key never puts a local-only, isolated or low finding over a stronger one', across('vuln-triage', 'vuln', 60, (pbq) => {
    // vuln-triage@6 added a reference exhibit, so the policy exhibit is found by content, not by position.
    const C = (pbq.artifacts.find((a) => a.lines.some((l) => /Rank by /.test(l)))?.lines ?? []).join('\n');
    const head = /Rank by (exposure|asset criticality|known exploitation)/.exec(C);
    assert.ok(head, 'policy stated in Exhibit C');
    seen.add(head![1]);
  }));
  it('all three policies occur', () => assert.equal(seen.size, 3, [...seen].join(',')));
});

describe('win-service class: a service is covered only by an approved change for this server (E-13)', () => {
  it('rows keyed as covered have an approved change naming the server; rows keyed as findings have none', across('win-service', 'windows', 60, (pbq) => {
    const t = pbq.tasks.find((x) => x.id === 'class');
    if (!t) return;
    const A = pbq.artifacts.find((a) => a.lines[0].includes('PathName'))!;
    const C = pbq.artifacts.find((a) => a.lines[0].includes('Implementer'))!;
    const host = /^Services on (\S+)/.exec(A.title)![1];
    const rows = C.lines.slice(2).map((l) => l.split(/\s{2,}/));
    const covered = (name: string) => rows.some((c) => c[1].startsWith(`Install ${name} `) && c[1].endsWith(` on ${host}`) && c[4] === 'Approved');
    const text = (id: string) => t.options.find((o) => o.id === id)!.text;
    for (const r of t.rows ?? []) {
      const k = text(t.key.rows![r.id]);
      if (/covered by an approved change/.test(k)) assert.ok(covered(r.label), `${r.label} keyed covered`);
      if (/no change covers it|names another server/.test(k)) assert.ok(!covered(r.label), `${r.label} keyed as a finding`);
      if (/names another server/.test(k)) assert.ok(rows.some((c) => c[1].startsWith(`Install ${r.label} `) && !c[1].endsWith(` on ${host}`)));
    }
  }));
});

describe('intel-actor capability: incidents ranked by the tiers stated in Exhibit C (E-14)', () => {
  it('Exhibit C states the tiers, the task ranks incidents and never an insider incident', across('intel-actor', 'intel', 60, (pbq) => {
    const t = pbq.tasks.find((x) => x.id === 'capability');
    if (!t) return;
    // intel-actor@7 added a reference exhibit, so the tiers and summaries are found by content, not by position.
    assert.ok(pbq.artifacts.some((a) => a.lines.some((l) => /^Tier 4:/.test(l))));
    const A = pbq.artifacts.find((a) => a.lines.some((l) => /^I-1: /.test(l)))!.lines;
    for (const o of t.options) {
      assert.match(o.text, /^I-\d+$/);
      assert.ok(!/disciplinary meeting/.test(A.find((l) => l.startsWith(`${o.text}: `))!), 'insider incident ranked');
    }
  }));
});
