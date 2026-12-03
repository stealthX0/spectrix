/** Regression tests for key-defensibility fixes from the second audit's manual review (Phase E). */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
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
  it('every wrong host that has 5432 or 3306 open is explained with that port', () => {
    let hits = 0;
    for (let seed = 1; seed <= 80; seed++) for (const level of [1, 2, 3] as const) {
      const { pbq, problems } = selfCheck([tpl], seed, level);
      assert.deepEqual(problems, []);
      const t = pbq!.tasks.find((x) => x.id.endsWith('db'))!;
      const scan = pbq!.artifacts.map((a) => a.lines.join('\n')).join('\n');
      for (const o of t.options) {
        if (t.key.ids!.includes(o.id)) continue;
        const block = scan.split('Nmap scan report').find((b) => b.includes(`(${o.text})`)) ?? '';
        const dbPort = /^(5432|3306)\/tcp\s+open/m.exec(block);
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
      const t = pbq!.tasks.find((x) => x.id.endsWith('place'))!;
      const db = t.options.find((o) => o.text === 'Database tier')!;
      const why = t.explanations[db.id];
      assert.doesNotMatch(why, /reachable only from the app tier/);
      if (t.key.ids!.includes(db.id)) { seen++; assert.match(why, /Management/); }
    }
    assert.ok(seen > 20, `database placement keyed ${seen} times`);
  });
});

describe('vuln-controls gap task: the keyed detective control watches the unnoticed activity (E-5)', async () => {
  const { templates } = await TOPIC_LOADERS.vuln();
  const tpl = templates.find((t) => t.id === 'vuln-controls')!;
  const watches: [RegExp, RegExp][] = [
    [/password guessing against the VPN/, /failed sign-ins within five minutes|review VPN logs/],
    [/outdated plugin on the public web server/, /File integrity monitoring on the web servers|IDS alerts on known exploit signatures/],
    [/ransomware encrypted/, /encrypts many files quickly/],
  ];
  it('the key fits the incident in the scenario and is the only detective option', () => {
    const kinds = new Set<number>();
    for (let seed = 1; seed <= 90; seed++) for (const level of [1, 2, 3] as const) {
      const { pbq, problems } = selfCheck([tpl], seed, level);
      assert.deepEqual(problems, []);
      const t = pbq!.tasks.find((x) => x.id.endsWith('gap'));
      if (!t) continue;
      const i = watches.findIndex(([inc]) => inc.test(pbq!.intro));
      assert.ok(i >= 0, `seed ${seed} L${level}: incident not recognised`);
      kinds.add(i);
      const keyed = t.options.find((o) => o.id === t.key.ids![0])!;
      assert.match(keyed.text, watches[i][1], `seed ${seed} L${level}: "${keyed.text}" does not watch the incident`);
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

describe('siem-beacon host task: explanations only describe traffic Exhibit A shows (E-8)', async () => {
  const { templates } = await TOPIC_LOADERS.siem();
  const tpl = templates.find((t) => t.id === 'siem-beacon')!;
  it('a host with no sessions is never said to show CDN downloads', () => {
    let absent = 0;
    for (let seed = 1; seed <= 80; seed++) for (const level of [1, 2, 3] as const) {
      const { pbq, problems } = selfCheck([tpl], seed, level);
      assert.deepEqual(problems, []);
      const A = pbq!.artifacts[0].lines.slice(2).join('\n');
      const t = pbq!.tasks.find((x) => x.id.endsWith('host'))!;
      for (const o of t.options) {
        const ip = /\((\d+\.\d+\.\d+\.\d+)\)$/.exec(o.text)![1];
        const seen = new RegExp(`\\s${ip.replace(/\./g, '\\.')}\\s`).test(A);
        if (!seen) { absent++; assert.match(t.explanations[o.id], /no sessions/); }
        else assert.doesNotMatch(t.explanations[o.id], /no sessions/);
      }
    }
    assert.ok(absent > 30, `hosts without sessions seen ${absent} times`);
  });
});

describe('siem-dns host task: explanations only describe queries Exhibit A shows (E-9)', async () => {
  const { templates } = await TOPIC_LOADERS.siem();
  const tpl = templates.find((t) => t.id === 'siem-dns')!;
  it('a host with no queries is never said to make ordinary short lookups', () => {
    let absent = 0;
    for (let seed = 1; seed <= 80; seed++) for (const level of [1, 2, 3] as const) {
      const { pbq, problems } = selfCheck([tpl], seed, level);
      assert.deepEqual(problems, []);
      const A = pbq!.artifacts[0].lines.slice(2).join('\n');
      const t = pbq!.tasks.find((x) => x.id.endsWith('host'))!;
      for (const o of t.options) {
        const ip = /\((\d+\.\d+\.\d+\.\d+)\)$/.exec(o.text)![1];
        const seen = new RegExp(`\\s${ip.replace(/\./g, '\\.')}\\s`).test(A);
        if (!seen) { absent++; assert.match(t.explanations[o.id], /no queries/); }
        else assert.doesNotMatch(t.explanations[o.id], /no queries/);
      }
    }
    assert.ok(absent > 30, `hosts without queries seen ${absent} times`);
  });
});
