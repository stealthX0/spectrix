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
