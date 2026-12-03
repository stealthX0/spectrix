/**
 * Golden snapshot tests (audit E2): stable seeds per template must generate exactly what tests/golden/<id>.json
 * recorded. A difference with the same template version is an unintended generator change; an intended change must bump
 * the template version (old codes then replay as "may differ") and regenerate with `npm run pbq:golden`.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { GOLDEN_DIR, goldenFor, type Golden } from './pbq-golden-lib';
import { allTemplates } from './pbq-support';

const templates = await allTemplates();

describe('PBQ golden snapshots', () => {
  for (const tpl of templates) {
    it(`${tpl.id} matches its golden snapshot`, () => {
      let stored: Golden;
      try { stored = JSON.parse(readFileSync(new URL(`${tpl.id}.json`, GOLDEN_DIR), 'utf8')) as Golden; } catch {
        assert.fail(`tests/golden/${tpl.id}.json is missing: run npm run pbq:golden -- --template ${tpl.id}`);
      }
      assert.equal(stored.version, tpl.version, `${tpl.id} is version ${tpl.version} but the snapshot is for ${stored.version}: if the change is intended, run npm run pbq:golden -- --template ${tpl.id}`);
      const now = goldenFor(tpl);
      const changed = now.entries.filter((e, i) => e.sha256 !== stored.entries[i]?.sha256).map((e) => `seed ${e.seed} L${e.level}`);
      assert.deepEqual(changed, [], `${tpl.id}@${tpl.version} output changed without a version bump (${changed.slice(0, 4).join(', ')}). Bump the version in the template and shared/pbq/manifest.ts, then run npm run pbq:golden -- --template ${tpl.id}.`);
    });
  }
});
