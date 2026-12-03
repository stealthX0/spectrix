/**
 * Regenerates tests/golden/<template>.json. Run ONLY after an intentional generator change, and bump the template's
 * version first (docs/pbq-maintenance.md, "Golden snapshots").   npm run pbq:golden [-- --template id]
 */
import { writeFileSync } from 'node:fs';
import { TOPIC_LOADERS } from '../shared/pbq/registry';
import { TOPIC_IDS } from '../shared/pbq/topics';
import { GOLDEN_DIR, goldenFor } from '../tests/pbq-golden-lib';

const i = process.argv.indexOf('--template');
const only = i >= 0 ? process.argv[i + 1].split(',') : null;
const templates = (await Promise.all(TOPIC_IDS.map((t) => TOPIC_LOADERS[t]()))).flatMap((m) => m.templates).filter((t) => !only || only.includes(t.id));
for (const t of templates) writeFileSync(new URL(`${t.id}.json`, GOLDEN_DIR), `${JSON.stringify(goldenFor(t), null, 1)}\n`);
console.log(`wrote ${templates.length} golden files`);
