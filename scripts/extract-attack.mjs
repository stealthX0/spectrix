#!/usr/bin/env node
/**
 * Reduces the public MITRE ATT&CK enterprise STIX bundle to the groups and the software they use.
 *
 *   node scripts/extract-attack.mjs path/to/enterprise-attack.json
 *
 * The bundle is published at
 *   https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
 *
 * Output: src/data/attack-groups.json, shaped as `AttackData` (shared/graph/attribution.ts):
 *   { groups: { id, name, aliases[] }[]; software: { name, aliases[], groupIds[] }[] }
 * Only software that at least one group uses is kept. Revoked and deprecated objects are dropped.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const input = process.argv[2];
if (!input) {
  console.error('usage: node scripts/extract-attack.mjs <enterprise-attack.json>');
  process.exit(1);
}

const bundle = JSON.parse(readFileSync(input, 'utf8'));
if (!Array.isArray(bundle.objects)) throw new Error('Not a STIX bundle: no `objects` array');

const live = (o) => !o.revoked && !o.x_mitre_deprecated;
const attackId = (o) => (o.external_references ?? []).find((r) => r.source_name === 'mitre-attack')?.external_id ?? null;
/** Other names of an object, without its own name, in a stable order. */
const others = (name, list) => [...new Set((list ?? []).map((a) => String(a).trim()).filter((a) => a && a.toLowerCase() !== name.toLowerCase()))].sort((a, b) => a.localeCompare(b, 'en'));

const groupByStix = new Map();
for (const o of bundle.objects) {
  if (o.type !== 'intrusion-set' || !live(o)) continue;
  const id = attackId(o);
  if (!id || !o.name) continue;
  groupByStix.set(o.id, { id, name: o.name.trim(), aliases: others(o.name.trim(), o.aliases) });
}

const softwareByStix = new Map();
for (const o of bundle.objects) {
  if ((o.type !== 'malware' && o.type !== 'tool') || !live(o) || !o.name) continue;
  softwareByStix.set(o.id, { name: o.name.trim(), aliases: others(o.name.trim(), o.x_mitre_aliases), groupIds: new Set() });
}

for (const o of bundle.objects) {
  if (o.type !== 'relationship' || o.relationship_type !== 'uses' || !live(o)) continue;
  const group = groupByStix.get(o.source_ref);
  const software = softwareByStix.get(o.target_ref);
  if (group && software) software.groupIds.add(group.id);
}

const byId = (a, b) => a.localeCompare(b, 'en', { numeric: true });
const groups = [...groupByStix.values()].sort((a, b) => byId(a.id, b.id));
const software = [...softwareByStix.values()]
  .filter((s) => s.groupIds.size > 0)
  .map((s) => ({ name: s.name, aliases: s.aliases, groupIds: [...s.groupIds].sort(byId) }))
  .sort((a, b) => a.name.localeCompare(b.name, 'en'));

const out = resolve(here, '../src/data/attack-groups.json');
writeFileSync(out, `${JSON.stringify({ groups, software })}\n`);
console.log(`${groups.length} groups, ${software.length} software entries → ${out}`);
