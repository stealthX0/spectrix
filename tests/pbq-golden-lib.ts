/** Golden snapshots of generated PBQs (audit E2): a digest per stable seed and level, plus a readable excerpt. */
import { createHash } from 'node:crypto';
import { generate } from '../shared/pbq/generate';
import type { Level, PbqTemplate } from '../shared/pbq/types';

export const GOLDEN_SEEDS = [1, 2, 3, 1000, 424242];
export const GOLDEN_DIR = new URL('./golden/', import.meta.url);

export interface GoldenEntry { seed: number; level: Level; sha256: string; title: string; tasks: string[]; firstLine: string }
export interface Golden { id: string; version: number; entries: GoldenEntry[] }

export function goldenFor(tpl: PbqTemplate): Golden {
  const entries: GoldenEntry[] = [];
  for (const seed of GOLDEN_SEEDS) for (const level of [1, 2, 3] as Level[]) {
    const p = generate([tpl], seed, level);
    entries.push({
      seed, level,
      sha256: createHash('sha256').update(JSON.stringify(p)).digest('hex'),
      title: p.title,
      tasks: p.tasks.map((t) => `${t.id}:${t.type}`),
      firstLine: p.artifacts[0]?.lines[2] ?? p.artifacts[0]?.lines[0] ?? '',
    });
  }
  return { id: tpl.id, version: tpl.version, entries };
}
