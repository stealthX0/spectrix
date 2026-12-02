/** Template / chain / mock selection. Pure: the caller passes an rng seeded from the UI's entropy source. */
import type { ManifestEntry } from './manifest';
import { MANIFEST } from './manifest';
import { validChains } from './registry';
import type { Rng } from './rng';
import type { ConceptWeights } from './progress';
import type { TopicId } from './types';

/** A template for a topic, preferring one different from `avoid`. */
export function pickTemplate(topic: TopicId, rng: Rng, avoid?: string, manifest: readonly ManifestEntry[] = MANIFEST): ManifestEntry | null {
  const list = manifest.filter((m) => m.topic === topic);
  if (!list.length) return null;
  const others = list.filter((m) => m.id !== avoid);
  return rng.pick(others.length ? others : list);
}

/** Retry weak: the template covering the highest-weight concept, preferring a different template than `lastTemplate`. */
export function retryWeakTemplate(weights: ConceptWeights, rng: Rng, lastTemplate?: string, manifest: readonly ManifestEntry[] = MANIFEST): { entry: ManifestEntry; concept: string } | null {
  const ranked = Object.entries(weights).filter(([, w]) => w > 0).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
  for (const [concept] of ranked) {
    const covering = manifest.filter((m) => m.concepts.includes(concept));
    if (!covering.length) continue;
    const others = covering.filter((m) => m.id !== lastTemplate);
    return { entry: rng.pick(others.length ? others : covering), concept };
  }
  return null;
}

/** A valid chain for Mixed, preferring chains whose topics were not covered this session. */
export function pickChain(rng: Rng, covered: readonly TopicId[], manifest: readonly ManifestEntry[] = MANIFEST): ManifestEntry[] | null {
  const chains = validChains(manifest);
  if (!chains.length) return null;
  const fresh = chains.filter((c) => c.every((e) => !covered.includes(e.topic)));
  const partly = chains.filter((c) => c.some((e) => !covered.includes(e.topic)));
  return rng.pick(fresh.length ? fresh : partly.length ? partly : chains);
}

/** 3-5 distinct topics for a mock, uncovered topics first. */
export function pickMockTopics(rng: Rng, available: readonly TopicId[], covered: readonly TopicId[] = []): TopicId[] {
  if (available.length < 3) return [];
  const n = rng.int(3, Math.min(5, available.length));
  const fresh = rng.shuffle(available.filter((t) => !covered.includes(t)));
  const old = rng.shuffle(available.filter((t) => covered.includes(t)));
  return [...fresh, ...old].slice(0, n);
}
