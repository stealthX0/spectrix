/**
 * Template registry. Each topic's templates load through a STATIC import map (Vite splits one chunk per topic); import
 * paths are never built from strings or URL values. Landing-page counts come from the static manifest instead.
 */
import { MANIFEST, type ManifestEntry } from './manifest';
import { TOPIC_IDS } from './topics';
import type { PbqTemplate, TopicId } from './types';

type TopicModule = { templates: PbqTemplate[] };

export const TOPIC_LOADERS: Record<TopicId, () => Promise<TopicModule>> = {
  siem: () => import('./templates/siem/topic-siem'),
  recon: () => import('./templates/recon/topic-recon'),
  windows: () => import('./templates/windows/topic-windows'),
  vuln: () => import('./templates/vuln/topic-vuln'),
  intel: () => import('./templates/intel/topic-intel'),
  ir: () => import('./templates/ir/topic-ir'),
  firewall: () => import('./templates/firewall/topic-firewall'),
  malware: () => import('./templates/malware/topic-malware'),
  phishing: () => import('./templates/phishing/topic-phishing'),
  webapp: () => import('./templates/webapp/topic-webapp'),
};

const loaded = new Map<TopicId, PbqTemplate[]>();

/** Loads one topic (retrying once, for a stale chunk after a redeploy). */
export async function loadTopic(topic: TopicId, loaders: Record<TopicId, () => Promise<TopicModule>> = TOPIC_LOADERS): Promise<PbqTemplate[]> {
  const hit = loaded.get(topic);
  if (hit) return hit;
  let mod: TopicModule;
  try { mod = await loaders[topic](); } catch { mod = await loaders[topic](); }
  loaded.set(topic, mod.templates);
  return mod.templates;
}

export async function loadTopics(topics: readonly TopicId[]): Promise<PbqTemplate[]> {
  const lists = await Promise.all([...new Set(topics)].map((t) => loadTopic(t)));
  return lists.flat();
}

export const manifestFor = (topic: TopicId): ManifestEntry[] => MANIFEST.filter((m) => m.topic === topic);
export const topicOf = (templateId: string): TopicId | undefined => MANIFEST.find((m) => m.id === templateId)?.topic;
export const currentVersion = (templateId: string): number | undefined => MANIFEST.find((m) => m.id === templateId)?.version;
export const availableTopics = (): TopicId[] => TOPIC_IDS.filter((t) => manifestFor(t).length > 0);

/** A chain is valid when every later segment accepts something an earlier segment provides, with distinct topics. */
export function chainValid(chain: readonly ManifestEntry[]): boolean {
  if (chain.length < 2 || chain.length > 3) return false;
  if (new Set(chain.map((c) => c.topic)).size !== chain.length) return false;
  for (let i = 1; i < chain.length; i++) {
    const before = new Set(chain.slice(0, i).flatMap((c) => c.provides));
    if (!chain[i].accepts.some((a) => before.has(a))) return false;
  }
  return chain.every((c) => c.mixable);
}

/** Every valid chain (2-3 segments) from the manifest. */
export function validChains(manifest: readonly ManifestEntry[] = MANIFEST): ManifestEntry[][] {
  const out: ManifestEntry[][] = [];
  const m = manifest.filter((x) => x.mixable);
  for (const a of m) for (const b of m) {
    if (chainValid([a, b])) out.push([a, b]);
    for (const c of m) if (chainValid([a, b, c])) out.push([a, b, c]);
  }
  return out;
}
