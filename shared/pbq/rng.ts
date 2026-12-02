/**
 * Seeded randomness for PBQ generation. mulberry32 (public-domain 32-bit generator) plus helpers.
 * Never use Math.random, Date.now or crypto in shared/pbq: only the UI picks the initial seed.
 */

export interface Rng {
  /** Float in [0, 1). */
  next(): number;
  /** Integer in [min, max] inclusive. */
  int(min: number, max: number): number;
  /** True with probability p. */
  chance(p: number): boolean;
  pick<T>(list: readonly T[]): T;
  /** Weighted pick: list of [item, weight]. */
  weighted<T>(list: readonly (readonly [T, number])[]): T;
  /** A shuffled copy (Fisher-Yates). */
  shuffle<T>(list: readonly T[]): T[];
  /** n distinct items in random order. */
  sample<T>(list: readonly T[], n: number): T[];
}

/** mulberry32: returns a function producing uint32 values. */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  };
}

/** FNV-1a 32-bit hash of a string, used to derive independent sub-seeds. */
export function hash32(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

/** murmur3 finalizer: spreads nearby seeds so the first outputs of sequential seeds are not correlated. */
export function fmix32(h: number): number {
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16;
  return h >>> 0;
}

export function createRng(seed: number): Rng {
  const gen = mulberry32(fmix32(fmix32(seed >>> 0) ^ 0x5bd1e995));
  // Warm-up: the first outputs of nearby seeds are less independent.
  for (let i = 0; i < 4; i++) gen();
  const next = () => gen() / 4294967296;
  const int = (min: number, max: number) => {
    if (max < min) throw new Error(`rng.int: empty range ${min}..${max}`);
    return min + Math.floor(next() * (max - min + 1));
  };
  const rng: Rng = {
    next,
    int,
    chance: (p) => next() < p,
    pick: (list) => {
      if (!list.length) throw new Error('rng.pick: empty list');
      return list[int(0, list.length - 1)];
    },
    weighted: (list) => {
      const total = list.reduce((s, [, w]) => s + w, 0);
      let r = next() * total;
      for (const [item, w] of list) {
        r -= w;
        if (r < 0) return item;
      }
      return list[list.length - 1][0];
    },
    shuffle: (list) => {
      const out = list.slice();
      for (let i = out.length - 1; i > 0; i--) {
        const j = int(0, i);
        [out[i], out[j]] = [out[j], out[i]];
      }
      return out;
    },
    sample: (list, n) => rng.shuffle(list).slice(0, Math.min(n, list.length)),
  };
  return rng;
}

/** Independent streams so that, e.g., changing noise never changes facts. */
export interface Streams {
  facts: Rng;
  noise: Rng;
  order: Rng;
  phrase: Rng;
}
export type StreamName = keyof Streams;
export const STREAM_NAMES: readonly StreamName[] = ['facts', 'noise', 'order', 'phrase'];

export function deriveSeed(seed: number, label: string): number {
  return (hash32(label) ^ Math.imul(seed >>> 0, 0x9e3779b1)) >>> 0;
}

/** Split one seed into the four named streams; `salt` separates segments of a mixed chain. */
export function splitStreams(seed: number, salt = ''): Streams {
  return {
    facts: createRng(deriveSeed(seed, `facts${salt}`)),
    noise: createRng(deriveSeed(seed, `noise${salt}`)),
    order: createRng(deriveSeed(seed, `order${salt}`)),
    phrase: createRng(deriveSeed(seed, `phrase${salt}`)),
  };
}

export const MAX_SEED = 0xffffffff;
export const isSeed = (n: unknown): n is number => typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= MAX_SEED;
