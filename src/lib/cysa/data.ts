import { SET_IDS, type SetFile, type SetId, type SetIndex } from './types';
import { validateSet } from './validate';

/**
 * Loads the generated question data (src/data/cysa/, gitignored). The globs are lazy, so each set is its own chunk and is
 * fetched only when that quiz starts. When the folder is absent (a fresh clone or a git-based deploy) the globs are
 * empty, the build still succeeds and the page shows "Question data not installed on this build".
 */
const SETS = import.meta.glob<{ default: SetFile }>('../../data/cysa/*.json');
const IMAGES = import.meta.glob<string>('../../data/cysa/img/*.webp', { query: '?url', import: 'default' });

const path = (name: string) => `../../data/cysa/${name}`;

export class DataError extends Error {
  constructor(message: string, readonly kind: 'missing' | 'invalid' | 'load') { super(message); }
}

export const dataInstalled = () => path('index.json') in SETS;

let indexPromise: Promise<SetIndex | null> | null = null;

/** The set index (titles, counts, versions), or null when the data is not installed. */
export function loadIndex(): Promise<SetIndex | null> {
  if (!indexPromise) {
    const load = SETS[path('index.json')];
    indexPromise = load
      ? load().then((m) => m.default as unknown as SetIndex).catch((e) => { indexPromise = null; throw new DataError(String(e?.message ?? e), 'load'); })
      : Promise.resolve(null);
  }
  return indexPromise;
}

const setCache = new Map<SetId, Promise<SetFile>>();

/** Loads and validates one set. Rejects with DataError when it is missing, fails to load or fails validation. */
export function loadSet(set: SetId): Promise<SetFile> {
  if (!SET_IDS.includes(set)) return Promise.reject(new DataError(`Unknown set ${set}`, 'missing'));
  let p = setCache.get(set);
  if (!p) {
    const load = SETS[path(`${set}.json`)];
    p = !load
      ? Promise.reject(new DataError('Question data not installed on this build.', 'missing'))
      : load().then((m) => {
        const data = m.default;
        const errs = validateSet(data);
        if (errs.length) throw new DataError(`The ${set} data failed validation (${errs.length} problem${errs.length === 1 ? '' : 's'}).`, 'invalid');
        return data;
      });
    p.catch(() => setCache.delete(set));
    setCache.set(set, p);
  }
  return p;
}

/** URL of an exhibit image, or null when it is not part of this build. */
export function imageUrl(name: string): Promise<string | null> {
  const load = IMAGES[path(`img/${name}`)];
  return load ? load().catch(() => null) : Promise.resolve(null);
}
