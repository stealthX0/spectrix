/** What extractors write into: a bounded collector for text, facts and URL hits, plus the hook that opens nested files. */
import { LIMITS, type Budget } from './limits';
import type { Fact, TextBlock, TextKind, UrlHit, UrlKind } from './types';
import { urlsFromText } from './urls';

export interface Env {
  budget: Budget;
  texts: TextBlock[];
  facts: Fact[];
  urlHits: UrlHit[];
  /** Adds readable text (capped per entry and in total) and extracts the URLs in it. */
  addText(entry: string, kind: TextKind, text: string): void;
  addFact(f: Fact): void;
  addUrl(h: UrlHit): void;
  /** Opens a nested file (hashed, typed, flagged and recursed into). `why` says where it came from. */
  child(name: string, bytes: Uint8Array, why: string): Promise<void>;
  /** Records that something inside `entry` could not be opened, visibly. */
  notOpened(entry: string, reason: string): void;
}

const URL_KIND_OF: Record<TextKind, UrlKind | null> = { text: 'text', script: 'script', macro: 'macro', formula: 'macro', field: 'macro', strings: 'text', 'html-source': null };

export function makeEnv(budget: Budget, child: Env['child'], notOpened: Env['notOpened']): Env {
  const perEntry = new Map<string, number>();
  const env: Env = {
    budget, texts: [], facts: [], urlHits: [],
    addText(entry, kind, text) {
      if (!text) return;
      const used = perEntry.get(entry) ?? 0;
      let t = text;
      if (used + t.length > LIMITS.maxTextPerEntry) { t = t.slice(0, Math.max(0, LIMITS.maxTextPerEntry - used)); budget.trip('text-entry', 'Text from one entry was cut at the per-entry limit.'); }
      if (budget.textChars + t.length > LIMITS.maxTextTotal) { t = t.slice(0, Math.max(0, LIMITS.maxTextTotal - budget.textChars)); budget.trip('text-total', 'Extracted text was cut at the total limit.'); }
      if (!t) return;
      perEntry.set(entry, used + t.length);
      budget.textChars += t.length;
      env.texts.push({ entry, kind, text: t });
      const uk = URL_KIND_OF[kind];
      if (uk) urlsFromText(t, uk, entry, env.addUrl, kind);
    },
    addFact(f) {
      if (budget.facts >= LIMITS.maxFacts) { budget.trip('facts', 'Too many structural facts; the rest were not recorded.'); return; }
      budget.facts++;
      env.facts.push(f);
    },
    addUrl(h) {
      if (budget.urlHits >= LIMITS.maxUrlHits) { budget.trip('url-hits', 'Too many URL occurrences; the rest were not recorded.'); return; }
      budget.urlHits++;
      env.urlHits.push(h);
    },
    child,
    notOpened,
  };
  return env;
}
