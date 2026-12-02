/** Export / import of progress (attempts, aggregates, concept weights). Untrusted input: validated and whitelisted. */
import { AGGREGATES, ATTEMPTS, ATTEMPT_CAP, CONCEPT_SLOT, applyAggregates, applyConcepts, cleanAggregates, cleanAttempt, cleanConcepts, type Attempt } from './progress';
import { isObj, readSlot, writeSlot, type KV } from './storage';

export const IMPORT_MAX_BYTES = 1_000_000;
export const EXPORT_FORMAT = 'spectrix-pbq-progress';

export function exportProgress(kv: KV, now: number): string {
  return JSON.stringify({ format: EXPORT_FORMAT, version: 1, exportedAt: now, attempts: readSlot(kv, ATTEMPTS), aggregates: readSlot(kv, AGGREGATES), concepts: readSlot(kv, CONCEPT_SLOT) }, null, 2);
}

export type ImportResult = { ok: true; added: number; skipped: number; rejected: number } | { ok: false; error: string };

export function importProgress(kv: KV, text: string, mode: 'merge' | 'replace'): ImportResult {
  if (text.length > IMPORT_MAX_BYTES) return { ok: false, error: 'That file is larger than 1 MB, so it was not imported.' };
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { return { ok: false, error: 'That file is not valid JSON.' }; }
  if (!isObj(raw) || raw.format !== EXPORT_FORMAT || raw.version !== 1 || !Array.isArray(raw.attempts)) {
    return { ok: false, error: 'That file is not a Spectrix PBQ progress export.' };
  }
  if (raw.attempts.length > 2000) return { ok: false, error: 'That file has too many attempts.' };
  const cleaned = raw.attempts.map(cleanAttempt);
  const attempts = cleaned.filter((a): a is Attempt => !!a);
  const rejected = cleaned.length - attempts.length;

  if (mode === 'replace') {
    const aggs = cleanAggregates(raw.aggregates);
    const concepts = cleanConcepts(raw.concepts);
    if (!aggs || !concepts) return { ok: false, error: 'The aggregates or concept weights in that file are not valid.' };
    const uniq = [...new Map(attempts.map((a) => [a.id, a])).values()].sort((a, b) => a.at - b.at).slice(-ATTEMPT_CAP);
    if (writeSlot(kv, ATTEMPTS, uniq) !== 'ok') return { ok: false, error: 'Storage is full; nothing was imported.' };
    writeSlot(kv, AGGREGATES, aggs);
    writeSlot(kv, CONCEPT_SLOT, concepts);
    return { ok: true, added: uniq.length, skipped: attempts.length - uniq.length, rejected };
  }

  // Merge: only attempts with unseen ids, applied to the existing aggregates/weights (imported aggregates ignored).
  const existing = readSlot(kv, ATTEMPTS);
  const seen = new Set(existing.map((a) => a.id));
  const fresh: Attempt[] = [];
  for (const a of attempts) if (!seen.has(a.id)) { seen.add(a.id); fresh.push(a); }
  const merged = [...existing, ...fresh].sort((a, b) => a.at - b.at || (a.id < b.id ? -1 : 1)).slice(-ATTEMPT_CAP);
  if (writeSlot(kv, ATTEMPTS, merged) !== 'ok') return { ok: false, error: 'Storage is full; nothing was imported.' };
  let aggs = readSlot(kv, AGGREGATES);
  let w = readSlot(kv, CONCEPT_SLOT);
  for (const a of fresh.sort((x, y) => x.at - y.at)) { aggs = applyAggregates(aggs, a); w = applyConcepts(w, a); }
  writeSlot(kv, AGGREGATES, aggs);
  writeSlot(kv, CONCEPT_SLOT, w);
  return { ok: true, added: fresh.length, skipped: attempts.length - fresh.length, rejected };
}
