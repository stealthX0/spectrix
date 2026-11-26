/**
 * Regenerates shared/pageRules/catalogue/favicons.ts: the SHA-256 of each brand's official favicon bytes.
 *
 * Run by a maintainer (`npm run data:favicons`), never by the Worker. Reads scripts/favicon-sources.json
 * ({ brand: [official favicon URLs] }, brand keys from BRANDS in shared/url.ts), fetches each URL, hashes the raw
 * response bytes exactly as the in-page extraction does (worker/_lib/pageExtract.ts: SHA-256 of the response body),
 * and rewrites the catalogue. A URL that fails is reported and skipped; hashes already in the catalogue for brands
 * whose every URL failed are kept, so a flaky run never empties the list.
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { BRANDS } from '../shared/url';
import { BRAND_FAVICONS } from '../shared/pageRules/catalogue/favicons';

const OUT = new URL('../shared/pageRules/catalogue/favicons.ts', import.meta.url);
const sources = JSON.parse(readFileSync(new URL('./favicon-sources.json', import.meta.url), 'utf8')) as Record<string, string[]>;
const MAX = 524_288; // the extraction's favicon cap

async function hashOf(url: string): Promise<string | null> {
  const res = await fetch(url, { redirect: 'follow', headers: { accept: 'image/*,*/*;q=0.8' } });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  if (!bytes.byteLength || bytes.byteLength > MAX) throw new Error(`${bytes.byteLength} bytes`);
  return createHash('sha256').update(bytes).digest('hex');
}

const out: Record<string, string> = {};
for (const [brand, urls] of Object.entries(sources)) {
  if (!BRANDS[brand]) { console.warn(`skip ${brand}: not a BRANDS key`); continue; }
  let got = 0;
  for (const url of urls) {
    try {
      const h = await hashOf(url);
      if (h) { out[h] = brand; got++; console.log(`${brand}  ${h.slice(0, 16)}…  ${url}`); }
    } catch (e) { console.warn(`fail ${brand} ${url}: ${(e as Error).message}`); }
  }
  if (!got) for (const [h, b] of Object.entries(BRAND_FAVICONS)) if (b === brand) out[h] = b;
}

const head = readFileSync(OUT, 'utf8').split('export const BRAND_FAVICONS')[0];
const body = Object.entries(out).sort(([, a], [, b]) => a.localeCompare(b)).map(([h, b]) => `  '${h}': '${b}',`).join('\n');
writeFileSync(OUT, `${head}export const BRAND_FAVICONS: Readonly<Record<string, string>> = {\n${body}${body ? '\n' : ''}};\n`);
console.log(`${Object.keys(out).length} hashes written`);
