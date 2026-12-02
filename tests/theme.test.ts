/** Light / dark theme guards: the init script is wired up and components use theme tokens, not dark-only colours. */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';

const files = (dir: string): string[] => readdirSync(dir).flatMap((f) => { const p = join(dir, f); return statSync(p).isDirectory() ? files(p) : /\.(tsx?|css)$/.test(f) ? [p] : []; });
const src = files('src').filter((f) => !f.startsWith(join('src', 'data')));

describe('theme', () => {
  it('index.html loads the theme script before the app (no flash of the wrong theme; CSP allows only same-origin scripts)', () => {
    const html = readFileSync('index.html', 'utf8');
    const init = html.indexOf('<script src="/theme-init.js"></script>');
    assert.ok(init > 0 && init < html.indexOf('/src/main.tsx'));
    assert.match(readFileSync('public/theme-init.js', 'utf8'), /spectrix\.theme/);
  });
  it('every colour token has a light value', () => {
    const css = readFileSync('src/index.css', 'utf8');
    const dark = [...css.matchAll(/--color-([a-z0-9-]+):/g)].map((m) => m[1]).filter((t, i, a) => a.indexOf(t) === i);
    const light = css.slice(css.indexOf(':root[data-theme="light"]'));
    for (const t of dark) assert.match(light, new RegExp(`--color-${t}:`), `--color-${t} has no light value`);
  });
  it('components use theme tokens instead of dark-only colours', () => {
    const bad = /bg-white\/|hover:bg-white|text-\[#04202a\]|bg-\[#(?:0a1128|0c1529|0f1a31|13203b|1b2844|0b1426|0b1325|0e172b)\]|text-\[#(?:ef4444|facc15)\]/;
    const hits = src.filter((f) => bad.test(readFileSync(f, 'utf8')));
    assert.deepEqual(hits, []);
  });
});
