/**
 * Regression guard for the detection-expansion rules: ten small fixtures of ordinary pages that look a little like the
 * attacks the new rules hunt for. None of the new rules may raise a finding above low on them, and no conclusive
 * combination may complete. This is the test that keeps false positives down as the rule set grows.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzePage, PAGE_RULES } from '../shared/pageAnalysis';
import type { PageCapture, ScriptSource } from '../shared/pageCapture';
import type { UrlSeverity } from '../shared/types';
import { behaviour, external, inline, pageCapture, pageCtx, pageForm } from './fixtures/sandbox';

/** The rules this expansion added (ids in PAGE_RULES). */
const NEW_RULES = ['exfil', 'favicon', 'hotlink', 'free-host', 'open-redirect', 'tds', 'kit-traces', 'wallet', 'seed', 'miner', 'skimmer', 'keylogger', 'webmail', 'anti-analysis', 'smuggling', 'scareware', 'push', 'bitb', 'gated', 'prefilled', 'fake-shop', 'investment'];
const RANK: Record<UrlSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const at = (url: string, x: Partial<PageCapture> = {}, page: Parameters<typeof pageCapture>[1] = {}) => pageCapture({ finalUrl: url, requestedUrl: url, documents: [{ url, status: 200 }], ...x }, page);
const nav = (n: number) => Array.from({ length: n }, (_, i) => ({ kind: 'link' as const, text: ['Home', 'Contact', 'Privacy', 'Shop', 'About', 'Terms'][i % 6], target: null, targetHost: null, visible: true }));

const CORPUS: { name: string; capture: PageCapture; scripts?: ScriptSource[] }[] = [
  { name: 'a news article', capture: at('https://news.example.com/2026/11/markets', { title: 'Markets rally as rates hold', text: 'Stocks rose on Tuesday after the central bank held rates. '.repeat(30) }, { actions: nav(12) }) },
  {
    name: 'a Shopify store on its own domain', capture: at('https://shop.example-goods.com/', { title: 'Example Goods: Winter sale', text: 'Winter sale: up to 30% off coats. Free shipping over $50.', favicon: { url: 'https://cdn.shopify.com/s/files/favicon.png', sha256: null, bytes: 1, contentType: 'image/png' } }, { actions: nav(10) }),
    scripts: [external('https://cdn.shopify.com/s/trekkie.js', "navigator.sendBeacon('/monorail', d); window.addEventListener('beforeunload', flush);")],
  },
  {
    name: 'a company’s own Roundcube', capture: at('https://mail.example-corp.com/', { title: 'Example Corp Webmail :: Welcome to Roundcube Webmail', text: 'Roundcube Webmail\\nUsername\\nPassword\\nLogin', forms: [pageForm({ actionUrl: 'https://mail.example-corp.com/?_task=login', actionHost: 'mail.example-corp.com', actionPath: '/', inputs: [{ tag: 'input', type: 'text', name: '_user', autocomplete: null }, { tag: 'input', type: 'password', name: '_pass', autocomplete: null }] })] }),
  },
  {
    name: 'a dApp with wallet connect', capture: at('https://app.example-dex.org/swap', { title: 'Example DEX', text: 'Swap tokens instantly. Connect wallet.' }),
    scripts: [inline("await ethereum.request({ method: 'eth_requestAccounts' }); await token.approve(router, ethers.MaxUint256); provider.send('eth_signTypedData_v4', [a, d]);")],
  },
  {
    name: 'an NFT mint page on its own domain', capture: at('https://mint.example-art.xyz/', { title: 'Example Art Collection: Mint', text: 'Mint now. 0.01 ETH. View the collection on OpenSea.' }),
    scripts: [inline("connectWallet(); await nft.setApprovalForAll(market, true);")],
  },
  {
    name: 'a security blog quoting a ClickFix lure and a drainer lure', capture: at('https://blog.example-sec.com/clickfix', { title: 'How ClickFix works', text: 'The fake page says “Press Win+R, then Ctrl+V and Enter”. Drainers say “Connect your wallet to claim your rewards”. Never do this.' }, { quoted: ['Press Win+R, then Ctrl+V and Enter', 'Connect your wallet to claim your rewards'] }),
  },
  {
    name: 'a Cloudflare challenge page', capture: at('https://www.example-site.com/', { title: 'Just a moment...', text: 'Checking if the site connection is secure. Verifying you are human.' }, { behaviour: behaviour({ captcha: ['iframe[src*="challenges.cloudflare.com"]'] }) }),
    scripts: [inline('if (navigator.webdriver) { window._cf_chl_opt.flag = 1; }')],
  },
  {
    name: 'a docs page with a Telegram bot tutorial', capture: at('https://docs.example.org/bots/telegram', { title: 'Build a Telegram bot', text: 'Call https://api.telegram.org/bot<token>/getMe to test your token.' }, { actions: [{ kind: 'link', text: 'Bot API reference', target: 'https://core.telegram.org/bots/api', targetHost: 'core.telegram.org', visible: true }] }),
    scripts: [inline("// const url = 'https://api.telegram.org/bot1234567890:AAEexampleexampleexampleexampleexam/getMe'")],
  },
  {
    name: 'a marketing page using Formspree for its newsletter', capture: at('https://www.example-studio.com/', { title: 'Example Studio', text: 'Subscribe to our newsletter.', forms: [pageForm({ hasPassword: false, hasEmail: true, crossSite: true, actionUrl: 'https://formspree.io/f/xyz', actionHost: 'formspree.io', actionPath: '/f/xyz', inputs: [{ tag: 'input', type: 'email', name: 'email', autocomplete: null }] })] }, { actions: nav(8) }),
  },
  {
    name: 'a photo site with right-click disabled', capture: at('https://photos.example-artist.com/', { title: 'Portfolio', text: 'Landscapes and portraits. All images © the artist.' }, { behaviour: behaviour({ contextMenuBlocked: true }) }),
    scripts: [inline("document.addEventListener('contextmenu', function (e) { e.preventDefault(); });")],
  },
];

describe('benign corpus: the new rules stay at low or below on ordinary pages', () => {
  const rules = PAGE_RULES.filter((r) => NEW_RULES.includes(r.id));
  it('every new rule is registered', () => assert.equal(rules.length, NEW_RULES.length));

  for (const page of CORPUS) {
    it(page.name, () => {
      const ctx = pageCtx(page.capture, page.scripts ?? []);
      for (const r of rules) {
        for (const s of r.run(ctx)) assert.ok(RANK[s.severity] <= RANK.low, `${r.id} raised ${s.id} (${s.severity}): ${s.title}`);
      }
      const all = analyzePage(page.capture, page.scripts ?? []).signals;
      assert.ok(!all.some((s) => s.id.startsWith('sandbox-conclusive-')), all.filter((s) => s.combination).map((s) => s.id).join());
    });
  }
});
