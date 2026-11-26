/**
 * Crypto catalogue (data, pure): wallet and exchange brands with their official domains, and the contract addresses
 * drainer kits ask victims to approve or sign for.
 *
 * Distinctive names (opensea, uniswap, trustwallet …) are also in the general BRANDS table (shared/url.ts). Brands whose
 * names are ordinary words (ledger, phantom, blur, optimism, base) are kept HERE only: in BRANDS they would flag every
 * "general ledger" page title and every host with "base" in it. The wallet rules use this table only on a page that
 * already uses wallet APIs, and only on the title, site name and first headings.
 */
export const CRYPTO_BRANDS: Readonly<Record<string, readonly string[]>> = {
  metamask: ['metamask.io', 'consensys.io', 'consensys.net'],
  coinbase: ['coinbase.com', 'cbwallet.com'],
  binance: ['binance.com', 'binance.us', 'bnbchain.org'],
  opensea: ['opensea.io'],
  uniswap: ['uniswap.org', 'app.uniswap.org'],
  pancakeswap: ['pancakeswap.finance'],
  trustwallet: ['trustwallet.com'],
  'trust wallet': ['trustwallet.com'],
  phantom: ['phantom.app', 'phantom.com'],
  ledger: ['ledger.com'],
  trezor: ['trezor.io'],
  blur: ['blur.io'],
  'magic eden': ['magiceden.io'],
  magiceden: ['magiceden.io'],
  arbitrum: ['arbitrum.io', 'arbitrum.foundation'],
  optimism: ['optimism.io'],
  walletconnect: ['walletconnect.com', 'walletconnect.network', 'reown.com'],
  kraken: ['kraken.com'],
  exodus: ['exodus.com'],
};

/** Uniswap's Permit2 contract: one signature lets the spender move every approved token. */
export const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
/** OpenSea's Seaport 1.5 / 1.6 contracts: a signed order can hand over NFTs for nothing. */
export const SEAPORT = ['0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC', '0x0000000000000068F116a894984e2DB1123eB395'] as const;
/** uint256 maximum: an "unlimited" approval. */
export const MAX_UINT = '115792089237316195423570985008687907853269984665640564039457584007913129639935';
