/**
 * Script API tags (pure): one pass over the readable script sources that records which risky browser APIs each script
 * uses. Rules then ask "which tags, and in the same script?" instead of re-scanning up to 768 KB each.
 *
 * Every pattern is linear or bounded ({0,400}?), so the worst case stays within the CPU the obfuscation scan already
 * spends. Labels name a script by its origin only, never by content.
 */
import type { ScriptSource } from '../pageCapture';
import { MAX_UINT, PERMIT2, SEAPORT } from './catalogue/crypto';
import { scriptLabel } from './core';

export type ApiTag =
  | 'wallet-connect' | 'wallet-approval' | 'wallet-permit' | 'wallet-sign' | 'solana-sign' | 'drainer-name' | 'seed-wordlist'
  | 'key-listener' | 'input-read' | 'beacon' | 'websocket'
  | 'devtools-trap' | 'debugger-loop' | 'key-block' | 'contextmenu-block' | 'webdriver-check' | 'ip-lookup'
  | 'blob-download' | 'ms-save-blob' | 'embedded-pe' | 'embedded-archive'
  | 'fullscreen' | 'keyboard-lock' | 'beforeunload' | 'history-flood' | 'notification' | 'miner';

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export const API_PATTERNS: readonly { tag: ApiTag; re: RegExp }[] = [
  { tag: 'wallet-connect', re: /\beth_requestAccounts\b|\bwallet_switchEthereumChain\b|\bweb3modal\b|\bWalletConnect\b|\bconnectWallet\b|\bwindow\.ethereum\.enable\s*\(/ },
  { tag: 'wallet-approval', re: new RegExp(String.raw`\bsetApprovalForAll\b|\bincreaseAllowance\b|\bapprove\s*\([^)]{0,160}(?:MaxUint256|MAX_UINT|maxUint256|0xf{60,64}|${MAX_UINT})`, 'i') },
  { tag: 'wallet-permit', re: new RegExp(String.raw`${PERMIT2}|\bPermitSingle\b|\bPermitBatch\b|\bpermitTransferFrom\b`, 'i') },
  { tag: 'wallet-sign', re: new RegExp(String.raw`\beth_signTypedData(?:_v[34])?\b|\beth_sign\b|${SEAPORT.map(esc).join('|')}`, 'i') },
  { tag: 'solana-sign', re: /\bsignAllTransactions\b|\bsolana\.connect\s*\(/ },
  { tag: 'drainer-name', re: /\bdrainer\b|\bdrainAll\b|\bclaimDrain\b|\bInferno ?Drainer\b|\bAngel ?Drainer\b|\bPink ?Drainer\b/i },
  { tag: 'seed-wordlist', re: /\babandon\W{1,6}ability\W{1,6}able\W{1,6}about\W{1,6}above\b/ },
  { tag: 'key-listener', re: /addEventListener\s*\(\s*['"`](?:keydown|keyup|keypress|input)['"`]|\.on(?:keydown|keyup|keypress|input)\s*=/ },
  { tag: 'input-read', re: /(?:querySelector(?:All)?|getElementById|getElementsByName)\s*\(\s*['"`][^'"`]{0,60}(?:pass|pwd|card|cc_?num|cvv|cvc|expir|otp|mnemonic|seed)[^'"`]{0,60}['"`]\s*\)[^;]{0,40}\.value/i },
  { tag: 'beacon', re: /navigator\.sendBeacon\s*\(|new\s+Image\s*\(\s*\)\s*\.src\s*=/ },
  { tag: 'websocket', re: /new\s+WebSocket\s*\(/ },
  { tag: 'devtools-trap', re: /\bdevtools-?detect|\bdevtoolsOpen\b|outer(?:Width|Height)\s*-\s*(?:window\.)?inner(?:Width|Height)\s*>\s*\d{2,3}/i },
  { tag: 'debugger-loop', re: /set(?:Interval|Timeout)\s*\(\s*(?:function\s*\(\s*\)\s*\{|\(\s*\)\s*=>\s*\{?)\s*debugger|constructor\s*\(\s*['"`]debugger['"`]\s*\)/ },
  { tag: 'key-block', re: /(?:keyCode|which)\s*===?\s*123\b|\bkey\s*===?\s*['"`]F12['"`]|ctrlKey\s*&&[^;]{0,60}(?:keyCode|which)\s*===?\s*(?:85|73|74)\b/ },
  { tag: 'contextmenu-block', re: /addEventListener\s*\(\s*['"`]contextmenu['"`][\s\S]{0,200}?preventDefault|oncontextmenu\s*=\s*(?:function|\(\s*\)|['"`]\s*return false)/ },
  { tag: 'webdriver-check', re: /navigator\.webdriver|\bHeadlessChrome\b|window\.callPhantom|window\._phantom|__nightmare|\bdomAutomation\b/ },
  { tag: 'ip-lookup', re: /https?:\/\/(?:api\.)?(?:ipapi\.co|ipinfo\.io|ip-api\.com|ipify\.org|ipwho\.is|ipgeolocation\.io|geoplugin\.net|extreme-ip-lookup\.com|freeipapi\.com)\b/i },
  { tag: 'blob-download', re: /URL\.createObjectURL\s*\([\s\S]{0,400}?\.download\s*=|\.download\s*=[\s\S]{0,400}?URL\.createObjectURL/ },
  { tag: 'ms-save-blob', re: /\bmsSaveOrOpenBlob\b|\bmsSaveBlob\b/ },
  { tag: 'embedded-pe', re: /['"`]TVqQAAMAAAAEAAAA[A-Za-z0-9+/]{200,}/ },
  { tag: 'embedded-archive', re: /['"`](?:UEsDB[BA]|UmFyIRoH|N3q8ryccAA)[A-Za-z0-9+/]{400,}/ },
  { tag: 'fullscreen', re: /\.(?:requestFullscreen|webkitRequestFullScreen|webkitRequestFullscreen)\s*\(/ },
  { tag: 'keyboard-lock', re: /navigator\.keyboard\.lock\s*\(|requestPointerLock\s*\(/ },
  { tag: 'beforeunload', re: /onbeforeunload\s*=|addEventListener\s*\(\s*['"`]beforeunload['"`]/ },
  { tag: 'history-flood', re: /for\s*\([^)]{0,60}\)\s*\{?\s*history\.pushState|history\.pushState[\s\S]{0,80}?setInterval/ },
  { tag: 'notification', re: /Notification\.requestPermission\s*\(|pushManager\.subscribe\s*\(/ },
  { tag: 'miner', re: /\bCoinHive\b|\bCryptoLoot\b|stratum\+tcp:\/\/|\bWebMinePool\b|\bcryptonight\b/i },
];

export interface ApiUse { tag: ApiTag; script: number; label: string }

/** Which tagged APIs each script uses. Labels name the script by origin only, never by content. */
export function scriptApis(scripts: readonly ScriptSource[]): ApiUse[] {
  const out: ApiUse[] = [];
  scripts.forEach((s, i) => {
    const label = scriptLabel(s, i);
    for (const p of API_PATTERNS) if (p.re.test(s.text)) out.push({ tag: p.tag, script: i, label });
  });
  return out;
}
