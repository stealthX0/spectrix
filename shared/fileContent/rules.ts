/**
 * The content rule registry (like PAGE_RULES). A rule is a small pure function over what the extractors collected; it
 * returns findings with a severity, a plain explanation and evidence (entry name and a short escaped excerpt).
 * Add a rule: write the function, append it to CONTENT_RULES, add a positive and a benign fixture in tests.
 * Triage only: findings add to the score, nothing in a file can lower it, and "no findings" is never "safe".
 */
import { defang } from '../domain';
import { MS_KIT_NAMES, MS_SIGNIN_CDNS, oauthUrlSignals } from '../oauthMs';
import { analyzeContent } from '../phishing/content';
import { detectLanguage } from '../phishing/language';
import type { Severity } from '../fileAnalysis';
import { BRANDS, parseTargetUrl, SUSPICIOUS_TLDS } from '../url';
import { MACRO_DOC_EXT } from './detect';
import { excerptAt } from './decode';
import { LIMITS, type Truncation } from './limits';
import { extOf, safeName } from './names';
import type { ContentEntry, ContentFinding, EmbeddedFile, Evidence, Fact, TextBlock, TextKind, UrlRecord } from './types';
import { isHidden, joinStringLiterals } from './urls';

export interface RuleContext {
  name: string;
  fileKind: string;
  entries: ContentEntry[];
  facts: Fact[];
  texts: TextBlock[];
  urls: UrlRecord[];
  embedded: EmbeddedFile[];
  truncated: Truncation[];
  notOpened: { entry: string; reason: string }[];
  /** The soft time budget: checked before each rule, so a slow rule set cannot run past it. */
  expired?: () => boolean;
}
export interface ContentRule { id: string; title: string; run(ctx: RuleContext): ContentFinding[] }

const SCAN_CAP = 600_000;
const CODE: readonly TextKind[] = ['macro', 'script', 'formula', 'field'];

const find = (rule: string, severity: Severity, title: string, detail: string, evidence: Evidence[] = [], supersedes?: string[]): ContentFinding =>
  ({ rule, severity, title, detail, ...(evidence.length ? { evidence: evidence.slice(0, LIMITS.maxEvidence) } : {}), ...(supersedes ? { supersedes } : {}) });
const fev = (f: Fact): Evidence => ({ entry: safeName(f.entry, 140), excerpt: excerptAt(f.detail ?? f.id, 0, 0, 140) });
const factsOf = (ctx: RuleContext, ...ids: string[]) => ctx.facts.filter((f) => ids.includes(f.id));
const textsOf = (ctx: RuleContext, kinds: readonly TextKind[]) => ctx.texts.filter((t) => kinds.includes(t.kind));
const nodeOf = (ctx: RuleContext, path: string) => ctx.entries.find((e) => e.path === path);

/** Evidence excerpts for the first few matches of `re` across the given texts. The regexes here avoid nested quantifiers. */
function scan(texts: TextBlock[], re: RegExp, max: number = LIMITS.maxEvidence): Evidence[] {
  const out: Evidence[] = [];
  const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
  let budget = LIMITS.maxScanChars;
  for (const t of texts) {
    if (budget <= 0) break;
    const body = t.text.length > Math.min(SCAN_CAP, budget) ? t.text.slice(0, Math.min(SCAN_CAP, budget)) : t.text;
    budget -= body.length;
    g.lastIndex = 0;
    for (let m = g.exec(body); m; m = g.exec(body)) {
      out.push({ entry: safeName(t.entry, 140), excerpt: excerptAt(body, m.index, m[0].length) });
      if (out.length >= max) return out;
      if (m[0].length === 0) g.lastIndex++;
    }
  }
  return out;
}
const has = (texts: TextBlock[], re: RegExp): boolean => {
  let budget = LIMITS.maxScanChars;
  for (const t of texts) {
    if (budget <= 0) return false;
    const body = t.text.length > Math.min(SCAN_CAP, budget) ? t.text.slice(0, Math.min(SCAN_CAP, budget)) : t.text;
    budget -= body.length;
    if (re.test(body)) return true;
  }
  return false;
};
const csv = (a: string[]) => [...new Set(a)].join(', ');

/* ----------------------------------------------------------- macros and scripts */

const EXEC_API = /\bShell(?:Execute)?\s*\(|\bShell\s+["']|WScript\.Shell|Win32_Process|\bCreateProcess[AW]?\b|\bShellExecute[AW]?\b|\b\w{0,40}[Ss]hell\w{0,20}\.Run\s*\(|\bExec\s*\(|\bStart-Process\b|ActiveXObject\s*\(\s*["']WScript/;
const LOLBIN = /\b(?:certutil|bitsadmin|mshta|regsvr32|rundll32|wmic|schtasks|cscript|msiexec|installutil|regasm|odbcconf|forfiles)(?:\.exe)?\b/i;
const DOWNLOAD = /URLDownloadToFile[AW]?\b|\bDownloadString\b|\bDownloadFile\b|\bDownloadData\b|\bInvoke-WebRequest\b|\bStart-BitsTransfer\b|\bMSXML2\.(?:Server)?XMLHTTP|\bMicrosoft\.XMLHTTP|WinHttp\.WinHttpRequest|ADODB\.Stream|\bNet\.WebClient\b/i;
const XLM_EXEC = /\bEXEC\(|\bCALL\(|\bREGISTER\(|\bFORMULA\.FILL\(|\bRUN\(/;

const deobCache = new WeakMap<TextBlock, TextBlock | null>();
/**
 * The code as it runs, not as it is written: string pieces joined ("WScr" & "ipt.Sh" & "ell") and cmd / PowerShell
 * escape characters dropped (p^o^w^e^r^s^h^e^l^l, p`ow`ershell). Null when that changes nothing.
 */
function deobfuscated(t: TextBlock): TextBlock | null {
  if (deobCache.has(t)) return deobCache.get(t)!;
  const body = t.text.length > SCAN_CAP ? t.text.slice(0, SCAN_CAP) : t.text;
  const joined = joinStringLiterals(body).replace(/([A-Za-z])[\^`]+(?=[A-Za-z])/g, '$1');
  const out = joined !== body ? { entry: t.entry, kind: t.kind, text: joined } : null;
  deobCache.set(t, out);
  return out;
}

function scriptTexts(ctx: RuleContext): TextBlock[] {
  const raw = ctx.texts.filter((t) => CODE.includes(t.kind) || (t.kind === 'strings' && nodeOf(ctx, t.entry)?.flags.includes('shortcut')));
  return raw.flatMap((t) => { const d = deobfuscated(t); return d ? [t, d] : [t]; });
}
/** A script file that is the whole upload (not code inside a document or archive): admin scripts look like droppers. */
const standaloneScript = (ctx: RuleContext, entry: string): boolean => ctx.entries[0]?.kind === 'script' && entry === ctx.entries[0].path;

const ruleExecDownload: ContentRule = {
  id: 'exec-download', title: 'Macro or script launches programs or downloads code',
  run(ctx) {
    const out: ContentFinding[] = [];
    const byEntry = new Map<string, TextBlock[]>();
    for (const t of scriptTexts(ctx)) byEntry.set(t.entry, [...(byEntry.get(t.entry) ?? []), t]);
    const exec: Evidence[] = [], dl: Evidence[] = [], lol: Evidence[] = [];
    let both = false, embeddedBoth = false;
    for (const [entry, ts] of byEntry) {
      const e = scan(ts, EXEC_API, 3), x = scan(ts.filter((t) => t.kind === 'formula'), XLM_EXEC, 2), d = scan(ts, DOWNLOAD, 3), l = scan(ts, LOLBIN, 3);
      const hasExec = e.length + x.length > 0;
      let here = hasExec && d.length > 0;
      if ((hasExec || l.length) && has(ts, /https?:\/\//i)) here = here || d.length > 0 || l.length > 0;
      if (here) { both = true; if (!standaloneScript(ctx, entry)) embeddedBoth = true; }
      exec.push(...e, ...x); dl.push(...d); lol.push(...l);
    }
    // inside a document or archive this is a dropper; as a standalone script it is also what installers do
    if (both) out.push(find('exec-download', embeddedBoth ? 'high' : 'medium', 'Script or macro downloads and runs code', embeddedBoth ? 'It combines a way to fetch remote content with a way to start programs, the usual shape of a malware dropper.' : 'It fetches remote content and starts programs: the shape of a dropper, and also of an installer script. Check where it downloads from.', [...dl, ...exec, ...lol]));
    else {
      if (exec.length) out.push(find('exec-download', 'medium', 'Macro or script starts programs', 'It can launch other programs or shell commands. Office files rarely need to.', exec));
      if (dl.length) out.push(find('exec-download', 'medium', 'Macro or script downloads from the internet', 'It fetches content from a remote server when run.', dl));
      if (lol.length) out.push(find('exec-download', 'medium', 'Uses built-in Windows tools often abused to run or fetch code', 'Tools such as certutil, mshta, regsvr32 or rundll32 are legitimate but are favourite living-off-the-land helpers.', lol));
    }
    return out;
  },
};

const rulePowerShell: ContentRule = {
  id: 'powershell', title: 'PowerShell with encoded or hidden execution',
  run(ctx) {
    const ts = scriptTexts(ctx);
    const enc = scan(ts, /powershell(?:\.exe)?[^\n]{0,200}?\s-(?:e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i, 3);
    const b64 = scan(ts, /FromBase64String\s*\(/i, 2);
    const iex = scan(ts, /\bIEX\b|Invoke-Expression/i, 2);
    const hid = scan(ts, /-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?\b|-ep\s+bypass|-executionpolicy\s+bypass/i, 3);
    if (!enc.length && !(b64.length && iex.length) && !hid.length) return [];
    const high = enc.length > 0 || (iex.length > 0 && (b64.length > 0 || has(ts, DOWNLOAD)));
    return [find('powershell', high ? 'high' : 'medium', high ? 'PowerShell runs an encoded or downloaded command' : 'PowerShell is started hidden or with protections off', 'Encoded commands, Invoke-Expression and hidden windows are used to run code without the user seeing it.', [...enc, ...iex, ...b64, ...hid])];
  },
};

const ruleObfuscation: ContentRule = {
  id: 'obfuscation', title: 'Obfuscated code',
  run(ctx) {
    const ts = textsOf(ctx, ['macro', 'script', 'formula']);
    const run = scriptTexts(ctx).filter((t) => t.kind !== 'field');
    const b64 = scan(ts, /[A-Za-z0-9+/]{300,}={0,2}/, 2);
    const hex = scan(ts, /(?:[0-9a-fA-F]{2}){200,}/, 2);
    const chr = scan(ts, /(?:Chr[W$]?\(\s*\d{1,3}\s*\)\s*[&+]\s*){8,}/i, 2);
    const cat = scan(ts, /(?:"[^"\n]{1,6}"\s*[&+]\s*){12,}/, 2);
    const xor = scan(ts, /\bFor\b[^\n]{0,80}\n[^\n]{0,200}\bXor\b|charCodeAt\([^)]{0,40}\)\s*\^|\beval\s*\([^)]{0,80}(?:atob|unescape|fromCharCode)/i, 2);
    const rev = scan(ts, /\bStrReverse\s*\(|\bCallByName\s*\(/i, 2);
    const caret = scan(ts, /(?:[A-Za-z]\^){4,}[A-Za-z]|(?:[A-Za-z]`){3,}[A-Za-z]/, 2);
    const ev = [...b64, ...hex, ...chr, ...cat, ...xor, ...rev, ...caret];
    if (!ev.length) return [];
    const exec = has(run, EXEC_API) || has(run, DOWNLOAD) || has(run, LOLBIN);
    return [find('obfuscation', exec ? 'high' : 'medium', exec ? 'Obfuscated code that also runs programs or downloads' : 'Obfuscated code', 'Long encoded blobs, character-code chains, string splicing and XOR loops hide what code does from readers and scanners.', ev)];
  },
};

const ruleMacroPresent: ContentRule = {
  id: 'macro-present', title: 'VBA macro project',
  run(ctx) {
    const f = factsOf(ctx, 'vba-present');
    if (!f.length) return [];
    const mods = factsOf(ctx, 'vba-module').map((m) => m.detail ?? '');
    const unreadable = factsOf(ctx, 'vba-unreadable');
    const out = [find('macro-present', 'high', 'Contains a VBA macro project', `Office files with macros are a leading malware delivery method.${mods.length ? ` Source was read for ${mods.length} module(s).` : ''}${unreadable.length ? ' Some module source could not be decoded (it may be p-code only).' : ''}`, [...mods.slice(0, 4).map((m, i) => ({ entry: safeName(f[Math.min(i, f.length - 1)].entry, 140), excerpt: `module ${safeName(m, 60)}` })), ...f.slice(0, 1).map(fev)].slice(0, LIMITS.maxEvidence), ['Contains a VBA macro project', 'Legacy Office file with VBA macros'])];
    return out;
  },
};

const ruleAutorun: ContentRule = {
  id: 'macro-autorun', title: 'Macro runs when the file opens',
  run(ctx) {
    const f = factsOf(ctx, 'macro-autorun', 'auto-open-name');
    if (!f.length) return [];
    return [find('macro-autorun', 'high', 'Macro runs automatically when the file is opened', 'An auto-run entry point starts code as soon as macros are enabled, with no further click.', f.map(fev), ['Macro runs automatically when the file is opened'])];
  },
};

const ruleXlm: ContentRule = {
  id: 'excel-macrosheet', title: 'Excel 4.0 macro sheets and hidden sheets',
  run(ctx) {
    const out: ContentFinding[] = [];
    const x = factsOf(ctx, 'xlm-macrosheet');
    if (x.length) out.push(find('excel-macrosheet', 'high', 'Excel 4.0 (XLM) macro sheet', 'XLM macros are an old format that many scanners read poorly, favoured to hide droppers inside spreadsheets.', x.map(fev)));
    const vh = factsOf(ctx, 'very-hidden-sheet');
    if (vh.length) out.push(find('excel-macrosheet', 'high', 'Very hidden sheet', 'A "very hidden" sheet cannot be unhidden from Excel\'s normal menus. Legitimate workbooks almost never need one.', vh.map(fev)));
    const h = factsOf(ctx, 'hidden-sheet');
    if (h.length) out.push(find('excel-macrosheet', 'low', 'Hidden sheet', 'The workbook has a hidden sheet. It is common, but worth reading.', h.map(fev)));
    return out;
  },
};

const ruleDde: ContentRule = {
  id: 'dde', title: 'DDE command execution',
  run(ctx) {
    const out: ContentFinding[] = [];
    const field = scan(textsOf(ctx, ['field']), /\bDDE(?:AUTO)?\b\s*(?:["']\s*)?\S/i, 3);
    const cell = scan(textsOf(ctx, ['formula']), /\b(?:cmd|powershell|mshta|msexcel)\s*\|/i, 3);
    if (field.length || cell.length) out.push(find('dde', 'high', 'DDE field or formula runs a command', 'Dynamic Data Exchange can start programs from a document without any macro.', [...field, ...cell]));
    const c = factsOf(ctx, 'csv-formula');
    for (const f of c) {
      const cmd = /cmd|powershell|mshta|rundll32|regsvr32|wscript|cscript|dde|msexcel\|/i.test(f.detail ?? '');
      out.push(find('dde', cmd ? 'high' : 'medium', cmd ? 'CSV cell runs a command when opened in a spreadsheet' : 'CSV cell fetches remote data when opened in a spreadsheet', 'Cells that begin with =, +, - or @ are evaluated as formulas by spreadsheet programs (CSV injection).', [fev(f)]));
    }
    return out;
  },
};

/* ----------------------------------------------------------- remote content and embedded objects */

const SHORT_HOSTS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc', 's.id', 't.ly', 'v.gd', 'rebrand.ly']);
/** Why a remote template is more than a company template server: a macro template, an IP or shortener host, an odd TLD, or no template file at all. Null when none applies. */
export function templateRisk(target: string): string | null {
  const p = parseTargetUrl(target);
  if (!p.ok) return 'unparseable address';
  const v = p.value;
  const path = v.path.toLowerCase();
  if (/\.dotm$|\.docm$|\.xltm$|\.potm$/.test(path)) return 'a macro-enabled template';
  if (v.isIp) return 'an IP address host';
  if (SHORT_HOSTS.has(v.host) || (v.registrableDomain && SHORT_HOSTS.has(v.registrableDomain))) return 'a link shortener';
  if (v.tld && SUSPICIOUS_TLDS.has(v.tld)) return 'an unusual top-level domain';
  if (!/\.(?:dotx?|xltx?|potx?|thmx)$/.test(path)) return 'no template file name';
  return null;
}
/** A UNC or file: path that names another host (\\\\host\\share, //host/x, file://host/x). A drive letter or a local path is not remote. */
export function isRemotePath(target: string): boolean {
  const t = target.trim().replace(/\\/g, '/');
  const f = /^file:(\/*)(.*)$/i.exec(t);
  if (f) {
    const slashes = f[1].length;
    if (slashes === 2) { const host = f[2].split('/')[0].toLowerCase(); return !!host && host !== 'localhost' && !/^[a-z]:$/.test(host); } // file://host/share
    return slashes >= 4; // file:////host/share is remote; file:///C:/… and file:/… are local
  }
  const u = /^\/{2,}([^/]+)/.exec(t); // \\host\share or //host/share; \\?\C:\ and \\.\ device paths are local
  return !!u && !/^[?.]$/.test(u[1]);
}

const ruleRemote: ContentRule = {
  id: 'remote-content', title: 'Remote templates and linked content',
  run(ctx) {
    const out: ContentFinding[] = [];
    const t = factsOf(ctx, 'remote-template', 'rtf-template');
    if (t.length) {
      const risky = t.map((f) => templateRisk(String(f.data?.target ?? f.detail ?? ''))).filter((r): r is string => !!r);
      out.push(find('remote-content', risky.length ? 'high' : 'medium', 'Remote template injection', risky.length
        ? `The document loads a template from the internet when opened (${csv(risky)}). That template can carry macros the file itself does not contain.`
        : 'The document loads a template from a web server when opened. Company templates do this too; the template can carry macros the file itself does not contain.',
      t.map((f) => ({ entry: safeName(f.entry, 140), excerpt: defang((f.detail ?? '').slice(0, 200)) })), ['RTF fetches remote content']));
    }
    const rels = factsOf(ctx, 'external-rel');
    const by = new Map<string, Fact[]>();
    for (const f of rels) by.set(String(f.data?.type ?? ''), [...(by.get(String(f.data?.type ?? '')) ?? []), f]);
    const sev: Record<string, [Severity, string, string]> = {
      oleobject: ['high', 'Linked OLE object fetched from a remote host', 'An OLE link pulls an object from a remote server when the file is opened.'],
      frame: ['high', 'Frameset loads remote content', 'A frame pointing at a remote host can load attacker content inside the document.'],
      externallink: ['medium', 'Workbook links to an external workbook', 'External workbook links can pull data from, or leak the opening user to, a remote host.'],
      subdocument: ['medium', 'Document includes a remote sub-document', 'A remote sub-document is merged into the file when it opens.'],
      mailmergesource: ['medium', 'Mail-merge data source on a remote host', 'The document asks Word to connect to a remote data source.'],
      image: ['low', 'Linked image fetched from a remote server', 'A remote image tells the sender when the file is opened and can leak the user\'s network identity.'],
    };
    for (const [type, fs] of by) {
      const s = sev[type] ?? ['low', `External ${type} relationship`, 'The file refers to content on a remote host.'] as [Severity, string, string];
      if (type === 'hyperlink') continue;
      out.push(find('remote-content', s[0], s[1], s[2], fs.map((f) => ({ entry: safeName(f.entry, 140), excerpt: defang(String(f.data?.target ?? '').slice(0, 200)) }))));
    }
    const unc = factsOf(ctx, 'unc-target');
    const remoteUnc = unc.filter((f) => isRemotePath(String(f.data?.target ?? '')));
    const localUnc = unc.filter((f) => !isRemotePath(String(f.data?.target ?? '')));
    const uncEv = (fs: Fact[]) => fs.map((f) => ({ entry: safeName(f.entry, 140), excerpt: safeName(String(f.data?.target ?? ''), 160) }));
    if (remoteUnc.length) out.push(find('remote-content', 'high', 'Points at a UNC or file: path on another host', 'Opening such a link makes Windows try to authenticate to the remote host, which can leak the user\'s NTLM hash.', uncEv(remoteUnc)));
    if (localUnc.length) out.push(find('remote-content', 'info', 'Refers to a local file path', 'A path on the author\'s own drive (often the template a document was built from). It cannot leak credentials, but it shows the author\'s folder names.', uncEv(localUnc)));
    const alt = factsOf(ctx, 'altchunk');
    if (alt.length) out.push(find('remote-content', 'medium', 'Document merges another file through altChunk', 'An altChunk part embeds a second document (often HTML or RTF) that is processed when the file opens.', alt.map(fev)));
    const inc = scan(textsOf(ctx, ['field']), /\bINCLUDE(?:TEXT|PICTURE)\b[^\n]{0,200}?(?:https?:|\\\\\\\\|file:)/i, 3);
    if (inc.length) out.push(find('remote-content', 'high', 'Field pulls in remote content', 'INCLUDETEXT / INCLUDEPICTURE with a remote address fetches and merges content when fields update.', inc));
    const mb = scan(textsOf(ctx, ['field']), /\bMACROBUTTON\b/i, 2);
    if (mb.length) out.push(find('remote-content', 'medium', 'MACROBUTTON field', 'MACROBUTTON runs a macro when the user clicks the text, a way to trigger code without an auto-run macro.', mb));
    return out;
  },
};

const ruleOle: ContentRule = {
  id: 'ole-objects', title: 'Embedded OLE objects and RTF objects',
  run(ctx) {
    const out: ContentFinding[] = [];
    const eq = factsOf(ctx, 'rtf-equation', 'ole-equation');
    if (eq.length) out.push(find('ole-objects', 'high', 'Equation Editor object', 'Equation objects are a common carrier for document exploits.', eq.map(fev)));
    const pk = factsOf(ctx, 'ole-package');
    for (const f of pk) {
      const e = extOf(f.detail ?? '');
      const exec = !!e && /^(?:exe|dll|scr|bat|cmd|ps1|vbs|js|hta|wsf|lnk|jar|msi|com|pif)$/.test(e);
      out.push(find('ole-objects', exec ? 'high' : 'medium', exec ? 'Embedded package drops an executable or script' : 'Embedded OLE package', 'An OLE package carries a file that Office can write to disk and run when the user double-clicks the icon.', [fev(f)]));
    }
    const obj = factsOf(ctx, 'ole-object', 'rtf-objdata', 'rtf-object', 'rtf-package', 'rtf-bin-object');
    if (obj.length && !pk.length) out.push(find('ole-objects', 'medium', 'Embedded OLE objects', 'Embedded objects can hide executable payloads and exploits.', obj.map(fev), ['RTF with embedded OLE objects']));
    const upd = factsOf(ctx, 'rtf-objupdate', 'rtf-linked-object');
    if (upd.length) out.push(find('ole-objects', 'medium', 'RTF forces linked objects to update', 'objupdate and linked objects make the reader fetch or refresh content without a click.', upd.map(fev)));
    const pay = factsOf(ctx, 'rtf-payload', 'embedded-pe-in-ole').filter((f) => /executable/.test(`${f.detail ?? ''}${f.data?.magic ?? ''}`) || f.id === 'embedded-pe-in-ole');
    if (pay.length) out.push(find('ole-objects', 'high', 'An object hides an executable', 'A program is stored inside the document object data.', pay.map(fev)));
    const sus = factsOf(ctx, 'ole-suspicious-stream');
    if (sus.length) out.push(find('ole-objects', 'medium', 'Suspicious stream names', 'Streams named like droppers or containing control characters are not produced by normal Office use.', sus.map(fev)));
    const act = factsOf(ctx, 'activex');
    if (act.length) out.push(find('ole-objects', 'medium', 'Office document with ActiveX controls', 'ActiveX controls can run code.', act.map(fev), ['Office document with ActiveX controls']));
    const un = factsOf(ctx, 'vba-unreadable');
    if (un.length) out.push(find('ole-objects', 'info', 'Some macro source could not be decoded', 'The project exists but module code was unreadable (p-code only, or damaged). Treat the macros as unreviewed.', un.map(fev)));
    return out;
  },
};

/* ----------------------------------------------------------- PDF actions */

const PDF_JS_ACTIVE = /\blaunchURL\b|\bexportDataObject\b|\bsubmitForm\b|\bgetURL\b|\bimportDataObject\b|\bnLaunch\b|\bapp\.launch|\bopenDoc\b|\bmailDoc\b|\bSOAP\.|\bNet\.HTTP\b/;
const rulePdfActive: ContentRule = {
  id: 'pdf-active', title: 'PDF JavaScript, launch actions and embedded files',
  run(ctx) {
    const out: ContentFinding[] = [];
    const js = factsOf(ctx, 'pdf-javascript');
    if (js.length) {
      const code = ctx.texts.filter((t) => t.kind === 'script' && js.some((f) => t.entry === `${f.entry} › JavaScript`));
      const active = scan(code, PDF_JS_ACTIVE, 3);
      out.push(find('pdf-active', active.length ? 'high' : 'medium', active.length ? 'PDF JavaScript opens links, launches or exports files' : 'PDF contains JavaScript',
        active.length ? 'Script in the PDF opens addresses, submits data or drops embedded files when it runs, read here even from inside compressed object streams.' : 'Script in the PDF runs in the reader. Ordinary documents rarely need it.',
        [...active, ...js.map(fev)], ['PDF contains JavaScript', 'PDF runs JavaScript automatically on open']));
    }
    const launch = factsOf(ctx, 'pdf-launch');
    if (launch.length) out.push(find('pdf-active', 'high', 'PDF launch action starts a program', 'A /Launch action asks the reader to run a program or open a file on the computer.', launch.map(fev), ['PDF can launch external programs (/Launch)']));
    const emb = factsOf(ctx, 'pdf-embedded-file');
    if (emb.length) out.push(find('pdf-active', 'medium', 'PDF carries embedded files', 'Files stored inside a PDF can be saved or opened from the reader; each one was opened and hashed here.', emb.map(fev), ['PDF has * embedded file(s)']));
    const encrypted = factsOf(ctx, 'pdf-encrypted');
    if (encrypted.length) out.push(find('pdf-active', 'low', 'PDF is encrypted', 'Its streams could not be read here, so scripts, links and text inside them are unknown.', encrypted.map(fev), ['PDF is encrypted']));
    return out;
  },
};

const PAYLOAD_PARENT_DOC = new Set(['ooxml', 'odf', 'ole', 'rtf', 'pdf', 'onenote']);
const ruleEmbedded: ContentRule = {
  id: 'embedded-payload', title: 'Executables, scripts and shortcuts inside containers',
  run(ctx) {
    const out: ContentFinding[] = [];
    const rows = (flag: string, docOnly?: boolean) => ctx.entries.filter((e) => e.depth > 0 && e.flags.includes(flag) && (docOnly === undefined || PAYLOAD_PARENT_DOC.has(ctx.entries[e.parent ?? 0]?.kind) === docOnly));
    const ev = (es: ContentEntry[]): Evidence[] => es.slice(0, LIMITS.maxEvidence).map((e) => ({ entry: safeName(e.path, 160), excerpt: `${e.typeLabel}, ${e.size ?? '?'} bytes` }));
    const exeDoc = rows('executable', true), exeArc = rows('executable', false);
    if (exeDoc.length) out.push(find('embedded-payload', 'high', 'Document embeds an executable', 'A program is stored inside a document container.', ev(exeDoc)));
    if (exeArc.length) out.push(find('embedded-payload', 'high', 'Archive contains an executable', 'Programs inside an archive are delivered to run on the recipient\'s machine.', ev(exeArc), ['Archive contains executable or script files']));
    const scr = rows('script');
    if (scr.length) out.push(find('embedded-payload', 'medium', 'Container holds script files', 'Scripts (JS, VBS, PowerShell, batch, HTA, WSF) can run commands when opened.', ev(scr), ['Archive contains executable or script files']));
    const lnk = rows('shortcut');
    if (lnk.length) out.push(find('embedded-payload', 'high', 'Container holds a shortcut (.lnk) file', 'Shortcut files can start commands and are a common stage in malicious archives.', ev(lnk)));
    const iso = rows('disk-image');
    if (iso.length) out.push(find('embedded-payload', 'medium', 'Container holds a disk image', 'Disk images are used to slip files past mark-of-the-web protections.', ev(iso)));
    const mac = rows('macro-document');
    if (mac.length) out.push(find('embedded-payload', 'medium', 'Container holds a macro-enabled document', 'A macro document inside another file is a second stage worth opening separately.', ev(mac)));
    const unopened = factsOf(ctx, 'payload-name-unopened');
    if (unopened.length) out.push(find('embedded-payload', 'medium', 'Unopened nested archive lists executables or scripts', 'An archive below the nesting limit was not opened, but its directory names programs or scripts. Deep nesting is used to hide payloads from scanners.', unopened.map(fev)));
    const poly = factsOf(ctx, 'polyglot');
    if (poly.length) out.push(find('embedded-payload', 'medium', 'A ZIP archive is appended to the file (polyglot)', 'The file is valid as its own format and also carries an archive at its end. Viewers show one, extractors the other; self-extracting installers look like this too.', poly.map(fev)));
    const jar = factsOf(ctx, 'jar-main');
    if (jar.length) out.push(find('embedded-payload', 'medium', 'Java archive that starts a program', 'The manifest names a class that runs when the JAR is opened with Java.', jar.map(fev)));
    const lnkRoot = factsOf(ctx, 'lnk-present').filter((f) => f.entry === ctx.entries[0]?.path);
    if (lnkRoot.length) out.push(find('embedded-payload', 'medium', 'The file is a Windows shortcut (.lnk)', 'A shortcut sent as an attachment is a launcher: its target and arguments run a command when it is opened.', lnkRoot.map(fev)));
    const dis = factsOf(ctx, 'disguised-entry');
    for (const severe of [true, false]) {
      const f = dis.filter((d) => !!d.data?.severe === severe);
      if (f.length) out.push(find('embedded-payload', severe ? 'high' : 'medium', 'A file inside hides its real type', 'The name or extension does not match what the bytes are (for example an executable named like a document).', f.map(fev)));
    }
    return out;
  },
};

const ruleArchive: ContentRule = {
  id: 'archive-hygiene', title: 'Hostile archive structure',
  run(ctx) {
    const out: ContentFinding[] = [];
    const nh = factsOf(ctx, 'name-hazard');
    const grp = (h: string) => nh.filter((f) => f.data?.hazard === h);
    const bidi = grp('bidi-override');
    if (bidi.length) out.push(find('archive-hygiene', 'high', 'Entry names use a bidirectional override', 'Right-to-left override characters make a name look like a harmless extension.', bidi.map(fev)));
    const esc = [...grp('path-traversal'), ...grp('absolute-path')];
    if (esc.length) out.push(find('archive-hygiene', 'medium', 'Entry names escape the extraction folder', 'Names with ../ or absolute paths can overwrite files outside the folder when extracted.', esc.map(fev)));
    const ctl = [...grp('control-char'), ...grp('invisible-char')];
    if (ctl.length) out.push(find('archive-hygiene', 'medium', 'Entry names contain control characters', 'Control characters can hide or reorder what a name shows.', ctl.map(fev)));
    const dup = grp('duplicate');
    if (dup.length) out.push(find('archive-hygiene', 'medium', 'Duplicate entry names', 'Two entries with one name can show a scanner one file and an extractor another.', dup.map(fev)));
    const minor = [...grp('backslash'), ...grp('overlong')];
    if (minor.length) out.push(find('archive-hygiene', 'low', 'Unusual entry names', 'Backslash separators or overlong names are unusual for archives built by normal tools.', minor.map(fev)));
    const enc = factsOf(ctx, 'encrypted-entry');
    if (enc.length) out.push(find('archive-hygiene', 'medium', 'Contains password-protected entries', 'Encrypted entries cannot be inspected, and encryption is common in phishing attachments. They were not opened.', enc.map(fev), ['Contains password-protected entries']));
    const bomb = factsOf(ctx, 'zip-bomb');
    if (bomb.length) out.push(find('archive-hygiene', 'medium', 'Possible decompression bomb', `Data expands past a ${LIMITS.maxRatio}:1 ratio, a way to exhaust analysis tools. It was not fully extracted.`, bomb.map(fev)));
    const ovl = factsOf(ctx, 'zip-overlap');
    if (ovl.length) out.push(find('archive-hygiene', 'medium', 'Overlapping archive entries', 'Several entries point at the same compressed data, a way to make one small archive expand many times over. They were not read twice.', ovl.map(fev)));
    const special = factsOf(ctx, 'tar-special');
    if (special.length) out.push(find('archive-hygiene', 'low', 'Archive holds links or special entries', 'Symbolic links and device entries in a TAR file can point outside the extraction folder.', special.map(fev)));
    const dmg = factsOf(ctx, 'zip-corrupt', 'zip-damaged', 'size-mismatch', 'ole-damaged');
    if (dmg.length) out.push(find('archive-hygiene', 'low', 'Archive is damaged or inconsistent', 'The archive structure is truncated or its headers disagree with the data. Malware sometimes relies on tools reading it differently.', dmg.map(fev)));
    return out;
  },
};

const INVOICE_NAME = /(?:^|[^a-z])(?:invoice|inv[-_ ]?\d|payment|remittance|receipt|statement|purchase[-_ ]?order|po[-_ ]?\d|bill|payroll|salary|quote|wire[-_ ]?transfer|swift)(?:[^a-z]|$)/i;
const ruleInvoiceMacro: ContentRule = {
  id: 'invoice-macro-name', title: 'Macro document with a payment-style name',
  run(ctx) {
    const root = ctx.entries[0];
    if (!root) return [];
    const macroDoc = root.flags.includes('macro-document');
    if (!macroDoc || !INVOICE_NAME.test(root.path)) return [];
    return [find('invoice-macro-name', 'medium', 'Macro-enabled document named like an invoice or payment', 'Payment-themed names on macro documents are a classic lure to get macros enabled.', [{ entry: safeName(root.path, 140), excerpt: `${extOf(root.path) ?? 'document'} with macros` }])];
  },
};

/* ----------------------------------------------------------- web content */

const SENSITIVE = ['password', 'otp', 'card', 'phrase', 'ssn'];
const CLASS_LABEL: Record<string, string> = { password: 'passwords', otp: 'one-time codes', card: 'card numbers', phrase: 'recovery phrases or keys', ssn: 'ID numbers' };

const ruleCredentialForm: ContentRule = {
  id: 'credential-form', title: 'Forms that collect credentials',
  run(ctx) {
    const out: ContentFinding[] = [];
    for (const f of factsOf(ctx, 'html-form')) {
      const classes = (f.data?.classes as string[] | undefined) ?? [];
      const sens = classes.filter((c) => SENSITIVE.includes(c));
      if (!sens.length) continue;
      const what = sens.map((c) => CLASS_LABEL[c]).join(', ');
      const external = f.data?.absolute === true && f.data?.sameHost !== true;
      const to = external ? `posts them to ${defang(String(f.data?.host ?? ''))}` : f.data?.absolute ? 'posts to the page\'s own host' : 'has no fixed destination (an offline form is usually completed by a script or a relative path on the attacker\'s server)';
      const sev: Severity = external || sens.includes('phrase') ? 'high' : 'medium';
      out.push(find('credential-form', sev, `Form collects ${what}`, `The form ${to}.`, [{ entry: safeName(f.entry, 140), excerpt: `fields: ${csv(classes)}; action: ${f.data?.absolute ? defang(String(f.data?.action ?? '').slice(0, 160)) : 'none/relative'}` }]));
    }
    for (const f of factsOf(ctx, 'html-loose-fields')) {
      const sens = ((f.data?.classes as string[] | undefined) ?? []).filter((c) => SENSITIVE.includes(c));
      if (sens.length) out.push(find('credential-form', 'medium', `Page collects ${sens.map((c) => CLASS_LABEL[c]).join(', ')} without a form`, 'Fields outside a form are normally read and sent by JavaScript.', [fev(f)]));
    }
    const sub = factsOf(ctx, 'pdf-submitform');
    const form = factsOf(ctx, 'pdf-acroform');
    const names = form.flatMap((f) => (f.data?.fields as string[] | undefined) ?? []);
    const sensitive = names.some((n) => /pass|pwd|\bpin\b|otp|card|cvv|ssn/i.test(n));
    if (sub.length) out.push(find('credential-form', sensitive ? 'high' : 'medium', sensitive ? 'PDF form collects secrets and submits them to a server' : 'PDF submits form data to a remote server', 'A PDF with a submit-form action sends what the reader types to the address in the file.', sub.map(fev)));
    return out;
  },
};

const BRAND_WORDS = Object.keys(BRANDS).filter((b) => b.length >= 5);
const ruleSigninKit: ContentRule = {
  id: 'signin-kit', title: 'Sign-in page look-alike',
  run(ctx) {
    const out: ContentFinding[] = [];
    const html = textsOf(ctx, ['html-source']);
    const pw = factsOf(ctx, 'html-form', 'html-loose-fields').some((f) => ((f.data?.classes as string[] | undefined) ?? []).includes('password'));
    for (const t of html) {
      const body = t.text.slice(0, SCAN_CAP);
      const kit = MS_KIT_NAMES.filter((k) => body.includes(k));
      const cdn = MS_SIGNIN_CDNS.filter((c) => body.includes(c));
      if (kit.length >= 3 || (cdn.length && pw)) {
        out.push(find('signin-kit', 'high', 'Microsoft sign-in page markup inside the file', 'The page carries markup fingerprints of Microsoft\'s sign-in page, typical of credential-harvesting kits.', [{ entry: safeName(t.entry, 140), excerpt: `kit fields: ${csv(kit.slice(0, 6))}${cdn.length ? `; sign-in CDN: ${cdn[0]}` : ''}` }]));
        continue;
      }
      const low = body.toLowerCase();
      const brand = BRAND_WORDS.find((b) => low.includes(b));
      if (pw && brand && /sign[- ]?in|log[- ]?in|verify/i.test(body)) out.push(find('signin-kit', 'medium', `Brand-styled login page (${brand})`, 'The page names a well-known brand and asks for a password, but it is a file, not that brand\'s site.', [{ entry: safeName(t.entry, 140), excerpt: `brand word: ${brand}` }]));
    }
    return out;
  },
};

const EXFIL_SERVICES = /api\.telegram\.org\/bot|discord(?:app)?\.com\/api\/webhooks|formspree\.io|formsubmit\.co|web3forms\.com|getform\.io|script\.google\.com\/macros/i;
const ruleJsExfil: ContentRule = {
  id: 'js-exfil', title: 'JavaScript that sends field values',
  run(ctx) {
    const out: ContentFinding[] = [];
    const js = textsOf(ctx, ['script']);
    for (const t of js) {
      const body = t.text.length > SCAN_CAP ? t.text.slice(0, SCAN_CAP) : t.text;
      const cred = /passw|pwd|\botp\b|cvv|card.?n|mnemonic|seed.?phrase/i.test(body);
      const read = /\.value\b|FormData\s*\(|\.elements\b/.test(body);
      const send = /\bfetch\s*\(|XMLHttpRequest|\.sendBeacon\s*\(|new\s+Image\s*\(\s*\)\s*\.src|\.submit\s*\(\s*\)|\$\.(?:post|ajax)\s*\(/.test(body);
      // an application's own login code posts to a relative path; a phishing page sends to an absolute address elsewhere
      const external = /["'`](?:https?:)?\/\/[^"'`\s/]{3,}/.test(body) || EXFIL_SERVICES.test(body);
      if (cred && read && send && external) out.push(find('js-exfil', 'high', 'JavaScript reads field values and sends them out', 'The script reads typed values and sends them to a server, how script-driven phishing pages capture credentials.', scan([t], /\bfetch\s*\(|XMLHttpRequest|\.sendBeacon\s*\(|\.submit\s*\(\s*\)|\$\.(?:post|ajax)\s*\(/, 2)));
      if (cred && external && /createElement\(\s*['"]form['"]\s*\)/.test(body) && /\.submit\s*\(\s*\)/.test(body)) out.push(find('js-exfil', 'high', 'Script builds and submits a form at runtime', 'Building the form in code keeps the destination out of the visible markup.', scan([t], /createElement\(\s*['"]form['"]\s*\)/, 2)));
    }
    const svc = scan([...js, ...textsOf(ctx, ['html-source'])], EXFIL_SERVICES, 3);
    if (svc.length) out.push(find('js-exfil', 'high', 'Page posts to a data-collection service', 'Bot webhooks and form-relay services are used to receive stolen data without running a server.', svc));
    return out;
  },
};

const ruleSmuggling: ContentRule = {
  id: 'html-smuggling', title: 'HTML smuggling and data URIs',
  run(ctx) {
    const out: ContentFinding[] = [];
    for (const t of textsOf(ctx, ['script'])) {
      const b = t.text.length > SCAN_CAP ? t.text.slice(0, SCAN_CAP) : t.text;
      // Blob may be reached as window["Blob"], and the payload may be a byte-array literal instead of base64
      const blob = /new\s+(?:window\s*\[\s*["']Blob["']\s*\]|Blob)\s*\(|\[\s*["']Blob["']\s*\]/.test(b);
      const save = /msSaveOrOpenBlob|msSaveBlob|createObjectURL|\.download\s*=|\[\s*["']download["']\s*\]\s*=|saveAs\s*\(/.test(b);
      const payload = /atob\s*\(|fromCharCode/.test(b) || /[A-Za-z0-9+/]{2000,}/.test(b) || /(?:0x[0-9a-fA-F]{1,2}|\d{1,3})(?:\s{0,4},\s{0,4}(?:0x[0-9a-fA-F]{1,2}|\d{1,3})){400,}/.test(b);
      if (blob && save && payload) {
        out.push(find('html-smuggling', 'high', 'HTML smuggling: the page builds a file in the browser and saves it', 'The payload is assembled by script, so it never crosses the network as a file and slips past gateways.', scan([t], /new\s+Blob\s*\(|\[\s*["']Blob["']\s*\]|createObjectURL|msSaveOrOpenBlob/, 3)));
      }
    }
    for (const f of factsOf(ctx, 'html-data-uri')) {
      const mime = String(f.data?.mime ?? '');
      const chars = Number(f.data?.chars ?? 0);
      if (mime === 'text/html' && f.data?.base64) out.push(find('html-smuggling', 'high', 'Page embeds another page as a data: URI', 'A base64 HTML data: URI is used to host a phishing page with no server and to dodge URL filters.', [fev(f)]));
      else if (/^application\/(?:octet-stream|x-msdownload|zip|x-zip|x-dosexec|vnd\.microsoft\.portable-executable|x-msi)/.test(mime) && chars > 2000) out.push(find('html-smuggling', 'medium', 'Large embedded file in a data: URI', 'A file is packed into the page as base64.', [fev(f)]));
    }
    return out;
  },
};

const ruleHtmlMisc: ContentRule = {
  id: 'html-active', title: 'Hidden frames, redirects and SVG scripts',
  run(ctx) {
    const out: ContentFinding[] = [];
    const hf = factsOf(ctx, 'html-hidden-iframe');
    if (hf.length) out.push(find('html-active', 'medium', 'Hidden iframe', 'A frame sized or styled to be invisible loads content without the reader noticing.', hf.map((f) => ({ entry: safeName(f.entry, 140), excerpt: defang(f.detail ?? 'no source') }))));
    const mr = factsOf(ctx, 'html-meta-refresh');
    if (mr.length) out.push(find('html-active', 'low', 'Page redirects with a meta refresh', 'The page sends the reader on to another address on load.', mr.map((f) => ({ entry: safeName(f.entry, 140), excerpt: defang(f.detail ?? '') }))));
    const ss = [...factsOf(ctx, 'svg-script'), ...factsOf(ctx, 'svg-handler')];
    if (ss.length) out.push(find('html-active', 'high', 'SVG contains script', 'An image file that runs script is not a picture; SVG attachments are used to open phishing pages and drop files.', ss.map(fev)));
    const fo = factsOf(ctx, 'svg-foreignobject');
    if (fo.length) out.push(find('html-active', 'medium', 'SVG embeds HTML (foreignObject)', 'foreignObject lets an SVG carry a whole HTML page, including login forms.', fo.map(fev)));
    const sl = factsOf(ctx, 'svg-link');
    if (sl.length) out.push(find('html-active', 'low', 'SVG contains a link', 'SVG images with links are used as clickable lures.', sl.map((f) => ({ entry: safeName(f.entry, 140), excerpt: defang(f.detail ?? '') }))));
    const es = factsOf(ctx, 'encoded-script');
    if (es.length) out.push(find('html-active', 'medium', 'Script is encoded with the Script Encoder', 'VBE and JSE encoding hides script source from readers.', es.map(fev)));
    const od = [...factsOf(ctx, 'odf-script'), ...factsOf(ctx, 'odf-script-event')];
    if (od.length) out.push(find('html-active', factsOf(ctx, 'odf-script-event').length ? 'high' : 'medium', 'OpenDocument file contains scripts', 'Scripts or script events inside an OpenDocument file can run code.', od.map(fev)));
    const on = factsOf(ctx, 'onenote-embedded');
    if (on.length) out.push(find('html-active', 'medium', 'OneNote section embeds files', 'Embedded files in OneNote have been used to deliver scripts and executables behind a "double-click to view" overlay.', on.map(fev)));
    return out;
  },
};

/* ----------------------------------------------------------- wording and lures */

const ruleLureWording: ContentRule = {
  id: 'lure-wording', title: 'Phishing wording',
  run(ctx) {
    const text = ctx.texts.filter((t) => t.kind === 'text').map((t) => t.text).join('\n').slice(0, 120_000);
    if (text.trim().length < 20) return [];
    // the language detector guesses wildly on junk (binary strings, "AAAA…", one letter per file): only judge real prose
    const sample = text.slice(0, 20_000);
    const letters = sample.match(/\p{L}/gu) ?? [];
    const solid = sample.replace(/\s+/g, '').length;
    // ideographic scripts say in one character what alphabets say in about three
    const weight = letters.length + 2 * (sample.match(/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/gu)?.length ?? 0);
    const prose = weight >= 80 && new Set(letters.map((c) => c.toLowerCase())).size >= 10 && letters.length / Math.max(1, solid) >= 0.6;
    // The wording rules read English. Text in another language is never sent to a translator (file content stays in the
    // browser), so say so instead of letting "nothing found" look like a clean result.
    const lang = detectLanguage(text.slice(0, 6000)); // capped: the language detector has regexes that are quadratic on long hostile strings
    const translation = prose && lang.code && lang.code !== 'en'
      ? { language: { code: lang.code, name: lang.name }, status: 'unavailable' as const, detail: `The text looks like ${lang.name}. File content is analysed in your browser and is not sent to a translator.`, original: { subject: null, text } }
      : undefined;
    const { analysis } = analyzeContent({ subject: null, text, html: null, linkCount: ctx.urls.length, attachments: [], displayName: null, fromDomain: null, fromIsFreeMail: false, translation });
    const out: ContentFinding[] = [];
    if (!analysis.languageSupported && prose) {
      out.push({ partial: true, ...find('lure-wording', 'info', `Wording could not be analysed${lang.code && lang.code !== 'en' ? ` (${lang.name})` : ' in this language'}`, 'The wording rules are written for English and the text was not translated, so few or no wording findings here does NOT mean the content is clean. Judge it on its links, macros and structure.', [{ entry: safeName(ctx.name, 140), excerpt: lang.code && lang.code !== 'en' ? `detected language: ${lang.name}` : 'mostly non-Latin script' }]) });
    }
    const cats = analysis.categories.filter((c) => c.matches.length);
    const strong = cats.filter((c) => c.strong);
    if (!strong.length && cats.length < 2) return out;
    const ev = cats.flatMap((c) => c.matches.slice(0, 2).map((m) => ({ entry: safeName(ctx.name, 140), excerpt: `${c.label}: ${m.excerpt}`.slice(0, 200) })));
    out.push(find('lure-wording', strong.length ? 'medium' : 'low', `Wording typical of phishing: ${cats.map((c) => c.label).slice(0, 3).join(', ')}`, 'The text uses urgency, account, payment or sharing language that scam documents rely on. Ordinary mail can use it too.', ev));
    return out;
  },
};

const ruleLures: ContentRule = {
  id: 'lure-tricks', title: 'Lure instructions',
  run(ctx) {
    const out: ContentFinding[] = [];
    const text = textsOf(ctx, ['text']);
    const macro = ctx.facts.some((f) => f.id === 'vba-present' || f.id === 'xlm-macrosheet');
    const enable = scan(text, /\benable (?:editing|content|macros?)\b|\bprotected view\b/i, 3);
    if (enable.length) out.push(find('lure-tricks', macro ? 'high' : 'medium', 'Tells the reader to enable editing or content', macro ? 'The document asks for macros to be enabled and it contains macros.' : 'Documents that insist on "Enable editing" or "Enable content" are trying to get past Protected View.', enable));
    const pwd = scan(text, /\bpass(?:word)?\s*(?:is|:|=)\s*["']?[\w@#$%!-]{3,30}|(?:extract|open|unzip)[^\n]{0,40}\bwith (?:the )?password|archive (?:is )?password/i, 3);
    if (pwd.length) out.push(find('lure-tricks', 'medium', 'Gives a password for an archive', 'A password supplied in the message or file is how attackers keep encrypted archives away from scanners.', pwd));
    const claim = scan(text, /(?:scanned|checked|verified|protected|secured)\s+(?:by|with)\s+(?:norton|mcafee|microsoft|defender|kaspersky|avast|avg|bitdefender|mimecast|proofpoint|symantec|eset|sophos|trend micro|virus ?total)|virus[- ]free|\b(?:file|document|attachment) is (?:safe|secure|clean|verified)\b|safe to open|no viruses? (?:found|detected)/i, 3);
    if (claim.length) out.push(find('lure-tricks', 'low', 'File claims to be scanned or safe', 'Assurance text inside a file proves nothing and is a lure. It never lowers the score here.', claim));
    const sum = factsOf(ctx, 'html-summary');
    for (const f of sum) {
      const d = f.data ?? {};
      if (Number(d.images) >= 1 && Number(d.textChars) < 80 && Number(d.links) >= 1) out.push(find('lure-tricks', 'low', 'Page is mostly an image with a link', 'A page that is one picture plus a link is a common way to hide the lure text from scanners.', [fev({ ...f, detail: `${d.images} image(s), ${d.textChars} characters of text, ${d.links} link(s)` })]));
      if (Number(d.qrHints) > 0) out.push(find('lure-tricks', 'medium', 'QR-code lure hints', 'Image names or alt text mention a QR code. Codes in attachments are used to move the victim to a phone, away from corporate filtering.', [fev({ ...f, detail: `${d.qrHints} image(s) named or described as a QR code` })]));
    }
    if (ctx.fileKind === 'ooxml') {
      const media = ctx.entries.filter((e) => /\/media\//i.test(e.path) && /\.(?:png|jpe?g|gif|bmp)$/i.test(e.path) && (e.size ?? 0) > 40_000);
      const chars = text.reduce((n, t) => n + t.text.length, 0);
      if (media.length && chars < 120) out.push(find('lure-tricks', 'low', 'Document is mostly one image', 'A document with almost no text and a large picture can be a lure image (a fake notice or QR code).', [{ entry: safeName(media[0].path, 140), excerpt: `${media[0].size} bytes, ${chars} characters of text` }]));
      const qr = ctx.entries.filter((e) => /(?:^|[^a-z])qr[-_ ]?code|qrcode/i.test(e.path.split(' › ').pop() ?? ''));
      if (qr.length) out.push(find('lure-tricks', 'medium', 'Image named like a QR code', 'A part is named like a QR code.', qr.slice(0, 3).map((e) => ({ entry: safeName(e.path, 140), excerpt: `${e.size ?? '?'} bytes` }))));
    }
    return out;
  },
};

/* ----------------------------------------------------------- URLs */

const ruleOAuth: ContentRule = {
  id: 'oauth-ms', title: 'Microsoft OAuth and device-code links',
  run(ctx) {
    const out: ContentFinding[] = [];
    for (const u of ctx.urls.slice(0, 200)) {
      for (const s of oauthUrlSignals(u.url)) {
        const sev: Severity = s.severity === 'critical' || s.severity === 'high' ? 'high' : s.severity === 'medium' ? 'medium' : s.severity === 'low' ? 'low' : 'info';
        out.push(find('oauth-ms', sev, s.title, s.detail ?? 'The file links to a Microsoft OAuth endpoint.', [{ entry: safeName(u.sources[0]?.entry ?? ctx.name, 140), excerpt: defang(u.url).slice(0, 200) }]));
      }
    }
    return out;
  },
};

const ruleUrlTraits: ContentRule = {
  id: 'url-traits', title: 'Link traits',
  run(ctx) {
    const out: ContentFinding[] = [];
    const ev = (us: UrlRecord[]): Evidence[] => us.slice(0, LIMITS.maxEvidence).map((u) => ({ entry: safeName(u.sources[0]?.entry ?? ctx.name, 140), excerpt: defang(u.url).slice(0, 200) }));
    const hidden = ctx.urls.filter((u) => u.sources.some((s) => isHidden(s.decoded)));
    if (hidden.length) out.push(find('url-traits', 'medium', 'Links hidden by encoding', 'Addresses that only appear after decoding base64, character codes or URL-encoding are being concealed from readers and scanners.', ev(hidden)));
    const dl = ctx.urls.filter((u) => u.reasons.includes('executable or archive file'));
    if (dl.length) out.push(find('url-traits', 'medium', 'Link to an executable or archive file', 'The file points at something that downloads a program or archive.', ev(dl)));
    const ip = ctx.urls.filter((u) => u.reasons.includes('IP address host'));
    if (ip.length) out.push(find('url-traits', 'low', 'Link to a raw IP address', 'Legitimate documents rarely link to a bare IP address.', ev(ip)));
    const sh = ctx.urls.filter((u) => u.reasons.includes('link shortener'));
    if (sh.length) out.push(find('url-traits', 'low', 'Link shortener', 'A shortened link hides its real destination.', ev(sh)));
    // macros, and scripts carried inside a document or archive; a standalone script or a web page naming URLs is normal
    const rootPath = ctx.entries[0]?.path;
    const macroUrl = ctx.urls.filter((u) => u.sources.some((s) => s.kind === 'macro' || (s.kind === 'script' && s.entry !== rootPath && nodeOf(ctx, s.entry)?.depth !== 0)));
    if (macroUrl.length && (ctx.facts.some((f) => f.id === 'vba-present') || ctx.entries.some((e) => e.flags.includes('script')))) out.push(find('url-traits', 'medium', 'Macro or script contains web addresses', 'Code that carries web addresses usually fetches something from them.', ev(macroUrl)));
    return out;
  },
};

/* ----------------------------------------------------------- completeness */

const ruleCompleteness: ContentRule = {
  id: 'completeness', title: 'Analysis limits and unopened parts',
  run(ctx) {
    const out: ContentFinding[] = [];
    if (ctx.truncated.length) out.push(find('completeness', 'info', 'Analysis truncated: a limit was reached', 'Some content was not examined, so the result is partial and not an all-clear. Oversized or deeply nested files are also an evasion technique.', ctx.truncated.map((t) => ({ entry: t.limit, excerpt: t.detail }))));
    if (ctx.notOpened.length) out.push(find('completeness', 'info', 'Parts of the file were not opened', 'These parts could not be read here, so nothing about them is known.', ctx.notOpened.slice(0, LIMITS.maxEvidence).map((n) => ({ entry: safeName(n.entry, 140), excerpt: n.reason }))));
    return out;
  },
};

/**
 * Facts recorded as context only: they describe the file (its layout, encoding, size) and feed no finding by design.
 * Every other fact an extractor produces must be read by a rule; a test fails on a fact nobody reads.
 */
export const CONTEXT_FACTS: ReadonlySet<string> = new Set(['ole-directory', 'defined-names', 'text-encoding', 'pdf-uri', 'oversize']);

export const CONTENT_RULES: ContentRule[] = [
  ruleMacroPresent, ruleAutorun, ruleExecDownload, rulePowerShell, ruleObfuscation, ruleXlm, ruleDde,
  ruleRemote, ruleOle, rulePdfActive, ruleEmbedded, ruleArchive, ruleInvoiceMacro,
  ruleCredentialForm, ruleSigninKit, ruleJsExfil, ruleSmuggling, ruleHtmlMisc,
  ruleLureWording, ruleLures, ruleOAuth, ruleUrlTraits, ruleCompleteness,
];

const RANK: Record<Severity, number> = { high: 3, medium: 2, low: 1, info: 0 };

/** Runs every rule. A rule that throws becomes a visible info finding; nothing is dropped silently. Same-title findings merge. */
export function runRules(ctx: RuleContext, rules: ContentRule[] = CONTENT_RULES): ContentFinding[] {
  const all: ContentFinding[] = [];
  const skipped: string[] = [];
  for (const r of rules) {
    if (r.id !== 'completeness' && ctx.expired?.()) { skipped.push(r.title); continue; }
    try { all.push(...r.run(ctx)); }
    catch (e) { all.push({ ...find(r.id, 'info', `Rule "${r.title}" could not run`, `${e instanceof Error ? e.message.slice(0, 120) : 'error'}. Its checks are missing from this result, so it is not an all-clear.`), partial: true }); }
  }
  if (skipped.length) all.push({ ...find('completeness', 'info', 'Some checks did not run: the time budget was spent', `${skipped.length} check(s) were skipped (${skipped.slice(0, 6).join('; ')}${skipped.length > 6 ? '; …' : ''}). Their findings are missing, so this is not an all-clear.`), partial: true });
  const merged = new Map<string, ContentFinding>();
  for (const f of all) {
    const k = `${f.rule}|${f.title}`;
    const prev = merged.get(k);
    if (!prev) { merged.set(k, { ...f, evidence: f.evidence ? [...f.evidence] : undefined }); continue; }
    prev.evidence = [...(prev.evidence ?? []), ...(f.evidence ?? [])].slice(0, LIMITS.maxEvidence);
    if (RANK[f.severity] > RANK[prev.severity]) prev.severity = f.severity;
  }
  return [...merged.values()].sort((a, b) => RANK[b.severity] - RANK[a.severity]);
}
