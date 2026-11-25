/** Content type for analysis: the existing magic-byte detector, refined for text-like formats and a few more containers. */
import { detectType } from '../fileAnalysis';
import { looksLikeUtf16, looksLikeUtf8Text } from './decode';
import { extOf } from './names';

export interface Kind { id: string; label: string }

export const SCRIPT_EXT = new Set(['js', 'jse', 'vbs', 'vbe', 'ps1', 'psm1', 'bat', 'cmd', 'hta', 'wsf', 'wsh', 'sh', 'py', 'reg', 'url']);
export const MACRO_DOC_EXT = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xlam', 'ppam', 'xltm', 'potm', 'sldm']);
export const EXEC_KINDS = new Set(['pe', 'dos', 'elf', 'macho']);
const ONENOTE = [0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d, 0xae, 0xb1, 0x53, 0x78, 0xd0, 0x29, 0x96, 0xd3];

export function detectKind(bytes: Uint8Array, name: string): Kind {
  const ext = extOf(name);
  if (ONENOTE.every((v, i) => bytes[i] === v)) return { id: 'onenote', label: 'OneNote section' };
  const t = detectType(bytes);
  switch (t.id) {
    case 'png': case 'jpeg': case 'gif': return { id: 'image', label: t.label };
    case 'html': {
      const head = new TextDecoder('latin1').decode(bytes.subarray(0, 2048));
      if (/<svg\b/i.test(head) || ext === 'svg') return { id: 'svg', label: 'SVG image' };
      if (/<job\b|<package\b/i.test(head) && ext === 'wsf') return { id: 'script', label: 'Windows Script File' };
      return /<html|<!doctype html/i.test(head) || ext === 'hta' ? { id: 'html', label: ext === 'hta' ? 'HTML Application (HTA)' : 'HTML document' } : { id: 'text', label: 'XML document' };
    }
    case 'text': case 'script': {
      if (ext === 'svg') return { id: 'svg', label: 'SVG image' };
      if (ext === 'htm' || ext === 'html' || ext === 'hta' || ext === 'shtml') return { id: 'html', label: ext === 'hta' ? 'HTML Application (HTA)' : 'HTML document' };
      if (ext && SCRIPT_EXT.has(ext)) return { id: 'script', label: `Script (.${ext})` };
      if (t.id === 'script') return { id: 'script', label: t.label };
      if (ext === 'csv' || ext === 'tsv') return { id: 'csv', label: 'CSV text' };
      return { id: 'text', label: 'Plain text' };
    }
    case 'unknown': {
      // existing detectType calls anything under 95% ASCII "binary", which hides Cyrillic, CJK and accented text files
      const utf16 = looksLikeUtf16(bytes);
      if (!utf16 && !looksLikeUtf8Text(bytes)) return { id: t.id, label: t.label };
      const enc = utf16 ? 'UTF-16' : 'UTF-8';
      if (ext === 'svg') return { id: 'svg', label: 'SVG image' };
      if (ext === 'htm' || ext === 'html' || ext === 'hta') return { id: 'html', label: 'HTML document' };
      if (ext && SCRIPT_EXT.has(ext)) return { id: 'script', label: `Script (.${ext})` };
      return ext === 'csv' || ext === 'tsv' ? { id: 'csv', label: `CSV text (${enc})` } : { id: 'text', label: `Plain text (${enc})` };
    }
    default: return { id: t.id, label: t.label };
  }
}
