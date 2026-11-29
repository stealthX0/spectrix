import { useState } from 'react';
import { Badge, Card, DataTable, Spinner } from '../../components/ui';
import { Icon } from '../../components/icons';
import { navigate } from '../../lib/router';
import { shownUrl } from './contentView';
import { qrFromFiles, type QrScan } from '../../lib/qr';
import { qrUrlOf } from '../../../shared/phishing/qr';

/**
 * QR codes in an image or PDF (quishing), decoded on this device when the analyst asks: the decoder loads only then, and
 * nothing is uploaded. A decoded link is offered to URL Intelligence, never opened; other text is shown, never followed.
 */
export function QrPanel({ file }: { file: File }) {
  const [scan, setScan] = useState<QrScan | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const run = async () => {
    setBusy(true); setErr(null);
    try { setScan(await qrFromFiles([file])); } catch (e) { setErr(e instanceof Error ? e.message : 'QR decoding failed.'); } finally { setBusy(false); }
  };
  return (
    <Card title="QR codes (quishing)" action={<span className="text-[11px] text-faint">decoded in your browser</span>}>
      {!scan && !busy && (
        <div className="flex flex-wrap items-center gap-3">
          <button type="button" onClick={() => void run()} className="inline-flex h-9 items-center gap-2 rounded-lg border border-line2 px-3 text-sm hover:border-teal/50 hover:text-teal"><Icon name="search" size={14} /> Decode QR codes</button>
          <span className="text-xs text-muted">Link scanners cannot see a URL that lives in pixels. Images and the first 5 pages of a PDF are scanned locally.</span>
        </div>
      )}
      {busy && <Spinner label="Decoding" />}
      {err && <p role="alert" className="text-sm text-rose">{err}</p>}
      {scan && (
        <div className="space-y-2">
          <DataTable head={['Where', 'Decoded text', '']} empty={`No QR code found (${scan.scanned} image${scan.scanned === 1 ? '' : 's'} or page${scan.scanned === 1 ? '' : 's'} scanned). That does not mean the file is safe.`}
            rows={scan.codes.map((c, i) => {
              const url = qrUrlOf(c.text);
              return [
                <span key={`w${i}`} className="text-xs text-muted">{c.page ? `page ${c.page}` : 'image'}{c.format && c.format !== 'QRCode' ? ` · ${c.format}` : ''}</span>,
                // Links are shown defanged and never as an href, like every other value extracted from a file.
                <span key={`t${i}`} className="break-all font-mono text-xs">{url ? shownUrl(url, 400) : c.text.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 400)}</span>,
                url ? <button key={`a${i}`} type="button" onClick={() => navigate(`/url?q=${encodeURIComponent(url)}`)} className="whitespace-nowrap text-sm text-teal hover:underline">Check link</button> : <Badge key={`n${i}`}>not a link</Badge>,
              ];
            })} />
          {scan.errors.length > 0 && <p className="text-[11px] text-amber">Not scanned: {scan.errors.join('; ')}</p>}
          {scan.engine && <p className="text-[11px] text-faint">Decoder: {scan.engine === 'zxing' ? 'ZXing (WebAssembly)' : 'jsQR (fallback)'}</p>}
        </div>
      )}
    </Card>
  );
}
