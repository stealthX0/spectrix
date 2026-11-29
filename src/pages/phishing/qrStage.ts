import { useEffect, useMemo, useState } from 'react';
import { qrFromFiles, isQrImage, isQrPdf, type QrDecoder } from '../../lib/qr';
import { qrCheck, qrLinks, type QrStageState } from '../../../shared/phishing/qr';
import type { CheckResult } from '../../../shared/phishing/types';

export interface QrStage {
  state: QrStageState;
  /** Decoded http(s) links, best first, for the link stage (source 'qr'). */
  links: { url: string; source: string; fragmentEmail: boolean }[];
  check: CheckResult;
  /** False while images and PDFs are being decoded: the link stage waits so QR links are investigated too. */
  ready: boolean;
}

/** Stable default: a fresh `[]` per render would change `candidates` and restart decoding on every render. */
const NO_FILES: File[] = [];
const EMPTY: QrStageState = { status: 'not_applicable', codes: [], scanned: 0, errors: [] };

/**
 * Decodes QR codes in the message's images (attachments and inline pictures) and PDFs, in the browser, once per
 * investigation. Never uploads anything; a failure becomes a visible failed check row, never a silent "no code".
 */
export function useQrStage(files: File[], inlineImages: File[] = NO_FILES, decode?: QrDecoder): QrStage {
  const candidates = useMemo(() => [...inlineImages, ...files].filter((f) => isQrImage(f) || isQrPdf(f)), [files, inlineImages]);
  const [state, setState] = useState<QrStageState>(candidates.length ? { ...EMPTY, status: 'skipped', errors: ['Not decoded yet.'] } : EMPTY);
  const [ready, setReady] = useState(candidates.length === 0);

  useEffect(() => {
    if (!candidates.length) return;
    let live = true;
    qrFromFiles(candidates, decode)
      .then((r) => { if (live) setState({ status: 'complete', codes: r.codes, scanned: r.scanned, errors: r.errors }); })
      .catch((e: unknown) => { if (live) setState({ status: 'failed', codes: [], scanned: 0, errors: [e instanceof Error ? e.message.slice(0, 200) : 'QR decoding failed'] }); })
      .finally(() => { if (live) setReady(true); });
    return () => { live = false; };
  }, [candidates]); // eslint-disable-line react-hooks/exhaustive-deps

  const links = useMemo(() => qrLinks(state.codes), [state.codes]);
  const check = useMemo(() => qrCheck(state), [state]);
  return { state, links, check, ready };
}
