/**
 * Capped inflate with the platform's DecompressionStream (browsers, Workers, Node 18+): no dependency, nothing is executed.
 * Output is read in chunks and the stream is cancelled the moment it passes `maxOut`, so a zip bomb never allocates more
 * than the cap, whatever its header claims.
 */
export type InflateFormat = 'deflate-raw' | 'deflate' | 'gzip';
export type InflateResult = { ok: true; bytes: Uint8Array; truncated: boolean } | { ok: false; error: string };

export async function inflate(data: Uint8Array, format: InflateFormat, maxOut: number): Promise<InflateResult> {
  if (typeof DecompressionStream === 'undefined') return { ok: false, error: 'This environment has no DecompressionStream.' };
  try {
    const src = new ReadableStream<Uint8Array>({ start(c) { c.enqueue(data); c.close(); } });
    // the cast keeps this file independent of which lib declares ReadableWritablePair (DOM or Workers types)
    const reader = (src.pipeThrough(new DecompressionStream(format) as never) as ReadableStream<Uint8Array>).getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    let truncated = false;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (total + value.length > maxOut) {
        const keep = Math.max(0, maxOut - total);
        if (keep) { chunks.push(value.subarray(0, keep)); total += keep; }
        truncated = true;
        await reader.cancel().catch(() => undefined);
        break;
      }
      chunks.push(value);
      total += value.length;
    }
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) { out.set(c, o); o += c.length; }
    return { ok: true, bytes: out, truncated };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message.slice(0, 120) : 'The data could not be inflated.' };
  }
}
