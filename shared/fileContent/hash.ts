/** SHA-256 of bytes as lower-case hex (Web Crypto: browsers, Workers, Node 18+). */
export async function sha256Hex(b: Uint8Array): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', b as unknown as BufferSource));
  let out = '';
  for (const x of d) out += x.toString(16).padStart(2, '0');
  return out;
}
