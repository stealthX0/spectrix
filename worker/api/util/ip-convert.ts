import { ok, route } from '../../_lib/respond';
import { badInput } from '../../_lib/errors';
import { bodyParams, param } from '../../_lib/input';
import { convertIP } from '../../../shared/ip';

/** POST /api/util/ip-convert, JSON body fields: value=192.168.1.1 | 3232235777 | 0xC0A80101 | 2001:db8::1 */
export const onRequestPost = route(async (ctx) => {
  const value = param(await bodyParams(ctx.request), 'value', 64);
  if (!value) throw badInput('Missing "value" parameter.');
  const r = convertIP(value);
  if (!r) throw badInput('Not an IPv4/IPv6 address, decimal integer (IPv4) or 0x-hex value.');
  return ok(r);
});
