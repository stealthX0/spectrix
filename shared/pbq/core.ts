/** CoreFacts: one shared cast (org, users, hosts, IPs, timeline) for Mixed chains. Independent of any template. */
import type { Rng } from './rng';
import { drawBaseTime } from './engines/time';
import { DEPTS, DOC_NETS, EXT_DOMAINS, ORGS, PRIVATE_NETS, distinct, username } from './engines/pools';
import type { CoreFacts } from './types';

export function drawCoreFacts(rng: Rng): CoreFacts {
  const [org, industry, domain] = rng.pick(ORGS);
  const net = rng.pick(PRIVATE_NETS);
  const hostNums = distinct(4, () => rng.int(10, 240));
  const depts = rng.sample(DEPTS, 4);
  const names = distinct(4, () => username(rng));
  const users = names.map((name, i) => ({
    name,
    display: name.split('.').map((x) => x[0].toUpperCase() + x.slice(1)).join(' '),
    host: `WS-${depts[i]}-${String(rng.int(1, 120)).padStart(3, '0')}`,
    ip: `${net}.${hostNums[i]}`,
  }));
  const [n1, n2, n3] = rng.sample(DOC_NETS, 3);
  return {
    org, industry, domain, mailDomain: domain,
    actorIp: `${n1}.${rng.int(2, 254)}`,
    actorIp2: `${n2}.${rng.int(2, 254)}`,
    serverIp: `${n3}.${rng.int(2, 254)}`,
    c2Domain: rng.pick(EXT_DOMAINS),
    internalNet: `${net}.0/24`,
    users,
    dc: { host: `DC-${rng.pick(['CORE', 'HQ', 'MAIN'])}-0${rng.int(1, 3)}`, ip: `${net}.${rng.int(2, 9)}` },
    baseTime: drawBaseTime(rng),
  };
}
