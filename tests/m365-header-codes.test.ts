import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { CAT, SFV, bclMeaning, compAuthReason, decodeMicrosoftHeaders, hasMicrosoftFields, sclMeaning } from '../shared/m365/headerCodes';

const HEADERS = [
  'Authentication-Results: spf=fail (sender IP is 203.0.113.9) smtp.mailfrom=contoso-pay.example; dkim=none (message not signed) header.d=none;dmarc=fail action=oreject header.from=contoso.com;compauth=fail reason=000',
  'X-Forefront-Antispam-Report: CIP:203.0.113.9;CTRY:NL;LANG:en;SCL:5;SRV:;IPV:NLI;SFV:SPM;H:mail.contoso-pay.example;PTR:;CAT:SPOOF;SFS:(13230040)(4636009);DIR:INB;SFTY:9.25',
  'X-Microsoft-Antispam: BCL:0;ARA:13230040',
  'X-Microsoft-Antispam-Mailbox-Delivery: ucf:0;jmr:0;auth:0;dest:J;OFR:SpamFilteredFolder',
  'ARC-Seal: i=1; a=rsa-sha256; s=arcselector; d=microsoft.com; cv=none; b=abc',
  'X-MS-Exchange-Organization-AuthAs: Anonymous',
  'X-MS-Exchange-Organization-SCL: 5',
  'X-MS-Exchange-Organization-Network-Message-Id: 1d2c3b4a-0000-4000-8000-000000000000',
  'Subject: test',
].join('\r\n');

const find = (f: ReturnType<typeof decodeMicrosoftHeaders>, key: string, header?: string) => f.find((x) => x.key === key && (!header || x.header.toLowerCase() === header));

describe('W7: Microsoft header decoder', () => {
  it('decodes the antispam report, compauth, DMARC action, BCL, mailbox delivery, ARC and Exchange fields', () => {
    const f = decodeMicrosoftHeaders(HEADERS);
    assert.equal(find(f, 'SFV')?.meaning, SFV.SPM.meaning);
    assert.equal(find(f, 'CAT')?.risk, 'high');
    assert.match(find(f, 'SCL')!.meaning, /Junk/);
    assert.match(find(f, 'IPV')!.meaning, /not on any/);
    assert.match(find(f, 'PTR')!.meaning, /no reverse DNS/);
    assert.match(find(f, 'SFTY')!.meaning, /First-contact/);
    assert.match(find(f, 'DIR')!.meaning, /Inbound/);
    assert.equal(find(f, 'compauth')?.risk, 'high');
    assert.match(find(f, 'compauth reason')!.meaning, /Explicit authentication failure/);
    assert.match(find(f, 'dmarc action')!.meaning, /Override reject/);
    assert.match(find(f, 'BCL')!.meaning, /Not from a bulk sender/);
    assert.match(find(f, 'dest')!.meaning, /Junk/);
    assert.match(find(f, 'cv (i=1)')!.meaning, /First ARC seal.*microsoft\.com/);
    assert.match(find(f, '', 'x-ms-exchange-organization-authas')!.meaning, /internet/);
    assert.match(find(f, '', 'x-ms-exchange-organization-network-message-id')!.meaning, /NetworkMessageId/);
    assert.ok(hasMicrosoftFields(HEADERS));
    assert.ok(!hasMicrosoftFields('Subject: hi\r\nFrom: a@b.c'));
  });

  it('every documented SFV and CAT code has a meaning, and unknown codes show "unknown", never blank', () => {
    for (const code of ['NSPM', 'SPM', 'BLK', 'SFE', 'SKA', 'SKB', 'SKI', 'SKN', 'SKQ', 'SKS']) assert.ok(SFV[code]?.meaning, code);
    for (const code of ['AMP', 'BIMP', 'BULK', 'DIMP', 'FTBP', 'GIMP', 'HPHSH', 'HPHISH', 'HSPM', 'INTOS', 'MALW', 'OSPM', 'PHSH', 'SAP', 'SPM', 'SPOOF', 'UIMP']) assert.ok(CAT[code]?.meaning, code);
    const f = decodeMicrosoftHeaders('X-Forefront-Antispam-Report: SFV:ZZZ;CAT:QQQ;SCL:x;NEWKEY:1\r\nX-Microsoft-Antispam: BCL:42');
    for (const k of ['SFV', 'CAT', 'SCL', 'NEWKEY', 'BCL']) assert.match(find(f, k)!.meaning, /^Unknown/, k);
  });

  it('SCL, BCL and compauth reason tables cover every documented value', () => {
    for (const n of [-1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9]) assert.doesNotMatch(sclMeaning(n).meaning, /^Unknown/, String(n));
    assert.match(sclMeaning(10).meaning, /^Unknown/);
    for (let n = 0; n <= 9; n++) assert.doesNotMatch(bclMeaning(n).meaning, /^Unknown/, String(n));
    for (const c of ['000', '001', '002', '010', '100', '130', '201', '301', '401', '601', '701', '905']) assert.doesNotMatch(compAuthReason(c).meaning, /^Unknown/, c);
    assert.match(compAuthReason('abc').meaning, /^Unknown/);
  });

  it('hostile input is capped and never throws', () => {
    assert.deepEqual(decodeMicrosoftHeaders(''), []);
    const big = `X-Forefront-Antispam-Report: ${'A:1;'.repeat(50_000)}`;
    assert.ok(decodeMicrosoftHeaders(big).length <= 300);
    const ctl = decodeMicrosoftHeaders('X-Forefront-Antispam-Report: H:evil\u0007host');
    assert.ok(!/\u0007/.test(ctl[0].value));
  });
});
