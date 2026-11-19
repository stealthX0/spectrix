import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { hiddenFromState, isPrivatePath, publicHref, splitRoute } from '../src/lib/privateParams';

describe('lookup inputs stay out of the address bar', () => {
  it('moves the indicator of each lookup page into hidden state', () => {
    assert.deepEqual(splitRoute('/ip?q=8.8.8.8'), { url: '/ip', hidden: { q: '8.8.8.8' } });
    assert.deepEqual(splitRoute('/domain?q=example.com&tab=ssl'), { url: '/domain?tab=ssl', hidden: { q: 'example.com' } });
    assert.deepEqual(splitRoute('/url?q=https%3A%2F%2Fevil.example%2Fa%3Fb%3Dc'), { url: '/url', hidden: { q: 'https://evil.example/a?b=c' } });
    assert.deepEqual(splitRoute('/dns?name=example.com&type=MX&resolver=google&mode=propagation'), { url: '/dns?type=MX&resolver=google&mode=propagation', hidden: { name: 'example.com' } });
    assert.deepEqual(splitRoute('/email?q=example.com&selectors=s1'), { url: '/email', hidden: { q: 'example.com', selectors: 's1' } });
    assert.deepEqual(splitRoute('/ip?me=1'), { url: '/ip', hidden: { me: '1' } });
    assert.deepEqual(splitRoute('/file?hash=abc'), { url: '/file', hidden: { hash: 'abc' } });
  });

  it('leaves non-lookup pages and bare paths alone', () => {
    assert.deepEqual(splitRoute('/resources?q=cve&cat=3'), { url: '/resources?q=cve&cat=3', hidden: {} });
    assert.deepEqual(splitRoute('/investigate/abc123'), { url: '/investigate/abc123', hidden: {} });
    assert.deepEqual(splitRoute('/ip'), { url: '/ip', hidden: {} });
    assert.equal(isPrivatePath('/ip/'), true);
    assert.equal(isPrivatePath('/'), false);
  });

  it('renders links without the indicator', () => {
    assert.equal(publicHref('/ip?q=1.1.1.1'), '/ip');
    assert.equal(publicHref('/domain?q=example.com&tab=whois'), '/domain?tab=whois');
  });

  it('reads only string values back from history state', () => {
    assert.deepEqual(hiddenFromState({ p: { q: '8.8.8.8', bad: 1 } }), { q: '8.8.8.8' });
    assert.deepEqual(hiddenFromState(null), {});
    assert.deepEqual(hiddenFromState({ p: 'x' }), {});
  });
});
