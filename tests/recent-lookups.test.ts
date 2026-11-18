import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  RECENT_ENABLED_DEFAULT, RECENT_ENABLED_KEY, RECENT_KEY, RECENT_MAX, clearRecent, pushRecent, readRecent, recentEnabled, setRecentEnabled,
  type KeyValueStore,
} from '../src/lib/storage';

const memStore = (init: Record<string, unknown> = {}) => {
  const data: Record<string, unknown> = { ...init };
  const store: KeyValueStore = {
    read: <T>(k: string, fallback: T) => (k in data ? (data[k] as T) : fallback),
    write: (k, v) => { data[k] = v; },
  };
  return { data, store };
};
const item = (n: number) => ({ label: `198.51.100.${n}`, to: `/ip?q=198.51.100.${n}`, kind: 'IP' });

describe('recent lookups: off by default', () => {
  it('is off unless the analyst switched it on', () => {
    assert.equal(RECENT_ENABLED_DEFAULT, false);
    assert.equal(recentEnabled(memStore().store), false);
  });

  it('writes nothing while off', () => {
    const { data, store } = memStore();
    pushRecent(item(1), store, 1);
    assert.equal(data[RECENT_KEY], undefined);
    assert.deepEqual(readRecent(store), []);
  });

  it('clears a list left over from before the switch existed', () => {
    const { data, store } = memStore({ [RECENT_KEY]: [{ ...item(1), at: 1 }] });
    assert.deepEqual(readRecent(store), []);
    assert.deepEqual(data[RECENT_KEY], []);
  });

  it('remembers the newest 12 without duplicates while on', () => {
    const { store } = memStore({ [RECENT_ENABLED_KEY]: true });
    for (let n = 1; n <= 15; n++) pushRecent(item(n), store, n);
    pushRecent(item(10), store, 99);
    const list = readRecent(store);
    assert.equal(list.length, RECENT_MAX);
    assert.equal(list[0].to, item(10).to);
    assert.equal(list[0].at, 99);
    assert.equal(list.filter((r) => r.to === item(10).to).length, 1);
  });

  it('switching off clears the list', () => {
    const { data, store } = memStore();
    setRecentEnabled(true, store);
    pushRecent(item(1), store, 1);
    assert.equal(readRecent(store).length, 1);
    setRecentEnabled(false, store);
    assert.equal(data[RECENT_ENABLED_KEY], false);
    assert.deepEqual(data[RECENT_KEY], []);
    clearRecent(store);
    assert.deepEqual(readRecent(store), []);
  });

  it('never throws when storage does', () => {
    const store: KeyValueStore = { read: () => { throw new Error('blocked'); }, write: () => { throw new Error('blocked'); } };
    assert.doesNotThrow(() => pushRecent(item(1), store));
    assert.deepEqual(readRecent(store), []);
    assert.doesNotThrow(() => setRecentEnabled(true, store));
  });
});
