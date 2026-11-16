import { test } from 'node:test';
import assert from 'node:assert/strict';
import { balanceColumns } from '../src/lib/columns';

test('balanceColumns puts each item in the shorter column, keeping order within columns', () => {
  const items = [{ id: 'tall', h: 18 }, { id: 'a', h: 4 }, { id: 'b', h: 5 }, { id: 'c', h: 5 }, { id: 'd', h: 3 }, { id: 'e', h: 6 }];
  const [left, right] = balanceColumns(items, (x) => x.h);
  assert.deepEqual(left.map((x) => x.id), ['tall', 'e']);
  assert.deepEqual(right.map((x) => x.id), ['a', 'b', 'c', 'd']);
});

test('balanceColumns alternates equal-height items left then right', () => {
  const [left, right] = balanceColumns([1, 2, 3, 4, 5], () => 1);
  assert.deepEqual(left, [1, 3, 5]);
  assert.deepEqual(right, [2, 4]);
});
