import assert from 'node:assert/strict';
import { test } from 'vitest';
import { newSharedConnection, toLimitPolicy } from '../../src/features/keys/components/clientKeyRoutingPolicy.ts';

test('a borrowed connection starts with protective limits and no quota to keep', () => {
  assert.deepEqual(newSharedConnection('claude'), {
    auth_index: 'claude', five_hour_limit: 50, weekly_limit: 25, five_hour_remaining: 0, weekly_remaining: 0,
  });
});

test('a saved quota to keep becomes the limit that protects the same share', () => {
  const policy = toLimitPolicy({
    primary: ['own'],
    shared: [
      { auth_index: 'reserve-only', five_hour_remaining: 50, weekly_remaining: 75 },
      { auth_index: 'stricter-limit', five_hour_limit: 10, weekly_limit: 90, five_hour_remaining: 50, weekly_remaining: 75 },
      { auth_index: 'limit-only', five_hour_limit: 30, weekly_limit: 40, five_hour_remaining: 0, weekly_remaining: 0 },
    ],
  });
  assert.deepEqual(policy.shared.map((item) => [item.five_hour_limit, item.weekly_limit, item.five_hour_remaining, item.weekly_remaining]), [
    [50, 25, 0, 0],
    [10, 25, 0, 0],
    [30, 40, 0, 0],
  ]);
});
