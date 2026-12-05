import type { ClientKeyRoutingPolicy } from '../../../shared/types/providers';

type SharedConnection = ClientKeyRoutingPolicy['shared'][number];

/** A borrowed connection starts protected: the key may take half of the 5-hour window and a quarter of the week. */
const DEFAULT_FIVE_HOUR_LIMIT = 50;
const DEFAULT_WEEKLY_LIMIT = 25;

export function newSharedConnection(authIndex: string): SharedConnection {
  return {
    auth_index: authIndex,
    five_hour_limit: DEFAULT_FIVE_HOUR_LIMIT,
    weekly_limit: DEFAULT_WEEKLY_LIMIT,
    five_hour_remaining: 0,
    weekly_remaining: 0,
  };
}

/**
 * Expresses a saved connection by its limits alone.
 *
 * Policies written before limits existed protect the owner with a quota to keep, and the
 * console used to offer both. The limit that gives the same protection is 100 minus the
 * quota to keep; the stricter of that and any saved limit is the one that was in force.
 */
export function toLimitPolicy(policy: ClientKeyRoutingPolicy): ClientKeyRoutingPolicy {
  return {
    ...policy,
    shared: policy.shared.map((item) => ({
      auth_index: item.auth_index,
      five_hour_limit: Math.min(item.five_hour_limit ?? 100, 100 - item.five_hour_remaining),
      weekly_limit: Math.min(item.weekly_limit ?? 100, 100 - item.weekly_remaining),
      five_hour_remaining: 0,
      weekly_remaining: 0,
    })),
  };
}
