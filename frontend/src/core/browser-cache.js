/**
 * Browser cache boundary.
 *
 * `localStorage` is deliberately reserved for non-sensitive presentation data
 * (for example a cart's product identifiers or UI preferences).  Identity,
 * addresses, orders, support conversations, entitlements and behavioural
 * events are kept only in page memory. Reloads rehydrate from the API. None of these
 * caches are an authority; the API remains the source of truth.
 */

const PRIVATE_EXACT_KEYS = new Set([
  'pbl3_account_registry',
  'pbl3_analytics_session',
  'pbl3_local_behavior_events',
  'pbl3_managed_reviews',
  'pbl3_managed_vouchers',
  'pbl3_managed_vouchers_version',
  'pbl3_category_registry',
  'pbl3_promo_hunt_campaigns',
  'pbl3_promo_hunt_version',
  'pbl3_support_threads',
  'pbl3_voucher_assignments',
  'pbl3_voucher_assignments_version',
  'pbl3_workspace_orders',
  'pbl3_recommendation_cache_v1'
]);

const PRIVATE_PREFIXES = [
  'pbl3_address_book_',
  'pbl3_order_history_',
  'pbl3_promo_hunt_claims',
  'pbl3_search_history_',
  'pbl3_voucher_'
];

export function isPrivateCacheKey(key) {
  const normalizedKey = String(key ?? '');
  return PRIVATE_EXACT_KEYS.has(normalizedKey)
    || PRIVATE_PREFIXES.some(prefix => normalizedKey.startsWith(prefix));
}

export function getCacheStorage(key, storages = globalThis) {
  if (!isPrivateCacheKey(key)) return storages.localStorage;
  if (!privateStores.has(storages)) privateStores.set(storages, memoryStorage());
  return privateStores.get(storages);
}

const privateStores = new WeakMap();

function memoryStorage() {
  const values = new Map();
  return {
    get length() { return values.size; },
    key(index) { return Array.from(values.keys())[index] ?? null; },
    getItem(key) { return values.get(String(key)) ?? null; },
    setItem(key, value) { values.set(String(key), String(value)); },
    removeItem(key) { values.delete(String(key)); },
    clear() { values.clear(); }
  };
}

export function clearPrivateCache(storages = globalThis) {
  privateStores.get(storages)?.clear();
}

export function readCacheValue(key, fallback = null, storages = globalThis) {
  try {
    const raw = getCacheStorage(key, storages)?.getItem(String(key));
    return raw === null || raw === undefined ? fallback : raw;
  } catch {
    return fallback;
  }
}

export function readJsonCache(key, fallback = null, storages = globalThis) {
  const raw = readCacheValue(key, null, storages);
  if (!raw) {
    return fallback;
  }

  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

export function writeCacheValue(key, value, storages = globalThis) {
  try {
    getCacheStorage(key, storages)?.setItem(String(key), String(value));
    return true;
  } catch {
    return false;
  }
}

export function writeJsonCache(key, value, storages = globalThis) {
  try {
    return writeCacheValue(key, JSON.stringify(value), storages);
  } catch {
    return false;
  }
}

export function removeCacheValue(key, storages = globalThis) {
  try {
    getCacheStorage(key, storages)?.removeItem(String(key));
    return true;
  } catch {
    return false;
  }
}

/**
 * Removes known legacy sensitive values from both browser stores.
 * We intentionally do not migrate these values: an old local
 * value must never be trusted as an account, order, entitlement or message.
 */
export function purgeLegacySensitiveLocalStorage(storages = globalThis) {
  const removed = [];
  for (const name of ['localStorage', 'sessionStorage']) {
    try {
      const storage = storages[name];
      if (!storage) continue;
      for (let index = storage.length - 1; index >= 0; index -= 1) {
        const key = storage.key(index);
        if (key && (key === 'pbl3_token' || key === 'pbl3_user' || isPrivateCacheKey(key))) {
          storage.removeItem(key);
          removed.push(key);
        }
      }
    } catch {
      // Denied browser storage must not prevent memory-only operation.
    }
  }
  return removed;
}
