import { describe, expect, it } from 'vitest';
import {
  getCacheStorage,
  clearPrivateCache,
  isPrivateCacheKey,
  purgeLegacySensitiveLocalStorage,
  readCacheValue,
  readJsonCache,
  removeCacheValue,
  writeCacheValue,
  writeJsonCache
} from './browser-cache.js';

class MemoryStorage {
  #values = new Map();

  get length() {
    return this.#values.size;
  }

  key(index) {
    return Array.from(this.#values.keys())[index] ?? null;
  }

  getItem(key) {
    return this.#values.has(key) ? this.#values.get(key) : null;
  }

  setItem(key, value) {
    this.#values.set(String(key), String(value));
  }

  removeItem(key) {
    this.#values.delete(String(key));
  }
}

function createStorages() {
  return {
    localStorage: new MemoryStorage(),
    sessionStorage: new MemoryStorage()
  };
}

describe('browser cache boundary', () => {
  it('fails safely on denied storage, malformed JSON, missing values and cycles', () => {
    const storages = createStorages();
    expect(readCacheValue('missing', 'fallback', storages)).toBe('fallback');
    expect(readJsonCache('missing', [], storages)).toEqual([]);
    storages.localStorage.setItem('bad', '{');
    expect(readJsonCache('bad', 'fallback', storages)).toBe('fallback');
    const cycle = {}; cycle.self = cycle;
    expect(writeJsonCache('bad', cycle, storages)).toBe(false);
    const denied = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('quota'); },
      removeItem() { throw new Error('denied'); } };
    const unavailable = { localStorage: denied, sessionStorage: denied };
    expect(readCacheValue('public', 'fallback', unavailable)).toBe('fallback');
    expect(writeCacheValue('public', 'x', unavailable)).toBe(false);
    expect(removeCacheValue('public', unavailable)).toBe(false);
    expect(readCacheValue('public', 'fallback', {})).toBe('fallback');
    expect(removeCacheValue('public', {})).toBe(true);
    expect(removeCacheValue('bad', storages)).toBe(true);
    expect(storages.localStorage.getItem('bad')).toBeNull();
    expect(purgeLegacySensitiveLocalStorage({})).toEqual([]);
    expect(purgeLegacySensitiveLocalStorage({ localStorage: { length: 1, key: () => null } })).toEqual([]);
    expect(isPrivateCacheKey(null)).toBe(false);
  });
  it('keeps identity, PII, support, orders and entitlements out of localStorage', () => {
    for (const key of [
      'pbl3_address_book_user-1',
      'pbl3_order_history_user-1',
      'pbl3_workspace_orders',
      'pbl3_support_threads',
      'pbl3_managed_reviews',
      'pbl3_managed_vouchers',
      'pbl3_category_registry',
      'pbl3_promo_hunt_campaigns',
      'pbl3_voucher_assignments',
      'pbl3_promo_hunt_claims',
      'pbl3_local_behavior_events',
      'pbl3_search_history_user-1'
    ]) {
      expect(isPrivateCacheKey(key)).toBe(true);
    }

    expect(isPrivateCacheKey('pbl3_cart_user-1')).toBe(false);
    expect(isPrivateCacheKey('pbl3_recommendation_cache_v1')).toBe(true);
  });

  it('keeps private JSON only in page memory and public product caches in localStorage', () => {
    const storages = createStorages();
    writeJsonCache('pbl3_support_threads', [{ text: 'private' }], storages);
    writeJsonCache('pbl3_cart_user-1', [{ productId: 'product-1' }], storages);

    expect(readJsonCache('pbl3_support_threads', [], storages)).toEqual([{ text: 'private' }]);
    expect(storages.localStorage.getItem('pbl3_support_threads')).toBeNull();
    expect(storages.sessionStorage.getItem('pbl3_support_threads')).toBeNull();
    expect(getCacheStorage('pbl3_cart_user-1', storages)).toBe(storages.localStorage);
  });

  it('isolates pages, supports enumeration and clears captured private handles on account changes', () => {
    const first = createStorages();
    const nextPage = { ...first };
    writeJsonCache('pbl3_address_book_a', [{ recipient: 'owned private' }], first);
    writeJsonCache('pbl3_recommendation_cache_v1', { account: 'owned' }, first);
    const handle = getCacheStorage('pbl3_address_book_scan', first);
    expect(handle.length).toBe(2);
    expect(handle.key(0)).toBe('pbl3_address_book_a');
    expect(handle.key(-1)).toBeNull();
    expect(readJsonCache('pbl3_address_book_a', [], nextPage)).toEqual([]);
    clearPrivateCache(first);
    expect(handle.length).toBe(0);
    expect(readJsonCache('pbl3_address_book_a', [], first)).toEqual([]);
    expect(first.localStorage.length).toBe(0);
    expect(first.sessionStorage.length).toBe(0);
    clearPrivateCache({});
  });

  it('purges known legacy private values from both stores without reading or importing them', () => {
    const storages = createStorages();
    for (const storage of [storages.localStorage, storages.sessionStorage]) {
      storage.setItem('pbl3_address_book_a', 'private');
      storage.setItem('pbl3_recommendation_cache_v1', 'linked private');
      storage.setItem('pbl3_cart_a', 'public product ids');
    }
    expect(purgeLegacySensitiveLocalStorage(storages)).toHaveLength(4);
    for (const storage of [storages.localStorage, storages.sessionStorage]) {
      expect(storage.getItem('pbl3_address_book_a')).toBeNull();
      expect(storage.getItem('pbl3_recommendation_cache_v1')).toBeNull();
      expect(storage.getItem('pbl3_cart_a')).toBe('public product ids');
    }
    expect(readJsonCache('pbl3_address_book_a', [], storages)).toEqual([]);
    const denied = { get localStorage() { throw new Error('denied'); }, get sessionStorage() { throw new Error('denied'); } };
    expect(purgeLegacySensitiveLocalStorage(denied)).toEqual([]);
    expect(writeJsonCache('pbl3_support_threads', ['owned'], denied)).toBe(true);
    expect(readJsonCache('pbl3_support_threads', [], denied)).toEqual(['owned']);
  });

  it('purges legacy token, identity and private records instead of migrating them', () => {
    const storages = createStorages();
    storages.localStorage.setItem('pbl3_token', 'raw-jwt');
    storages.localStorage.setItem('pbl3_user', '{"role":"admin"}');
    storages.localStorage.setItem('pbl3_order_history_user-1', '[{}]');
    storages.localStorage.setItem('pbl3_managed_vouchers', '[{}]');
    storages.localStorage.setItem('pbl3_cart_user-1', '[{}]');

    expect(purgeLegacySensitiveLocalStorage(storages)).toEqual(expect.arrayContaining([
      'pbl3_token',
      'pbl3_user',
      'pbl3_order_history_user-1',
      'pbl3_managed_vouchers'
    ]));
    expect(storages.localStorage.getItem('pbl3_cart_user-1')).not.toBeNull();
    expect(storages.localStorage.getItem('pbl3_user')).toBeNull();
  });
});
