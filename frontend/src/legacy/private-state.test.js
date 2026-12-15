import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { clearPrivateCache, readJsonCache, readCacheValue, writeJsonCache, removeCacheValue } from '../core/browser-cache.js';

const source = readFileSync(new URL('./main.js', import.meta.url), 'utf8');
function take(name) {
  const match = new RegExp(`    (?:async )?function ${name}\\(`).exec(source);
  if (!match) throw new Error(`Missing ${name}`);
  const next = /\n    (?:async )?function /.exec(source.slice(match.index + 1));
  return source.slice(match.index, match.index + 1 + next.index);
}
const shipped = ['savePrivateUserState', 'saveAddressBook', 'saveAddressFromForm', 'saveRecentSearches', 'rememberSearchQuery', 'syncScopedArrayFromApi'].map(take).join('\n');
const deferred = () => {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
};
function fixture(apiRequest) {
  const owner = { localStorage: { setItem: vi.fn() }, sessionStorage: { setItem: vi.fn() } };
  return new Function('apiRequest', 'owner', 'readJsonCache', 'readCacheValue', 'writeJsonCache', 'removeCacheValue', 'clearPrivateCache', `
    let currentUser = { id: 'a' }, context = {}, addressFormEpoch = 0;
    let recentSearchSave = Promise.resolve();
    const syncWritePendingKeys = new Set(), syncWriteVersions = new Map(), syncWriteTimers = new Map(), privateSyncGenerations = new Map();
    const canAccessWorkspace = () => false, ensureCustomerAccess = () => true;
    const captureAuthContext = () => context, isAuthContextCurrent = value => value === context;
    const createStaleAuthContextError = () => Object.assign(new Error('stale'), { code: 'STALE_AUTH_CONTEXT' });
    const isStaleAuthContextError = error => error?.code === 'STALE_AUTH_CONTEXT';
    const assertAuthContextCurrent = value => { if (!isAuthContextCurrent(value)) throw createStaleAuthContextError(); };
    const getCurrentAddressBookStorageKey = () => 'pbl3_address_book_' + currentUser.id;
    const writeStorage = (key, value) => writeJsonCache(key, value, owner);
    const readStorage = (key, fallback) => readJsonCache(key, fallback, owner);
    const readStoredValue = (key, fallback) => readCacheValue(key, fallback, owner);
    const removeStorage = key => removeCacheValue(key, owner);
    const getAddressBook = () => readStorage(getCurrentAddressBookStorageKey(), []);
    const getSearchHistoryStorageKey = () => 'pbl3_search_history_' + currentUser.id;
    const getRecentSearches = () => readStorage(getSearchHistoryStorageKey(), []);
    const normalizeText = value => value.toLowerCase();
    const parseSyncPayload = response => JSON.parse(response.payload);
    const scheduleSyncStatePush = () => { throw new Error('Unexpected unconfirmed write'); };
    const fields = Object.fromEntries(Object.entries({ 'address-id': '', 'address-recipient': 'Private A', 'address-phone': 'synthetic-phone', 'address-line': '', 'address-note': '' }).map(([key,value]) => [key,{value}]));
    fields['address-default'] = { checked: true };
    const document = { getElementById: key => fields[key] };
    const addressCitySelect = { selectedOptions: [{ textContent: 'Owned City' }], value: 'city' };
    const addressWardSelect = { selectedOptions: [{ textContent: 'Owned Ward' }], value: 'ward' };
    const addressDistrictSelect = { value: 'district' }, addressHouseNumberInput = { value: '10' };
    let errorVisible = false, closed = 0, rendered = 0;
    const addressFormError = { textContent: '', classList: { add: () => errorVisible = false, remove: () => errorVisible = true } };
    const buildAddressLine = () => '10 Owned Road', generateRecordId = () => 'owned-address';
    const renderAddressBookView = () => rendered++, closeAddressForm = () => { closed++; addressFormEpoch++; };
    ${shipped}
    return {
      save: saveAddressFromForm, saveAddresses: saveAddressBook, search: saveRecentSearches, remember: rememberSearchQuery,
      refresh: () => syncScopedArrayFromApi('address-book', getCurrentAddressBookStorageKey(), []),
      cached: () => getAddressBook(), searched: () => readStorage(getSearchHistoryStorageKey(), []),
      state: () => ({ closed, rendered, errorVisible, recipient: fields['address-recipient'].value, pending: syncWritePendingKeys.has('me:address-book') }),
      edit: () => { addressFormEpoch++; fields['address-recipient'].value = 'New draft'; },
      switchActor: () => { currentUser = { id: 'b' }; context = {}; clearPrivateCache(owner); syncWritePendingKeys.clear(); syncWriteVersions.clear(); privateSyncGenerations.clear(); recentSearchSave = Promise.resolve(); },
      owner
    };
  `)(apiRequest, owner, readJsonCache, readCacheValue, writeJsonCache, removeCacheValue, clearPrivateCache);
}

describe('private state confirmed by the server before cache and UI success', () => {
  it('keeps the address form and RAM unchanged until acknowledgement, without Web Storage writes', async () => {
    const ack = deferred(), api = vi.fn().mockReturnValue(ack.promise), page = fixture(api);
    const save = page.save();
    expect(page.cached()).toEqual([]);
    expect(page.state().closed).toBe(0);
    expect(api.mock.calls[0][0]).toBe('/sync/me/address-book');
    ack.resolve({}); await save;
    expect(page.cached()[0].recipient).toBe('Private A');
    expect(page.state().closed).toBe(1);
    expect(page.owner.localStorage.setItem).not.toHaveBeenCalled();
    expect(page.owner.sessionStorage.setItem).not.toHaveBeenCalled();
  });

  it('preserves the draft and reports failure when the server does not confirm', async () => {
    const page = fixture(vi.fn().mockRejectedValue(new Error('offline')));
    await page.save();
    expect(page.cached()).toEqual([]);
    expect(page.state()).toMatchObject({ closed: 0, errorVisible: true, recipient: 'Private A', pending: false });
  });

  it('does not close an edited form after an earlier save completes', async () => {
    const ack = deferred(), page = fixture(vi.fn().mockReturnValue(ack.promise));
    const save = page.save(); page.edit(); ack.resolve({}); await save;
    expect(page.state()).toMatchObject({ closed: 0, recipient: 'New draft' });
    expect(page.cached()[0].recipient).toBe('Private A');
  });

  it('rejects overlapping writes and keeps an older read response from overwriting the confirmed state', async () => {
    const read = deferred(), write = deferred();
    const page = fixture(vi.fn().mockReturnValueOnce(read.promise).mockReturnValueOnce(write.promise));
    const refresh = page.refresh(), save = page.save();
    await expect(page.saveAddresses([])).rejects.toThrow('Đang lưu');
    write.resolve({}); await save;
    read.resolve({ payload: JSON.stringify([{ recipient: 'stale server snapshot' }]) });
    expect(await refresh).toBe(false);
    expect(page.cached()[0].recipient).toBe('Private A');
  });

  it('does not repopulate RAM or clear the next actor pending write when an old acknowledgement arrives', async () => {
    const old = deferred(), next = deferred();
    const page = fixture(vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise));
    const oldSave = page.save(); page.switchActor(); const nextSave = page.save();
    old.resolve({}); await oldSave;
    expect(page.cached()).toEqual([]);
    expect(page.state().pending).toBe(true);
    next.resolve({}); await nextSave;
    expect(page.cached()[0].recipient).toBe('Private A');
    expect(page.state().pending).toBe(false);
  });

  it('records normalized search history only after confirmation', async () => {
    const ack = deferred(), page = fixture(vi.fn().mockReturnValue(ack.promise));
    const save = page.search([' Owned ', 'owned', 'second']);
    expect(page.searched()).toEqual([]);
    ack.resolve({}); await save;
    expect(page.searched()).toEqual(['Owned', 'second']);
    expect(page.owner.sessionStorage.setItem).not.toHaveBeenCalled();
  });

  it('serializes rapid searches and builds each history from the last confirmed state', async () => {
    const first = deferred(), second = deferred();
    const api = vi.fn().mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise), page = fixture(api);
    const a = page.remember('first'), b = page.remember('second');
    await vi.waitFor(() => expect(api).toHaveBeenCalledTimes(1));
    expect(page.searched()).toEqual([]);
    first.resolve({}); await a;
    await vi.waitFor(() => expect(api).toHaveBeenCalledTimes(2));
    expect(page.searched()).toEqual(['first']);
    second.resolve({}); await b;
    expect(page.searched()).toEqual(['second', 'first']);
  });
});
