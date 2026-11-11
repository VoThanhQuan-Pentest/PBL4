import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';

// Execute the actual legacy request function with bounded dependencies. No
// storefront bootstrap, credentials, network or duplicated request algorithm.
const source = readFileSync(new URL('./main.js', import.meta.url), 'utf8');
const implementation = source.slice(source.indexOf('    async function performApiRequest('),
  source.indexOf('    function parseSyncPayload('));
function client(fetch, isCurrent = () => true) {
  const reset = vi.fn();
  const token = vi.fn().mockResolvedValueOnce('old').mockResolvedValue('fresh');
  const make = new Function('fetch', 'ensureCsrfToken', 'resetCsrfToken', 'isAuthContextCurrent', `
    const API_BASE='/api'; const UNSAFE_HTTP_METHODS=new Set(['POST','PUT','PATCH','DELETE']);
    const captureAuthContext=()=>({epoch:1});
    const createStaleAuthContextError=()=>Object.assign(new Error('stale'),{code:'STALE_AUTH_CONTEXT'});
    const assertAuthContextCurrent=context=>{if(!isAuthContextCurrent(context))throw createStaleAuthContextError();};
    const normalizePayload=value=>value; const safeJsonParse=JSON.parse;
    const buildApiErrorMessage=()=> 'request failed'; const hasAuthenticatedSession=()=>false;
    ${implementation}
    return performApiRequest;
  `);
  return { request: make(fetch, token, reset, isCurrent), token, reset };
}
function response(status, payload = {}) {
  return new Response(JSON.stringify(payload), { status, headers: { 'Content-Type': 'application/json' } });
}

describe('storefront request recovery', () => {
  it('retries a confirmed CSRF denial once with fresh token and retains keepalive', async () => {
    const fetch = vi.fn().mockResolvedValueOnce(response(403, { code: 'CSRF_INVALID' }))
      .mockResolvedValueOnce(response(200, { saved: true }));
    const { request, reset } = client(fetch);
    await expect(request('/analytics/events', { method: 'POST', body: { event_type: 'VIEW' }, keepalive: true }))
      .resolves.toEqual({ saved: true });
    expect(reset).toHaveBeenCalledExactlyOnceWith('old');
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch.mock.calls[1][1]).toMatchObject({ keepalive: true, headers: { 'X-XSRF-TOKEN': 'fresh' } });
  });
  it('stops after the second CSRF denial', async () => {
    const fetch = vi.fn().mockImplementation(async () => response(403, { code: 'CSRF_INVALID' }));
    await expect(client(fetch).request('/sync/me/search-history', { method: 'PUT', body: {} }))
      .rejects.toMatchObject({ code: 'CSRF_INVALID', httpStatus: 403 });
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it('never retries generic forbidden, rate limited, failed transport or successful writes', async () => {
    for (const status of [200, 403, 429]) {
      const fetch = vi.fn().mockResolvedValue(response(status, { code: status === 403 ? 'FORBIDDEN' : 'OTHER' }));
      const result = client(fetch).request('/analytics/events', { method: 'POST', body: {} });
      if (status === 200) await result; else await expect(result).rejects.toMatchObject({ httpStatus: status });
      expect(fetch).toHaveBeenCalledTimes(1);
    }
    const fetch = vi.fn().mockRejectedValue(new TypeError('network failure'));
    await expect(client(fetch).request('/analytics/events', { method: 'POST', body: {} })).rejects.toThrow('network failure');
    expect(fetch).toHaveBeenCalledTimes(1);
  });
  it('discards an old-account denial without refreshing or replaying it', async () => {
    let current = true;
    const fetch = vi.fn().mockImplementation(async () => { current = false; return response(403, { code: 'CSRF_INVALID' }); });
    const { request, reset } = client(fetch, () => current);
    await expect(request('/analytics/events', { method: 'POST', body: {} })).rejects.toMatchObject({ code: 'STALE_AUTH_CONTEXT' });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(reset).not.toHaveBeenCalled();
  });
});


describe('logout cookie transaction', () => {
  it('reconciles ambiguous transport failure after releasing the exclusive lock', async () => {
    let handler;
    let exclusive = false;
    const reconcile = vi.fn(async () => { expect(exclusive).toBe(false); return false; });
    const dependencies = {
      logoutLink: { addEventListener: (_name, callback) => { handler = callback; } },
      hasAuthenticatedSession: () => true,
      captureAuthContext: () => ({}),
      withAuthCookieMutationLock: async operation => { exclusive = true; try { return await operation(); } finally { exclusive = false; } },
      resetCsrfToken: vi.fn(),
      assertAuthContextCurrent: vi.fn(),
      apiRequest: vi.fn().mockRejectedValue(new TypeError('ambiguous transport failure')),
      isStaleAuthContextError: () => false,
      isAuthContextCurrent: () => true,
      clearSession: vi.fn(),
      reconcileSessionWithServer: reconcile,
      reloadPublicCatalogAfterSessionClear: vi.fn(),
      showCenteredMessage: vi.fn(),
      console: { warn: vi.fn() }
    };
    const logout = source.slice(source.indexOf("        logoutLink.addEventListener('click'"),
      source.indexOf("        loginForm.addEventListener('submit'"));
    new Function(...Object.keys(dependencies), logout)(...Object.values(dependencies));
    await handler({ preventDefault: vi.fn() });
    expect(reconcile).toHaveBeenCalledTimes(1);
    expect(dependencies.reloadPublicCatalogAfterSessionClear).toHaveBeenCalledTimes(1);
  });
});


describe('authenticated catalog bootstrap', () => {
  async function bootstrapAs(role) {
    let epoch = 0;
    let authenticated = false;
    const loadProducts = vi.fn(async () => undefined);
    const dependencies = {
      renderPromoBannerCarousel: vi.fn(), loadProducts,
      captureAuthContext: () => ({ epoch }),
      isAuthContextCurrent: context => context.epoch === epoch,
      hasAuthenticatedSession: () => authenticated,
      canManageProducts: () => role === 'staff' && authenticated,
      ensureSessionRestored: async () => { epoch += 1; authenticated = role !== 'guest'; },
      updateCartCount: vi.fn(), updateWishlistCount: vi.fn(),
      loadAdministrativeUnits: async () => {}, ensureCsrfToken: async () => 'token',
      syncAppStateFromApi: async () => {}, syncCurrentUserStateFromApi: async () => {},
      updateAuthUI: vi.fn(), console: { error: vi.fn() }
    };
    const boot = source.slice(source.indexOf('    async function bootstrap()'), source.indexOf('    function bindEvents()'));
    const execute = new Function(...Object.keys(dependencies), boot + '\nreturn bootstrap;')(...Object.values(dependencies));
    await execute();
    return loadProducts;
  }
  it('reloads the discarded guest catalog after restoring a verified customer', async () => {
    expect(await bootstrapAs('customer')).toHaveBeenCalledTimes(2);
  });
  it('keeps staff reload and does not add a guest recovery loop', async () => {
    expect(await bootstrapAs('staff')).toHaveBeenCalledTimes(2);
    expect(await bootstrapAs('guest')).toHaveBeenCalledTimes(1);
  });
});
