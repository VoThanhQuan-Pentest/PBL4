import { createHash } from 'node:crypto';
import { chromium } from 'playwright';
import { setTimeout as delay } from 'node:timers/promises';
import { decoyRoutes } from './protocol.mjs';

export const routes = Object.freeze({
  health: '/api/health', csrf: '/api/auth/csrf', login: '/api/auth/login',
  me: '/api/auth/me', logout: '/api/auth/logout', probe: '/api/demo/validation-probe',
  ...decoyRoutes
});
const bootstrap = '/__flare_demo_local';
const requestId = /^[A-Za-z0-9_-]{1,64}$/;

// Runs only in the isolated, script-free browser document. Return metadata to Node.
async function fetchStep({ path, step, method, account }) {
  const headers = {};
  if (method === 'POST') {
    if (!globalThis.flareCsrf) return { error: 'CSRF_UNAVAILABLE' };
    headers['X-XSRF-TOKEN'] = globalThis.flareCsrf;
    if (step === 'login') headers['Content-Type'] = 'application/json';
    globalThis.flareCsrf = undefined;
  }
  const response = await fetch(path, {
    method, headers, body: account ? JSON.stringify(account) : undefined,
    credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    signal: AbortSignal.timeout(12000)
  });
  const result = {
    status: response.status, requestId: response.headers.get('x-request-id'),
    noStore: /(?:^|,)\s*no-store\s*(?:,|$)/i.test(response.headers.get('cache-control') ?? '')
  };
  const reader = response.body?.getReader();
  const parse = response.ok && ['csrf', 'me'].includes(step);
  const decoder = parse ? new TextDecoder() : null;
  let total = 0;
  let body = '';
  if (reader) {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      total += chunk.value.byteLength;
      if (total > (parse ? 16384 : 65536)) {
        await reader.cancel();
        return { error: 'RESPONSE_TOO_LARGE' };
      }
      if (decoder) body += decoder.decode(chunk.value, { stream: true });
    }
  }
  if (decoder) {
    const value = JSON.parse(body + decoder.decode());
    if (step === 'csrf') {
      globalThis.flareCsrf = typeof value.token === 'string' && value.token.length <= 4096
        ? value.token : undefined;
      if (!globalThis.flareCsrf) return { error: 'CSRF_UNAVAILABLE' };
    } else {
      result.customer = value.role === 'CUSTOMER' || value.role === 'ROLE_CUSTOMER';
    }
  }
  return result;
}

export async function openBrowser({ origin, signal, record, spacing = 550, loginSpacing = 16000 }) {
  signal.throwIfAborted();
  const browser = await chromium.launch({ headless: false, timeout: 20000 });
  const close = () => browser.close().catch(() => {});
  const abort = () => { void close(); };
  signal.addEventListener('abort', abort, { once: true });
  if (signal.aborted) {
    await close();
    signal.throwIfAborted();
  }
  const contexts = new Map();
  let dispatch = -Infinity, lastLogin = -Infinity;
  let remaining = 0;
  let total = 0;

  async function drop(label) {
    const session = contexts.get(label);
    contexts.delete(label);
    if (session) await session.context.close();
  }

  async function contextFor(label) {
    if (contexts.has(label)) return contexts.get(label);
    if (contexts.size >= 4) throw Error('CONTEXT_LIMIT');
    const context = await browser.newContext({ serviceWorkers: 'block', acceptDownloads: false });
    const session = { context, permit: null, loaded: false, loggedIn: false };
    contexts.set(label, session);
    await context.route('**/*', async route => {
      const request = route.request();
      if (!session.loaded && request.isNavigationRequest() && request.url() === origin + bootstrap) {
        session.loaded = true;
        return route.fulfill({ contentType: 'text/html', headers: {
          'Content-Security-Policy': "default-src 'none'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
        }, body: '<!doctype html><title>Flare Demo Traffic</title><p>Flare Demo Traffic</p>' });
      }
      if (!signal.aborted && session.permit?.url === request.url() &&
          session.permit.method === request.method()) {
        session.permit = null;
        return route.continue();
      }
      return route.abort();
    });
    session.page = await context.newPage();
    await session.page.goto(origin + bootstrap, { timeout: 12000 });
    return session;
  }

  async function cookieFingerprint(session) {
    const cookies = (await session.context.cookies(origin)).filter(cookie => cookie.httpOnly);
    const auth = cookies.find(cookie => cookie.name === 'access_token') ??
      (cookies.length === 1 ? cookies[0] : null);
    if (!auth) throw Error('ORIGINAL_COOKIE_MISSING');
    return createHash('sha256').update(auth.name).update('\0').update(auth.value).digest('hex');
  }

  async function request(label, step, account) {
    const path = Object.hasOwn(routes, step) ? routes[step] : null;
    if (!path || (step === 'login') !== Boolean(account)) throw Error('STEP_INVALID');
    const session = await contextFor(label);
    const wait = Math.max(0, dispatch + spacing - performance.now(),
      step === 'login' ? lastLogin + loginSpacing - performance.now() : 0);
    if (wait) await delay(Math.ceil(wait), undefined, { signal });
    signal.throwIfAborted();
    if (step === 'probe' && session.fingerprint !== await cookieFingerprint(session))
      throw Error('ORIGINAL_COOKIE_CHANGED');
    if (remaining <= 0) throw Error('REQUEST_BUDGET');
    remaining--;
    total++;
    dispatch = performance.now();
    if (step === 'login') lastLogin = dispatch;
    const method = ['login', 'logout'].includes(step) ? 'POST' : 'GET';
    session.permit = { url: origin + path, method };
    let observation;
    try {
      observation = await session.page.evaluate(fetchStep, { path, step, method, account });
      if (observation.error) throw Error(observation.error);
    } catch (error) {
      signal.throwIfAborted();
      const code = ['CSRF_UNAVAILABLE', 'RESPONSE_TOO_LARGE'].includes(error.message)
        ? error.message : step === 'login' ? 'LOGIN_UNCERTAIN' : 'HTTP_UNAVAILABLE';
      record({ type: 'http_error', context: label, step, code });
      throw Error(code);
    } finally {
      session.permit = null;
    }
    observation.requestId = requestId.test(observation.requestId ?? '') ? observation.requestId : null;
    record({ type: 'http', context: label, step, status: observation.status,
      requestId: observation.requestId, durationMs: Math.round(performance.now() - dispatch) });
    if (step === 'probe' && session.fingerprint !== await cookieFingerprint(session))
      throw Error('ORIGINAL_COOKIE_CHANGED');
    return observation;
  }

  async function login(label, account) {
    if ((await request(label, 'csrf')).status !== 200) throw Error('CSRF_UNAVAILABLE');
    const response = await request(label, 'login', account);
    if (response.status === 429) throw Error('RATE_LIMITED');
    if (response.status === 200) {
      const session = contexts.get(label);
      session.fingerprint = await cookieFingerprint(session);
      session.loggedIn = true;
      if (!(await request(label, 'me')).customer) throw Error('CUSTOMER_REQUIRED');
    }
    return response.status;
  }

  async function reset(logout) {
    try {
      if (logout) {
        for (const [label, session] of contexts) {
          if (session.loggedIn && (await request(label, 'csrf')).status === 200)
            await request(label, 'logout');
        }
      }
    } finally {
      for (const label of contexts.keys()) await drop(label);
    }
  }
  return { request, login, drop, reset, budget: value => { remaining = value; },
    get total() { return total; }, get lastDispatch() { return dispatch; },
    onDisconnect: handler => browser.on('disconnected', handler),
    close: async () => { signal.removeEventListener('abort', abort); await close(); } };
}
