import { API_BASE } from './config.js';

let tokenPromise;
let tokenGeneration = 0;
let cachedToken;

export async function getCsrfToken() {
  if (!tokenPromise) {
    const generation = tokenGeneration;
    tokenPromise = fetch(`${API_BASE}/auth/csrf`, { credentials: 'same-origin' })
      .then(response => {
        if (!response.ok) {
          throw new Error('Unable to obtain CSRF token');
        }
        return response.json();
      })
      .then(payload => {
        const token = typeof payload?.token === 'string' ? payload.token.trim() : '';
        if (!token) {
          throw new Error('Unable to obtain CSRF token');
        }
        if (generation !== tokenGeneration) {
          const error = new Error('Authentication state changed while obtaining CSRF token');
          error.code = 'STALE_AUTH_CONTEXT';
          throw error;
        }
        cachedToken = token;
        return token;
      });
  }

  const activeTokenPromise = tokenPromise;
  try {
    return await activeTokenPromise;
  } catch (error) {
    if (tokenPromise === activeTokenPromise) {
      tokenPromise = undefined;
    }
    throw error;
  }
}

export function resetCsrfToken(rejectedToken) {
  // Concurrent failures for one token must share the replacement fetch.
  // Authentication transitions call without an argument and always invalidate.
  if (rejectedToken !== undefined && rejectedToken !== cachedToken) {
    return;
  }
  tokenGeneration += 1;
  tokenPromise = undefined;
  cachedToken = undefined;
}
