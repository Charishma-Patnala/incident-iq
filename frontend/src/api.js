// Keep access and refresh credentials only in memory. Reload to sign in again.
let tokens = null;
let refreshPromise = null;
let generation = 0;
export function setTokens(value) { generation++; tokens = value; }
export function hasSession() { return Boolean(tokens); }

async function send(path, method, body, access) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (access) headers.Authorization = 'Bearer ' + access;
  return fetch('/api/v1' + path, {
    method, headers, cache: 'no-store',
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

async function renew() {
  if (!tokens) return false;
  const currentGeneration = generation;
  if (!refreshPromise) {
    refreshPromise = (async () => {
      try {
        const result = await send('/auth/refresh', 'POST', { refresh_token: tokens.refresh_token });
        if (currentGeneration !== generation) return false;
        if (!result.ok) { setTokens(null); return false; }
        const newTokens = await result.json();
        if (currentGeneration !== generation) return false;
        tokens = newTokens;
        return true;
      } catch {
        if (currentGeneration === generation) setTokens(null);
        return false;
      } finally { refreshPromise = null; }
    })();
  }
  return refreshPromise;
}

export async function api(path, { method = 'GET', body, authenticate = true } = {}) {
  const initialGeneration = generation;
  const access = authenticate ? tokens?.access_token : null;
  let result = await send(path, method, body, access);
  if (result.status === 401 && authenticate && tokens && initialGeneration === generation) {
    if (tokens.access_token !== access || await renew()) {
      result = await send(path, method, body, tokens?.access_token);
    }
  }
  const data = await result.json().catch(() => ({}));
  if (!result.ok) {
    if (result.status === 401 && authenticate && initialGeneration === generation) setTokens(null);
    throw new Error(data.detail?.message || (typeof data.detail === 'string' ? data.detail : 'Request failed (' + result.status + ')'));
  }
  return data;
}

export async function logout() {
  const current = tokens;
  setTokens(null);
  if (current) await send('/auth/logout', 'POST', { refresh_token: current.refresh_token }).catch(() => {});
}
