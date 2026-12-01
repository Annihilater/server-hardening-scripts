const SESSION_KEY = 'bastion_admin_token';

export function getAdminToken() {
  try {
    return sessionStorage.getItem(SESSION_KEY) || '';
  } catch {
    return '';
  }
}

export function setAdminToken(token) {
  try {
    if (token) sessionStorage.setItem(SESSION_KEY, token);
    else sessionStorage.removeItem(SESSION_KEY);
  } catch {
    // Ignore storage errors in restricted browsing modes
  }
}

async function requestJson(url, opts = {}) {
  const headers = new Headers(opts.headers || {});
  if (opts.body !== undefined) {
    headers.set('Content-Type', 'application/json');
  }
  if (opts.admin) {
    const tok = opts.explicitToken ?? getAdminToken();
    if (tok) headers.set('Authorization', `Bearer ${tok}`);
  }

  const resp = await fetch(url, {
    method: opts.method || 'GET',
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    signal: opts.signal
  });

  if (resp.status === 204) return null;

  const text = await resp.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { error: text || `HTTP ${resp.status}` };
  }

  if (!resp.ok) {
    const err = new Error((data && data.error) || `HTTP ${resp.status}`);
    err.status = resp.status;
    throw err;
  }
  return data;
}

export function fetchCatalog() {
  return requestJson('/api/catalog');
}

// LRU cache + AbortController for responsive, race-free live preview
const previewCache = new Map();
const MAX_CACHE = 40;
let previewController = null;
let previewSeq = 0;

export async function fetchPreview(config, targetDebian) {
  const key = JSON.stringify({ config, targetDebian });
  if (previewCache.has(key)) {
    const hit = previewCache.get(key);
    previewCache.delete(key);
    previewCache.set(key, hit);
    return { data: hit, stale: false };
  }

  if (previewController) previewController.abort();
  previewController = new AbortController();
  const seq = ++previewSeq;

  const data = await requestJson('/api/preview', {
    method: 'POST',
    body: { config, target_debian: targetDebian },
    signal: previewController.signal
  });

  if (seq !== previewSeq) {
    return { data, stale: true };
  }

  previewCache.set(key, data);
  if (previewCache.size > MAX_CACHE) {
    const oldest = previewCache.keys().next().value;
    previewCache.delete(oldest);
  }
  return { data, stale: false };
}

export function createTempScript(config, burnAfterRead) {
  return requestJson('/api/temp', {
    method: 'POST',
    body: { config, burn_after_read: Boolean(burnAfterRead) }
  });
}

export function verifyAdminToken(token) {
  return requestJson('/api/admin/verify', {
    method: 'POST',
    admin: true,
    explicitToken: token
  });
}

export function listPermanentScripts() {
  return requestJson('/api/permanent', { admin: true });
}

export function getPermanentDetail(slug) {
  return requestJson(`/api/permanent/${encodeURIComponent(slug)}`, { admin: true });
}

export function createPermanentScript(payload) {
  return requestJson('/api/permanent', {
    method: 'POST',
    admin: true,
    body: payload
  });
}

export function updatePermanentScript(slug, payload) {
  return requestJson(`/api/permanent/${encodeURIComponent(slug)}`, {
    method: 'PUT',
    admin: true,
    body: payload
  });
}

export function deletePermanentScript(slug) {
  return requestJson(`/api/permanent/${encodeURIComponent(slug)}`, {
    method: 'DELETE',
    admin: true
  });
}
