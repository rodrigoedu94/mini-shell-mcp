import crypto from 'node:crypto';

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const MAX_TOKEN_CHARS = 16_384;
const MAX_JSON_BYTES = 1_048_576;
const DEFAULT_JWKS_TTL_MS = 3_600_000;
const DEFAULT_MIN_REFRESH_INTERVAL_MS = 30_000;
const DEFAULT_FETCH_TIMEOUT_MS = 10_000;
const DEFAULT_CLOCK_SKEW_S = 60;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.length > 0;
}

function isTokenWithinBounds(token) {
  return isNonEmptyString(token) && token.length <= MAX_TOKEN_CHARS;
}

function isBase64UrlSegment(segment) {
  return Boolean(segment) && BASE64URL_RE.test(segment);
}

function decodeJsonSegment(segment) {
  if (!isBase64UrlSegment(segment)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function splitParts(token) {
  if (!isTokenWithinBounds(token)) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  return parts.every(isBase64UrlSegment) ? parts : null;
}

function splitJwt(token) {
  const parts = splitParts(token);
  if (!parts) return null;
  const header = decodeJsonSegment(parts[0]);
  const payload = decodeJsonSegment(parts[1]);
  if (!header || !payload) return null;
  const signature = Buffer.from(parts[2], 'base64url');
  if (signature.length === 0) return null;
  return { header, payload, signingInput: `${parts[0]}.${parts[1]}`, signature };
}

function audienceMatches(aud, expected) {
  if (typeof aud === 'string') return aud === expected;
  if (Array.isArray(aud)) return aud.some((item) => item === expected);
  return false;
}

function isFiniteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value);
}

function isNotAfter(value, limit) {
  return isFiniteNumber(value) && value <= limit;
}

function hasValidTiming(payload, nowS, clockSkewS) {
  if (!isFiniteNumber(payload.exp) || payload.exp <= nowS) return false;
  const maxPastDrift = nowS + clockSkewS;
  if (!isNotAfter(payload.iat, maxPastDrift)) return false;
  return payload.nbf === undefined || isNotAfter(payload.nbf, maxPastDrift);
}

function extractAllowedEmail(payload, allowedEmails, emailClaim) {
  if (!Object.hasOwn(payload, emailClaim)) return null;
  const value = payload[emailClaim];
  if (typeof value !== 'string') return null;
  const normalized = value.trim().toLowerCase();
  return allowedEmails.has(normalized) ? normalized : null;
}

function isSupportedHeader(header) {
  return header.alg === 'RS256' && isNonEmptyString(header.kid);
}

function hasAllowedKeyMetadata(jwk) {
  const useOk = !jwk.use || jwk.use === 'sig';
  const algOk = !jwk.alg || jwk.alg === 'RS256';
  return useOk && algOk;
}

function isUsableRsaJwk(jwk) {
  if (!isPlainObject(jwk)) return false;
  if (jwk.kty !== 'RSA' || !isNonEmptyString(jwk.kid)) return false;
  return hasAllowedKeyMetadata(jwk);
}

function importJwk(jwk) {
  try {
    return crypto.createPublicKey({ key: jwk, format: 'jwk' });
  } catch {
    return null;
  }
}

function indexJwks(jwks) {
  if (!isPlainObject(jwks) || !Array.isArray(jwks.keys)) return null;
  const keys = new Map();
  for (const jwk of jwks.keys) {
    if (!isUsableRsaJwk(jwk)) continue;
    const key = importJwk(jwk);
    if (key) keys.set(jwk.kid, key);
  }
  return keys.size > 0 ? keys : null;
}

function isLoopbackUrl(raw) {
  try {
    const url = new URL(raw);
    return url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname);
  } catch {
    return false;
  }
}

function parseAllowedJwksUrl(raw, allowLoopbackHttp) {
  if (!isNonEmptyString(raw)) return null;
  let url;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  const allowed = url.protocol === 'https:' || (allowLoopbackHttp && url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname));
  return allowed ? url.href : null;
}

async function readBoundedText(response, maxBytes) {
  const reader = response.body?.getReader();
  if (!reader) {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) throw new Error('JSON response exceeds size limit');
    return text;
  }
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error('JSON response exceeds size limit');
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

async function defaultFetchJson(url, timeoutMs) {
  const response = await fetch(url, {
    signal: AbortSignal.timeout(timeoutMs),
    redirect: 'manual',
    headers: { Accept: 'application/json' },
  });
  if (response.status >= 300 && response.status < 400) {
    throw new Error(`Unexpected redirect (${response.status})`);
  }
  if (!response.ok) throw new Error(`JSON fetch failed (${response.status})`);
  return JSON.parse(await readBoundedText(response, MAX_JSON_BYTES));
}

function verifySignature(signingInput, signature, publicKey) {
  try {
    return crypto.verify('RSA-SHA256', Buffer.from(signingInput, 'ascii'), publicKey, signature);
  } catch {
    return false;
  }
}

function buildIdentity(payload, email, authMethod) {
  return {
    email,
    sub: typeof payload.sub === 'string' ? payload.sub : null,
    iss: payload.iss,
    authMethod,
  };
}

export function createJwksVerifier({
  issuer,
  jwksUrl = null,
  audience,
  allowedEmails,
  emailClaim = 'email',
  authMethod = 'jwks',
  jwksTtlMs = DEFAULT_JWKS_TTL_MS,
  minRefreshIntervalMs = DEFAULT_MIN_REFRESH_INTERVAL_MS,
  fetchTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
  clockSkewS = DEFAULT_CLOCK_SKEW_S,
  now = () => Date.now(),
  fetchJson,
  fetchJwks,
}) {
  const discoveryUrl = jwksUrl ? null : `${issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`;
  const allowLoopbackHttp = isLoopbackUrl(issuer);
  const loadJson = fetchJson ?? ((url) => defaultFetchJson(url, fetchTimeoutMs));
  const loadJwks = fetchJwks ?? loadJson;
  const emailSet = new Set(Array.from(allowedEmails, (email) => email.trim().toLowerCase()));
  let cache = null;
  let inFlight = null;
  let lastUnknownKidRefreshMs = -Infinity;

  async function resolveJwksUrl() {
    if (jwksUrl) return jwksUrl;
    const document = await loadJson(discoveryUrl);
    if (!isPlainObject(document)) return null;
    if (document.issuer !== undefined && document.issuer !== issuer) return null;
    return parseAllowedJwksUrl(document.jwks_uri, allowLoopbackHttp);
  }

  async function refreshKeys() {
    if (inFlight) return inFlight;
    inFlight = (async () => {
      try {
        const targetUrl = await resolveJwksUrl();
        if (!targetUrl) return null;
        const keys = indexJwks(await loadJwks(targetUrl));
        if (!keys) return null;
        cache = { keys, jwksUrl: targetUrl, fetchedAtMs: now() };
        return keys;
      } catch {
        return null;
      } finally {
        inFlight = null;
      }
    })();
    return inFlight;
  }

  function isCacheFresh() {
    return cache !== null && now() - cache.fetchedAtMs < jwksTtlMs;
  }

  async function getKey(kid) {
    if (isCacheFresh()) {
      const cached = cache.keys.get(kid);
      if (cached) return cached;
      if (now() - lastUnknownKidRefreshMs < minRefreshIntervalMs) return null;
      lastUnknownKidRefreshMs = now();
    }
    const keys = await refreshKeys();
    return keys?.get(kid) ?? null;
  }

  function validateClaims({ header, payload }) {
    if (!isSupportedHeader(header)) return null;
    if (payload.iss !== issuer || !audienceMatches(payload.aud, audience)) return null;
    if (!hasValidTiming(payload, Math.floor(now() / 1000), clockSkewS)) return null;
    const email = extractAllowedEmail(payload, emailSet, emailClaim);
    return email ? buildIdentity(payload, email, authMethod) : null;
  }

  async function verifyToken(token) {
    const parsed = splitJwt(token);
    if (!parsed) return null;
    const identity = validateClaims(parsed);
    if (!identity) return null;
    const publicKey = await getKey(parsed.header.kid);
    if (!publicKey) return null;
    return verifySignature(parsed.signingInput, parsed.signature, publicKey) ? identity : null;
  }

  return { verifyToken, discoveryUrl, jwksUrl: jwksUrl ?? null };
}
