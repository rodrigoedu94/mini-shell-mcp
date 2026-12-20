import fs from 'node:fs';
import path from 'node:path';

export class ConfigError extends Error {}

export const AUTH_MODES = Object.freeze(['oauth', 'oidc', 'cf_access', 'static_bearer']);

const AUTH_MODE_SET = new Set(AUTH_MODES);
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
const HEADER_NAME_RE = /^[a-z0-9-]+$/;

function requireString(env, name, minLength) {
  const value = (env[name] ?? '').trim();
  if (!value) throw new ConfigError(`${name} is required (fail-closed)`);
  if (value.length < minLength) throw new ConfigError(`${name} must have at least ${minLength} characters`);
  return value;
}

function optionalString(env, name) {
  return (env[name] ?? '').trim() || null;
}

function isIntegerBetween(value, min, max) {
  return Number.isInteger(value) && value >= min && value <= max;
}

function intInRange(env, name, { fallback, min, max }) {
  const raw = (env[name] ?? '').trim();
  if (!raw) return fallback;
  const value = Number(raw);
  if (!isIntegerBetween(value, min, max)) {
    throw new ConfigError(`${name} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function isHttpsOrLoopback(url) {
  const loopback = LOOPBACK_HOSTS.has(url.hostname) || url.hostname === '[::1]';
  return url.protocol === 'https:' || (url.protocol === 'http:' && loopback);
}

function parseUrlStrict(raw, name) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new ConfigError(`${name} must be an absolute URL`);
  }
  if (!isHttpsOrLoopback(url)) {
    throw new ConfigError(`${name} must use https (http only on loopback)`);
  }
  return url;
}

function parsePublicUrl(raw) {
  return parseUrlStrict(raw, 'MCP_PUBLIC_URL').origin;
}

function parseRoots(raw) {
  const entries = raw.split(path.delimiter).map((item) => item.trim()).filter(Boolean);
  if (entries.length === 0) throw new ConfigError('MCP_ALLOWED_ROOTS is required (fail-closed)');
  return entries.map((entry) => {
    if (!path.isAbsolute(entry)) throw new ConfigError(`MCP_ALLOWED_ROOTS entry must be absolute: ${entry}`);
    let real;
    try {
      real = fs.realpathSync(entry);
    } catch {
      throw new ConfigError(`MCP_ALLOWED_ROOTS entry does not exist: ${entry}`);
    }
    if (!fs.statSync(real).isDirectory()) throw new ConfigError(`MCP_ALLOWED_ROOTS entry is not a directory: ${entry}`);
    return real;
  });
}

function parseHost(env) {
  const host = (env.MCP_HOST ?? '127.0.0.1').trim();
  const allowed = LOOPBACK_HOSTS.has(host) || env.MCP_ALLOW_NON_LOOPBACK === '1';
  if (!allowed) throw new ConfigError('MCP_HOST must be loopback unless MCP_ALLOW_NON_LOOPBACK=1');
  return host;
}

function isBareOrigin(url) {
  return url.pathname === '/' && !url.search && !url.hash;
}

function parseEmailList(raw) {
  return [...new Set(raw.split(',').map((item) => item.trim().toLowerCase()).filter(Boolean))];
}

function hasAnyCfAccessEnv(env) {
  return Boolean(
    (env.CF_ACCESS_TEAM_DOMAIN ?? '').trim()
    || (env.CF_ACCESS_AUD ?? '').trim()
    || (env.CF_ACCESS_ALLOWED_EMAILS ?? '').trim(),
  );
}

function parseAuthModes(env) {
  if (!Object.hasOwn(env, 'MCP_AUTH_MODES') || env.MCP_AUTH_MODES === undefined) {
    return Object.freeze(hasAnyCfAccessEnv(env) ? ['oauth', 'cf_access'] : ['oauth']);
  }
  const parsed = String(env.MCP_AUTH_MODES)
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
  if (parsed.length === 0) {
    throw new ConfigError(`MCP_AUTH_MODES must list at least one mode (${AUTH_MODES.join(', ')})`);
  }
  const unknown = parsed.filter((mode) => !AUTH_MODE_SET.has(mode));
  if (unknown.length > 0) {
    throw new ConfigError(`Unknown MCP_AUTH_MODES value(s): ${unknown.join(', ')}`);
  }
  return Object.freeze([...new Set(parsed)]);
}

function parseTeamDomain(raw) {
  const url = parseUrlStrict(raw, 'CF_ACCESS_TEAM_DOMAIN');
  if (!isBareOrigin(url)) {
    throw new ConfigError('CF_ACCESS_TEAM_DOMAIN must be an https origin without path, query or fragment');
  }
  return url.origin;
}

function parseCfAccess(env) {
  const rawDomain = (env.CF_ACCESS_TEAM_DOMAIN ?? '').trim();
  const audience = (env.CF_ACCESS_AUD ?? '').trim();
  const emails = parseEmailList(env.CF_ACCESS_ALLOWED_EMAILS ?? '');
  if (!rawDomain || !audience || emails.length === 0) {
    throw new ConfigError('Partial CF_ACCESS_* configuration: set CF_ACCESS_TEAM_DOMAIN, CF_ACCESS_AUD, and CF_ACCESS_ALLOWED_EMAILS together');
  }
  return Object.freeze({
    teamDomain: parseTeamDomain(rawDomain),
    audience,
    allowedEmails: Object.freeze(emails),
  });
}

function parseOidcIssuer(raw) {
  const url = parseUrlStrict(raw, 'OIDC_ISSUER');
  if (url.search || url.hash) {
    throw new ConfigError('OIDC_ISSUER must not include query or fragment');
  }
  return raw;
}

function parseOidcJwtHeader(env) {
  const raw = optionalString(env, 'OIDC_JWT_HEADER');
  if (!raw) return 'authorization';
  const normalized = raw.toLowerCase();
  if (!HEADER_NAME_RE.test(normalized)) {
    throw new ConfigError('OIDC_JWT_HEADER must be a valid HTTP header name (lowercase letters, digits, hyphens)');
  }
  return normalized;
}

function parseOidc(env) {
  const rawIssuer = (env.OIDC_ISSUER ?? '').trim();
  const audience = (env.OIDC_AUDIENCE ?? '').trim();
  const emails = parseEmailList(env.OIDC_ALLOWED_EMAILS ?? '');
  if (!rawIssuer || !audience || emails.length === 0) {
    throw new ConfigError('Partial OIDC_* configuration: set OIDC_ISSUER, OIDC_AUDIENCE, and OIDC_ALLOWED_EMAILS together');
  }
  const rawJwksUrl = optionalString(env, 'OIDC_JWKS_URL');
  const jwksUrl = rawJwksUrl ? parseUrlStrict(rawJwksUrl, 'OIDC_JWKS_URL').href : null;
  return Object.freeze({
    issuer: parseOidcIssuer(rawIssuer),
    jwksUrl,
    audience,
    allowedEmails: Object.freeze(emails),
    jwtHeader: parseOidcJwtHeader(env),
    emailClaim: optionalString(env, 'OIDC_EMAIL_CLAIM') ?? 'email',
  });
}

export function loadConfig(env = process.env) {
  const publicOrigin = parsePublicUrl(requireString(env, 'MCP_PUBLIC_URL', 1));
  const host = parseHost(env);
  const authModes = parseAuthModes(env);
  const hasMode = (mode) => authModes.includes(mode);
  const defaultTimeoutS = intInRange(env, 'MCP_DEFAULT_TIMEOUT_S', { fallback: 30, min: 1, max: 3600 });
  const maxTimeoutS = intInRange(env, 'MCP_MAX_TIMEOUT_S', { fallback: 300, min: 1, max: 3600 });

  return Object.freeze({
    publicOrigin,
    issuer: publicOrigin,
    resource: `${publicOrigin}/mcp`,
    host,
    port: intInRange(env, 'MCP_PORT', { fallback: 8765, min: 1, max: 65535 }),
    authModes,
    signingSecret: hasMode('oauth') ? requireString(env, 'MCP_SIGNING_SECRET', 32) : null,
    ownerPassword: hasMode('oauth') ? requireString(env, 'MCP_OWNER_PASSWORD', 12) : null,
    allowedRoots: Object.freeze(parseRoots(requireString(env, 'MCP_ALLOWED_ROOTS', 1))),
    defaultTimeoutS: Math.min(defaultTimeoutS, maxTimeoutS),
    maxTimeoutS,
    maxOutputBytes: intInRange(env, 'MCP_MAX_OUTPUT_BYTES', { fallback: 20000, min: 256, max: 1_000_000 }),
    maxReadBytes: intInRange(env, 'MCP_MAX_READ_BYTES', { fallback: 1_048_576, min: 1, max: 16_777_216 }),
    maxWriteBytes: intInRange(env, 'MCP_MAX_WRITE_BYTES', { fallback: 1_048_576, min: 1, max: 16_777_216 }),
    accessTokenTtlS: intInRange(env, 'MCP_ACCESS_TOKEN_TTL_S', { fallback: 3600, min: 60, max: 86_400 }),
    shellBin: optionalString(env, 'MCP_SHELL_BIN'),
    cfAccess: hasMode('cf_access') ? parseCfAccess(env) : null,
    oidc: hasMode('oidc') ? parseOidc(env) : null,
    staticBearerToken: hasMode('static_bearer') ? requireString(env, 'MCP_STATIC_BEARER_TOKEN', 32) : null,
  });
}
