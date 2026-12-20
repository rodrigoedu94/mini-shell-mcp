import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createAudit } from '../src/audit.mjs';
import { createCfAccessVerifier } from '../src/auth/cf-access.mjs';
import { createAuth } from '../src/auth/index.mjs';
import { createOidcVerifier } from '../src/auth/oidc.mjs';
import { createStaticBearerVerifier } from '../src/auth/static-bearer.mjs';
import { ConfigError, loadConfig } from '../src/config.mjs';
import { collectConfigSecrets, createRedactor } from '../src/redact.mjs';
import { createApp } from '../src/server.mjs';
import { runShell } from '../src/shell.mjs';
import { createTokens } from '../src/tokens.mjs';

const SIGNING_SECRET = crypto.randomBytes(48).toString('base64url');
const OWNER_PASSWORD = crypto.randomBytes(18).toString('base64url');
const STATIC_BEARER = crypto.randomBytes(32).toString('base64url');
const ALLOWED_EMAIL = 'owner@example.com';
const AUDIENCE = 'mini-shell-audience';
const CF_TEAM_DOMAIN = 'https://example.cloudflareaccess.com';
const CF_AUDIENCE = 'cf-aud-test-1234567890';

function generateRsaKey(kid) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' };
  return { kid, jwk, privateKey };
}

function encodeSegment(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function signJwt({ header, payload, privateKey }) {
  const signingInput = `${encodeSegment(header)}.${encodeSegment(payload)}`;
  const signature = crypto.sign('RSA-SHA256', Buffer.from(signingInput, 'ascii'), privateKey);
  return `${signingInput}.${signature.toString('base64url')}`;
}

function oidcClaims(issuer, nowS, overrides = {}) {
  return {
    iss: issuer,
    aud: AUDIENCE,
    email: ALLOWED_EMAIL,
    sub: 'oidc-user-1',
    iat: nowS - 10,
    nbf: nowS - 10,
    exp: nowS + 300,
    ...overrides,
  };
}

function freePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

async function startOidcIdp({ keys, discoveryDelayMs = 0, discoveryOverride = null } = {}) {
  let currentKeys = keys;
  let discoveryFetches = 0;
  let jwksFetches = 0;
  let currentDiscoveryOverride = discoveryOverride;
  let currentDelayMs = discoveryDelayMs;

  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;

  const server = http.createServer(async (req, res) => {
    if (req.url === '/.well-known/openid-configuration') {
      discoveryFetches += 1;
      if (currentDelayMs > 0) await new Promise((resolve) => setTimeout(resolve, currentDelayMs));
      if (typeof currentDiscoveryOverride === 'function') {
        return currentDiscoveryOverride(req, res, base);
      }
      const doc = currentDiscoveryOverride ?? { issuer: base, jwks_uri: `${base}/jwks.json` };
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(doc));
    }
    if (req.url === '/jwks.json') {
      jwksFetches += 1;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ keys: currentKeys.map((k) => k.jwk) }));
    }
    res.writeHead(404);
    return res.end('not found');
  });

  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  return {
    issuer: base,
    jwksUrl: `${base}/jwks.json`,
    getDiscoveryFetches: () => discoveryFetches,
    getJwksFetches: () => jwksFetches,
    setKeys: (next) => {
      currentKeys = next;
    },
    setDiscoveryOverride: (next) => {
      currentDiscoveryOverride = next;
    },
    setDiscoveryDelayMs: (ms) => {
      currentDelayMs = ms;
    },
    async close() {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

async function startApp(envOverrides, deps = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-auth-'));
  const port = await freePort();
  const config = loadConfig({
    MCP_PUBLIC_URL: `http://127.0.0.1:${port}`,
    MCP_PORT: String(port),
    MCP_ALLOWED_ROOTS: root,
    ...envOverrides,
  });
  const logs = [];
  const audit = deps.audit ?? createAudit({
    secrets: collectConfigSecrets(config),
    write: (line) => logs.push(line),
  });
  const server = createApp(config, { ...deps, audit });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  return {
    base: `http://127.0.0.1:${port}`,
    config,
    root: config.allowedRoots[0],
    logs,
    async close() {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}

function mcpPing(base, headers = {}) {
  return fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
  });
}

test('oidc with explicit OIDC_JWKS_URL accepts valid RS256 Bearer JWT and rejects invalid claims or signatures', async () => {
  const key = generateRsaKey('oidc-k1');
  const rogue = generateRsaKey('oidc-k1');
  const idp = await startOidcIdp({ keys: [key] });
  const app = await startApp({
    MCP_AUTH_MODES: 'oidc',
    OIDC_ISSUER: idp.issuer,
    OIDC_JWKS_URL: idp.jwksUrl,
    OIDC_AUDIENCE: AUDIENCE,
    OIDC_ALLOWED_EMAILS: ALLOWED_EMAIL,
  });

  try {
    const nowS = Math.floor(Date.now() / 1000);
    const validJwt = signJwt({
      header: { alg: 'RS256', kid: key.kid, typ: 'JWT' },
      payload: oidcClaims(idp.issuer, nowS, { email: 'OWNER@Example.COM' }),
      privateKey: key.privateKey,
    });

    const ok = await mcpPing(app.base, { Authorization: `Bearer ${validJwt}` });
    assert.equal(ok.status, 200);
    assert.deepEqual((await ok.json()).result, {});
    assert.equal(idp.getDiscoveryFetches(), 0, 'explicit OIDC_JWKS_URL skips discovery');
    assert.equal(idp.getJwksFetches(), 1);

    const [h, , s] = validJwt.split('.');
    const tamperedPayload = encodeSegment(oidcClaims(idp.issuer, nowS, { sub: 'tampered' }));
    const rejectedTokens = [
      signJwt({ header: { alg: 'RS256', kid: key.kid }, payload: oidcClaims(idp.issuer, nowS, { aud: 'wrong-aud' }), privateKey: key.privateKey }),
      signJwt({ header: { alg: 'RS256', kid: key.kid }, payload: oidcClaims('https://wrong-issuer.example', nowS), privateKey: key.privateKey }),
      signJwt({ header: { alg: 'RS256', kid: key.kid }, payload: oidcClaims(idp.issuer, nowS, { email: 'intruder@example.com' }), privateKey: key.privateKey }),
      signJwt({ header: { alg: 'RS256', kid: key.kid }, payload: oidcClaims(idp.issuer, nowS, { exp: nowS - 10 }), privateKey: key.privateKey }),
      signJwt({ header: { alg: 'RS256', kid: key.kid }, payload: oidcClaims(idp.issuer, nowS), privateKey: rogue.privateKey }),
      `${h}.${tamperedPayload}.${s}`,
    ];

    for (const badToken of rejectedTokens) {
      const res = await mcpPing(app.base, { Authorization: `Bearer ${badToken}` });
      assert.equal(res.status, 401);
      assert.match(res.headers.get('www-authenticate'), /error="invalid_token"/);
    }
  } finally {
    await app.close();
    await idp.close();
  }
});

test('oidc discovery fetches and caches JWKS, refreshes once on kid rotation, rate-limits unknown-kid floods, deduplicates concurrent fetches, and fails closed', async () => {
  const key1 = generateRsaKey('disc-k1');
  const key2 = generateRsaKey('disc-k2');
  const idp = await startOidcIdp({ keys: [key1], discoveryDelayMs: 50 });

  try {
    let clockMs = Date.now();
    const nowS = Math.floor(clockMs / 1000);
    const verifier = createOidcVerifier({
      issuer: idp.issuer,
      audience: AUDIENCE,
      allowedEmails: [ALLOWED_EMAIL],
      now: () => clockMs,
    });

    const token1 = signJwt({
      header: { alg: 'RS256', kid: key1.kid },
      payload: oidcClaims(idp.issuer, nowS),
      privateKey: key1.privateKey,
    });

    // Concurrent calls share a single inFlight discovery + JWKS fetch
    const concurrent = await Promise.all(Array.from({ length: 5 }, () => verifier.verifyToken(token1)));
    for (const identity of concurrent) {
      assert.deepEqual(identity, {
        email: ALLOWED_EMAIL,
        sub: 'oidc-user-1',
        iss: idp.issuer,
        authMethod: 'oidc',
      });
    }
    assert.equal(idp.getDiscoveryFetches(), 1);
    assert.equal(idp.getJwksFetches(), 1);

    // Subsequent call uses cache without hitting discovery or JWKS
    idp.setDiscoveryDelayMs(0);
    assert.equal((await verifier.verifyToken(token1))?.email, ALLOWED_EMAIL);
    assert.equal(idp.getDiscoveryFetches(), 1);
    assert.equal(idp.getJwksFetches(), 1);

    // Key rotation triggers 1-shot refresh for unknown kid, then caches
    idp.setKeys([key1, key2]);
    const token2 = signJwt({
      header: { alg: 'RS256', kid: key2.kid },
      payload: oidcClaims(idp.issuer, nowS),
      privateKey: key2.privateKey,
    });
    assert.equal((await verifier.verifyToken(token2))?.email, ALLOWED_EMAIL);
    assert.equal(idp.getDiscoveryFetches(), 2);
    assert.equal(idp.getJwksFetches(), 2);

    assert.equal((await verifier.verifyToken(token2))?.email, ALLOWED_EMAIL);
    assert.equal(idp.getDiscoveryFetches(), 2);
    assert.equal(idp.getJwksFetches(), 2);

    // Rapid unknown-kid flood is blocked by 30s cooldown (zero extra fetches)
    const unknownKidToken = signJwt({
      header: { alg: 'RS256', kid: 'kid-never-published' },
      payload: oidcClaims(idp.issuer, nowS),
      privateKey: key2.privateKey,
    });
    assert.equal(await verifier.verifyToken(unknownKidToken), null);
    assert.equal(await verifier.verifyToken(unknownKidToken), null);
    assert.equal(idp.getDiscoveryFetches(), 2);
    assert.equal(idp.getJwksFetches(), 2);

    // After cooldown elapses (31s), one refresh is allowed and still fails closed
    clockMs += 31_000;
    assert.equal(await verifier.verifyToken(unknownKidToken), null);
    assert.equal(idp.getDiscoveryFetches(), 3);
    assert.equal(idp.getJwksFetches(), 3);

    // Fail-closed on mismatched issuer, non-https jwks_uri, invalid jwks_uri, and HTTP 500 discovery failure
    const badDiscoveryCases = [
      { issuer: 'https://wrong-issuer.example', jwks_uri: `${idp.issuer}/jwks.json` },
      { issuer: idp.issuer, jwks_uri: 'http://idp.example.com/jwks.json' },
      { issuer: idp.issuer, jwks_uri: 'not-a-valid-url' },
      { issuer: idp.issuer },
      (_req, res) => {
        res.writeHead(500);
        res.end('internal error');
      },
    ];
    for (const override of badDiscoveryCases) {
      idp.setDiscoveryOverride(override);
      const freshVerifier = createOidcVerifier({
        issuer: idp.issuer,
        audience: AUDIENCE,
        allowedEmails: [ALLOWED_EMAIL],
      });
      assert.equal(await freshVerifier.verifyToken(token1), null);
    }
  } finally {
    await idp.close();
  }
});

test('POST /authorize rejects cross-site Origin and Sec-Fetch-Site headers with 403', async () => {
  const app = await startApp({
    MCP_AUTH_MODES: 'oauth',
    MCP_SIGNING_SECRET: SIGNING_SECRET,
    MCP_OWNER_PASSWORD: OWNER_PASSWORD,
  });

  try {
    const body = new URLSearchParams({ password: OWNER_PASSWORD }).toString();

    const badOrigin = await fetch(`${app.base}/authorize`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: 'https://evil.example',
      },
      body,
    });
    assert.equal(badOrigin.status, 403);

    const crossSite = await fetch(`${app.base}/authorize`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Sec-Fetch-Site': 'cross-site',
      },
      body,
    });
    assert.equal(crossSite.status, 403);
  } finally {
    await app.close();
  }
});

test('oidc supports custom OIDC_JWT_HEADER and OIDC_EMAIL_CLAIM', async () => {
  const key = generateRsaKey('custom-k1');
  const idp = await startOidcIdp({ keys: [key] });
  const app = await startApp({
    MCP_AUTH_MODES: 'oidc',
    OIDC_ISSUER: idp.issuer,
    OIDC_JWKS_URL: idp.jwksUrl,
    OIDC_AUDIENCE: AUDIENCE,
    OIDC_ALLOWED_EMAILS: ALLOWED_EMAIL,
    OIDC_JWT_HEADER: 'X-Forwarded-Access-Token',
    OIDC_EMAIL_CLAIM: 'upn',
  });

  try {
    const nowS = Math.floor(Date.now() / 1000);
    const validUpnJwt = signJwt({
      header: { alg: 'RS256', kid: key.kid },
      payload: oidcClaims(idp.issuer, nowS, { email: undefined, upn: 'OWNER@Example.COM' }),
      privateKey: key.privateKey,
    });

    const accepted = await mcpPing(app.base, { 'X-Forwarded-Access-Token': validUpnJwt });
    assert.equal(accepted.status, 200);
    assert.deepEqual((await accepted.json()).result, {});

    // Presenting the same JWT in Authorization: Bearer must fail when a dedicated header is configured
    const wrongHeader = await mcpPing(app.base, { Authorization: `Bearer ${validUpnJwt}` });
    assert.equal(wrongHeader.status, 401);
    assert.match(wrongHeader.headers.get('www-authenticate'), /error="invalid_token"/);

    // Presenting a JWT with default email claim instead of configured upn must fail
    const wrongClaimJwt = signJwt({
      header: { alg: 'RS256', kid: key.kid },
      payload: oidcClaims(idp.issuer, nowS, { email: ALLOWED_EMAIL }),
      privateKey: key.privateKey,
    });
    const wrongClaim = await mcpPing(app.base, { 'X-Forwarded-Access-Token': wrongClaimJwt });
    assert.equal(wrongClaim.status, 401);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('static_bearer accepts valid >=32-char token, rejects invalid/missing tokens, and fails closed on short/missing config', async () => {
  assert.throws(() => createStaticBearerVerifier({ token: '' }), Error);
  assert.throws(() => createStaticBearerVerifier({ token: 'a'.repeat(31) }), Error);
  assert.throws(() => createStaticBearerVerifier({ token: undefined }), Error);

  const app = await startApp({
    MCP_AUTH_MODES: 'static_bearer',
    MCP_STATIC_BEARER_TOKEN: STATIC_BEARER,
  });

  try {
    const ok = await mcpPing(app.base, { Authorization: `Bearer ${STATIC_BEARER}` });
    assert.equal(ok.status, 200);
    assert.deepEqual((await ok.json()).result, {});

    const wrong = await mcpPing(app.base, { Authorization: `Bearer ${'x'.repeat(32)}` });
    assert.equal(wrong.status, 401);
    const wrongChallenge = wrong.headers.get('www-authenticate');
    assert.match(wrongChallenge, /error="invalid_token"/);
    assert.doesNotMatch(wrongChallenge, /resource_metadata/);

    const missing = await mcpPing(app.base);
    assert.equal(missing.status, 401);
    const missingChallenge = missing.headers.get('www-authenticate');
    assert.equal(missingChallenge, `Bearer realm="${app.config.resource}"`);
    assert.doesNotMatch(missingChallenge, /error=/);
    assert.doesNotMatch(missingChallenge, /resource_metadata/);
  } finally {
    await app.close();
  }
});

test('MCP_AUTH_MODES=cf_access runs without OAuth secrets, disables all OAuth routes (404), and emits realm WWW-Authenticate', async () => {
  const key = generateRsaKey('cf-only-k1');
  const cfAccess = createCfAccessVerifier({
    teamDomain: CF_TEAM_DOMAIN,
    audience: CF_AUDIENCE,
    allowedEmails: [ALLOWED_EMAIL],
    fetchJwks: async () => ({ keys: [key.jwk] }),
  });
  const app = await startApp(
    {
      MCP_AUTH_MODES: 'cf_access',
      CF_ACCESS_TEAM_DOMAIN: CF_TEAM_DOMAIN,
      CF_ACCESS_AUD: CF_AUDIENCE,
      CF_ACCESS_ALLOWED_EMAILS: ALLOWED_EMAIL,
    },
    { cfAccess },
  );

  try {
    assert.equal(app.config.signingSecret, null);
    assert.equal(app.config.ownerPassword, null);
    assert.deepEqual(app.config.authModes, ['cf_access']);

    const nowS = Math.floor(Date.now() / 1000);
    const validJwt = signJwt({
      header: { alg: 'RS256', kid: key.kid },
      payload: {
        iss: CF_TEAM_DOMAIN,
        aud: [CF_AUDIENCE],
        email: ALLOWED_EMAIL,
        sub: 'cf-user',
        iat: nowS - 10,
        exp: nowS + 300,
      },
      privateKey: key.privateKey,
    });
    const ok = await mcpPing(app.base, { 'Cf-Access-Jwt-Assertion': validJwt });
    assert.equal(ok.status, 200);
    assert.deepEqual((await ok.json()).result, {});

    const disabledOAuthRoutes = [
      ['GET', '/authorize'],
      ['POST', '/authorize'],
      ['POST', '/token'],
      ['POST', '/register'],
      ['GET', '/.well-known/oauth-protected-resource'],
      ['GET', '/.well-known/oauth-protected-resource/mcp'],
      ['GET', '/.well-known/oauth-authorization-server'],
    ];
    for (const [method, pathname] of disabledOAuthRoutes) {
      const res = await fetch(`${app.base}${pathname}`, { method });
      assert.equal(res.status, 404, `${method} ${pathname} must return 404 when oauth mode is disabled`);
    }

    const unauth = await mcpPing(app.base);
    assert.equal(unauth.status, 401);
    const challenge = unauth.headers.get('www-authenticate');
    assert.equal(challenge, `Bearer realm="${app.config.resource}"`);
    assert.doesNotMatch(challenge, /resource_metadata/);
  } finally {
    await app.close();
  }
});

test('loadConfig fails closed on invalid or partial auth mode configurations', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-cfg-modes-'));
  try {
    const base = {
      MCP_PUBLIC_URL: 'https://shell.example.com',
      MCP_ALLOWED_ROOTS: root,
    };
    const validOidc = {
      MCP_AUTH_MODES: 'oidc',
      OIDC_ISSUER: 'https://idp.example.com',
      OIDC_AUDIENCE: AUDIENCE,
      OIDC_ALLOWED_EMAILS: ALLOWED_EMAIL,
    };

    // Baseline valid oidc succeeds without OAuth secrets
    const parsedOidc = loadConfig({ ...base, ...validOidc });
    assert.equal(parsedOidc.signingSecret, null);
    assert.equal(parsedOidc.oidc.jwtHeader, 'authorization');
    assert.equal(parsedOidc.oidc.emailClaim, 'email');

    const invalidConfigs = [
      // Empty / whitespace MCP_AUTH_MODES
      { ...base, MCP_AUTH_MODES: '' },
      { ...base, MCP_AUTH_MODES: ' , ' },
      // Unknown modes
      { ...base, MCP_AUTH_MODES: 'unknown' },
      { ...base, MCP_AUTH_MODES: 'oauth,bogus', MCP_SIGNING_SECRET: SIGNING_SECRET, MCP_OWNER_PASSWORD: OWNER_PASSWORD },
      // Partial / invalid OIDC
      { ...base, MCP_AUTH_MODES: 'oidc', OIDC_AUDIENCE: AUDIENCE, OIDC_ALLOWED_EMAILS: ALLOWED_EMAIL },
      { ...base, MCP_AUTH_MODES: 'oidc', OIDC_ISSUER: 'https://idp.example.com', OIDC_ALLOWED_EMAILS: ALLOWED_EMAIL },
      { ...base, MCP_AUTH_MODES: 'oidc', OIDC_ISSUER: 'https://idp.example.com', OIDC_AUDIENCE: AUDIENCE },
      { ...base, ...validOidc, OIDC_ALLOWED_EMAILS: ' , ' },
      { ...base, ...validOidc, OIDC_ISSUER: 'http://idp.example.com' },
      { ...base, ...validOidc, OIDC_ISSUER: 'https://idp.example.com?foo=bar' },
      { ...base, ...validOidc, OIDC_ISSUER: 'https://idp.example.com#frag' },
      { ...base, ...validOidc, OIDC_JWKS_URL: 'http://idp.example.com/jwks.json' },
      { ...base, ...validOidc, OIDC_JWT_HEADER: 'bad header' },
      { ...base, ...validOidc, OIDC_JWT_HEADER: 'x_underscore' },
      { ...base, ...validOidc, OIDC_JWT_HEADER: 'x:colon' },
      // Explicit cf_access without vars or partial vars
      { ...base, MCP_AUTH_MODES: 'cf_access' },
      { ...base, MCP_AUTH_MODES: 'cf_access', CF_ACCESS_TEAM_DOMAIN: CF_TEAM_DOMAIN },
      // Explicit static_bearer without token or with <32-char token
      { ...base, MCP_AUTH_MODES: 'static_bearer' },
      { ...base, MCP_AUTH_MODES: 'static_bearer', MCP_STATIC_BEARER_TOKEN: 'too-short-31-chars-012345678901' },
    ];

    for (const env of invalidConfigs) {
      assert.throws(() => loadConfig(env), ConfigError, `expected ConfigError for ${JSON.stringify(env)}`);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('auth precedence evaluates dedicated headers before Bearer and falls through oauth -> oidc -> static_bearer', async () => {
  const cfKey = generateRsaKey('prec-cf');
  const oidcKey = generateRsaKey('prec-oidc');
  const idp = await startOidcIdp({ keys: [oidcKey] });
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-prec-'));
  const nowS = Math.floor(Date.now() / 1000);

  try {
    const cfJwt = signJwt({
      header: { alg: 'RS256', kid: cfKey.kid },
      payload: {
        iss: CF_TEAM_DOMAIN,
        aud: [CF_AUDIENCE],
        email: ALLOWED_EMAIL,
        sub: 'cf-sub',
        iat: nowS - 10,
        exp: nowS + 300,
      },
      privateKey: cfKey.privateKey,
    });
    const oidcJwt = signJwt({
      header: { alg: 'RS256', kid: oidcKey.kid },
      payload: oidcClaims(idp.issuer, nowS),
      privateKey: oidcKey.privateKey,
    });

    // Scenario A: dedicated headers (cf_access + custom OIDC_JWT_HEADER) + Bearer (oauth + static_bearer)
    const configDedicated = loadConfig({
      MCP_PUBLIC_URL: 'https://shell.example.com',
      MCP_ALLOWED_ROOTS: root,
      MCP_AUTH_MODES: 'oauth,cf_access,oidc,static_bearer',
      MCP_SIGNING_SECRET: SIGNING_SECRET,
      MCP_OWNER_PASSWORD: OWNER_PASSWORD,
      CF_ACCESS_TEAM_DOMAIN: CF_TEAM_DOMAIN,
      CF_ACCESS_AUD: CF_AUDIENCE,
      CF_ACCESS_ALLOWED_EMAILS: ALLOWED_EMAIL,
      OIDC_ISSUER: idp.issuer,
      OIDC_JWKS_URL: idp.jwksUrl,
      OIDC_AUDIENCE: AUDIENCE,
      OIDC_ALLOWED_EMAILS: ALLOWED_EMAIL,
      OIDC_JWT_HEADER: 'x-forwarded-access-token',
      MCP_STATIC_BEARER_TOKEN: STATIC_BEARER,
    });
    const oauthTokens = createTokens(SIGNING_SECRET);
    const validOauthToken = oauthTokens.sign('at', { sub: 'owner', cid: 'c1', aud: configDedicated.resource, scope: 'shell' }, 300);

    const authDedicated = createAuth(configDedicated, {
      audit: createAudit({ write: () => {} }),
      cfAccess: createCfAccessVerifier({
        ...configDedicated.cfAccess,
        fetchJwks: async () => ({ keys: [cfKey.jwk] }),
      }),
    });

    // 1. Dedicated cf_access wins over custom OIDC header and valid OAuth Bearer
    const resCfWins = await authDedicated.authenticate({
      headers: {
        'cf-access-jwt-assertion': cfJwt,
        'x-forwarded-access-token': oidcJwt,
        authorization: `Bearer ${validOauthToken}`,
      },
    });
    assert.equal(resCfWins.claims?.authMethod, 'cf_access');

    // 2. Invalid cf_access falls through to valid custom OIDC header before Bearer
    const resOidcHeaderWins = await authDedicated.authenticate({
      headers: {
        'cf-access-jwt-assertion': 'forged.cf.jwt',
        'x-forwarded-access-token': oidcJwt,
        authorization: `Bearer ${validOauthToken}`,
      },
    });
    assert.equal(resOidcHeaderWins.claims?.authMethod, 'oidc');

    // 3. Invalid dedicated headers fall through to valid Bearer
    const resFallbackOauth = await authDedicated.authenticate({
      headers: {
        'cf-access-jwt-assertion': 'forged.cf.jwt',
        'x-forwarded-access-token': 'forged.oidc.jwt',
        authorization: `Bearer ${validOauthToken}`,
      },
    });
    assert.equal(resFallbackOauth.claims?.authMethod, 'oauth');

    // Scenario B: Bearer precedence order oauth -> oidc -> static_bearer
    const configBearerOidcFirst = loadConfig({
      MCP_PUBLIC_URL: 'https://shell.example.com',
      MCP_ALLOWED_ROOTS: root,
      MCP_AUTH_MODES: 'static_bearer,oidc,oauth',
      MCP_SIGNING_SECRET: SIGNING_SECRET,
      MCP_OWNER_PASSWORD: OWNER_PASSWORD,
      OIDC_ISSUER: idp.issuer,
      OIDC_JWKS_URL: idp.jwksUrl,
      OIDC_AUDIENCE: AUDIENCE,
      OIDC_ALLOWED_EMAILS: ALLOWED_EMAIL,
      MCP_STATIC_BEARER_TOKEN: oidcJwt,
    });
    const authBearerOidcFirst = createAuth(configBearerOidcFirst, {
      audit: createAudit({ write: () => {} }),
    });

    const oidcBeforeStatic = await authBearerOidcFirst.authenticate({
      headers: { authorization: `Bearer ${oidcJwt}` },
    });
    assert.equal(oidcBeforeStatic.claims?.authMethod, 'oidc', 'oidc must precede static_bearer regardless of MCP_AUTH_MODES order');

    const configBearerOauthFirst = loadConfig({
      MCP_PUBLIC_URL: 'https://shell.example.com',
      MCP_ALLOWED_ROOTS: root,
      MCP_AUTH_MODES: 'static_bearer,oidc,oauth',
      MCP_SIGNING_SECRET: SIGNING_SECRET,
      MCP_OWNER_PASSWORD: OWNER_PASSWORD,
      OIDC_ISSUER: idp.issuer,
      OIDC_JWKS_URL: idp.jwksUrl,
      OIDC_AUDIENCE: AUDIENCE,
      OIDC_ALLOWED_EMAILS: ALLOWED_EMAIL,
      MCP_STATIC_BEARER_TOKEN: validOauthToken,
    });
    const authBearerOauthFirst = createAuth(configBearerOauthFirst, {
      audit: createAudit({ write: () => {} }),
    });

    const oauthBeforeStatic = await authBearerOauthFirst.authenticate({
      headers: { authorization: `Bearer ${validOauthToken}` },
    });
    assert.equal(oauthBeforeStatic.claims?.authMethod, 'oauth', 'oauth must precede static_bearer');

    // Static bearer succeeds when Bearer token is neither valid oauth nor valid oidc
    const configDistinct = loadConfig({
      MCP_PUBLIC_URL: 'https://shell.example.com',
      MCP_ALLOWED_ROOTS: root,
      MCP_AUTH_MODES: 'oauth,oidc,static_bearer',
      MCP_SIGNING_SECRET: SIGNING_SECRET,
      MCP_OWNER_PASSWORD: OWNER_PASSWORD,
      OIDC_ISSUER: idp.issuer,
      OIDC_JWKS_URL: idp.jwksUrl,
      OIDC_AUDIENCE: AUDIENCE,
      OIDC_ALLOWED_EMAILS: ALLOWED_EMAIL,
      MCP_STATIC_BEARER_TOKEN: STATIC_BEARER,
    });
    const authDistinct = createAuth(configDistinct, {
      audit: createAudit({ write: () => {} }),
    });
    const jwksBeforeOauth = idp.getJwksFetches();
    assert.equal((await authDistinct.authenticate({ headers: { authorization: `Bearer ${validOauthToken}` } })).claims?.authMethod, 'oauth');
    assert.equal(idp.getJwksFetches(), jwksBeforeOauth, 'oauth must short-circuit before oidc');
    assert.equal((await authDistinct.authenticate({ headers: { authorization: `Bearer ${oidcJwt}` } })).claims?.authMethod, 'oidc');
    assert.equal(idp.getJwksFetches(), jwksBeforeOauth + 1);
    assert.equal((await authDistinct.authenticate({ headers: { authorization: `Bearer ${STATIC_BEARER}` } })).claims?.authMethod, 'static_bearer');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    await idp.close();
  }
});

test('runShell strips MCP_*, CF_ACCESS_*, OIDC_*, and MCP_STATIC_BEARER_TOKEN from child env while preserving other vars', async () => {
  const command = 'node -e "process.stdout.write(JSON.stringify({leaked:Object.keys(process.env).filter((k)=>/^(MCP_|CF_ACCESS_|OIDC_)/.test(k)),kept:process.env.MINI_SHELL_KEEP||null}))"';
  const result = await runShell({
    command,
    cwd: os.tmpdir(),
    timeoutS: 10,
    maxOutputBytes: 4000,
    env: {
      ...process.env,
      MCP_SIGNING_SECRET: SIGNING_SECRET,
      MCP_STATIC_BEARER_TOKEN: STATIC_BEARER,
      CF_ACCESS_AUD: CF_AUDIENCE,
      CF_ACCESS_TEAM_DOMAIN: CF_TEAM_DOMAIN,
      OIDC_ISSUER: 'https://idp.example.com',
      OIDC_AUDIENCE: AUDIENCE,
      MINI_SHELL_KEEP: 'visible-value',
    },
  });
  assert.equal(result.exit_code, 0);
  const parsed = JSON.parse(result.stdout.trim());
  assert.deepEqual(parsed.leaked, []);
  assert.equal(parsed.kept, 'visible-value');
});

test('audit logs redact MCP_STATIC_BEARER_TOKEN both via collectConfigSecrets literal and key-value pattern', async () => {
  // 1. Key-value redaction without literal secrets configured
  const kvRedact = createRedactor([]);
  const kvVal = 'kv-secret-value-9876543210abcdef';
  const kvRedacted = kvRedact(`export MCP_STATIC_BEARER_TOKEN=${kvVal}`);
  assert.ok(!kvRedacted.includes(kvVal), 'key-value pattern must redact MCP_STATIC_BEARER_TOKEN=<val>');
  assert.match(kvRedacted, /MCP_STATIC_BEARER_TOKEN=\[REDACTED\]/);

  // 2. End-to-end app audit redaction via collectConfigSecrets (literal value + key-value pattern)
  const app = await startApp({
    MCP_AUTH_MODES: 'static_bearer',
    MCP_STATIC_BEARER_TOKEN: STATIC_BEARER,
  });

  try {
    assert.ok(collectConfigSecrets(app.config).includes(STATIC_BEARER));
    const response = await fetch(`${app.base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${STATIC_BEARER}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'run_shell',
          arguments: { command: `echo ${STATIC_BEARER} MCP_STATIC_BEARER_TOKEN=${kvVal}` },
        },
      }),
    });
    assert.equal(response.status, 200);

    const joined = app.logs.join('\n');
    assert.ok(app.logs.length > 0);
    assert.ok(!joined.includes(STATIC_BEARER), 'literal MCP_STATIC_BEARER_TOKEN must not leak into audit logs');
    assert.ok(!joined.includes(kvVal), 'MCP_STATIC_BEARER_TOKEN=<val> must not leak into audit logs');
    assert.match(joined, /\[REDACTED\]/);
    for (const line of app.logs) JSON.parse(line);
  } finally {
    await app.close();
  }
});
