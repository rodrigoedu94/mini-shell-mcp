import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createAudit } from '../src/audit.mjs';
import { createCfAccessVerifier } from '../src/auth/cf-access.mjs';
import { ConfigError, loadConfig } from '../src/config.mjs';
import { createApp } from '../src/server.mjs';
import { runShell } from '../src/shell.mjs';
import { createTokens } from '../src/tokens.mjs';

const TEAM_DOMAIN = 'https://example.cloudflareaccess.com';
const AUDIENCE = 'aud-mini-shell-test-1234567890';
const ALLOWED_EMAIL = 'owner@example.com';
const SIGNING_SECRET = crypto.randomBytes(48).toString('base64url');
const OWNER_PASSWORD = crypto.randomBytes(18).toString('base64url');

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

function baseClaims(nowS, overrides = {}) {
  return {
    iss: TEAM_DOMAIN,
    aud: [AUDIENCE],
    email: ALLOWED_EMAIL,
    sub: 'user-123',
    iat: nowS - 10,
    nbf: nowS - 10,
    exp: nowS + 300,
    ...overrides,
  };
}

function createVerifierWithKeys(keys, options = {}) {
  let fetches = 0;
  let currentKeys = keys;
  const verifier = createCfAccessVerifier({
    teamDomain: TEAM_DOMAIN,
    audience: AUDIENCE,
    allowedEmails: [ALLOWED_EMAIL],
    fetchJwks: async (url) => {
      assert.equal(url, `${TEAM_DOMAIN}/cdn-cgi/access/certs`);
      fetches += 1;
      return { keys: currentKeys.map((item) => item.jwk) };
    },
    ...options,
  });
  return {
    verifier,
    getFetches: () => fetches,
    setKeys: (next) => {
      currentKeys = next;
    },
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

test('accepts valid RS256 Cloudflare Access JWT with array or string aud and case-insensitive email', async () => {
  const key = generateRsaKey('kid-1');
  const nowMs = 1_800_000_000_000;
  const nowS = Math.floor(nowMs / 1000);
  const { verifier, getFetches } = createVerifierWithKeys([key], { now: () => nowMs });

  const arrayAudToken = signJwt({
    header: { alg: 'RS256', kid: key.kid, typ: 'JWT' },
    payload: baseClaims(nowS, { email: 'OWNER@Example.COM', iat: nowS + 30, nbf: nowS + 45 }),
    privateKey: key.privateKey,
  });
  const identity = await verifier.verifyToken(arrayAudToken);
  assert.deepEqual(identity, {
    email: ALLOWED_EMAIL,
    sub: 'user-123',
    iss: TEAM_DOMAIN,
    authMethod: 'cf_access',
  });

  const stringAudToken = signJwt({
    header: { alg: 'RS256', kid: key.kid },
    payload: baseClaims(nowS, { aud: AUDIENCE, nbf: undefined }),
    privateKey: key.privateKey,
  });
  assert.equal((await verifier.verifyToken(stringAudToken))?.email, ALLOWED_EMAIL);
  assert.equal(getFetches(), 1);
});

test('rejects wrong aud, wrong iss, wrong email, missing email, expired exp, and future iat or nbf', async () => {
  const key = generateRsaKey('kid-1');
  const nowMs = 1_800_000_000_000;
  const nowS = Math.floor(nowMs / 1000);
  const { verifier } = createVerifierWithKeys([key], { now: () => nowMs });

  const rejectedPayloads = [
    baseClaims(nowS, { aud: ['other-aud'] }),
    baseClaims(nowS, { aud: 'other-aud' }),
    baseClaims(nowS, { iss: 'https://other.cloudflareaccess.com' }),
    baseClaims(nowS, { email: 'intruder@example.com' }),
    baseClaims(nowS, { email: undefined }),
    baseClaims(nowS, { exp: nowS }),
    baseClaims(nowS, { exp: nowS - 120 }),
    baseClaims(nowS, { iat: nowS + 61 }),
    baseClaims(nowS, { nbf: nowS + 61 }),
  ];

  for (const payload of rejectedPayloads) {
    const token = signJwt({
      header: { alg: 'RS256', kid: key.kid },
      payload,
      privateKey: key.privateKey,
    });
    assert.equal(await verifier.verifyToken(token), null);
  }
});

test('rejects invalid signatures, tampered payloads, wrong alg, and malformed tokens', async () => {
  const trusted = generateRsaKey('kid-1');
  const rogue = generateRsaKey('kid-1');
  const nowMs = 1_800_000_000_000;
  const nowS = Math.floor(nowMs / 1000);
  const { verifier } = createVerifierWithKeys([trusted], { now: () => nowMs });

  const wrongKeyToken = signJwt({
    header: { alg: 'RS256', kid: trusted.kid },
    payload: baseClaims(nowS),
    privateKey: rogue.privateKey,
  });
  assert.equal(await verifier.verifyToken(wrongKeyToken), null);

  const valid = signJwt({
    header: { alg: 'RS256', kid: trusted.kid },
    payload: baseClaims(nowS),
    privateKey: trusted.privateKey,
  });
  const [h, , s] = valid.split('.');
  const tamperedPayload = encodeSegment(baseClaims(nowS, { sub: 'tampered' }));
  assert.equal(await verifier.verifyToken(`${h}.${tamperedPayload}.${s}`), null);

  const wrongAlgToken = signJwt({
    header: { alg: 'HS256', kid: trusted.kid },
    payload: baseClaims(nowS),
    privateKey: trusted.privateKey,
  });
  assert.equal(await verifier.verifyToken(wrongAlgToken), null);

  for (const bad of ['', 'forged.jwt.value', 'only-two.parts', 'a.b.c.d', `${h}.not-json.${s}`]) {
    assert.equal(await verifier.verifyToken(bad), null);
  }
});

test('refreshes JWKS cache once on unknown kid, rate-limits floods, and fails closed if still missing', async () => {
  const key1 = generateRsaKey('kid-1');
  const key2 = generateRsaKey('kid-2');
  let nowMs = 1_800_000_000_000;
  const nowS = Math.floor(nowMs / 1000);
  const { verifier, getFetches, setKeys } = createVerifierWithKeys([key1], {
    now: () => nowMs,
    jwksTtlMs: 3_600_000,
  });

  const token1 = signJwt({
    header: { alg: 'RS256', kid: key1.kid },
    payload: baseClaims(nowS),
    privateKey: key1.privateKey,
  });
  assert.equal((await verifier.verifyToken(token1))?.email, ALLOWED_EMAIL);
  assert.equal(getFetches(), 1);

  setKeys([key1, key2]);
  const token2 = signJwt({
    header: { alg: 'RS256', kid: key2.kid },
    payload: baseClaims(nowS),
    privateKey: key2.privateKey,
  });
  assert.equal((await verifier.verifyToken(token2))?.email, ALLOWED_EMAIL);
  assert.equal(getFetches(), 2);

  assert.equal((await verifier.verifyToken(token2))?.email, ALLOWED_EMAIL);
  assert.equal(getFetches(), 2);

  // Within 30s cooldown, unknown kid does not trigger a JWKS flood
  const unknown = signJwt({
    header: { alg: 'RS256', kid: 'kid-missing' },
    payload: baseClaims(nowS),
    privateKey: key2.privateKey,
  });
  assert.equal(await verifier.verifyToken(unknown), null);
  assert.equal(getFetches(), 2);

  // After cooldown elapses, one refresh is attempted and still fails closed
  nowMs += 31_000;
  assert.equal(await verifier.verifyToken(unknown), null);
  assert.equal(getFetches(), 3);
});

test('loadConfig fails closed on partial or invalid CF_ACCESS_* configuration', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-cf-cfg-'));
  try {
    const base = {
      MCP_PUBLIC_URL: 'https://shell.example.com',
      MCP_SIGNING_SECRET: SIGNING_SECRET,
      MCP_OWNER_PASSWORD: OWNER_PASSWORD,
      MCP_ALLOWED_ROOTS: root,
    };

    assert.equal(loadConfig(base).cfAccess, null);

    const full = {
      ...base,
      CF_ACCESS_TEAM_DOMAIN: `${TEAM_DOMAIN}/`,
      CF_ACCESS_AUD: AUDIENCE,
      CF_ACCESS_ALLOWED_EMAILS: ` ${ALLOWED_EMAIL.toUpperCase()} , second@example.com `,
    };
    const parsed = loadConfig(full);
    assert.deepEqual(parsed.cfAccess, {
      teamDomain: TEAM_DOMAIN,
      audience: AUDIENCE,
      allowedEmails: [ALLOWED_EMAIL, 'second@example.com'],
    });

    const partialSets = [
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN },
      { CF_ACCESS_AUD: AUDIENCE },
      { CF_ACCESS_ALLOWED_EMAILS: ALLOWED_EMAIL },
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_ALLOWED_EMAILS: ALLOWED_EMAIL },
      { CF_ACCESS_AUD: AUDIENCE, CF_ACCESS_ALLOWED_EMAILS: ALLOWED_EMAIL },
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE, CF_ACCESS_ALLOWED_EMAILS: ' , ' },
      { CF_ACCESS_TEAM_DOMAIN: 'http://example.cloudflareaccess.com', CF_ACCESS_AUD: AUDIENCE, CF_ACCESS_ALLOWED_EMAILS: ALLOWED_EMAIL },
      { CF_ACCESS_TEAM_DOMAIN: `${TEAM_DOMAIN}/extra`, CF_ACCESS_AUD: AUDIENCE, CF_ACCESS_ALLOWED_EMAILS: ALLOWED_EMAIL },
    ];
    for (const partial of partialSets) {
      assert.throws(() => loadConfig({ ...base, ...partial }), ConfigError);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('server accepts valid Cf-Access-Jwt-Assertion on /mcp and rejects forged headers', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-cf-http-'));
  const port = await freePort();
  const key = generateRsaKey('kid-http');
  const nowS = Math.floor(Date.now() / 1000);
  const config = loadConfig({
    MCP_PUBLIC_URL: `http://127.0.0.1:${port}`,
    MCP_PORT: String(port),
    MCP_SIGNING_SECRET: SIGNING_SECRET,
    MCP_OWNER_PASSWORD: OWNER_PASSWORD,
    MCP_ALLOWED_ROOTS: root,
    CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    CF_ACCESS_AUD: AUDIENCE,
    CF_ACCESS_ALLOWED_EMAILS: ALLOWED_EMAIL,
  });
  const logs = [];
  const audit = createAudit({ secrets: [SIGNING_SECRET, OWNER_PASSWORD], write: (line) => logs.push(line) });
  const cfAccess = createCfAccessVerifier({
    ...config.cfAccess,
    fetchJwks: async () => ({ keys: [key.jwk] }),
  });
  const server = createApp(config, { audit, cfAccess });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));

  try {
    const base = `http://127.0.0.1:${port}`;
    const validJwt = signJwt({
      header: { alg: 'RS256', kid: key.kid },
      payload: baseClaims(nowS),
      privateKey: key.privateKey,
    });

    const okRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Cf-Access-Jwt-Assertion': validJwt,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(okRes.status, 200);
    const body = await okRes.json();
    assert.deepEqual(body.result.tools.map((tool) => tool.name).sort(), ['read_file', 'run_shell', 'write_file']);

    const forgedRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Cf-Access-Jwt-Assertion': 'forged.jwt.value',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    });
    assert.equal(forgedRes.status, 401);
    assert.match(forgedRes.headers.get('www-authenticate'), /error="invalid_token"/);

    const tokens = createTokens(SIGNING_SECRET);
    const bearer = tokens.sign('at', { sub: 'owner', cid: 'test-client', aud: config.resource, scope: 'shell' }, 300);
    const fallbackRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Cf-Access-Jwt-Assertion': 'forged.jwt.value',
        Authorization: `Bearer ${bearer}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'ping' }),
    });
    assert.equal(fallbackRes.status, 200);
    assert.deepEqual((await fallbackRes.json()).result, {});
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('fails closed when JWKS fetcher rejects and scrubs CF_ACCESS_* from child shell env', async () => {
  const key = generateRsaKey('kid-err');
  const nowS = Math.floor(Date.now() / 1000);
  const verifier = createCfAccessVerifier({
    teamDomain: TEAM_DOMAIN,
    audience: AUDIENCE,
    allowedEmails: [ALLOWED_EMAIL],
    fetchJwks: async () => {
      throw new Error('network error');
    },
  });
  const token = signJwt({
    header: { alg: 'RS256', kid: key.kid },
    payload: baseClaims(nowS),
    privateKey: key.privateKey,
  });
  assert.equal(await verifier.verifyToken(token), null);

  if (process.platform !== 'win32') {
    const result = await runShell({
      command: 'printenv | grep -c "^CF_ACCESS_" || true',
      cwd: os.tmpdir(),
      timeoutS: 10,
      maxOutputBytes: 1000,
      env: { ...process.env, CF_ACCESS_AUD: AUDIENCE, CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN },
    });
    assert.equal(result.exit_code, 0);
    assert.equal(result.stdout.trim(), '0');
  }
});
