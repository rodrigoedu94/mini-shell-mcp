import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createOidcVerifier } from '../src/auth/oidc.mjs';
import { createStaticBearerVerifier } from '../src/auth/static-bearer.mjs';
import { ConfigError, loadConfig } from '../src/config.mjs';
import { collectConfigSecrets, createRedactor } from '../src/redact.mjs';
import { createApp } from '../src/server.mjs';
import { runShell } from '../src/shell.mjs';

function makeRsaKey(kid) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' };
  return { kid, privateKey, jwk };
}

function signJwt(payload, { kid, privateKey }) {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signingInput = `${header}.${body}`;
  const sig = crypto.sign('RSA-SHA256', Buffer.from(signingInput, 'ascii'), privateKey).toString('base64url');
  return `${signingInput}.${sig}`;
}

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${server.address().port}`;
}

test('loadConfig supports MCP_AUTH_MODES=cf_access without OAuth secrets and returns 404 on /authorize', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-cfonly-'));
  try {
    const config = loadConfig({
      MCP_PUBLIC_URL: 'https://shell.example.com',
      MCP_ALLOWED_ROOTS: root,
      MCP_AUTH_MODES: 'cf_access',
      CF_ACCESS_TEAM_DOMAIN: 'https://team.cloudflareaccess.com',
      CF_ACCESS_AUD: 'aud-123',
      CF_ACCESS_ALLOWED_EMAILS: 'owner@example.com',
    });
    assert.deepEqual(config.authModes, ['cf_access']);
    assert.equal(config.signingSecret, null);
    assert.equal(config.ownerPassword, null);

    const server = createApp(config);
    const base = await listen(server);
    try {
      const authRes = await fetch(`${base}/authorize`);
      assert.equal(authRes.status, 404);
      const mcpRes = await fetch(`${base}/mcp`, { method: 'POST', body: '{}' });
      assert.equal(mcpRes.status, 401);
    } finally {
      await new Promise((r) => server.close(r));
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('loadConfig rejects unknown MCP_AUTH_MODES and partial OIDC_* config fail-closed', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-fail-'));
  try {
    assert.throws(
      () => loadConfig({ MCP_PUBLIC_URL: 'https://shell.example.com', MCP_ALLOWED_ROOTS: root, MCP_AUTH_MODES: 'magic' }),
      ConfigError,
    );
    assert.throws(
      () => loadConfig({
        MCP_PUBLIC_URL: 'https://shell.example.com',
        MCP_ALLOWED_ROOTS: root,
        MCP_AUTH_MODES: 'oidc',
        OIDC_ISSUER: 'https://idp.example.com',
      }),
      ConfigError,
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('OIDC verifier supports explicit JWKS URL and OIDC discovery', async () => {
  const key = makeRsaKey('oidc-k1');
  const nowS = Math.floor(Date.now() / 1000);
  const jwt = signJwt(
    { iss: 'https://idp.example.com', aud: 'mini-shell', email: 'dev@example.com', sub: 'u1', iat: nowS - 10, exp: nowS + 300 },
    key,
  );

  const discoveredUrls = [];
  const verifier = createOidcVerifier({
    issuer: 'https://idp.example.com',
    audience: 'mini-shell',
    allowedEmails: ['dev@example.com'],
    fetchJson: async (url) => {
      discoveredUrls.push(url);
      if (url.endsWith('/.well-known/openid-configuration')) {
        return { jwks_uri: 'https://idp.example.com/keys' };
      }
      if (url === 'https://idp.example.com/keys') {
        return { keys: [key.jwk] };
      }
      throw new Error(`unexpected url: ${url}`);
    },
  });

  const claims = await verifier.verifyToken(jwt);
  assert.equal(claims?.email, 'dev@example.com');
  assert.equal(claims?.authMethod, 'oidc');
  assert.deepEqual(discoveredUrls, [
    'https://idp.example.com/.well-known/openid-configuration',
    'https://idp.example.com/keys',
  ]);
});

test('static_bearer verifier uses timing-safe digest check and integrates with HTTP /mcp', async () => {
  const token = 's'.repeat(40);
  const verifier = createStaticBearerVerifier({ token });
  assert.equal(verifier.verifyToken(token)?.authMethod, 'static_bearer');
  assert.equal(verifier.verifyToken('wrong-token'), null);
  assert.throws(() => createStaticBearerVerifier({ token: 'too-short' }));

  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-static-'));
  try {
    const config = loadConfig({
      MCP_PUBLIC_URL: 'https://shell.example.com',
      MCP_ALLOWED_ROOTS: root,
      MCP_AUTH_MODES: 'static_bearer',
      MCP_STATIC_BEARER_TOKEN: token,
    });
    const redactor = createRedactor(collectConfigSecrets(config));
    assert.equal(redactor(`leak=${token}`), 'leak=[REDACTED]');

    const server = createApp(config);
    const base = await listen(server);
    try {
      const okRes = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      assert.equal(okRes.status, 200);
      const body = await okRes.json();
      assert.equal(body.result.tools.length, 3);
    } finally {
      await new Promise((r) => server.close(r));
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('runShell strips OIDC_* and MCP_STATIC_BEARER_TOKEN from child environment', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-envstrip-'));
  const prevOidc = process.env.OIDC_ISSUER;
  const prevStatic = process.env.MCP_STATIC_BEARER_TOKEN;
  process.env.OIDC_ISSUER = 'https://idp.example.com';
  process.env.MCP_STATIC_BEARER_TOKEN = 'x'.repeat(40);
  try {
    const res = await runShell({
      command: process.platform === 'win32'
        ? 'Write-Output "$env:OIDC_ISSUER|$env:MCP_STATIC_BEARER_TOKEN"'
        : 'printf "%s|%s" "${OIDC_ISSUER:-}" "${MCP_STATIC_BEARER_TOKEN:-}"',
      cwd: root,
      timeoutS: 5,
      maxOutputBytes: 4096,
    });
    assert.equal(res.exit_code, 0);
    assert.equal(res.stdout.trim(), '|');
  } finally {
    if (prevOidc === undefined) delete process.env.OIDC_ISSUER; else process.env.OIDC_ISSUER = prevOidc;
    if (prevStatic === undefined) delete process.env.MCP_STATIC_BEARER_TOKEN; else process.env.MCP_STATIC_BEARER_TOKEN = prevStatic;
    fs.rmSync(root, { recursive: true, force: true });
  }
});
