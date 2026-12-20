import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { buildEnvContent, runSetup } from '../scripts/setup.mjs';

test('buildEnvContent generates secrets only for active auth modes', () => {
  const oauthEnv = buildEnvContent({
    authModes: ['oauth'],
    publicUrl: 'https://shell.example.com',
    allowedRoots: '/srv/workspace',
    port: 8765,
  });
  assert.match(oauthEnv, /MCP_AUTH_MODES=oauth/);
  assert.match(oauthEnv, /MCP_SIGNING_SECRET=[0-9a-f]{64}/);
  assert.match(oauthEnv, /MCP_OWNER_PASSWORD=[0-9a-f]{32}/);

  const cfEnv = buildEnvContent({
    authModes: ['cf_access'],
    publicUrl: 'https://shell.example.com',
    allowedRoots: '/srv/workspace',
    port: 8765,
    cfTeamDomain: 'https://team.cloudflareaccess.com',
    cfAud: 'aud-abc',
    cfEmails: 'owner@example.com',
  });
  assert.match(cfEnv, /MCP_AUTH_MODES=cf_access/);
  assert.doesNotMatch(cfEnv, /MCP_SIGNING_SECRET=/);
  assert.match(cfEnv, /CF_ACCESS_AUD=aud-abc/);

  const staticEnv = buildEnvContent({
    authModes: ['static_bearer'],
    publicUrl: 'https://shell.example.com',
    allowedRoots: '/srv/workspace',
    port: 8765,
  });
  assert.match(staticEnv, /MCP_STATIC_BEARER_TOKEN=[0-9a-f]{64}/);
});

test('runSetup writes 0600 env file non-interactively and rejects invalid auth modes', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-setup-'));
  const outPath = path.join(dir, 'env');
  try {
    const result = await runSetup([
      '--non-interactive',
      '--auth', 'oidc',
      '--public-url', 'https://shell.example.com',
      '--roots', dir,
      '--port', '8765',
      '--proxy', 'caddy',
      '--oidc-issuer', 'https://idp.example.com',
      '--oidc-audience', 'mini-shell',
      '--oidc-emails', 'owner@example.com',
      '--out', outPath,
    ]);
    assert.equal(result.envPath, outPath);
    const written = fs.readFileSync(outPath, 'utf8');
    assert.match(written, /OIDC_ISSUER=https:\/\/idp\.example\.com/);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(outPath).mode & 0o777, 0o600);
    }

    await assert.rejects(() => runSetup(['--non-interactive', '--auth', 'invalid_mode', '--out', outPath]));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
