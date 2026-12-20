import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { loadConfig } from '../src/config.mjs';
import { buildEnvContent, runSetup } from '../scripts/setup.mjs';

function parseEnvFile(content) {
  const env = {};
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    env[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return env;
}

function makeStdoutCapture() {
  let buffer = '';
  return {
    stdout: {
      write(chunk) {
        buffer += String(chunk);
        return true;
      },
    },
    text: () => buffer,
  };
}

function baseOptions(overrides = {}) {
  return {
    authModes: ['oauth'],
    publicUrl: 'https://shell.example.com',
    allowedRoots: '/srv/workspace',
    port: 8765,
    proxy: 'caddy',
    ...overrides,
  };
}

test('buildEnvContent generates secrets only for active auth modes', () => {
  const oauthEnv = parseEnvFile(buildEnvContent(baseOptions({ authModes: ['oauth'] })));
  assert.equal(oauthEnv.MCP_AUTH_MODES, 'oauth');
  assert.match(oauthEnv.MCP_SIGNING_SECRET, /^[0-9a-f]{64}$/);
  assert.match(oauthEnv.MCP_OWNER_PASSWORD, /^[0-9a-f]{32}$/);
  assert.equal(oauthEnv.MCP_STATIC_BEARER_TOKEN, undefined);

  const cfEnv = parseEnvFile(buildEnvContent(baseOptions({
    authModes: ['cf_access'],
    cfTeamDomain: 'https://team.cloudflareaccess.com',
    cfAud: 'aud-abc',
    cfEmails: 'owner@example.com',
  })));
  assert.equal(cfEnv.MCP_AUTH_MODES, 'cf_access');
  assert.equal(cfEnv.CF_ACCESS_TEAM_DOMAIN, 'https://team.cloudflareaccess.com');
  assert.equal(cfEnv.CF_ACCESS_AUD, 'aud-abc');
  assert.equal(cfEnv.CF_ACCESS_ALLOWED_EMAILS, 'owner@example.com');
  assert.equal(cfEnv.MCP_SIGNING_SECRET, undefined);
  assert.equal(cfEnv.MCP_OWNER_PASSWORD, undefined);
  assert.equal(cfEnv.MCP_STATIC_BEARER_TOKEN, undefined);

  const staticEnv = parseEnvFile(buildEnvContent(baseOptions({ authModes: ['static_bearer'] })));
  assert.equal(staticEnv.MCP_AUTH_MODES, 'static_bearer');
  assert.match(staticEnv.MCP_STATIC_BEARER_TOKEN, /^[0-9a-f]{64}$/);
  assert.equal(staticEnv.MCP_SIGNING_SECRET, undefined);
  assert.equal(staticEnv.MCP_OWNER_PASSWORD, undefined);

  const combinedEnv = parseEnvFile(buildEnvContent(baseOptions({
    authModes: ['cf_access', 'oauth'],
    cfTeamDomain: 'https://team.cloudflareaccess.com',
    cfAud: 'aud-combo',
    cfEmails: 'owner@example.com',
  })));
  assert.equal(combinedEnv.MCP_AUTH_MODES, 'cf_access,oauth');
  assert.equal(combinedEnv.CF_ACCESS_AUD, 'aud-combo');
  assert.match(combinedEnv.MCP_SIGNING_SECRET, /^[0-9a-f]{64}$/);
  assert.match(combinedEnv.MCP_OWNER_PASSWORD, /^[0-9a-f]{32}$/);
  assert.equal(combinedEnv.MCP_STATIC_BEARER_TOKEN, undefined);
});

test('buildEnvContent supports OIDC discovery and explicit OIDC overrides', () => {
  const discoveryEnv = parseEnvFile(buildEnvContent(baseOptions({
    authModes: ['oidc'],
    oidcIssuer: 'https://idp.example.com/realms/main',
    oidcAudience: 'mini-shell-mcp',
    oidcEmails: 'owner@example.com',
  })));
  assert.equal(discoveryEnv.MCP_AUTH_MODES, 'oidc');
  assert.equal(discoveryEnv.OIDC_ISSUER, 'https://idp.example.com/realms/main');
  assert.equal(discoveryEnv.OIDC_AUDIENCE, 'mini-shell-mcp');
  assert.equal(discoveryEnv.OIDC_ALLOWED_EMAILS, 'owner@example.com');
  assert.equal(discoveryEnv.OIDC_JWKS_URL, undefined);
  assert.equal(discoveryEnv.OIDC_JWT_HEADER, undefined);
  assert.equal(discoveryEnv.OIDC_EMAIL_CLAIM, undefined);
  assert.equal(discoveryEnv.MCP_SIGNING_SECRET, undefined);

  const explicitEnv = parseEnvFile(buildEnvContent(baseOptions({
    authModes: ['oidc'],
    oidcIssuer: 'https://idp.example.com/realms/main',
    oidcAudience: 'mini-shell-mcp',
    oidcEmails: 'owner@example.com',
    oidcJwksUrl: 'https://idp.example.com/keys',
    oidcJwtHeader: 'x-forwarded-jwt',
    oidcEmailClaim: 'upn',
  })));
  assert.equal(explicitEnv.OIDC_JWKS_URL, 'https://idp.example.com/keys');
  assert.equal(explicitEnv.OIDC_JWT_HEADER, 'x-forwarded-jwt');
  assert.equal(explicitEnv.OIDC_EMAIL_CLAIM, 'upn');
});

test('buildEnvContent accepts loopback HTTP URLs and rejects invalid core inputs', () => {
  for (const loopbackUrl of ['http://127.0.0.1:8765', 'http://localhost:8765', 'http://[::1]:8765']) {
    const env = parseEnvFile(buildEnvContent(baseOptions({ publicUrl: loopbackUrl })));
    assert.equal(env.MCP_PUBLIC_URL, loopbackUrl);
  }

  const invalidCases = [
    baseOptions({ authModes: [] }),
    baseOptions({ authModes: [''] }),
    baseOptions({ authModes: ['oauth', 'bogus'] }),
    baseOptions({ publicUrl: '' }),
    baseOptions({ publicUrl: 'not-a-url' }),
    baseOptions({ publicUrl: 'http://shell.example.com' }),
    baseOptions({ publicUrl: 'ftp://shell.example.com' }),
    baseOptions({ allowedRoots: '' }),
    baseOptions({ allowedRoots: '   ' }),
    baseOptions({ port: 0 }),
    baseOptions({ port: 65536 }),
    baseOptions({ port: 8765.5 }),
    baseOptions({ port: 'abc' }),
    baseOptions({ port: '' }),
    baseOptions({ port: true }),
    baseOptions({ proxy: 'traefik' }),
    baseOptions({ proxy: '' }),
  ];

  for (const invalidOpts of invalidCases) {
    assert.throws(() => buildEnvContent(invalidOpts));
  }
});

test('buildEnvContent rejects partial cf_access and oidc configurations', () => {
  const partialCases = [
    baseOptions({ authModes: ['cf_access'], cfAud: 'aud', cfEmails: 'owner@example.com' }),
    baseOptions({ authModes: ['cf_access'], cfTeamDomain: 'https://team.cloudflareaccess.com', cfEmails: 'owner@example.com' }),
    baseOptions({ authModes: ['cf_access'], cfTeamDomain: 'https://team.cloudflareaccess.com', cfAud: 'aud' }),
    baseOptions({
      authModes: ['cf_access'],
      cfTeamDomain: 'http://team.cloudflareaccess.com',
      cfAud: 'aud',
      cfEmails: 'owner@example.com',
    }),
    baseOptions({ authModes: ['oidc'], oidcAudience: 'aud', oidcEmails: 'owner@example.com' }),
    baseOptions({ authModes: ['oidc'], oidcIssuer: 'https://idp.example.com', oidcEmails: 'owner@example.com' }),
    baseOptions({ authModes: ['oidc'], oidcIssuer: 'https://idp.example.com', oidcAudience: 'aud' }),
    baseOptions({
      authModes: ['oidc'],
      oidcIssuer: 'http://idp.example.com',
      oidcAudience: 'aud',
      oidcEmails: 'owner@example.com',
    }),
    baseOptions({
      authModes: ['oidc'],
      oidcIssuer: 'https://idp.example.com',
      oidcAudience: 'aud',
      oidcEmails: 'owner@example.com',
      oidcJwksUrl: 'http://idp.example.com/jwks',
    }),
  ];

  for (const invalidOpts of partialCases) {
    assert.throws(() => buildEnvContent(invalidOpts));
  }
});

test('runSetup --non-interactive writes 0600 loadConfig-valid env files across all modes without echoing secrets', async () => {
  const baseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-setup-'));
  const rootsDir = path.join(baseDir, 'workspace');
  const outDir = path.join(baseDir, 'config');
  fs.mkdirSync(rootsDir, { recursive: true });
  fs.mkdirSync(outDir, { recursive: true });

  const cases = [
    {
      name: 'oauth',
      proxy: 'caddy',
      proxyMarker: 'examples/caddy/Caddyfile',
      extraArgs: [],
      secretKeys: ['MCP_SIGNING_SECRET', 'MCP_OWNER_PASSWORD'],
    },
    {
      name: 'oidc',
      proxy: 'nginx',
      proxyMarker: 'examples/nginx/mini-shell-mcp.conf',
      extraArgs: [
        '--oidc-issuer', 'https://idp.example.com/realms/main',
        '--oidc-audience', 'mini-shell-mcp',
        '--oidc-emails', 'owner@example.com',
        '--oidc-jwks-url', 'https://idp.example.com/keys',
        '--oidc-jwt-header', 'x-custom-jwt',
        '--oidc-email-claim', 'preferred_username',
      ],
      secretKeys: [],
    },
    {
      name: 'cf_access',
      proxy: 'cloudflare-access',
      proxyMarker: 'examples/cloudflare-access/app-template.json',
      extraArgs: [
        '--cf-team-domain', 'https://team.cloudflareaccess.com',
        '--cf-aud', 'aud-12345',
        '--cf-emails', 'owner@example.com',
      ],
      secretKeys: [],
    },
    {
      name: 'static_bearer',
      proxy: 'none',
      proxyMarker: 'Reverse proxy: none selected',
      extraArgs: [],
      secretKeys: ['MCP_STATIC_BEARER_TOKEN'],
    },
  ];

  try {
    for (const scenario of cases) {
      const outPath = path.join(outDir, `${scenario.name}.env`);
      const capture = makeStdoutCapture();
      const result = await runSetup(
        [
          '--non-interactive',
          '--auth', scenario.name,
          '--public-url', 'https://shell.example.com',
          '--roots', rootsDir,
          '--port', '8765',
          '--proxy', scenario.proxy,
          '--out', outPath,
          ...scenario.extraArgs,
        ],
        { stdout: capture.stdout },
      );

      assert.equal(result.envPath, outPath);
      assert.equal(capture.text(), `${result.summary}\n`);

      if (process.platform !== 'win32') {
        assert.equal(fs.statSync(outPath).mode & 0o777, 0o600);
      }

      const written = fs.readFileSync(outPath, 'utf8');
      const parsedEnv = parseEnvFile(written);
      const config = loadConfig(parsedEnv);
      assert.deepEqual(config.authModes, [scenario.name]);
      assert.equal(config.resource, 'https://shell.example.com/mcp');

      for (const secretKey of scenario.secretKeys) {
        const secretValue = parsedEnv[secretKey];
        assert.ok(secretValue && secretValue.length >= 32, `${secretKey} must be generated`);
        assert.ok(!result.summary.includes(secretValue), `${secretKey} must not appear in summary`);
        assert.ok(!capture.text().includes(secretValue), `${secretKey} must not appear in stdout`);
      }

      assert.match(result.summary, /examples\/systemd\/mini-shell-mcp\.service/);
      assert.match(result.summary, /pwsh/i);
      assert.ok(result.summary.includes(scenario.proxyMarker));
      assert.match(result.summary, /curl -sS http:\/\/127\.0\.0\.1:8765\/health/);
      assert.match(result.summary, /curl -sSi -X POST http:\/\/127\.0\.0\.1:8765\/mcp/);
      assert.match(result.summary, /https:\/\/shell\.example\.com\/mcp/);
    }

    const failedOut = path.join(outDir, 'should-not-exist.env');
    await assert.rejects(() => runSetup(
      ['--non-interactive', '--auth', 'invalid_mode', '--roots', rootsDir, '--out', failedOut],
      { stdout: makeStdoutCapture().stdout },
    ));
    assert.equal(fs.existsSync(failedOut), false);
  } finally {
    fs.rmSync(baseDir, { recursive: true, force: true });
  }
});

test('runSetup blocks env inside MCP_ALLOWED_ROOTS, prevents accidental overwrite, and supports --help', async () => {
  const baseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-setup-guards-'));
  const rootsDir = path.join(baseDir, 'workspace');
  const outDir = path.join(baseDir, 'config');
  fs.mkdirSync(rootsDir, { recursive: true });
  fs.mkdirSync(outDir, { recursive: true });

  try {
    // --help prints usage and writes nothing
    const helpCapture = makeStdoutCapture();
    const helpResult = await runSetup(['--help'], { stdout: helpCapture.stdout });
    assert.equal(helpResult.envPath, null);
    assert.match(helpCapture.text(), /Usage:/);
    assert.match(helpCapture.text(), /--oidc-email-claim/);

    // Writing inside MCP_ALLOWED_ROOTS is rejected by default
    const insidePath = path.join(rootsDir, 'env');
    await assert.rejects(() => runSetup(
      [
        '--non-interactive',
        '--auth', 'oauth',
        '--public-url', 'https://shell.example.com',
        '--roots', rootsDir,
        '--out', insidePath,
      ],
      { stdout: makeStdoutCapture().stdout },
    ), /inside MCP_ALLOWED_ROOTS/);
    assert.equal(fs.existsSync(insidePath), false);

    // Explicitly opting in with --allow-env-in-root succeeds
    await runSetup(
      [
        '--non-interactive',
        '--auth', 'oauth',
        '--public-url', 'https://shell.example.com',
        '--roots', rootsDir,
        '--out', insidePath,
        '--allow-env-in-root',
      ],
      { stdout: makeStdoutCapture().stdout },
    );
    assert.equal(fs.existsSync(insidePath), true);

    // Refusing overwrite without --force, allowing overwrite with --force
    const safePath = path.join(outDir, 'prod.env');
    await runSetup(
      [
        '--non-interactive',
        '--auth', 'oauth',
        '--public-url', 'https://shell.example.com',
        '--roots', rootsDir,
        '--out', safePath,
      ],
      { stdout: makeStdoutCapture().stdout },
    );
    const firstContent = fs.readFileSync(safePath, 'utf8');

    await assert.rejects(() => runSetup(
      [
        '--non-interactive',
        '--auth', 'oauth',
        '--public-url', 'https://shell.example.com',
        '--roots', rootsDir,
        '--out', safePath,
      ],
      { stdout: makeStdoutCapture().stdout },
    ), /Refusing to overwrite existing env file/);
    assert.equal(fs.readFileSync(safePath, 'utf8'), firstContent);

    await runSetup(
      [
        '--non-interactive',
        '--auth', 'oauth',
        '--public-url', 'https://shell.example.com',
        '--roots', rootsDir,
        '--out', safePath,
        '--force',
      ],
      { stdout: makeStdoutCapture().stdout },
    );
    assert.notEqual(fs.readFileSync(safePath, 'utf8'), firstContent);
  } finally {
    fs.rmSync(baseDir, { recursive: true, force: true });
  }
});
