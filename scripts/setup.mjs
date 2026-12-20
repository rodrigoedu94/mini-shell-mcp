#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { fileURLToPath } from 'node:url';
import { AUTH_MODES } from '../src/config.mjs';

export const PROXIES = Object.freeze(['caddy', 'nginx', 'cloudflare-access', 'none']);

const AUTH_MODE_SET = new Set(AUTH_MODES);
const PROXY_SET = new Set(PROXIES);
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);

const OIDC_OPTIONAL_ENV = Object.freeze([
  ['oidcJwksUrl', 'OIDC_JWKS_URL'],
  ['oidcJwtHeader', 'OIDC_JWT_HEADER'],
  ['oidcEmailClaim', 'OIDC_EMAIL_CLAIM'],
]);

const PROXY_GUIDANCE = Object.freeze({
  'cloudflare-access': (host, port) =>
    `Cloudflare Access: route Cloudflare Tunnel (${host} -> http://127.0.0.1:${port}) and create an Access app from examples/cloudflare-access/app-template.json.`,
  caddy: (host, port) =>
    `Caddy: configure examples/caddy/Caddyfile for ${host} -> 127.0.0.1:${port}.`,
  nginx: (host, port) =>
    `Nginx: configure examples/nginx/mini-shell-mcp.conf for ${host} -> 127.0.0.1:${port}.`,
  none: (_host, port) =>
    `Reverse proxy: none selected (server stays loopback-only on 127.0.0.1:${port}; add HTTPS termination before remote use).`,
});

function parseCliToken(argv, index, args) {
  const token = argv[index];
  if (!token.startsWith('--')) return index;
  const eq = token.indexOf('=');
  if (eq !== -1) {
    args[token.slice(2, eq)] = token.slice(eq + 1);
    return index;
  }
  const key = token.slice(2);
  const next = argv[index + 1];
  if (next !== undefined && !next.startsWith('--')) {
    args[key] = next;
    return index + 1;
  }
  args[key] = '1';
  return index;
}

export function parseCliArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    i = parseCliToken(argv, i, args);
  }
  return args;
}

export function generateSecretHex(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

function splitModes(raw) {
  return String(raw ?? '')
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

function validateModes(modes) {
  if (!Array.isArray(modes) || modes.length === 0) {
    throw new Error(`At least one auth mode is required (${AUTH_MODES.join(', ')})`);
  }
  const normalized = modes.map((mode) => String(mode ?? '').trim().toLowerCase()).filter(Boolean);
  if (normalized.length === 0) {
    throw new Error(`At least one auth mode is required (${AUTH_MODES.join(', ')})`);
  }
  const unknown = normalized.filter((mode) => !AUTH_MODE_SET.has(mode));
  if (unknown.length > 0) {
    throw new Error(`Unsupported auth mode: ${unknown.join(', ')}`);
  }
  return [...new Set(normalized)];
}

function isHttpsOrLoopbackUrl(url) {
  if (url.protocol === 'https:') return true;
  return url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname);
}

function validateHttpsOrLoopbackUrl(raw, fieldName) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) throw new Error(`${fieldName} is required`);
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${fieldName} must be a valid absolute URL`);
  }
  if (!isHttpsOrLoopbackUrl(parsed)) {
    throw new Error(`${fieldName} must use https (http is allowed only on loopback)`);
  }
  return parsed;
}

function validateAllowedRoots(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) throw new Error('allowedRoots is required');
  return trimmed;
}

function parsePortNumber(rawPort) {
  if (typeof rawPort === 'number') return rawPort;
  if (typeof rawPort !== 'string') return NaN;
  const trimmed = rawPort.trim();
  return trimmed ? Number(trimmed) : NaN;
}

function validatePort(rawPort = 8765) {
  const port = parsePortNumber(rawPort);
  if (!Number.isInteger(port)) throw new Error('port must be an integer between 1 and 65535');
  if (port < 1 || port > 65535) throw new Error('port must be an integer between 1 and 65535');
  return port;
}

function validateProxy(proxy = 'none') {
  const normalized = String(proxy ?? '').trim().toLowerCase();
  if (!PROXY_SET.has(normalized)) {
    throw new Error(`Unsupported proxy: ${proxy} (expected one of: ${PROXIES.join(', ')})`);
  }
  return normalized;
}

function requireTrimmed(options, key, context) {
  const value = String(options[key] ?? '').trim();
  if (!value) throw new Error(`${context} requires ${key}`);
  return value;
}

function optionalTrimmed(options, key) {
  return String(options[key] ?? '').trim();
}

function buildOauthLines(options, secretGen) {
  const signingSecret = optionalTrimmed(options, 'signingSecret') || secretGen(32);
  const ownerPassword = optionalTrimmed(options, 'ownerPassword') || secretGen(16);
  return [
    `MCP_SIGNING_SECRET=${signingSecret}`,
    `MCP_OWNER_PASSWORD=${ownerPassword}`,
  ];
}

function buildCfAccessLines(options) {
  const teamDomain = requireTrimmed(options, 'cfTeamDomain', 'cf_access');
  const aud = requireTrimmed(options, 'cfAud', 'cf_access');
  const emails = requireTrimmed(options, 'cfEmails', 'cf_access');
  validateHttpsOrLoopbackUrl(teamDomain, 'cfTeamDomain');
  return [
    `CF_ACCESS_TEAM_DOMAIN=${teamDomain}`,
    `CF_ACCESS_AUD=${aud}`,
    `CF_ACCESS_ALLOWED_EMAILS=${emails}`,
  ];
}

function buildOidcLines(options) {
  const issuer = requireTrimmed(options, 'oidcIssuer', 'oidc');
  const audience = requireTrimmed(options, 'oidcAudience', 'oidc');
  const emails = requireTrimmed(options, 'oidcEmails', 'oidc');
  validateHttpsOrLoopbackUrl(issuer, 'oidcIssuer');
  const jwksUrl = optionalTrimmed(options, 'oidcJwksUrl');
  if (jwksUrl) validateHttpsOrLoopbackUrl(jwksUrl, 'oidcJwksUrl');

  const lines = [
    `OIDC_ISSUER=${issuer}`,
    `OIDC_AUDIENCE=${audience}`,
    `OIDC_ALLOWED_EMAILS=${emails}`,
  ];
  for (const [optKey, envKey] of OIDC_OPTIONAL_ENV) {
    const value = optionalTrimmed(options, optKey);
    if (value) lines.push(`${envKey}=${value}`);
  }
  return lines;
}

function buildStaticBearerLines(options, secretGen) {
  const token = optionalTrimmed(options, 'staticBearerToken') || secretGen(32);
  return [`MCP_STATIC_BEARER_TOKEN=${token}`];
}

const MODE_BUILDERS = Object.freeze({
  oauth: buildOauthLines,
  cf_access: buildCfAccessLines,
  oidc: buildOidcLines,
  static_bearer: buildStaticBearerLines,
});

function validateCoreOptions(options) {
  const authModes = validateModes(options.authModes);
  const publicUrl = validateHttpsOrLoopbackUrl(options.publicUrl, 'publicUrl').origin;
  const allowedRoots = validateAllowedRoots(options.allowedRoots);
  const port = validatePort(options.port);
  const proxy = validateProxy(options.proxy);
  return { authModes, publicUrl, allowedRoots, port, proxy };
}

export function buildEnvContent(options, secretGen = generateSecretHex) {
  const core = validateCoreOptions(options);
  const lines = [
    '# Generated by mini-shell-mcp setup wizard',
    `MCP_PUBLIC_URL=${core.publicUrl}`,
    'MCP_HOST=127.0.0.1',
    `MCP_PORT=${core.port}`,
    `MCP_ALLOWED_ROOTS=${core.allowedRoots}`,
    `MCP_AUTH_MODES=${core.authModes.join(',')}`,
  ];
  for (const mode of core.authModes) {
    lines.push(...MODE_BUILDERS[mode](options, secretGen));
  }
  lines.push('');
  return lines.join('\n');
}

export function writeEnvFile(targetPath, content) {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, content, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    fs.chmodSync(targetPath, 0o600);
  }
  return targetPath;
}

export function buildNextSteps({ envPath, publicUrl, port = 8765, proxy = 'none' }) {
  const parsedUrl = validateHttpsOrLoopbackUrl(publicUrl, 'publicUrl');
  const validatedPort = validatePort(port);
  const validatedProxy = validateProxy(proxy);
  const endpoint = `${parsedUrl.origin}/mcp`;

  return [
    `Env file written with 0600 permissions: ${envPath}`,
    'Secrets were written only to disk and not echoed to stdout.',
    '',
    'Next steps:',
    `1. Start locally (Linux/macOS): set -a && . "${envPath}" && set +a && npm start`,
    '2. Linux service (systemd): install examples/systemd/mini-shell-mcp.service with a drop-in for WorkingDirectory and ReadWritePaths, then run sudo systemctl enable --now mini-shell-mcp.service.',
    `3. Windows PowerShell (pwsh): load "${envPath}" into process env and run node src/server.mjs, or register a Scheduled Task running pwsh -NoProfile -Command "node src/server.mjs".`,
    `4. ${PROXY_GUIDANCE[validatedProxy](parsedUrl.host, validatedPort)}`,
    `5. Verify health (expect 200): curl -sS http://127.0.0.1:${validatedPort}/health`,
    `6. Verify fail-closed auth (expect 401): curl -sSi -X POST http://127.0.0.1:${validatedPort}/mcp`,
    `7. Connect your MCP client to ${endpoint}`,
  ].join('\n');
}

const MODE_PROMPTERS = Object.freeze({
  cf_access: async (ask) => ({
    cfTeamDomain: await ask('CF_ACCESS_TEAM_DOMAIN (e.g. https://team.cloudflareaccess.com)', ''),
    cfAud: await ask('CF_ACCESS_AUD', ''),
    cfEmails: await ask('CF_ACCESS_ALLOWED_EMAILS (comma-separated)', ''),
  }),
  oidc: async (ask) => ({
    oidcIssuer: await ask('OIDC_ISSUER', ''),
    oidcAudience: await ask('OIDC_AUDIENCE', ''),
    oidcEmails: await ask('OIDC_ALLOWED_EMAILS (comma-separated)', ''),
    oidcJwksUrl: await ask('OIDC_JWKS_URL (optional, leave empty for discovery)', ''),
    oidcJwtHeader: await ask('OIDC_JWT_HEADER (optional, default authorization)', ''),
    oidcEmailClaim: await ask('OIDC_EMAIL_CLAIM (optional, default email)', ''),
  }),
});

async function promptInteractive() {
  const rl = readline.createInterface({ input, output });
  try {
    const ask = async (label, fallback) => {
      const suffix = fallback ? ` [${fallback}]` : '';
      const answer = (await rl.question(`${label}${suffix}: `)).trim();
      return answer || fallback || '';
    };
    const authModes = splitModes(await ask(`Auth modes (${AUTH_MODES.join(', ')})`, 'oauth'));
    const defaultProxy = authModes.includes('cf_access') ? 'cloudflare-access' : 'caddy';
    const opts = {
      authModes,
      publicUrl: await ask('Public HTTPS URL (e.g. https://shell.example.com)', 'http://127.0.0.1:8765'),
      allowedRoots: await ask('Allowed roots (colon-separated on Linux, semicolon on Windows)', process.cwd()),
      port: await ask('Local listen port', '8765'),
      proxy: await ask(`Front proxy (${PROXIES.join(', ')})`, defaultProxy),
      envPath: path.resolve(await ask('Output env file path', '.env')),
    };
    for (const mode of authModes) {
      const prompter = MODE_PROMPTERS[mode];
      if (prompter) Object.assign(opts, await prompter(ask));
    }
    return opts;
  } finally {
    rl.close();
  }
}

function optionsFromCli(cli) {
  return {
    authModes: splitModes(cli.auth ?? 'oauth'),
    publicUrl: cli['public-url'] ?? 'http://127.0.0.1:8765',
    allowedRoots: cli.roots ?? process.cwd(),
    port: cli.port ?? 8765,
    proxy: cli.proxy ?? 'none',
    envPath: path.resolve(cli.out ?? '.env'),
    cfTeamDomain: cli['cf-team-domain'],
    cfAud: cli['cf-aud'],
    cfEmails: cli['cf-emails'],
    oidcIssuer: cli['oidc-issuer'],
    oidcAudience: cli['oidc-audience'],
    oidcEmails: cli['oidc-emails'],
    oidcJwksUrl: cli['oidc-jwks-url'],
    oidcJwtHeader: cli['oidc-jwt-header'],
    oidcEmailClaim: cli['oidc-email-claim'],
  };
}

export async function runSetup(argv = process.argv.slice(2), { stdout = output } = {}) {
  const cli = parseCliArgs(argv);
  const opts = cli['non-interactive'] ? optionsFromCli(cli) : await promptInteractive();
  const content = buildEnvContent(opts);
  const summary = buildNextSteps(opts);
  writeEnvFile(opts.envPath, content);
  stdout.write(`${summary}\n`);
  return { envPath: opts.envPath, summary };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runSetup().catch((error) => {
    process.stderr.write(`mini-shell-mcp setup error: ${error.message}\n`);
    process.exit(1);
  });
}
