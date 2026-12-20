#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { fileURLToPath } from 'node:url';
import { AUTH_MODES } from '../src/config.mjs';

const PROXIES = Object.freeze(['cloudflare-access', 'caddy', 'nginx', 'none']);
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);

export function defaultEnvPath() {
  if (process.platform === 'win32') {
    const base = process.env.ProgramData || os.homedir();
    return path.join(base, 'mini-shell-mcp', 'env');
  }
  return path.join(os.homedir(), '.config', 'mini-shell-mcp', 'env');
}

export function helpText() {
  return [
    'Usage: mini-shell-mcp-setup [options]',
    '',
    'Options:',
    '  --help                     Show this help message',
    '  --non-interactive          Run without interactive prompts',
    '  --auth <modes>             Comma-separated: oauth,oidc,cf_access,static_bearer (default: oauth)',
    '  --public-url <url>         Public HTTPS origin (e.g. https://shell.example.com)',
    '  --roots <paths>            Allowed roots (colon-separated on Linux, semicolon on Windows)',
    '  --port <num>               Local listen port (default: 8765)',
    '  --proxy <name>             cloudflare-access | caddy | nginx | none',
    '  --out <path>               Output env file path (default outside repo/allowed roots)',
    '  --force                    Overwrite existing env file',
    '  --allow-env-in-root        Allow env file inside MCP_ALLOWED_ROOTS (not recommended)',
    '  --cf-team-domain <url>     Cloudflare Access team domain',
    '  --cf-aud <aud>             Cloudflare Access AUD tag',
    '  --cf-emails <list>         Comma-separated allowed emails for cf_access',
    '  --oidc-issuer <url>        OIDC issuer URL',
    '  --oidc-audience <aud>      OIDC audience',
    '  --oidc-emails <list>       Comma-separated allowed emails for oidc',
    '  --oidc-jwks-url <url>      Optional explicit JWKS URL',
    '  --oidc-jwt-header <name>   Optional JWT header name (default: authorization)',
    '  --oidc-email-claim <name>  Optional email claim name (default: email)',
  ].join('\n');
}

export function parseCliArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith('--')) continue;
    const eq = token.indexOf('=');
    if (eq !== -1) {
      args[token.slice(2, eq)] = token.slice(eq + 1);
      continue;
    }
    const key = token.slice(2);
    const next = argv[i + 1];
    if (next && !next.startsWith('--')) {
      args[key] = next;
      i += 1;
    } else {
      args[key] = '1';
    }
  }
  return args;
}

export function generateSecretHex(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

function validateModes(modes) {
  if (!Array.isArray(modes) || modes.length === 0) {
    throw new Error(`At least one auth mode is required (${AUTH_MODES.join(', ')})`);
  }
  for (const mode of modes) {
    if (!AUTH_MODES.includes(mode)) {
      throw new Error(`Unsupported auth mode: ${mode}`);
    }
  }
  return [...new Set(modes)];
}

function validateUrl(raw, label, { allowLoopbackHttp = true } = {}) {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!trimmed) throw new Error(`${label} is required`);
  let url;
  try {
    url = new URL(trimmed);
  } catch {
    throw new Error(`${label} must be a valid URL`);
  }
  const ok = url.protocol === 'https:' || (allowLoopbackHttp && url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname));
  if (!ok) {
    throw new Error(`${label} must use https:// (or loopback http://)`);
  }
  return trimmed;
}

function validatePort(rawPort) {
  if (typeof rawPort === 'boolean' || (typeof rawPort === 'string' && rawPort.trim() === '')) {
    throw new Error('port must be an integer between 1 and 65535');
  }
  const port = Number(rawPort ?? 8765);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('port must be an integer between 1 and 65535');
  }
  return port;
}

function validateProxy(rawProxy) {
  const proxy = rawProxy === undefined ? 'none' : String(rawProxy).trim();
  if (!PROXIES.includes(proxy)) {
    throw new Error(`proxy must be one of: ${PROXIES.join(', ')}`);
  }
  return proxy;
}

export function isPathInsideRoots(targetPath, allowedRootsRaw) {
  const resolvedTarget = path.resolve(targetPath);
  const roots = allowedRootsRaw.split(path.delimiter).map((r) => r.trim()).filter(Boolean);
  for (const root of roots) {
    const resolvedRoot = path.resolve(root);
    const rel = path.relative(resolvedRoot, resolvedTarget);
    if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
      return resolvedRoot;
    }
  }
  return null;
}

export function buildEnvContent(options, secretGen = generateSecretHex) {
  const modes = validateModes(options.authModes);
  const publicUrl = validateUrl(options.publicUrl, 'publicUrl', { allowLoopbackHttp: true });
  const allowedRoots = typeof options.allowedRoots === 'string' ? options.allowedRoots.trim() : '';
  if (!allowedRoots) throw new Error('allowedRoots is required');
  const port = validatePort(options.port);
  validateProxy(options.proxy);

  const lines = [
    '# Generated by mini-shell-mcp setup wizard',
    `MCP_PUBLIC_URL=${publicUrl}`,
    'MCP_HOST=127.0.0.1',
    `MCP_PORT=${port}`,
    `MCP_ALLOWED_ROOTS=${allowedRoots}`,
    `MCP_AUTH_MODES=${modes.join(',')}`,
  ];

  if (modes.includes('oauth')) {
    lines.push(`MCP_SIGNING_SECRET=${options.signingSecret || secretGen(32)}`);
    lines.push(`MCP_OWNER_PASSWORD=${options.ownerPassword || secretGen(16)}`);
  }
  if (modes.includes('cf_access')) {
    if (!options.cfTeamDomain || !options.cfAud || !options.cfEmails) {
      throw new Error('cf_access requires cfTeamDomain, cfAud, and cfEmails');
    }
    const cfTeamDomain = validateUrl(options.cfTeamDomain, 'cfTeamDomain', { allowLoopbackHttp: false });
    lines.push(`CF_ACCESS_TEAM_DOMAIN=${cfTeamDomain}`);
    lines.push(`CF_ACCESS_AUD=${options.cfAud}`);
    lines.push(`CF_ACCESS_ALLOWED_EMAILS=${options.cfEmails}`);
  }
  if (modes.includes('oidc')) {
    if (!options.oidcIssuer || !options.oidcAudience || !options.oidcEmails) {
      throw new Error('oidc requires oidcIssuer, oidcAudience, and oidcEmails');
    }
    const oidcIssuer = validateUrl(options.oidcIssuer, 'oidcIssuer', { allowLoopbackHttp: true });
    lines.push(`OIDC_ISSUER=${oidcIssuer}`);
    lines.push(`OIDC_AUDIENCE=${options.oidcAudience}`);
    lines.push(`OIDC_ALLOWED_EMAILS=${options.oidcEmails}`);
    if (options.oidcJwksUrl) {
      const oidcJwksUrl = validateUrl(options.oidcJwksUrl, 'oidcJwksUrl', { allowLoopbackHttp: true });
      lines.push(`OIDC_JWKS_URL=${oidcJwksUrl}`);
    }
    if (options.oidcJwtHeader) lines.push(`OIDC_JWT_HEADER=${options.oidcJwtHeader}`);
    if (options.oidcEmailClaim) lines.push(`OIDC_EMAIL_CLAIM=${options.oidcEmailClaim}`);
  }
  if (modes.includes('static_bearer')) {
    lines.push(`MCP_STATIC_BEARER_TOKEN=${options.staticBearerToken || secretGen(32)}`);
  }
  lines.push('');
  return lines.join('\n');
}

export function writeEnvFile(targetPath, content, { force = false } = {}) {
  if (!force && fs.existsSync(targetPath)) {
    throw new Error(`Refusing to overwrite existing env file: ${targetPath} (pass --force to overwrite)`);
  }
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const tempPath = `${targetPath}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tempPath, content, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    fs.chmodSync(tempPath, 0o600);
  }
  fs.renameSync(tempPath, targetPath);
  return targetPath;
}

export function buildNextSteps({ envPath, publicUrl, port, proxy }) {
  const host = new URL(publicUrl).host;
  const isWin = process.platform === 'win32';
  const permNote = isWin
    ? `Env file written: ${envPath} (restrict Windows ACLs to the service account only)`
    : `Env file written with 0600 permissions: ${envPath}`;
  const startCmd = isWin
    ? `Get-Content "${envPath}" | Where-Object { $_ -and $_ -notmatch '^#' } | ForEach-Object { $k,$v = $_ -split '=',2; [Environment]::SetEnvironmentVariable($k,$v,'Process') }; npm start`
    : `set -a && . "${envPath}" && set +a && npm start`;

  const steps = [
    permNote,
    'Secrets were written only to disk and not echoed to stdout.',
    '',
    'Next steps:',
    `1. Start locally: ${startCmd}`,
    '   - Linux service: install examples/systemd/mini-shell-mcp.service (chown root:root && chmod 600 on the env file).',
    '   - Windows service: run under PowerShell 7 (pwsh) with a dedicated user or scheduled task.',
    `2. Verify health: curl -sS http://127.0.0.1:${port}/health`,
    `3. Verify fail-closed auth: curl -sSi -X POST http://127.0.0.1:${port}/mcp`,
  ];
  if (proxy === 'cloudflare-access') {
    steps.push(`4. Point Cloudflare Tunnel ingress (${host} -> http://127.0.0.1:${port}) and create an Access app using examples/cloudflare-access/app-template.json.`);
  } else if (proxy === 'caddy') {
    steps.push(`4. Configure Caddy using examples/caddy/Caddyfile for ${host} -> 127.0.0.1:${port}.`);
  } else if (proxy === 'nginx') {
    steps.push(`4. Configure Nginx using examples/nginx/mini-shell-mcp.conf for ${host} -> 127.0.0.1:${port}.`);
  } else {
    steps.push('4. Reverse proxy: none selected (put a TLS-terminating proxy or tunnel in front of 127.0.0.1 before remote use).');
  }
  steps.push(`5. Connect your MCP client to ${publicUrl.replace(/\/$/, '')}/mcp`);
  return steps.join('\n');
}

async function promptInteractive({ stdin = input, stdout = output } = {}) {
  const rl = readline.createInterface({ input: stdin, output: stdout });
  try {
    const ask = async (label, fallback) => {
      const suffix = fallback ? ` [${fallback}]` : '';
      const answer = (await rl.question(`${label}${suffix}: `)).trim();
      return answer || fallback || '';
    };
    const authRaw = await ask(`Auth modes (${AUTH_MODES.join(', ')})`, 'oauth');
    const authModes = authRaw.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
    const publicUrl = await ask('Public HTTPS URL (e.g. https://shell.example.com)', 'http://127.0.0.1:8765');
    const allowedRoots = await ask('Allowed roots (colon-separated on Linux, semicolon on Windows)', process.cwd());
    const port = Number(await ask('Local listen port', '8765'));
    const proxy = await ask(`Front proxy (${PROXIES.join(', ')})`, authModes.includes('cf_access') ? 'cloudflare-access' : 'caddy');
    const envPath = path.resolve(await ask('Output env file path (store outside repo & allowed roots)', defaultEnvPath()));

    const opts = { authModes, publicUrl, allowedRoots, port, proxy, envPath, force: false, allowEnvInRoot: false };
    if (authModes.includes('cf_access')) {
      opts.cfTeamDomain = await ask('CF_ACCESS_TEAM_DOMAIN (e.g. https://team.cloudflareaccess.com)', '');
      opts.cfAud = await ask('CF_ACCESS_AUD', '');
      opts.cfEmails = await ask('CF_ACCESS_ALLOWED_EMAILS (comma-separated)', '');
    }
    if (authModes.includes('oidc')) {
      opts.oidcIssuer = await ask('OIDC_ISSUER', '');
      opts.oidcAudience = await ask('OIDC_AUDIENCE', '');
      opts.oidcEmails = await ask('OIDC_ALLOWED_EMAILS (comma-separated)', '');
      opts.oidcJwksUrl = await ask('OIDC_JWKS_URL (optional, leave empty for discovery)', '');
      opts.oidcJwtHeader = await ask('OIDC_JWT_HEADER (optional, default authorization)', '');
      opts.oidcEmailClaim = await ask('OIDC_EMAIL_CLAIM (optional, default email)', '');
    }
    return opts;
  } finally {
    rl.close();
  }
}

export async function runSetup(argv = process.argv.slice(2), io = {}) {
  const stdout = io.stdout ?? output;
  const stdin = io.stdin ?? input;
  const cli = parseCliArgs(argv);
  if (cli.help) {
    const text = helpText();
    stdout.write(`${text}\n`);
    return { envPath: null, help: true, text };
  }
  const opts = cli['non-interactive']
    ? {
      authModes: (cli.auth ?? 'oauth').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean),
      publicUrl: cli['public-url'] ?? 'http://127.0.0.1:8765',
      allowedRoots: cli.roots ?? process.cwd(),
      port: cli.port ?? 8765,
      proxy: cli.proxy ?? 'none',
      envPath: path.resolve(cli.out ?? defaultEnvPath()),
      force: Boolean(cli.force),
      allowEnvInRoot: Boolean(cli['allow-env-in-root']),
      cfTeamDomain: cli['cf-team-domain'],
      cfAud: cli['cf-aud'],
      cfEmails: cli['cf-emails'],
      oidcIssuer: cli['oidc-issuer'],
      oidcAudience: cli['oidc-audience'],
      oidcEmails: cli['oidc-emails'],
      oidcJwksUrl: cli['oidc-jwks-url'],
      oidcJwtHeader: cli['oidc-jwt-header'],
      oidcEmailClaim: cli['oidc-email-claim'],
    }
    : await promptInteractive({ stdin, stdout });

  if (!opts.allowEnvInRoot) {
    const matchedRoot = isPathInsideRoots(opts.envPath, opts.allowedRoots);
    if (matchedRoot) {
      throw new Error(`Refusing to write env file inside MCP_ALLOWED_ROOTS (${matchedRoot}). Choose a path outside allowed roots or pass --allow-env-in-root.`);
    }
  }

  const content = buildEnvContent(opts);
  writeEnvFile(opts.envPath, content, { force: opts.force });
  const summary = buildNextSteps(opts);
  stdout.write(`${summary}\n`);
  return { envPath: opts.envPath, summary };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runSetup().catch((error) => {
    process.stderr.write(`mini-shell-mcp setup error: ${error.message}\n`);
    process.exit(1);
  });
}
