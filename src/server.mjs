#!/usr/bin/env node
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createAudit } from './audit.mjs';
import { createAuth } from './auth/index.mjs';
import { ConfigError, loadConfig } from './config.mjs';
import { HttpError, readBody, sendJson } from './http.mjs';
import { createMcp } from './mcp.mjs';
import { collectConfigSecrets } from './redact.mjs';
import { createTools } from './tools.mjs';

const MCP_BODY_LIMIT = 4 * 1024 * 1024;
const SERVER_INFO = Object.freeze({ name: 'mini-shell-mcp', version: '0.1.0' });

function buildRoutes(oauth) {
  const routes = new Map([
    ['GET /health', (_req, res) => sendJson(res, 200, { status: 'ok', service: SERVER_INFO.name })],
  ]);
  if (!oauth) return routes;

  routes.set('GET /.well-known/oauth-protected-resource', (_req, res) => sendJson(res, 200, oauth.protectedResourceMetadata()));
  routes.set('GET /.well-known/oauth-protected-resource/mcp', (_req, res) => sendJson(res, 200, oauth.protectedResourceMetadata()));
  routes.set('GET /.well-known/oauth-authorization-server', (_req, res) => sendJson(res, 200, oauth.authorizationServerMetadata()));
  routes.set('POST /register', oauth.register);
  routes.set('GET /authorize', oauth.authorize);
  routes.set('POST /authorize', oauth.authorize);
  routes.set('POST /token', oauth.token);
  return routes;
}

export function createApp(config, {
  audit = createAudit({ secrets: collectConfigSecrets(config) }),
  cfAccess,
  oidc,
  staticBearer,
  oauth,
} = {}) {
  const auth = createAuth(config, { audit, cfAccess, oidc, staticBearer, oauth });
  const mcp = createMcp({ tools: createTools({ config, audit }), serverInfo: SERVER_INFO });
  const routes = buildRoutes(auth.oauth);

  async function handleMcp(req, res) {
    const { claims, presented } = await auth.authenticate(req);
    if (!claims) {
      audit.log('auth.denied', { method: req.method, reason: presented ? 'invalid_token' : 'missing_token' });
      return sendJson(res, 401, { error: 'unauthorized' }, { 'WWW-Authenticate': auth.wwwAuthenticateHeader(presented) });
    }
    if (req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' }, { Allow: 'POST' });

    let parsed;
    try {
      parsed = JSON.parse(await readBody(req, MCP_BODY_LIMIT));
    } catch (error) {
      if (error instanceof HttpError) throw error;
      return sendJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    }
    const response = await mcp.handleBody(parsed);
    if (response === null) {
      res.writeHead(202);
      return res.end();
    }
    return sendJson(res, 200, response);
  }

  async function route(req, res) {
    const url = new URL(req.url, config.publicOrigin);
    const handler = url.pathname === '/mcp' ? handleMcp : routes.get(`${req.method} ${url.pathname}`);
    if (!handler) return sendJson(res, 404, { error: 'not_found' });
    return handler(req, res, url);
  }

  return http.createServer((req, res) => {
    route(req, res).catch((error) => {
      if (res.headersSent) return res.destroy();
      if (error instanceof HttpError) return sendJson(res, error.status, { error: error.message });
      audit.log('server.error', { code: error?.code ?? error?.name ?? 'unknown' });
      return sendJson(res, 500, { error: 'internal_error' });
    });
  });
}

function main() {
  let config;
  try {
    config = loadConfig(process.env);
  } catch (error) {
    if (!(error instanceof ConfigError)) throw error;
    process.stderr.write(`mini-shell-mcp: ${error.message}\n`);
    process.exit(2);
  }
  const audit = createAudit({ secrets: collectConfigSecrets(config) });
  const server = createApp(config, { audit });
  server.listen(config.port, config.host, () => {
    audit.log('server.listening', {
      host: config.host,
      port: config.port,
      resource: config.resource,
      roots: config.allowedRoots,
      auth_modes: config.authModes,
    });
  });
  for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => server.close(() => process.exit(0)));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
