import crypto from 'node:crypto';
import { HttpError, readBody, sendJson } from '../http.mjs';

export { HttpError, readBody, sendJson } from '../http.mjs';

const SCOPE = 'shell';
const CODE_TTL_S = 60;
const CLIENT_TTL_S = 31_536_000;
const MAX_REDIRECT_URIS = 10;
const MAX_FAILURES = 5;
const MAX_FAILURE_KEYS = 1024;
const LOCKOUT_MS = 10 * 60 * 1000;
const VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;
const CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;

function sendHtml(res, status, html) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': Buffer.byteLength(html),
    'Cache-Control': 'no-store',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
  });
  res.end(html);
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
}

function isAllowedRedirect(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    return false;
  }
  if (url.hash) return false;
  const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  return url.protocol === 'https:' || (url.protocol === 'http:' && loopback);
}

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest();
}

function decodeChallenge(challenge) {
  const expected = Buffer.from(challenge, 'base64url');
  return expected.length === 32 && expected.toString('base64url') === challenge ? expected : null;
}

function pkceMatches(verifier, challenge) {
  const expected = decodeChallenge(challenge);
  return expected !== null && crypto.timingSafeEqual(sha256(verifier), expected);
}

function areValidRedirectUris(uris) {
  return Array.isArray(uris)
    && uris.length > 0
    && uris.length <= MAX_REDIRECT_URIS
    && uris.every((uri) => typeof uri === 'string' && isAllowedRedirect(uri));
}

function cleanClientName(name) {
  const trimmed = typeof name === 'string' ? name.trim() : '';
  return trimmed ? trimmed.slice(0, 100) : 'MCP client';
}

function isValidPkceRequest(source) {
  const challenge = source.get('code_challenge');
  return source.get('code_challenge_method') === 'S256'
    && typeof challenge === 'string'
    && CHALLENGE_RE.test(challenge)
    && decodeChallenge(challenge) !== null;
}

function codeMatchesRequest(code, form) {
  const verifier = form.get('code_verifier') ?? '';
  return Boolean(code)
    && VERIFIER_RE.test(verifier)
    && code.cid === form.get('client_id')
    && code.ru === form.get('redirect_uri')
    && pkceMatches(verifier, code.cc);
}

function redirectIsRegistered(client, redirectUri) {
  return Boolean(client && redirectUri && client.redirect_uris.includes(redirectUri));
}

function isSameOriginPost(req, expectedOrigin) {
  const origin = req.headers.origin;
  if (typeof origin === 'string' && origin.trim() !== '' && origin.trim() !== expectedOrigin) {
    return false;
  }
  const fetchSite = req.headers['sec-fetch-site'];
  if (typeof fetchSite === 'string' && fetchSite !== 'same-origin' && fetchSite !== 'none') {
    return false;
  }
  return true;
}

function clientKey(req) {
  return req.socket?.remoteAddress || 'unknown';
}

function loginPage({ params, clientName, redirectHost, error }) {
  const hidden = Object.entries(params)
    .map(([name, value]) => `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}">`)
    .join('\n');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>mini-shell-mcp</title>
<style>body{font-family:system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem}input[type=password]{width:100%;padding:.6rem;margin:.5rem 0}button{padding:.6rem 1.2rem}.err{color:#b00020}</style></head><body>
<h1>Authorize shell access</h1>
<p><strong>${escapeHtml(clientName)}</strong> (redirect to <code>${escapeHtml(redirectHost)}</code>) requests access to <code>run_shell</code>, <code>read_file</code>, and <code>write_file</code> on this host.</p>
${error ? `<p class="err">${escapeHtml(error)}</p>` : ''}
<form method="post" action="/authorize">
${hidden}
<label>Owner password<input type="password" name="owner_password" autocomplete="current-password" required autofocus></label>
<button type="submit">Authorize</button>
</form></body></html>`;
}

export function createOAuth({ config, tokens, audit, now = () => Date.now() }) {
  const usedCodes = new Map();
  const ownerPasswordDigest = sha256(config.ownerPassword);
  const failuresByKey = new Map();

  function markCodeUsed(claims) {
    const nowMs = now();
    for (const [jti, expiresAtMs] of usedCodes) if (expiresAtMs <= nowMs) usedCodes.delete(jti);
    if (usedCodes.has(claims.jti)) return false;
    usedCodes.set(claims.jti, claims.exp * 1000);
    return true;
  }

  function pruneFailures(key) {
    const cutoff = now() - LOCKOUT_MS;
    const recent = (failuresByKey.get(key) ?? []).filter((at) => at > cutoff).slice(-MAX_FAILURES);
    if (recent.length === 0) failuresByKey.delete(key);
    else failuresByKey.set(key, recent);
    return recent;
  }

  function recordFailure(key) {
    const recent = pruneFailures(key);
    recent.push(now());
    if (failuresByKey.size >= MAX_FAILURE_KEYS && !failuresByKey.has(key)) {
      const oldestKey = failuresByKey.keys().next().value;
      if (oldestKey !== undefined) failuresByKey.delete(oldestKey);
    }
    failuresByKey.set(key, recent.slice(-MAX_FAILURES));
  }

  function lockedOut(key) {
    return pruneFailures(key).length >= MAX_FAILURES;
  }

  function protectedResourceMetadata() {
    return {
      resource: config.resource,
      authorization_servers: [config.issuer],
      bearer_methods_supported: ['header'],
      scopes_supported: [SCOPE],
    };
  }

  function authorizationServerMetadata() {
    return {
      issuer: config.issuer,
      authorization_endpoint: `${config.issuer}/authorize`,
      token_endpoint: `${config.issuer}/token`,
      registration_endpoint: `${config.issuer}/register`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      scopes_supported: [SCOPE],
      authorization_response_iss_parameter_supported: true,
    };
  }

  async function register(req, res) {
    let body;
    try {
      body = JSON.parse(await readBody(req));
    } catch (error) {
      if (error instanceof HttpError) throw error;
      return sendJson(res, 400, { error: 'invalid_client_metadata', error_description: 'body must be JSON' });
    }
    const uris = body?.redirect_uris;
    if (!areValidRedirectUris(uris)) {
      return sendJson(res, 400, { error: 'invalid_redirect_uri', error_description: 'redirect_uris must be https (or loopback http) URLs without fragment' });
    }
    const clientName = cleanClientName(body.client_name);
    const clientId = tokens.sign('client', { redirect_uris: uris, client_name: clientName }, CLIENT_TTL_S);
    audit.log('oauth.register', { client_name: clientName, redirect_hosts: uris.map((uri) => new URL(uri).host) });
    return sendJson(res, 201, {
      client_id: clientId,
      client_id_issued_at: Math.floor(now() / 1000),
      client_name: clientName,
      redirect_uris: uris,
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      scope: SCOPE,
    });
  }

  function redirectTo(res, redirectUri, params) {
    const url = new URL(redirectUri);
    for (const [name, value] of Object.entries(params)) if (value !== undefined) url.searchParams.set(name, value);
    res.writeHead(302, { Location: url.toString(), 'Cache-Control': 'no-store' });
    res.end();
  }

  function validateAuthorizeParams(source) {
    const client = tokens.verify('client', source.get('client_id'));
    const redirectUri = source.get('redirect_uri');
    if (!redirectIsRegistered(client, redirectUri)) {
      throw new HttpError(400, 'invalid client_id or redirect_uri');
    }
    const state = source.get('state') ?? undefined;
    const fail = (error, description) => ({ redirectError: { redirectUri, error, description, state } });
    if (source.get('response_type') !== 'code') return fail('unsupported_response_type', 'response_type must be code');
    if (!isValidPkceRequest(source)) return fail('invalid_request', 'PKCE with code_challenge_method=S256 is required');
    const resource = source.get('resource');
    if (resource && resource !== config.resource) return fail('invalid_target', 'unknown resource');
    return {
      client,
      redirectUri,
      state,
      challenge: source.get('code_challenge'),
      resource: resource ?? config.resource,
      passthrough: Object.fromEntries(
        ['response_type', 'client_id', 'redirect_uri', 'code_challenge', 'code_challenge_method', 'state', 'scope', 'resource']
          .filter((name) => source.has(name))
          .map((name) => [name, source.get(name)]),
      ),
    };
  }

  function showLogin(res, validated, status = 200, error) {
    sendHtml(res, status, loginPage({
      params: validated.passthrough,
      clientName: validated.client.client_name,
      redirectHost: new URL(validated.redirectUri).host,
      error,
    }));
  }

  function sendFormError(res, error) {
    const status = error instanceof HttpError ? error.status : 400;
    const description = error instanceof HttpError ? error.message : 'invalid request body';
    return sendJson(res, status, { error: 'invalid_request', error_description: description });
  }

  async function readFormBody(req, res) {
    try {
      return new URLSearchParams(await readBody(req));
    } catch (error) {
      sendFormError(res, error);
      return null;
    }
  }

  function completeAuthorize(req, res, source, validated) {
    const key = clientKey(req);
    if (lockedOut(key)) {
      audit.log('oauth.authorize.locked_out');
      return showLogin(res, validated, 429, 'Too many attempts. Try again in a few minutes.');
    }
    const supplied = source.get('owner_password') ?? '';
    if (!crypto.timingSafeEqual(sha256(supplied), ownerPasswordDigest)) {
      recordFailure(key);
      audit.log('oauth.authorize.denied', { client_name: validated.client.client_name });
      return showLogin(res, validated, 401, 'Incorrect password.');
    }
    const code = tokens.sign('code', {
      cid: source.get('client_id'),
      ru: validated.redirectUri,
      cc: validated.challenge,
      res: validated.resource,
    }, CODE_TTL_S);
    audit.log('oauth.authorize.granted', { client_name: validated.client.client_name });
    return redirectTo(res, validated.redirectUri, { code, state: validated.state, iss: config.issuer });
  }

  async function authorize(req, res, url) {
    const isPost = req.method === 'POST';
    if (isPost && !isSameOriginPost(req, config.publicOrigin)) {
      audit.log('oauth.authorize.csrf_rejected');
      return sendHtml(res, 403, '<!doctype html><meta charset="utf-8"><p>Cross-site authorization request rejected.</p>');
    }
    const source = isPost ? await readFormBody(req, res) : url.searchParams;
    if (source === null) return undefined;
    let validated;
    try {
      validated = validateAuthorizeParams(source);
    } catch (error) {
      if (error instanceof HttpError) return sendHtml(res, 400, `<!doctype html><meta charset="utf-8"><p>${escapeHtml(error.message)}</p>`);
      throw error;
    }
    if (validated.redirectError) {
      const { redirectUri, error, description, state } = validated.redirectError;
      return redirectTo(res, redirectUri, { error, error_description: description, state, iss: config.issuer });
    }
    return isPost ? completeAuthorize(req, res, source, validated) : showLogin(res, validated);
  }

  function issueAccessToken(clientId, resource) {
    const claims = { sub: 'owner', cid: clientId, aud: resource, scope: SCOPE };
    return {
      access_token: tokens.sign('at', claims, config.accessTokenTtlS),
      token_type: 'Bearer',
      expires_in: config.accessTokenTtlS,
      scope: SCOPE,
    };
  }

  function tokenError(res, error, description, status = 400) {
    return sendJson(res, status, { error, error_description: description });
  }

  function grantAuthorizationCode(form) {
    const code = tokens.verify('code', form.get('code'));
    if (!codeMatchesRequest(code, form)) return { error: 'invalid_grant', description: 'invalid authorization code' };
    if (!markCodeUsed(code)) {
      audit.log('oauth.token.code_replay');
      return { error: 'invalid_grant', description: 'authorization code already used' };
    }
    return { body: issueAccessToken(code.cid, code.res) };
  }

  async function token(req, res) {
    const form = await readFormBody(req, res);
    if (form === null) return undefined;
    const grant = form.get('grant_type');
    const resourceParam = form.get('resource');
    if (resourceParam && resourceParam !== config.resource) return tokenError(res, 'invalid_target', 'unknown resource');
    if (grant !== 'authorization_code') return tokenError(res, 'unsupported_grant_type', 'grant_type must be authorization_code');

    const outcome = grantAuthorizationCode(form);
    if (outcome.error) {
      audit.log('oauth.token.denied', { grant });
      return tokenError(res, outcome.error, outcome.description);
    }
    audit.log('oauth.token.issued', { grant });
    return sendJson(res, 200, outcome.body);
  }

  function authenticate(req) {
    const header = (req.headers.authorization ?? '').trim();
    const match = /^Bearer\s+(\S+)$/i.exec(header);
    if (!match) return null;
    const claims = tokens.verify('at', match[1]);
    return claims && claims.aud === config.resource ? { ...claims, authMethod: 'oauth' } : null;
  }

  function challengeHeader(invalidToken) {
    const metadata = `${config.issuer}/.well-known/oauth-protected-resource`;
    const error = invalidToken ? ', error="invalid_token"' : '';
    return `Bearer resource_metadata="${metadata}", scope="${SCOPE}"${error}`;
  }

  return { protectedResourceMetadata, authorizationServerMetadata, register, authorize, token, authenticate, challengeHeader };
}
