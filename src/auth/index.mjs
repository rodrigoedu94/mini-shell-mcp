import { createTokens } from '../tokens.mjs';
import { CF_ACCESS_HEADER, createCfAccessVerifier } from './cf-access.mjs';
import { createOAuth } from './oauth.mjs';
import { createOidcVerifier } from './oidc.mjs';
import { createStaticBearerVerifier } from './static-bearer.mjs';

function extractHeaderToken(req, headerName) {
  const raw = req.headers[headerName];
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  return trimmed || null;
}

function extractBearerToken(req) {
  const raw = req.headers.authorization;
  if (typeof raw !== 'string') return null;
  const match = /^Bearer\s+(\S+)$/i.exec(raw.trim());
  return match ? match[1] : null;
}

function resolveAuthenticators(config, deps) {
  const modes = config.authModes;
  const hasMode = (mode) => modes.includes(mode);

  const oauth = deps.oauth !== undefined
    ? deps.oauth
    : (hasMode('oauth') ? createOAuth({ config, tokens: createTokens(config.signingSecret), audit: deps.audit }) : null);
  const cfAccess = deps.cfAccess !== undefined
    ? deps.cfAccess
    : (hasMode('cf_access') && config.cfAccess ? createCfAccessVerifier(config.cfAccess) : null);
  const oidc = deps.oidc !== undefined
    ? deps.oidc
    : (hasMode('oidc') && config.oidc ? createOidcVerifier(config.oidc) : null);
  const staticBearer = deps.staticBearer !== undefined
    ? deps.staticBearer
    : (hasMode('static_bearer') && config.staticBearerToken ? createStaticBearerVerifier({ token: config.staticBearerToken }) : null);

  return { oauth, cfAccess, oidc, staticBearer, modes };
}

export function createAuth(config, deps = {}) {
  const { oauth, cfAccess, oidc, staticBearer, modes } = resolveAuthenticators(config, deps);

  async function tryDedicatedHeaders(req) {
    let presented = false;
    if (cfAccess) {
      const token = extractHeaderToken(req, cfAccess.headerName ?? CF_ACCESS_HEADER);
      if (token) {
        presented = true;
        const claims = await cfAccess.verifyToken(token);
        if (claims) return { claims, presented };
      }
    }
    if (oidc && oidc.isDedicatedHeader) {
      const token = extractHeaderToken(req, oidc.headerName);
      if (token) {
        presented = true;
        const claims = await oidc.verifyToken(token);
        if (claims) return { claims, presented };
      }
    }
    return { claims: null, presented };
  }

  async function tryBearerHeader(req) {
    const bearer = extractBearerToken(req);
    if (!bearer) return null;
    if (oauth) {
      const claims = oauth.authenticate(req);
      if (claims) return claims;
    }
    if (oidc && !oidc.isDedicatedHeader) {
      const claims = await oidc.verifyToken(bearer);
      if (claims) return claims;
    }
    if (staticBearer) {
      const claims = staticBearer.verifyToken(bearer);
      if (claims) return claims;
    }
    return null;
  }

  async function authenticate(req) {
    const dedicated = await tryDedicatedHeaders(req);
    if (dedicated.claims) return dedicated;

    const hasAuthHeader = Boolean(extractHeaderToken(req, 'authorization'));
    const claims = hasAuthHeader ? await tryBearerHeader(req) : null;
    return { claims, presented: dedicated.presented || hasAuthHeader };
  }

  function wwwAuthenticateHeader(invalidToken) {
    const error = invalidToken ? ', error="invalid_token"' : '';
    if (oauth) {
      return `Bearer resource_metadata="${config.issuer}/.well-known/oauth-protected-resource", scope="shell"${error}`;
    }
    return `Bearer realm="${config.resource}"${error}`;
  }

  return { authenticate, wwwAuthenticateHeader, oauth, modes };
}
