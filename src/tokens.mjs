import crypto from 'node:crypto';

const TOKEN_SHAPE = /^[\w-]{1,8000}\.[\w-]{1,2000}$/;

const b64u = (buffer) => Buffer.from(buffer).toString('base64url');

function typeKey(secret, type) {
  return crypto.createHmac('sha256', secret).update(`mini-shell-mcp/${type}`).digest();
}

function mac(secret, type, body) {
  return crypto.createHmac('sha256', typeKey(secret, type)).update(body).digest();
}

export function createTokens(secret, now = () => Date.now()) {
  function sign(type, claims, ttlS) {
    const iat = Math.floor(now() / 1000);
    const body = b64u(JSON.stringify({ ...claims, typ: type, iat, exp: iat + ttlS, jti: crypto.randomUUID() }));
    return `${body}.${b64u(mac(secret, type, body))}`;
  }

  function hasValidSignature(type, body, signature) {
    const expected = mac(secret, type, body);
    const actual = Buffer.from(signature, 'base64url');
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  }

  function parseClaims(body) {
    try {
      return JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    } catch {
      return null;
    }
  }

  function isLive(claims, type) {
    return claims?.typ === type && typeof claims.exp === 'number' && claims.exp * 1000 > now();
  }

  function verify(type, token) {
    if (!TOKEN_SHAPE.test(String(token))) return null;
    const [body, signature] = token.split('.');
    if (!hasValidSignature(type, body, signature)) return null;
    const claims = parseClaims(body);
    return isLive(claims, type) ? claims : null;
  }

  return { sign, verify };
}
