import crypto from 'node:crypto';

const MIN_TOKEN_LENGTH = 32;

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest();
}

export function createStaticBearerVerifier({ token }) {
  if (typeof token !== 'string' || token.length < MIN_TOKEN_LENGTH) {
    throw new Error(`MCP_STATIC_BEARER_TOKEN must have at least ${MIN_TOKEN_LENGTH} characters`);
  }
  const expectedDigest = sha256(token);

  function verifyToken(candidate) {
    if (typeof candidate !== 'string' || candidate.length === 0) return null;
    const matched = crypto.timingSafeEqual(sha256(candidate), expectedDigest);
    return matched ? { sub: 'static-bearer', authMethod: 'static_bearer' } : null;
  }

  return { verifyToken };
}
