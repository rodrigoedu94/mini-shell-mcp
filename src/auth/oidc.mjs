import { createJwksVerifier } from './jwks.mjs';

export const DEFAULT_OIDC_HEADER = 'authorization';
export const DEFAULT_OIDC_EMAIL_CLAIM = 'email';

export function createOidcVerifier({
  issuer,
  jwksUrl = null,
  audience,
  allowedEmails,
  jwtHeader = DEFAULT_OIDC_HEADER,
  emailClaim = DEFAULT_OIDC_EMAIL_CLAIM,
  ...options
}) {
  const headerName = jwtHeader.toLowerCase();
  const isDedicatedHeader = headerName !== DEFAULT_OIDC_HEADER;
  const verifier = createJwksVerifier({
    ...options,
    issuer,
    jwksUrl,
    audience,
    allowedEmails,
    emailClaim,
    authMethod: 'oidc',
  });

  return {
    verifyToken: verifier.verifyToken,
    headerName,
    isDedicatedHeader,
    discoveryUrl: verifier.discoveryUrl,
    jwksUrl: verifier.jwksUrl,
  };
}
