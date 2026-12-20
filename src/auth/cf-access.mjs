import { createJwksVerifier } from './jwks.mjs';

export const CF_ACCESS_HEADER = 'cf-access-jwt-assertion';

export function createCfAccessVerifier({
  teamDomain,
  audience,
  allowedEmails,
  ...options
}) {
  const certsUrl = `${teamDomain}/cdn-cgi/access/certs`;
  const verifier = createJwksVerifier({
    ...options,
    issuer: teamDomain,
    jwksUrl: certsUrl,
    audience,
    allowedEmails,
    emailClaim: 'email',
    authMethod: 'cf_access',
  });

  return {
    verifyToken: verifier.verifyToken,
    certsUrl,
    headerName: CF_ACCESS_HEADER,
  };
}
