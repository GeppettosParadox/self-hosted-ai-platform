// Pinned Authelia v4.39.28 disposable lab only. Not a network verifier.
// Input must originate from a fresh, authenticated HTTPS introspection response.
// Never invoke this policy on caller-supplied claims or use it as a production grant.
export const autheliaLab = Object.freeze({
  issuer: "https://auth.xyla.example.com:9091",
  audience: "https://gateway.xyla.example.com/mcp",
  client: "xyla-disposable-public-fixture",
  scope: "xyla:health:read"
});

// Candidate prefixed opaque access-token shape; not an authenticity check.
// Confirm the actual pinned binary's format in the real-provider acceptance test.
export function isAutheliaLabAccessToken(token: unknown): token is string {
  return typeof token === "string" && token.length <= 256 &&
    /^authelia_at_[A-Za-z0-9_-]{32,128}\.[A-Za-z0-9_-]{32,128}$/.test(token);
}

const allowed = new Set(["active", "iss", "aud", "sub", "client_id", "scope",
  "iat", "exp", "nbf", "token_type", "username"]);

// Subject must be pre-enrolled from independent verified synthetic identity evidence,
// never selected from the token currently being checked.
export function allowsAutheliaLabHealth(token: unknown, info: unknown,
  expectedSubject: string, nowSeconds: number): boolean {
  if (!isAutheliaLabAccessToken(token) || typeof expectedSubject !== "string" ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(expectedSubject) ||
      !Number.isSafeInteger(nowSeconds) || nowSeconds < 0 ||
      !info || typeof info !== "object" || Array.isArray(info) ||
      Object.getPrototypeOf(info) !== Object.prototype) return false;
  const d = info as Record<string, unknown>;
  if (Object.keys(d).some(k => !allowed.has(k))) return false;
  if (d.active !== true || d.iss !== autheliaLab.issuer ||
      d.client_id !== autheliaLab.client || d.sub !== expectedSubject ||
      !(d.aud === autheliaLab.audience || (Array.isArray(d.aud) &&
        d.aud.length === 1 && d.aud[0] === autheliaLab.audience))) return false;
  // RFC 7662 token_type is optional; a present contradictory type is refused.
  // The access-only prefix must also be validated by the trusted issuer.
  if (Object.hasOwn(d, "token_type") && d.token_type !== "Bearer" && d.token_type !== "bearer") return false;
  if (typeof d.scope !== "string") return false;
  const scopes = d.scope.split(" ");
  if (!scopes.includes(autheliaLab.scope) || new Set(scopes).size !== scopes.length ||
      scopes.some(s => s !== "openid" && s !== autheliaLab.scope)) return false;
  if (Object.hasOwn(d, "username") && d.username !== "lab-user") return false;
  const {iat, exp, nbf} = d;
  if (typeof iat !== "number" || typeof exp !== "number" ||
      !Number.isSafeInteger(iat) || !Number.isSafeInteger(exp) ||
      iat < 0 || iat > nowSeconds || exp <= nowSeconds ||
      exp <= iat || exp - iat > 900) return false;
  if (Object.hasOwn(d, "nbf") && (typeof nbf !== "number" ||
      !Number.isSafeInteger(nbf) || nbf < 0 || nbf > nowSeconds)) return false;
  return true;
}
