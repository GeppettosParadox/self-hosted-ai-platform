# Disposable OAuth provider lab — not a deployable identity service

This independent, opt-in lab evaluates the MIT-licensed [oidc-provider](https://github.com/panva/node-oidc-provider) library at exactly 9.16.4. It has a separate package and lock. Normal gateway install/start/test does **not** install or load it. Do not run this as an identity service, on the AI host, or behind the existing Secure MCP Tunnel.

Run from a clean disposable Node 24 checkout without credential files:

```sh
cd gateway
npm ci --ignore-scripts --no-audit --no-fund
cd labs/oidc-provider
npm ci --ignore-scripts --no-audit --no-fund
npm test
```

The test creates ephemeral loopback-only listeners, fresh ephemeral RSA signing key, in-memory provider state, one predefined fictional native OAuth client, one separate confidential introspection client, a single fictional subject and synthetic health scope. It uses the library's explicitly insecure **development interactions** to simulate login and consent; the test browser only processes the local form and same-origin redirects, not arbitrary HTML resources. No real credentials, browser account, paid service, public DNS or configuration. Provider/client tokens never appear in normal output. The only resource server is the synthetic gateway with opt-in loopback protected-resource metadata and 401 scope challenge. Both listeners close in the test's cleanup.

The acceptance test verifies exact resource URL and issuer discovery/metadata, PKCE S256, rejection of missing/wrong PKCE and invalid resource at authorization/token exchange, actual provider-issued access token, separate authenticated introspection, least-scope official SDK discovery and read, revocation and denied token replay, one-time code replay denial and invalidation of its issued token, and absence of dynamic registration/refresh tokens. Tokens are short-lived (60 s). No live principal is verified: development interactions do not implement real authentication (including password validation), and state/key persistence is deliberately absent. The lab-specific grant is not a production verifier. HTTP loopback is not authenticated HTTPS, no full browser/ChatGPT OAuth flow or tunnel discovery, and no independent network confinement of this HTTP lab is claimed. Do not promote it to production. A real provider and route require separate approval and acceptance before actual Xyla data.
