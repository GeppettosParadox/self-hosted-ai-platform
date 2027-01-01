# Xyla management gateway — v0.1 synthetic development fixture

**Not a deployed management server.** This package implements a minimal, provider-independent, read-only MCP service over local stdio and an isolated loopback-only HTTP test fixture using the official TypeScript SDK. All returned data are fictional, including resource numbers and project aliases. There is no live host integration, persistent or externally reachable listener, remote MCP authentication, GPU access, filesystem reader, shell, Docker socket, write operation or external API call. Do not connect this fixture to host monitoring data. The separately gated, synthetic health-only transport pilot below is not remote caller authentication.

## Modules

| File | Responsibility |
|---|---|
| `src/contracts.ts` | Exact tool names, strict inputs and bounded synthetic snapshot schema |
| `src/auth.ts` | Local-launcher opaque test grant, expiry, audience/issuer and per-tool authorization; revocation |
| `src/provider.ts` | Narrow provider interface and synthetic data |
| `src/projection.ts` | Versioned synthetic-only status projection adapter |
| `src/gateway.ts` | Per-action policy, bounded admission and timeout, freshness and projection, minimal audit and stop |
| `src/mcp-server.ts` | Shared SDK tool registration and metadata |
| `src/stdio.ts` | Official SDK stdio transport, process-launch gate, framing limit |
| `src/http-fixture.ts` | Test-only stateless SDK Streamable HTTP, ephemeral loopback listener and per-request admission |
| `src/pilot.ts` | Explicit temporary synthetic health-only pilot, permission gate and 15-minute lifetime |
| `tools/start-windows-pilot.ps1` | Local Windows smoke verification and separately gated transport-pilot launcher |

The four tools are `health`, `resources`, `service_status`, and `project_status`. They return only enumerated states or bounded numbers, not uncontrolled strings. Provider snapshots fail closed on unexpected fields, unsupported versions, stale/future observations or real-data mode. The adapter deliberately cannot be configured with a URL, path, command, credentials or an actual repository. This is not a second canonical project schema, deployment system, or admission controller.

## Verify

Use Node 24 in a clean disposable checkout, with no credential files or private source in this directory:
```sh
cd gateway
npm ci --ignore-scripts --no-fund --no-audit
npm run typecheck
npm test
node --permission --allow-fs-read=. --test-isolation=none --test test/http-fixture.test.ts
npm audit --omit=dev
```

The SDK client tests spawn the fixture and exercise initialization, discovery and actual tool calls over stdio, using an ephemeral generated fixture credential in the child environment. Do not use your real platform or tunnel API key for this. The exact npm versions and integrity lock are checked in. The launch command (`npm start`) deliberately requires restricted Node process permissions and a short-lived local launcher grant; prefer the test client instead of launching the raw stdio server interactively. The server must be launched from this dedicated fixture directory, not the repository root or a directory containing credentials. No permanent background service, remote port, or plugin registration is needed for tests. The HTTP test adapter binds an ephemeral localhost-only port and stops after each test. The separate pilot wrapper is not a deployment entry for actual data.

## Boundaries

Local test grants are not OAuth or proof of the identity of a remote caller. The trusted launcher owns the subprocess pipe, supplies a randomly generated 32-byte hex fixture credential and absolute expiry (maximum one hour), and owns the authorization context. The test grant is never a tool argument. Environment variables are not a vault; the process clears its two fixture variables after reading, but the credential still exists in process memory. A compromised launcher or process is outside this test's threat model. The static stdio launcher grants all four fictional reads; core scope tests use separate grants. No grant is persisted.

Strict unknown-input rejection, 16 KiB newline frame limit, bounded output, authenticated core-call rate and concurrency limits, provider timeout with slot retention until settlement, freshness checks, redacted fixed audit events and a stop/revoke path are implemented. Unknown/malformed protocol frames may be rejected by SDK before entering the core; global transport flood control and complete audit coverage are not certified. Audit stderr is not durable tamper-proof storage. Provider cancellation is cooperative, not a hard kill.

Node permission mode is defense-in-depth, not a hostile-process sandbox or network restriction. The tested invocation permits reads within the dedicated directory, denies external fixture reads/writes and subprocess creation; do not broaden it. A process with malicious dependencies or arbitrary flags is not proven safe. The real runtime requires a distinct unprivileged identity, independently enforced network/device/filesystem isolation, authenticated remote transport and a separate approved projection producer before any live data. No account or security-boundary change is part of this patch.

## Operations (fixture only)

- Failure: stop the child, preserve sanitized audit events; inspect version/lock, expiry and frame limits. Do not retry stale or unauthorized requests automatically.
- Recovery: relaunch the offline test client with a new random ephemeral grant; rerun discovery and read-only tests. The subprocess restart and local grant rotation are tested; production crash/restart and tunnel credential revocation are not.
- Emergency stop: close the stdio client or send SIGTERM/SIGINT; no effect on inference/other services. The core stop function revokes authority and aborts pending reads.
- Remote migration: review the [gateway proposal](../docs/MCP-MANAGEMENT-GATEWAY-PROPOSAL.md) and [implementation report](../docs/MCP-MANAGEMENT-GATEWAY-IMPLEMENTATION.md). Use the official SDK compatible transport and supported authentication, not this local fixture grant or the unauthenticated demo. Bind only approved private routes after approval. No anonymous remote diagnostics, no token pass-through and no public listener.

## HTTP fixture security checkpoint

The same gateway and tool contracts now serve a stateless official SDK Streamable HTTP fixture. Tests create an ephemeral loopback listener, send a fresh randomly generated opaque fixture bearer, and close it. Every POST checks the bearer and current scope; discovery is filtered, calls independently recheck authorization, and a token is rechecked after body receipt. The fixed host, exact route, Origin, method, duplicate authorization header, media type and body size checks refuse unexpected traffic; fixed-window/global admission counts denied requests as well as permitted requests. The fixture bounds simultaneous requests, body-read time and connection/header sizes; no session persistence, public route, credential in tool args or transport to external data.

The opaque bearer is deliberately local and synthetic: **not OAuth, TLS, or a real principal**. Do not deploy this test adapter or attach real status sources. Only the explicit temporary synthetic pilot below may use the existing separately authorized tunnel; never use a real API key as the fixture bearer. The limited runtime permission test is not network isolation. The transport audit is an in-memory test callback, no credential/message/host data; durable audit and threat-model validation are still required. The SDK's JSON parser accepts standard JSON; this is not a canonical contract publication or duplicate-key-secure schema writer. Request/connection limits reduce load but are not a distributed flood or denial-of-service certification. Current trusted provider is cooperative; process-level interruption of a malicious provider is not proven.

## Temporary Windows transport pilot (synthetic health only)

Owner-authorized scope: a disposable transport experiment, not management deployment or remote caller identity acceptance. Run in a clean dedicated gateway checkout with Node 24 and locked dependencies installed as above. The default needs no tunnel key, performs a genuine local denied request (401), checks that discovery advertises only `health`, calls it with a random ephemeral bearer, checks the synthetic result, and stops both on success and failure.

```powershell
.\tools\start-windows-pilot.ps1
```

Only after local verification, verify existing tunnel eligibility/no new fees, correct restricted runtime key scope/expiry and the intended existing synthetic tunnel. If authorized and an existing tunnel process is stopped, run interactively on the Windows desktop:

```powershell
.\tools\start-windows-pilot.ps1 -TunnelPilot
```

The launcher expects the existing v0.0.23 binary at its documented local installation location, refuses an already-running tunnel or occupied loopback readiness port, generates a new fixture bearer, restricts the gateway subprocess environment and permission flags, and requests the existing control-plane key through masked local entry (and the tunnel ID locally). Do not supply either via chat, source, CLI arguments or a saved environment file. The key is distinct from the fixture bearer. Secrets exist in child environment/process memory; clearing references is not secure memory erasure. Keep logs local and sanitize before reporting.

The tunnel-client static upstream Authorization header is supported by [v0.0.23 configuration](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/configuration.md) and [connector documentation](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/connectors.md). It is scoped to the local MCP origin; a supplied caller header can override the injected header. Disabled OAuth discovery and main-only polling are limited to this fictional pilot. This verifies at most the client-to-gateway hop, not a ChatGPT user's identity, and must never carry real status or attach to the live infrastructure. No plaintext Harpoon override, no account enrollment or expanded permissions. The optional remote branch of this launcher is not yet end-to-end validated.

Wait for local readiness at `http://127.0.0.1:18080/readyz`, then check discovery and one synthetic health call in the intended existing connector. Record sanitized results only. Ctrl+C stops the owned child processes; the gateway itself expires after fifteen minutes including startup and input time. The launcher observes exit and stops the other child. Verify that both have stopped; recovery of abrupt parent termination and independent runtime/network containment are not yet certified. If a prerequisite fails or policy blocks execution, stop rather than weakening protections. No paid-service enrollment, live integration, real caller OAuth or credential rotation is authorized by this pilot.

## Independent Linux isolation acceptance (synthetic stdio only)

In a clean disposable Linux checkout with **no private source or credential material**, install the locked dependencies as above. If existing unprivileged `unshare`, Bubblewrap, `prlimit`, `timeout`, Node 24 and the documented Linux library layout are available:

```sh
bash tools/verify-linux-isolation.sh
```

The script fails closed rather than installing tools, escalating authority or falling back to a less restricted runtime. It starts a short-lived parent-side loopback TCP canary and creates a synthetic host file, confirms the TCP canary is normally reachable, then runs a separate non-root network/PID/mount/user namespace with a read-only minimal code/runtime view, no inherited environment, no effective capabilities, no new privileges, nested user namespaces disabled, and transient scratch space. The probe runs intentionally without Node permissions to test the OS boundary, then invokes the existing official SDK stdio tests inside the same boundary; their gateway children additionally enforce Node permission mode. Actual independent file read/write, network and device/socket path denial checks must pass.

The disconnected network deliberately has no loopback route inside the sandbox; this is **not** a tunneled HTTP deployment recipe. The script bounds wall time, CPU time, open descriptors and core dumps, but has no independently tested RAM/cgroup quota or comprehensive device/syscall policy. It exposes the read-only standard library tree and a constrained proc/dev view, not a proof of zero system metadata disclosure. A clean disposable checkout and trusted OS/kernel/runtime are prerequisites. No live services, host network, GPU, Docker socket, real secret, or producer is mounted or accessed. No production isolation, remote OAuth or Windows tunnel sandbox claim follows from this result.

## Identity verification prototype (synthetic only)

`src/identity-fixture.ts` implements the shared grant-authority contract with an RFC 7662-shaped introspection request to a separate disposable **loopback-only** mock issuer. It is not an authorization server or production OAuth client. The mock issuer exists solely in the test file; fictional identifiers use reserved example.invalid names and only synthetic `health` is granted. Never send real tokens, configure a public issuer, start an OAuth login, or use this adapter in the existing tunnel. There is no new CLI, credential store or live endpoint.

```sh
node --test test/identity-fixture.test.ts
node --permission --allow-fs-read=. --test-isolation=none --test test/identity-fixture.test.ts test/http-fixture.test.ts
```

The same SDK server and gateway now support synchronous local grants and asynchronous per-request verification. HTTP admission capacity is reserved before an issuer lookup, with rechecks after receiving the request body and before/after calling the provider. The adapter requires fictional issuer, exact canonical audience (string or singleton array), approved subject/client, bearer type, active state, exact health scope and bounded issuance/expiry/not-before times. No positive cache, no redirects, no caller-controlled introspection endpoint, maximum four pending lookups, 500 ms per lookup, bounded response body, shutdown abort and redacted outward failures. The test-only credential for the mock issuer is separate from the synthetic user token. Neither is the OpenAI tunnel runtime key.

Limitations: plaintext on the disposable loopback test is deliberately not a real HTTPS OAuth boundary. The adapter accepts only fixture-shaped opaque hex tokens and a closed fictional claim object, not arbitrary issuer responses or JWTs; the issuer is trusted by construction inside a test. Standard JSON parsing does not reject duplicate keys. Bearer replay while active is possible; revocation is rechecked, not proof of possession or instantaneous revocation between the last check and response. No real authorization code/PKCE, OAuth discovery, consent, client registration, trusted TLS, token issuance, refresh, browser redirect, remote principal or external issuer interoperability is certified. Independent disconnected stdio isolation and Windows remote static-header tests remain separate. The acceptance checklist in the implementation report gates any live integration.

## Optional real OAuth library evaluation

See [the separate disposable provider lab](labs/oidc-provider/README.md). The gateway runtime lock is unchanged. The synthetic HTTP transport accepts bounded RFC 6750-style bearer syntax (authority implementations independently validate actual tokens) and exposes protected-resource discovery only when explicitly configured with a loopback lab issuer. The default Windows pilot and local fixture have no OAuth metadata route. The standalone lab tests actual authorization code/PKCE, exact resource audience, introspection, synthetic SDK health and token revocation; its simulated user/consent and ephemeral provider deliberately cannot authenticate a real person. Do not attach it to the tunnel or deploy it as an identity provider.

The optional provider lab also has a temporary HTTPS mode with a test-only CA, trusted in a restricted child process only. The default fixture has no TLS/issuer configuration. See [the lab runbook](labs/oidc-provider/README.md) and [proposed identity deployment qualification](../docs/MCP-IDENTITY-DEPLOYMENT-PLAN.md). The test CA is not a real browser/OpenAI trust anchor.
