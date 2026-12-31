# Xyla management gateway — v0.1 synthetic development fixture

**Not a deployed management server.** This package implements a minimal, provider-independent, read-only MCP service over local stdio using the official TypeScript SDK. All returned data are fictional, including resource numbers and project aliases. There is no live host integration, HTTP listener, remote MCP authentication, GPU access, filesystem reader, shell, Docker socket, write operation or external API call. Do not connect this fixture to host monitoring data or a no-authentication tunnel.

## Modules

| File | Responsibility |
|---|---|
| `src/contracts.ts` | Exact tool names, strict inputs and bounded synthetic snapshot schema |
| `src/auth.ts` | Local-launcher opaque test grant, expiry, audience/issuer and per-tool authorization; revocation |
| `src/provider.ts` | Narrow provider interface and synthetic data |
| `src/projection.ts` | Versioned synthetic-only status projection adapter |
| `src/gateway.ts` | Per-action policy, bounded admission and timeout, freshness and projection, minimal audit and stop |
| `src/stdio.ts` | Official SDK stdio transport, process-launch gate, framing limit |

The four tools are `health`, `resources`, `service_status`, and `project_status`. They return only enumerated states or bounded numbers, not uncontrolled strings. Provider snapshots fail closed on unexpected fields, unsupported versions, stale/future observations or real-data mode. The adapter deliberately cannot be configured with a URL, path, command, credentials or an actual repository. This is not a second canonical project schema, deployment system, or admission controller.

## Verify

Use Node 24 in a clean disposable checkout, with no credential files or private source in this directory:
```sh
cd gateway
npm ci --ignore-scripts --no-fund --no-audit
npm run typecheck
npm test
npm audit --omit=dev
```

The SDK client tests spawn the fixture and exercise initialization, discovery and actual tool calls over stdio, using an ephemeral generated fixture credential in the child environment. Do not use your real platform or tunnel API key for this. The exact npm versions and integrity lock are checked in. The launch command (`npm start`) deliberately requires restricted Node process permissions and a short-lived local launcher grant; prefer the test client instead of launching the raw stdio server interactively. The server must be launched from this dedicated fixture directory, not the repository root or a directory containing credentials. No permanent background service, remote port, or plugin registration is needed for tests.

## Boundaries

Local test grants are not OAuth or proof of the identity of a remote caller. The trusted launcher owns the subprocess pipe, supplies a randomly generated 32-byte hex fixture credential and absolute expiry (maximum one hour), and owns the authorization context. The test grant is never a tool argument. Environment variables are not a vault; the process clears its two fixture variables after reading, but the credential still exists in process memory. A compromised launcher or process is outside this test's threat model. The static stdio launcher grants all four fictional reads; core scope tests use separate grants. No grant is persisted.

Strict unknown-input rejection, 16 KiB newline frame limit, bounded output, authenticated core-call rate and concurrency limits, provider timeout with slot retention until settlement, freshness checks, redacted fixed audit events and a stop/revoke path are implemented. Unknown/malformed protocol frames may be rejected by SDK before entering the core; global transport flood control and complete audit coverage are not certified. Audit stderr is not durable tamper-proof storage. Provider cancellation is cooperative, not a hard kill.

Node permission mode is defense-in-depth, not a hostile-process sandbox or network restriction. The tested invocation permits reads within the dedicated directory, denies external fixture reads/writes and subprocess creation; do not broaden it. A process with malicious dependencies or arbitrary flags is not proven safe. The real runtime requires a distinct unprivileged identity, independently enforced network/device/filesystem isolation, authenticated remote transport and a separate approved projection producer before any live data. No account or security-boundary change is part of this patch.

## Operations (fixture only)

- Failure: stop the child, preserve sanitized audit events; inspect version/lock, expiry and frame limits. Do not retry stale or unauthorized requests automatically.
- Recovery: relaunch the offline test client with a new random ephemeral grant; rerun discovery and read-only tests. The subprocess restart and local grant rotation are tested; production crash/restart and tunnel credential revocation are not.
- Emergency stop: close the stdio client or send SIGTERM/SIGINT; no effect on inference/other services. The core stop function revokes authority and aborts pending reads.
- Remote migration: review the [gateway proposal](../docs/MCP-MANAGEMENT-GATEWAY-PROPOSAL.md) and [implementation report](../docs/MCP-MANAGEMENT-GATEWAY-IMPLEMENTATION.md). Use the official SDK compatible transport and supported authentication, not this local fixture grant or the unauthenticated demo. Bind only approved private routes after approval. No anonymous remote diagnostics, no token pass-through and no public listener.
