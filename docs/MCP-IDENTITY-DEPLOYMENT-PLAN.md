# Xyla identity deployment qualification plan (proposed; no deployment authorized)

## Decision and boundaries

Use an existing trusted OAuth issuer if one is identified and meets the acceptance criteria. Otherwise evaluate a dedicated, isolated, self-hosted identity provider. Do not deploy the disposable oidc-provider lab: its development interaction and in-memory state are deliberately unsuitable for real authentication. The gateway remains an optional management contributor, not a second canonical schema authority or deployment controller. Do not modify the Unified Development core, AI service stack, GPU safeguards, hypervisor management, firewall, DNS, credential permissions or paid account settings.

The existing Secure MCP Tunnel can keep the MCP server private, but it does not automatically make the browser-facing authorization server reachable. See the [OpenAI tunnel guidance](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels), [plugin authentication requirements](https://developers.openai.com/plugins/build/auth) and [pinned client connector docs](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/connectors.md). The public HTTPS authorization endpoint, if required, is a separate security decision. Neither the lab CA nor plaintext Harpoon override is acceptable for remote linking.

```mermaid
flowchart TD
  U[Owner browser / ChatGPT] -->|Approved HTTPS OAuth login| E[Dedicated identity edge]
  E --> I[Isolated issuer]
  U --> T[OpenAI Secure MCP Tunnel]
  T -->|Caller access token| C[Restricted tunnel client]
  C -->|Private MCP route| G[Read-only gateway]
  G -->|Authenticated introspection only| I
  G --> S[Synthetic status projection]
  I -.->|Blocked| H[AI host, GPU and virtualization management]
  G -.->|Blocked| H
```

No public MCP listener, host administration, Docker socket or raw telemetry. The same subject/client/audience/scope must be checked before discovery/actions and before returning data. Do not reuse an API key or injected static bearer as remote caller identity. The first trial exposes only fictional health, never real service status.

## Existing capability and sizing qualification

Read-only inventory confirmed the management host is operational and the AI host is parked under the existing monitoring entitlement. No extra slot was enabled and no VM-management command is in the observed allowed command set. A point-in-time sanitized memory-capacity check suggests investigating a small isolated guest is reasonable, not proof of sustained capacity or storage availability. Do not publish private host IDs, addresses, raw utilization, storage mapping or credentials. Existing AI safety monitoring remains authoritative.

Preferred trial: a separate disposable Linux guest on the existing virtualized host, with no GPU or host device passthrough. Provisional ceilings for discussion, not allocations: 2 vCPU, 4 GiB RAM, 20 GiB virtual disk, no elevated host privileges; no production placement until VM storage, actual baseline, thermal safeguards, guest isolation and resource contention are verified. The [Keycloak sizing guide](https://www.keycloak.org/high-availability/concepts-memory-and-cpu-sizing) is reference evidence that runtime overhead is nonzero; these ceilings are **not** a measured Keycloak sizing recommendation. Benchmark resident memory, CPU, disk, startup and request latency inside the guest before selecting a provider. Stop if hardware monitoring reports unsafe conditions or inference is affected. No GPU workload is required. Existing desktop remains a development fixture only; no hypervisor management command was confirmed there.

Keycloak remains a candidate with documented introspection and native RFC 8707 resource handling marked experimental; do not enable that feature in a production system or select it by default. Logto and authentik were evaluated from documentation, not live. Compare actual versions, licensing, stable resource binding, introspection/revocation, exact issuer metadata, S256 PKCE, predefined client mode, MFA, patching, backup/restore and minimum deployment dependencies. Prefer established supported user authentication over building a custom login service. Reject candidates that require mandatory paid features, experimental controls as a production trust anchor, weakened TLS, wildcard callbacks or broad cross-resource tokens. The opt-in library lab provides interoperability evidence, not a deployable choice.

## Approval and acceptance sequence

| Gate | Required evidence | State |
|---|---|---|
| Design and local protocol | Independent loopback HTTPS trust/hostname negative tests, PKCE/resource binding/introspection/revocation | Local lab verified; simulated users only |
| Guest allocation | Owner approval of exact guest, CPU/RAM/storage caps, no GPU, existing storage and network inventory, rollback snapshot/disposal; authorized guest access | Pending; currently no approved VM-management access |
| Provider qualification | Pinned free supported provider in disposable guest, genuine owner login test, no public route, runtime/OS resource and boundary checks, actual claims and token negative tests | Pending |
| Private gateway route | Separate unprivileged runtime, read-only code, no host/device access, deny arbitrary egress, bounded allowed tunnel + issuer connectivity, kill/restart and negative probes | Pending |
| Identity HTTPS route | Exact trusted hostname/certificate and limited endpoint allowlist, only approved browser/issuer routes, no admin UI exposure; owner approves exact DNS/firewall/proxy changes before execution | Pending |
| Remote trial | Existing connector OAuth metadata/issuer linking, real owner consent, scoped fictional health, denied wrong/expired/revoked bearer, stop and recovery | Pending |
| Live projection | Independent M4 acceptance and owner-approved read-only field scope, no writes or host admin | Blocked |

### Rollback

Stop only trial identity and gateway/tunnel processes, revoke trial OAuth client and grants, verify remote failure, remove trial route only after owner approval; do not stop inference, host monitoring or change GPU controls. Dispose of the isolated guest after saving sanitized evidence and permission if required; no real private keys or telemetry in GitHub. Old runtime key expiration remains separately tracked.

### Explicitly not approved

Creating a VM or enabling broader management API access, provisioning public DNS or HTTPS proxy routes, modifying firewall/NAT, exposing identity/management pages, enrolling a real OAuth client, changing real secrets, replacing the existing tunnel mode, or enabling live resource projection. Evaluate locally first; direct operator approval and capability are required for these consequential actions.
