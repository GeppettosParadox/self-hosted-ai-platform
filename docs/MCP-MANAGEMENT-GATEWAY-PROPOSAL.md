# Lightweight MCP management gateway — proposal

Date: 2026-12-31. Status: M0–M2 demonstration connectivity verified on 2026-12-31; actual management gateway remains proposed, not deployed or security-certified. No throughput benchmark performed.

## Purpose
Provide an independently maintained, local-first management access path for supported AI clients. Reduce dependency on third-party remote-management service allowances without attempting to reproduce an entire management platform. Keep existing inference, research and security boundaries intact. No GPU inference resources are required by the gateway itself.

## Decision gate M0: verify access before building
1. Check supported ChatGPT custom MCP connection options and account/workspace eligibility (including any applicable fees, usage and workspace requirements). Prefer a supported private outbound tunnel or an authorized connected development host; do not expose an administrative service to the public internet.
2. Evaluate existing authorized remote-development/SSH access as an interim path; no new credentials, firewall rules or privilege changes during the audit.
3. Verify a loopback test MCP server and an innocuous tool call end to end. Prefer the official tunnel client's embedded demo for feasibility; use the official TypeScript SDK and pin compatible versions for the later custom gateway. If private connection is unavailable, record the blocker and retain the existing authorized route.
4. Record observed results, exact commands, client compatibility, limitations and decision. Local MCP does not eliminate AI-provider usage limits.

## Minimum useful release
- Lightweight independent TypeScript/Node service with stdio for local development and a supported private transport when verified.
- Explicitly scoped, read-only tools for health, resource summaries, service status and selected non-sensitive project metadata. No arbitrary shell, root filesystem access, credentials, file writes, process restarts or host enrollment automation.
- Strict input/output contracts, authentication/authorization where applicable, request limits, bounded output, timeouts, structured redacted audit events; fail closed on unknown tool, unauthorized scope, or invalid payload.
- Isolated unprivileged service identity; no Docker socket, privileged host mount, inference GPU permission or direct access to sensitive infrastructure. Collect approved status data via a narrow, separately authorized adapter.
- Verification: inspector/client smoke test, invalid inputs, unauthorized calls, data redaction and timeout/recovery. Demonstrate access with real non-sensitive outputs before marking the minimum release complete.

## Later, only after demonstrated need and approval
- Versioned integration with Unified Development's existing canonical schema authority and reviewed CLI execution; avoid duplicate schema or filesystem mutation authority. Maintain current platform-specific write guards.
- Proposal/approval/execution separation, approved operation allowlists, revocation, audit and recovery. Deny path escapes and symlink/reparse races; content hashes alone do not provide authorization or race safety.
- Additional management tools, host enrollment, richer observability and optional dashboard based on actual operational needs.
- No general-purpose remote shell or automatic privilege elevation by default. Network isolation and model/tool boundaries remain unchanged. A private deployment configuration and credentials must never be committed here.

## Scope and effort
First checkpoint: access feasibility plus a single read-only proof. Preliminary 15–30 minute feasibility investigation; implementation and testing estimates depend on the result. Do not build the full administrative gateway, new orchestration system, or dashboard before proving the access path. This note does not authorize deployment or new network exposure.

## Official documentation
- https://developers.openai.com/api/docs/guides/custom-mcp-server
- https://developers.openai.com/api/docs/guides/secure-mcp-tunnels
- https://developers.openai.com/plugins/deploy/connect-chatgpt
- https://modelcontextprotocol.io/specification/2026-07-28/basic/transports
- https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization

Next action: design the M3 minimum read-only gateway in the server maintenance workstream; complete security acceptance before enabling real host access. Record only non-sensitive, evidence-backed findings in this public repository.

## Plan and surface feasibility (historical documentary review, 2026-12-31)
The current ChatGPT Help Center article on custom MCP server connections lists Business and Enterprise/Edu for full web custom connections. The Codex individual-plan comparison separately lists MCP as available on Plus, and its MCP configuration guide documents local stdio and remote connections. These are distinct surfaces; an installed marketplace plugin does not establish permission to create a private web connector. Secure MCP Tunnel permissions and platform organization/workspace association are also separate; tunnel access does not grant custom web connector eligibility. At the time of this documentary review, no account-specific UI or end-to-end connection had been verified; the later checkpoint below supersedes that limitation for the tested account only.

Recommendation: do not build or expose a remote-management gateway solely for a personal Plus web conversation without confirming account-specific eligibility. First test existing authorized desktop/SSH access; then consider a restricted local MCP in the Codex desktop/CLI environment or a remote project via SSH if eligible. Verify a harmless tool call in the intended surface before authorizing any further implementation. No paid upgrade, API usage or public endpoint assumed.

References:
- https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt
- https://learn.chatgpt.com/docs/pricing?codex-pricing-plans=individual
- https://learn.chatgpt.com/docs/extend/mcp
- https://learn.chatgpt.com/docs/remote-connections

## Mandatory security acceptance gate (before real host access)
A private outbound tunnel reduces public exposure; it is not a trust boundary by itself and does not guarantee safety. Treat model outputs, documents, logs, tool responses, search content and incoming tool arguments as untrusted. Threats include credential theft, compromised clients or dependencies, prompt injection, excessive privileges, unauthorized tool execution, data exfiltration and denial of service. Security is enforced independently of model behavior.

- Begin with one harmless synthetic health tool, no real host information, no filesystem access, no shell, no admin credentials. Use an unprivileged isolated process and deny network access except explicitly required routes. Do not expose inbound public ports; preserve existing egress and research isolation.
- Restrict tunnel associations and runtime permissions to the intended account/workspace. Store scoped secrets locally with appropriate access controls; never paste them into chat or logs. Support revocation, rotation and an emergency stop that disables the gateway/tunnel without affecting inference. Use TLS and compatible application-level identity/authentication and operation authorization; validate token audience, issuer, expiry and scopes where relevant, never pass client tokens through to unrelated services.
- Expose narrow allowlisted tools with strict schemas and capped outputs; redact secrets and sensitive system data. No arbitrary commands, paths, URLs, proxying or host privilege escalation. Later read-only diagnostics use an isolated narrow status adapter with minimal permissions, not a privileged socket or unrestricted host mount. Validate rights on each action, not just at initial connection. Deny by default.
- Treat prompt-injected text as inert data; it cannot grant privileges, execute instructions or create tool definitions. Review tool metadata and outputs, avoid returning unnecessary external text, no cross-boundary data sharing without explicit authorization. Model-generated approval is invalid. Any future writes require independent human approval tied to exact operation, target and version; recheck immediately before execution. Preserve canonical CLI safety gates.
- Cap concurrency, rate, request size, execution time, and response size; record minimal redacted audit metadata, rejection reasons and health events. Patch and pin dependencies; inspect changes before upgrading.
- Before enabling actual diagnostics, verify invalid/unauthorized/revoked credentials, unknown tool, malformed and oversized requests, benign simulated prompt injection in returned text, denied attempts to read protected data or access network/host, timeout and kill switch. Test each applicable control in isolated fixtures. Record expected vs observed outcomes and failures, including account/surface restrictions. Do not label a control passed until observed. Any failed critical check blocks expansion.

Security references: https://developers.openai.com/api/docs/guides/secure-mcp-tunnels ; https://developers.openai.com/api/docs/guides/custom-mcp-server ; https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices . No security guarantee or completed test is claimed by this proposal.

## Initial connectivity observations and future client interoperability (2026-12-31; historical)
Owner observed the custom MCP creation dialog and both server URL and tunnel options in the web UI. At that point this was evidence of interface visibility only. The subsequent demonstration below verifies tunnel creation and invocation, but not billing implications. Existing authorized Windows desktop access is online; OpenSSH is available and a TCP reachability check to the designated private AI host's SSH port succeeded. No user-specific SSH host configuration was found on the desktop; known-hosts file exists, but no SSH authentication or remote execution was attempted. No deployment or security configuration changed. Private addresses and identities intentionally omitted.

Alternative host-access path (still unverified): verify an existing authorized least-privilege SSH identity and host key, then perform a harmless read-only command. Do not request passwords/keys in chat, create new accounts, add keys or broaden permissions automatically. If this path meets the need, defer gateway deployment. If not, verify the private tunnel and one synthetic tool before further development.

Future: consider additional compatible MCP clients, including Gemini-based developer tools and Xyla itself. Client compatibility, transport, authentication, policy and plan support must be evaluated separately; no Gemini integration has been tested or promised. Use explicit client identities and independent scopes, avoid cross-client credential reuse or automatic data sharing. The gateway remains optional, and shared artifacts/approved contracts can support collaboration even without shared live tool access. No requirement to integrate a second provider in V0.


## M0–M2 verified demonstration — setup and recovery runbook (2026-12-31, Pacific)

### Scope and outcome

A personal ChatGPT Plus web account successfully registered a custom MCP plugin and invoked three real tools through OpenAI Secure MCP Tunnel to the official embedded MCP stub on a Windows desktop. This establishes compatibility for the specific account and surface tested, not a promise of availability on every Plus account or future plan. No custom server code, GPU workload, host credentials, SSH authentication, public inbound port, router/firewall change or real management integration was required for this proof. The earlier SentinelX access allowance issue motivated the investigation; existing access paths remain unchanged.

Data flow: ChatGPT custom MCP plugin -> OpenAI hosted tunnel -> Windows tunnel-client (outbound HTTPS) -> loopback-only embedded stub. The actual AI host is not connected to this demonstration.

### Reproducible setup

1. In [Platform Tunnels](https://platform.openai.com/settings/organization/tunnels), create a tunnel with a descriptive name and description; select only the intended Platform organization and personal ChatGPT workspace. Record the returned full tunnel ID privately. The ID begins with `tunnel_`, not `key_` (API key tracking ID) or `sk-` (secret key).
2. For this temporary synthetic demonstration only, the optional client network CIDR restriction was left off. The example CIDR in the form is not a real approved network range. Do not reuse this demo configuration for real resources; determine appropriate ingress restrictions before expanding scope. Do not open inbound public ports.
3. Download the official full Windows x64 release from https://github.com/openai/tunnel-client/releases/tag/v0.0.23. The intended archive is `tunnel-client-v0.0.23-windows-amd64.zip`, not a runtime-only or runtime-cloudflared variant. Extract the complete ZIP into a clean local directory such as `C:\Tools\tunnel-client`. Verify release checksum against the official release manifest when available (checksum verification was not recorded in this demonstration); do not disable operating-system protections to run it.
4. In a normal Windows PowerShell session, verify the full executable:
   ```powershell
   cd C:\Tools\tunnel-client
   .\tunnel-client.exe --version
   ```
   Observed version: 0.0.23. Windows PowerShell 5.1 was used.
5. In [Platform API keys](https://platform.openai.com/settings/organization/api-keys), create a dedicated runtime key in a dedicated project if available. Select Restricted, Tunnels Read + Use only (the UI may say All selected for that individual row); every unrelated permission, including model capabilities and files, is None. Do not use an administrative API key. The demonstration key had a seven-day expiry. The owner selected a nominal $0.01 monthly limit, but the UI showed enforcement inactive; it must not be relied on as a cost ceiling. No purchase, auto-recharge or billing change was requested. Tunnel-specific fees/actual charges were not verified.
6. Keep the secret key local. Read it into the current PowerShell process environment without typing it as a literal command or storing it in a project file. Use the full secret only at the masked prompt. The environment variable is transient, not a protected vault; processes with sufficient OS permissions may inspect it. Use a dedicated session and avoid diagnostics that dump the environment.
   ```powershell
   $secure = Read-Host "Enter runtime API key" -AsSecureString
   $env:CONTROL_PLANE_API_KEY = [System.Net.NetworkCredential]::new("", $secure).Password
   Remove-Variable secure
   $env:CONTROL_PLANE_TUNNEL_ID = Read-Host "Enter tunnel ID"
   ```
7. Start the official embedded demonstration. Use the final verified narrow configuration rather than enabling plaintext HTTP for Harpoon:
   ```powershell
   .\tunnel-client.exe run --embedded-mcp-stub --health.listen-addr 127.0.0.1:8080 --mcp.oauth-discovery=disabled --control-plane.poll-channel=main
   ```
   The disabled OAuth discovery and main-only polling are intentional for the synthetic stub, not for an authenticated production gateway. The local health endpoint is loopback-bound. Keep the foreground process running for plugin discovery and calls. If the port is in use, select another unused loopback port and adjust the readiness URL.
8. Open `http://127.0.0.1:8080/readyz` on the same computer. The owner reported the exact response `ready`. This proves reported readiness, not end-to-end invocation on its own.
9. Open [ChatGPT Plugins](https://chatgpt.com/plugins), Add -> Add custom MCP server. Enter a descriptive name and a description that explicitly identifies isolated demo mode. Select Tunnel (not Server URL) and paste the same tunnel ID. Select No authentication **only for this synthetic demo**, acknowledge the risk notice after review, then create the plugin. The tunnel runtime key is not the plugin's OAuth credential and must never be pasted into the plugin form. Actual host access requires separately enforced application authentication/authorization.
10. Enable the plugin in a conversation. If tools are not visible, check plugin registration/selection, refresh the interface, or try a new conversation while the client remains running. Verify actual tool calls, not generated or predicted text.

### Observed end-to-end test results

The assistant called each tool sequentially through the enabled plugin; all three tool responses explicitly reported no error.

| Test | Actual input | Actual response | Result |
|---|---|---|---|
| server_info | empty object | `mcp-stub 0.1.0 demo tools: server_info, echo, uppercase` | Pass |
| echo | Xyla connection verified. | Xyla connection verified. | Pass |
| uppercase | Xyla connection verified. | XYLA CONNECTION VERIFIED. | Pass |

Structured response: server name `mcp-stub`, server version `0.1.0`, available tools `server_info`, `echo`, `uppercase`. Three successful calls, zero returned tool errors in this test batch. Earlier setup attempts did encounter errors (see troubleshooting); no per-call latency, sustained throughput, availability or adversarial security benchmark was measured. The tool results do not attest to any real host health or administrative capability.

### Troubleshooting and decisions

| Symptom observed | Cause or interpretation | Resolution |
|---|---|---|
| PowerShell CommandNotFoundException for tunnel-client.exe | Runtime-cloudflared archive extracted instead of full client; executable name differed | Download full archive, extract and rerun version command; observed version 0.0.23 |
| Invalid tunnel ID | API key tracking ID was entered in place of tunnel ID | Return to Tunnels settings, enter full tunnel ID in CONTROL_PLANE_TUNNEL_ID; no need to regenerate runtime key |
| Harpoon host auto-registration warnings about HTTP/OAuth metadata | Embedded demo advertised loopback HTTP OAuth metadata; Harpoon rejects plaintext target by default | Stop foreground client and restart with OAuth discovery disabled and main-only polling for this demo. Do not enable broad plaintext HTTP or weaken TLS for real integrations |
| Readiness returned ready | Local client reported ready after narrower launch | Proceed to plugin creation and real tool calls; all three passed |
| No plugin tools in current chat | Plugin not yet available/enabled | Register and enable plugin; tool discovery confirmed before calls |

If future attempts fail with HTTP 401/403, verify correct organization/workspace association, key expiry, Tunnels Read + Use and the actual secret; do not escalate to full key permissions or purchase credits to work around a blocker. If billing/eligibility prevents use, stop and document it. If Windows blocks the executable, keep protections intact and consult official release guidance.

### Stop, restart, rotate and revoke

- Stop the demo with Ctrl+C in its foreground PowerShell window. Once stopped, remove the process environment variables and close the terminal:
  ```powershell
  Remove-Item Env:CONTROL_PLANE_API_KEY -ErrorAction SilentlyContinue
  Remove-Item Env:CONTROL_PLANE_TUNNEL_ID -ErrorAction SilentlyContinue
  ```
- For a later session, repeat masked key and ID entry and the final run/readiness commands. No persistent background service or automatic startup was installed. Confirm key expiry before attempting reconnection; create a new restricted key if necessary and revoke the old key.
- If compromise is suspected, stop the client, revoke the runtime key through Platform API keys, disable/remove the ChatGPT plugin and remove the tunnel if no longer required. Do not expose new privileges to restore service. Verify that a subsequent call is denied before treating revocation as tested. Revocation and recovery steps are recommended procedures, not executed acceptance tests.
- While the demo is idle, prefer stopping it rather than keeping an unnecessary unauthenticated stub running. Retain only redacted logs. Do not commit credentials, workspace/organization/project/tunnel identifiers, private addresses, screenshots or actual runtime configuration to this public repository.

### Status and gates

| Milestone | Status |
|---|---|
| M0 account/surface feasibility | Passed on tested account |
| M1 tunnel/client provisioning | Passed |
| M2 end-to-end synthetic MCP calls | Passed, 3/3 |
| M3 lightweight read-only gateway | Proposed; no implementation or actual host access |
| M4 authentication, negative/security tests and limits | Pending; mandatory before real host access |
| M5 restricted Xyla adapter integration | Pending; separately authorized |
| M6 deployment documentation and recovery verification | Partial: demo runbook recorded; production procedures not validated |

Do not connect the no-authentication demo to host resources or let the agent modify its own permissions. Preserve the earlier mandatory security acceptance gate. The next implementation decision is the narrow status adapter and authenticated application boundary; only then assess real diagnostics. Future Gemini or local-model integration remains optional and untested.

### Runbook references

- https://developers.openai.com/api/docs/guides/secure-mcp-tunnels
- https://github.com/openai/tunnel-client/releases/tag/v0.0.23
- https://github.com/openai/tunnel-client/blob/master/docs/onboarding.md
- https://github.com/openai/tunnel-client/blob/master/docs/configuration.md
- https://github.com/openai/tunnel-client/blob/master/docs/permissions.md
- https://github.com/openai/tunnel-client/blob/master/docs/troubleshooting.md
- https://github.com/openai/tunnel-client/blob/master/docs/connectors.md

## M3–M6 implementation checkpoint

See [implementation report](MCP-MANAGEMENT-GATEWAY-IMPLEMENTATION.md) and [gateway package](../gateway/README.md). The official SDK stdio fixture implements four closed synthetic read tools, versioned projection, local launcher grant, bounds and redacted audit. 28/28 tests passed; locked offline reinstall and typecheck passed. Network namespace initialization was denied, so full isolation and authenticated remote security acceptance remain incomplete. No actual host data, runtime API key changes, tunnel redeployment, permissions or production integration. M5 fixture adapter and M6 local recovery/rotation tests passed; actual deployment, real OAuth, scoped data and credential rotation require owner approval and independent acceptance. The earlier M0–M2 historical record above remains unchanged.

### Follow-up — verified authenticated HTTP fixture

The local synthetic gateway now also supports test-only, stateless Streamable HTTP through the official SDK, with shared tool registration, per-request fixture bearer and scope admission, host/origin/route guards, request bounds, scoped discovery, stop and replacement tests. 13 new HTTP cases and 41/41 total regression tests passed. See the implementation report for exact verification and limitations. No new dependency, actual OAuth, network isolation certification, live data, tunnel or credentials changed; remote identity and operational boundary expansion remain separate gates.


### Follow-up — native Windows and synthetic transport pilot preparation

M3 verified on native Windows: 41/41 regression tests, 13/13 restricted HTTP subset, typecheck, and separate local-only pilot launcher (anonymous 401, health-only discovery, authenticated synthetic health and cleanup). Prepared explicit opt-in, fifteen-minute, synthetic health-only tunnel pilot without new dependencies or privileges. The static upstream bearer is separate from the control-plane credential and cannot establish remote caller identity. The actual tunnel pilot has not been started; operator must enter the existing restricted credential locally. See the [implementation report](MCP-MANAGEMENT-GATEWAY-IMPLEMENTATION.md) and [pilot runbook](../gateway/README.md). Independent containment, remote caller OAuth, real projection, operational recovery and actual credential rotation remain unresolved gates. No live host integration, security modifications or paid enrollment.


### Follow-up — remote stop and independently isolated local stdio acceptance

Windows synthetic remote discovery and health calls passed (2/2 after refresh), then actual post-stop request failed and process/listener counts were zero. Fresh local recovery passed with no real key. Owner chose staged old-key expiry; replacement connectivity verified, expiry/revocation verification outstanding. A separate unprivileged disposable Linux stdio runner passed repeated independent namespace/file/network/device-path boundary probes and 7/7 SDK stdio tests; full regression 41/41. See the [implementation report](MCP-MANAGEMENT-GATEWAY-IMPLEMENTATION.md) and [reproducible isolation instructions](../gateway/README.md). The disconnected Linux sandbox and Windows remote tunnel are different environments; no isolated authenticated remote deployment, live integration or remote caller OAuth approved or proven. Preserve existing resources and security controls; identify an approved issuer and separately scoped runtime route before further remote acceptance.


### Follow-up — identity verification prototype

M4 shared authority interface plus RFC 7662-shaped independent loopback mock issuer acceptance implemented. 50/50 regression, 22/22 restricted HTTP/identity and repeat 7/7 isolated stdio tests passed. The fictional health-only adapter denies unknown issuer/resource/subject/client/scope, inactive or expired token, malformed/oversized issuer response, redirect and timeout; rechecks authorization on each request and before releasing data. No real OAuth issuer, login, TLS, client registration, or isolated remote route established; no real credentials or host data used. See the [implementation report](MCP-MANAGEMENT-GATEWAY-IMPLEMENTATION.md) and acceptance checklist before selecting or deploying an issuer. The prior remote static bearer cannot prove user identity. No mandatory paid dependency or infrastructure modification.


### Follow-up — disposable OAuth library interoperability

Independent opt-in lab using pinned oidc-provider library (separate lock, not runtime dependency), actual authorization-code/PKCE exchange with fictional development interactions, exact resource binding, authenticated introspection, health-only official SDK call, token revocation/denied replay and single-use code replay tested successfully. Local protected resource metadata is opt-in; default demo unchanged. Final gateway 51/51, restricted HTTP/identity 23/23, lab 1/1 compound scenario after locked install. See the [lab runbook](../gateway/labs/oidc-provider/README.md) and [implementation report](MCP-MANAGEMENT-GATEWAY-IMPLEMENTATION.md). This is a local simulated login, not real remote user identity or independently network-isolated HTTP; no production provider, actual remote OAuth route or live projection approved.


### Follow-up — local HTTPS and deployment qualification

Local OAuth issuer and isolated synthetic gateway fixture now pass actual HTTPS certificate trust/hostname rejection and the previously verified code/PKCE, scoped SDK health and revocation scenario with a temporary lab-only CA, using restricted Node permissions. 52/52 full regression, 24/24 restricted HTTP/identity and both HTTP and HTTPS lab scenarios passed. No new trust store, dependency lock, host or network changes. [Deployment qualification plan](MCP-IDENTITY-DEPLOYMENT-PLAN.md) records a proposed capped isolated guest and explicit identity-route gates. No actual guest, identity provider adoption, public HTTPS route or real user authentication approved/verified.
