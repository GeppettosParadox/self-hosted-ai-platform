# Lightweight MCP management gateway — proposal

Date: 2026-12-31. Status: proposed; not deployed, not security-certified, no connectivity or throughput results yet.

## Purpose
Provide an independently maintained, local-first management access path for supported AI clients. Reduce dependency on third-party remote-management service allowances without attempting to reproduce an entire management platform. Keep existing inference, research and security boundaries intact. No GPU inference resources are required by the gateway itself.

## Decision gate M0: verify access before building
1. Check supported ChatGPT custom MCP connection options and account/workspace eligibility (including any applicable fees, usage and workspace requirements). Prefer a supported private outbound tunnel or an authorized connected development host; do not expose an administrative service to the public internet.
2. Evaluate existing authorized remote-development/SSH access as an interim path; no new credentials, firewall rules or privilege changes during the audit.
3. Verify a loopback test MCP server and a single innocuous read-only tool end to end. Use the official TypeScript SDK and pin compatible protocol/SDK versions. If private connection is unavailable, record the blocker and retain the existing authorized route.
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

Next action: run M0 in the server maintenance workstream, then decide whether the lightweight gateway is necessary. Record only non-sensitive, evidence-backed findings in this public repository.

## Plan and surface feasibility (documentary review, 2026-12-31)
The current ChatGPT Help Center article on custom MCP server connections lists Business and Enterprise/Edu for full web custom connections. The Codex individual-plan comparison separately lists MCP as available on Plus, and its MCP configuration guide documents local stdio and remote connections. These are distinct surfaces; an installed marketplace plugin does not establish permission to create a private web connector. Secure MCP Tunnel permissions and platform organization/workspace association are also separate; tunnel access does not grant custom web connector eligibility. No account-specific UI or end-to-end connection has been verified.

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

## Connectivity checkpoint and future client interoperability (2026-12-31)
Owner observed the custom MCP creation dialog and both server URL and tunnel options in the web UI. This is evidence of interface visibility only; tunnel creation permission, account billing implications and successful MCP invocation remain unverified. Existing authorized Windows desktop access is online; OpenSSH is available and a TCP reachability check to the designated private AI host's SSH port succeeded. No user-specific SSH host configuration was found on the desktop; known-hosts file exists, but no SSH authentication or remote execution was attempted. No deployment or security configuration changed. Private addresses and identities intentionally omitted.

Immediate path: verify an existing authorized least-privilege SSH identity and host key, then perform a harmless read-only command. Do not request passwords/keys in chat, create new accounts, add keys or broaden permissions automatically. If this path meets the need, defer gateway deployment. If not, verify the private tunnel and one synthetic tool before further development.

Future: consider additional compatible MCP clients, including Gemini-based developer tools and Xyla itself. Client compatibility, transport, authentication, policy and plan support must be evaluated separately; no Gemini integration has been tested or promised. Use explicit client identities and independent scopes, avoid cross-client credential reuse or automatic data sharing. The gateway remains optional, and shared artifacts/approved contracts can support collaboration even without shared live tool access. No requirement to integrate a second provider in V0.
