# Xyla identity deployment qualification plan (guest allocation approved; not deployed)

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

Preferred trial: a separate disposable Linux guest on the existing virtualized host, with no GPU or host device passthrough. Owner-approved ceilings for one disposable guest, not actual allocations: 2 vCPU, 4 GiB RAM, 20 GiB virtual disk, no elevated host privileges; no production placement until VM storage, actual baseline, thermal safeguards, guest isolation and resource contention are verified. The [Keycloak sizing guide](https://www.keycloak.org/high-availability/concepts-memory-and-cpu-sizing) is reference evidence that runtime overhead is nonzero; these ceilings are **not** a measured Keycloak sizing recommendation. Benchmark resident memory, CPU, disk, startup and request latency inside the guest before selecting a provider. Stop if hardware monitoring reports unsafe conditions or inference is affected. No GPU workload is required. Existing desktop remains a development fixture only; no hypervisor management command was confirmed there.

Keycloak remains a candidate with documented introspection and native RFC 8707 resource handling marked experimental; do not enable that feature in a production system or select it by default. Logto and authentik were evaluated from documentation, not live. Compare actual versions, licensing, stable resource binding, introspection/revocation, exact issuer metadata, S256 PKCE, predefined client mode, MFA, patching, backup/restore and minimum deployment dependencies. Prefer established supported user authentication over building a custom login service. Reject candidates that require mandatory paid features, experimental controls as a production trust anchor, weakened TLS, wildcard callbacks or broad cross-resource tokens. The opt-in library lab provides interoperability evidence, not a deployable choice.

## Approval and acceptance sequence

| Gate | Required evidence | State |
|---|---|---|
| Design and local protocol | Independent loopback HTTPS trust/hostname negative tests, PKCE/resource binding/introspection/revocation | Local lab verified; simulated users only |
| Guest allocation | Owner approval of exact guest, CPU/RAM/storage caps, no GPU, existing storage and network inventory, rollback snapshot/disposal; authorized guest access | Owner provisioned and booted capped guest; baseline guest resource and network checks passed; retained installer checksum matched signed Canonical digest; patch freshness and broader isolation pending |
| Provider qualification | Pinned free supported provider in disposable guest, genuine owner login test, no public route, runtime/OS resource and boundary checks, actual claims and token negative tests | Pending |
| Private gateway route | Separate unprivileged runtime, read-only code, no host/device access, deny arbitrary egress, bounded allowed tunnel + issuer connectivity, kill/restart and negative probes | Pending |
| Identity HTTPS route | Exact trusted hostname/certificate and limited endpoint allowlist, only approved browser/issuer routes, no admin UI exposure; owner approves exact DNS/firewall/proxy changes before execution | Pending |
| Remote trial | Existing connector OAuth metadata/issuer linking, real owner consent, scoped fictional health, denied wrong/expired/revoked bearer, stop and recovery | Pending |
| Live projection | Independent M4 acceptance and owner-approved read-only field scope, no writes or host admin | Blocked |

### Rollback

Stop only trial identity and gateway/tunnel processes, revoke trial OAuth client and grants, verify remote failure, remove trial route only after owner approval; do not stop inference, host monitoring or change GPU controls. Dispose of the isolated guest after saving sanitized evidence and permission if required; no real private keys or telemetry in GitHub. Old runtime key expiration remains separately tracked.

### Explicitly not approved

Creating additional guests or enabling broader management API access, provisioning public DNS or HTTPS proxy routes, modifying firewall/NAT, exposing identity/management pages, enrolling a real OAuth client, changing real secrets, replacing the existing tunnel mode, or enabling live resource projection. Evaluate locally first; direct operator approval and capability are required for these consequential actions.

## Owner-approved guest and preflight checkpoint (2026-12-31 Pacific)

Owner approved one disposable Linux VM with 2 vCPU, 4 GiB RAM, 20 GiB virtual disk, no GPU or host passthrough, no public networking, no paid services and no changes to host security controls. Approval is allocation-specific, not a grant of new management authority. Read-only preflight confirmed an existing Linux installer ISO is listed and point-in-time memory and the installer filesystem have headroom relative to the proposed limits; the actual VM-capable datastore, ISO integrity, sustained resource/thermal baseline and isolation are not verified. Management browser navigation failed certificate validation and access policy prevented further inspection. The active host command allowlist lacks VM-management commands. No bypass of the browser restriction or command policy, no paid slot change, no VM created, started or installed. Raw telemetry remains private.

Owner-side provisioning handoff: use the existing authenticated hypervisor UI; confirm an unused VM ID, suitable VM-capable datastore and physical free capacity, verified installer, and current hardware health. Create only the new capped guest; omit network adapter, passthrough and automatic boot. If any check fails, stop. Review the resulting hardware configuration and provide the VM ID and status (no passwords or keys). Do not attach a production bridge, change firewall/DNS, enroll real credentials or enable an identity route. Guest installation/provider qualification and isolated guest execution access remain outstanding. 

## Owner-created guest checkpoint (2026-12-31 Pacific)

The owner created the dedicated lab VM through the existing local Proxmox UI. Read-only inspection of the guest configuration confirmed one socket, two cores, 4096 MiB memory, one 20 GiB virtual disk on VM-capable storage, attached Linux installer media, no configured network interface or passthrough devices, and no configured start-on-boot. The guest PID file was absent, consistent with a stopped guest; confirm actual status in the operator UI before boot. This confirms the configuration, not physical storage headroom, sustained health, media provenance/integrity, hypervisor isolation, actual OS installation, or provider qualification. No new permissions granted or host settings changed. Owner to confirm installer checksum/provenance and current health/capacity, then start only the lab guest with its NIC absent and install a minimal Linux OS via local console. Do not enter or share production credentials. No network route or real identity enrollment authorized. Configuration identifiers and raw host telemetry intentionally omitted.

## Offline OS baseline (2026-12-31 Pacific)

Owner console evidence shows Ubuntu Server 26.04.1 LTS minimized, a successful local non-root account login, ext4 root on the sole virtual disk, two visible logical CPUs, sufficient guest-visible memory for baseline boot and remaining free filesystem space. Read-only guest commands showed only IPv4/IPv6 loopback interfaces, empty IPv4 routing output, and only loopback DNS TCP listeners (no SSH TCP listener observed). These are point-in-time checks, not independent adversarial hypervisor isolation, IPv6 routing, UDP listener or future-state certification. No host firewall or network settings changed. Two diagnostic typing errors (hostname with argument refused; disk command missing whitespace) were corrected or superseded by observed shell prompt and successful filesystem output; no privileged hostname change occurred. Guest installed offline and booted; package freshness, ISO provenance/checksum, sustained capacity and actual provider qualification remain unverified. No passwords, key fingerprints or raw telemetry retained here.

Next: keep the NIC absent. Prefer verified, pinned offline installation media for a supported identity candidate and signed OS security updates, transferred using an owner-controlled read-only virtual optical medium. Qualify provenance and dependency footprint outside the guest before installation; do not assume preinstalled tools or network access. A separate reviewed isolated ingress/egress or remote execution design is needed if offline preparation is insufficient; no new permissions, route, or credentials are implied by successful boot. No real users or production credentials until security acceptance. Preserve a clean baseline before provider installation, subject to verified datastore capacity. 

## Signed offline candidate staged (2026-12-31 Pacific)

Authelia v4.39.28 standalone Linux amd64 musl is the next evaluation candidate, not a production selection. Official release metadata and vendor documentation show a standalone artifact, local SQLite and resource indicator fixes in v4.39.23, documented introspection and revocation. The release archive and public checksum/signature files were downloaded on the authorized desktop; all three SHA-256 digests matched pinned release metadata. Using an isolated GPG home and vendor key checked against documented primary and signing subkey fingerprints, detached checksum signature and unique archive checksum matched. No candidate software executed. Read-only optical image made with existing Windows IMAPI2FS, independently extracted using existing tar.exe and all six files matched pre-image hashes. The pinned verifier/manifest and acquisition/reproduction steps are in [offline identity lab](../gateway/labs/offline-identity/README.md). Owner action is now attaching the verified image to the existing lab CD/DVD device using existing ISO storage after capacity check; no new network, security settings, guest or paid service. Media verification inside guest and runtime qualification remain pending; OS installer provenance/update freshness and provider advisory checks remain prerequisites to execution. No provider selected for production and no changes to gateway runtime or Unified Development core.


## Installed-from media integrity comparison (2026-12-31 Pacific)

Owner-operated read-only SHA-256 check in the hypervisor host shell returned `cc8a95cde20f6ced61a322420de00f10cc3c90ced545daa46cb9c1a117f1d927` for the retained Ubuntu 26.04.1 live-server amd64 installer, as shown in the owner console screenshot. This exactly matches the previously independently verified signed Canonical checksum. Media comparison passed (1/1, owner-observed output reviewed); it does not attest the installed filesystem or OS security-update currency. The earlier attempted check inside the guest returned file not found; corrected by using the host shell, without expanded privileges or host changes. No provider execution. Next: read-only guest utility inventory, current IPv4/IPv6 interface/route and listener verification, package/update readiness, and repeat full pinned candidate verification if needed. Keep NIC absent and staged candidate non-executable; remaining execution gates unchanged. No raw private telemetry or credentials published. Total elapsed effort not measured.


## Guest utility and route preflight (2026-12-31 Pacific)

Owner console output reviewed: all five requested existing utility paths were returned (python3, tar, openssl, gpg, curl; 5/5 discovery checks). Interface inventory showed loopback only; neither IPv4 nor IPv6 main route listing printed any entry (2/2 empty route listings observed). No installation, candidate execution, network change or elevated command required. These checks are point-in-time owner-operated evidence, not proof of independent isolation, package currency or runtime compatibility. Next check TCP/UDP listeners, cached APT metadata and optical mount status; fresh signed package/security evidence and pinned bundle verification remain prerequisites to candidate execution. No new protocol test results claimed. Overall engineering effort not instrumented.


## Guest listener, optical mount and package-cache preflight (2026-12-31 Pacific)

Owner console evidence reviewed: all displayed TCP and UDP local sockets were bound to loopback (DNS and time service ports; no non-loopback listener observed). Optical mount is ISO9660 with ro,nosuid,nodev,noexec as required. APT lists contain release/update/security metadata with displayed file timestamps from April/August 2026; freshness is not established and update/security lists appear stale relative to the date. File timestamps alone cannot prove signature validity, actual published dates, or current installed vulnerability status. No network, installation, candidate execution or privileges changed. Full four-file bundle verifier output still pending; repeat while media remains mounted after confirming pinned script/manifest as previously observed. Keep execution gated pending signed security-update evidence and remaining qualification. No raw private telemetry or credentials published. Elapsed engineering effort not instrumented.


## Guest bundle pass and offline OS update preparation (2026-12-31 Pacific)

Owner serial-console screenshot shows the pinned manifest argument and `VERIFIED: 4 file(s); integrity only, not vendor trust or installation` after running the previously pinned optical verifier. Guest bundle integrity passed 4/4 (owner-operated evidence); prior independent vendor signature and desktop verification remain separate. This does not attest the extracted executable bytes, installed OS or package freshness; no candidate execution. Existing Windows acquisition environment inventory showed Docker CLI present but its WSL distributions stopped, and no ordinary Linux WSL distribution listed. No Docker/WSL service started or installed. Prefer a narrow offline update workflow using native APT with original Canonical-signed InRelease/index/package hashes preserved, transported by the existing read-only optical mechanism; evaluate apt-offline only if already available and version-appropriate, otherwise use APT with temporary explicit file repository sources. See [Ubuntu archive security verification](https://documentation.ubuntu.com/security/software-integrity/archive-verification/) and [apt-offline workflow](https://manpages.ubuntu.com/manpages/noble/man8/apt-offline.8.html) (reference older release, not confirmation of target version). Require guest UTC clock, exact configured Ubuntu suites/components/architecture and existing archive keyring, fresh signed release metadata, hash-verified indexes and complete APT-resolved package closure, simulated upgrade review, sufficient storage, rollback plan, successful authenticated upgrade and post-reboot recheck; never disable expiry/signature checks, add trust keys, use trusted=yes, or install unverified loose debs. No package downloads or changes yet, no network adapter, additional guest, privileges or new paid service. Runtime qualification remains gated, actual overall effort not instrumented.
