# Offline identity candidate qualification (not deployment)

This separate, Linux-only Python 3 standard-library verifier checks a flat,
owner-controlled bundle against an externally recorded SHA-256 manifest digest.
It does not fetch files, extract archives, run the candidate, install packages,
alter networking, create credentials, or establish software provenance.
Keep the directory on read-only optical media or a trusted, quiescent staging
directory. Do not use it to verify concurrently mutable or attacker-controlled
filesystem trees; mount and ancestor trust are prerequisites. A digest supplied
by the same untrusted media is insufficient. Only regular files are accepted;
the directory must contain exactly the manifest and its listed payloads.

## Reproduce synthetic acceptance

```sh
cd gateway/labs/offline-identity
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v
```

## Candidate to qualify, not selected for production

Authelia v4.39.28 Linux amd64 musl standalone release is a staged evaluation
candidate only. Its [SQLite storage](https://www.authelia.com/configuration/storage/sqlite/)
and [OIDC introspection and revocation endpoints](https://www.authelia.com/integration/openid-connect/introduction/)
fit the initial scope. [v4.39.23 release](https://github.com/authelia/authelia/releases/tag/v4.39.23)
records fixes for resource indicator grants and matching. The current candidate
must prove those flows and exact audience/issuer/client/subject/scope constraints
with negative tests; documentation does not prove compatibility or security.
No Java, container engine, database server or paid provider has been installed.

Screening: [Keycloak's resource indicators remain experimental](https://www.keycloak.org/securing-apps/mcp-authz-server);
[Logto's minimum recommended resources](https://docs.logto.io/logto-oss/get-started-with-oss)
exceed the guest ceiling, and its [introspection supports opaque tokens, not resource JWTs](https://docs.logto.io/concepts/opaque-token).
[authentik RFC 8707 PR](https://github.com/goauthentik/authentik/pull/27855)
and [ZITADEL RFC 8707 PR](https://github.com/zitadel/zitadel/pull/13349)
were open at the checkpoint. This is not an exhaustive market comparison.

## Reproduce source verification and staging

Use an existing trusted acquisition machine and a new empty directory. Obtain the
archive, checksums.sha256, and checksums.sha256.sig from the pinned
[release](https://github.com/authelia/authelia/releases/tag/v4.39.28);
get the public security key from the [vendor](https://www.authelia.com/keys/authelia-security.gpg).
The committed candidate manifest records the observed size/hash for each.
Verify all digests against those pins, using SHA-256. Follow the vendor's
[artifact signing procedure](https://www.authelia.com/overview/security/artifact-signing-and-provenance/)
in an isolated GPG home (do not change the system keyring). Independently check
the published primary fingerprint 192085915BD608A458AC58DCE461FA1531286EEA
and signing subkey C387CC1B5FFC25E55F75F3E6A228F3BD04CC9652.
Require successful detached signature validation of checksums.sha256 with that
signer and a unique signed checksum entry matching the archive hash.
Do not execute the archive, install global software or continue after any
mismatch. The public key is not a private credential.

Place only the four release/key files plus manifest.json (exact bytes of
candidate-manifest-v4.39.28.json) in a directory named bundle. Place the
verified verify_bundle.py alongside the bundle directory. Build a read-only
ISO with ISO9660 and Joliet names using an existing image creator. The initial
Windows staging used the built-in IMAPI2FS image stream, then independently
listed and extracted using the existing tar.exe and checked SHA-256 of every
file against the pre-image staging tree. ISO container bytes may vary between
builds; record each actual ISO hash separately. No vendor binary executed.

## Checkpoint pins for the staged optical image

- Manifest SHA-256: `80eb3dd1a84370b513ed69f3f33fba6588f9bdfffb4e063e846e5f5d8a377d78`
- Verifier SHA-256: `29982c7916f62935c82b973823c53b2e03cb4c8505ba3bbee8b94b75300f478a`
- Staged ISO SHA-256: `6b06a1c155e4509e6b876c03a443f4bd005c5d9cf8fc594aa688609dc048b32f`
- ISO size: 21,229,568 bytes

Owner action: upload only the staged optical image to existing ISO storage,
after capacity check; attach it to the existing disposable lab VM's CD/DVD
device, not to other guests. Do not add a NIC or change autostart or boot order.
Once confirmed, mount inside the guest read-only with nosuid,nodev,noexec.
Verify the script and manifest hashes against the independently recorded pins
before running anything from the media. With the mounted optical root at
/mnt/xyla-lab and existing Python 3:

```sh
sha256sum /mnt/xyla-lab/verify_bundle.py /mnt/xyla-lab/bundle/manifest.json
python3 /mnt/xyla-lab/verify_bundle.py /mnt/xyla-lab/bundle --manifest-sha256 80eb3dd1a84370b513ed69f3f33fba6588f9bdfffb4e063e846e5f5d8a377d78
```

Verification is integrity only; OS installer provenance, security update
freshness, current advisory review, runtime dependencies, storage headroom,
guest isolation and actual candidate behavior remain gates. Do not extract or
execute the provider until those are addressed. No production login or
credentials, no host changes, no real gateway route.


## Guest bundle pass and offline OS update preparation (2026-12-31 Pacific)

Owner serial-console screenshot shows the pinned manifest argument and `VERIFIED: 4 file(s); integrity only, not vendor trust or installation` after running the previously pinned optical verifier. Guest bundle integrity passed 4/4 (owner-operated evidence); prior independent vendor signature and desktop verification remain separate. This does not attest the extracted executable bytes, installed OS or package freshness; no candidate execution. Existing Windows acquisition environment inventory showed Docker CLI present but its WSL distributions stopped, and no ordinary Linux WSL distribution listed. No Docker/WSL service started or installed. Prefer a narrow offline update workflow using native APT with original Canonical-signed InRelease/index/package hashes preserved, transported by the existing read-only optical mechanism; evaluate apt-offline only if already available and version-appropriate, otherwise use APT with temporary explicit file repository sources. See [Ubuntu archive security verification](https://documentation.ubuntu.com/security/software-integrity/archive-verification/) and [apt-offline workflow](https://manpages.ubuntu.com/manpages/noble/man8/apt-offline.8.html) (reference older release, not confirmation of target version). Require guest UTC clock, exact configured Ubuntu suites/components/architecture and existing archive keyring, fresh signed release metadata, hash-verified indexes and complete APT-resolved package closure, simulated upgrade review, sufficient storage, rollback plan, successful authenticated upgrade and post-reboot recheck; never disable expiry/signature checks, add trust keys, use trusted=yes, or install unverified loose debs. No package downloads or changes yet, no network adapter, additional guest, privileges or new paid service. Runtime qualification remains gated, actual overall effort not instrumented.


## Runtime ABI mismatch and signed glibc replacement (2027-01-01 Pacific)

Initial non-root build-info attempt with the verified musl executable failed with ENOENT. The file was present and independently hashed; desktop read-only ELF inspection returned machine 62 (x86-64) and PT_INTERP /lib/ld-musl-x86_64.so.1. Owner confirmed the interpreter is absent, GNU glibc 2.43 and the standard glibc interpreter are present, and restored the musl binary to mode 0600. No provider service ran. Root cause: acquisition did not qualify the executable ABI before media transfer. Corrective decision: select the same signed Authelia release's glibc variant for this Ubuntu lab, not install another libc, not alter OS security or select a production provider.

Existing public key and release checksum signature were reverified with pinned primary and signing subkey. First gpgv invocation failed Windows keyring-path handling; relative path from the existing trust directory resolved it without changing keys. Downloaded and matched 3/3 signed SHA256 pins: glibc archive `e8ad9ff965cbf3b93138945e13cb4b7874c999c254772b2bb77952863177699c` (21,115,218 bytes), CycloneDX `14c88fb0d58e36ae506f1dd03520baee0de2cc7d58cceb1f3c5e509bae07cc97` and SPDX `00b771b0ad5cc1e8f7216f7f66380f9a30e941f3a404fcf1f48362b26bbb4ae7` (89 listed components/packages each, vulnerability review still pending, not proof of absence). Download + signature success process reported 8.31 s, exit 0. Read-only ELF inspection: interpreter /lib64/ld-linux-x86-64.so.2, DT_NEEDED libresolv.so.2, libpthread.so.0, libdl.so.2, libc.so.6. Dynamic string table includes GLIBC version names up to 2.28; guest runtime compatibility remains subject to loader and build-info test. Archive members authelia SHA256 `630eb1abb0dfb41d645eb6e633b7052b2d90b96bb83e7f2e9e63246ac07fec8b` (63,425,984 bytes), config.template.yml SHA256 `78a664ecb0a5b18e6f248b149595621da68b3e56a086255bd944f7eb7cfa71a3` (71,922 bytes). Built single-archive ISO using built-in Windows IMAPI2FS and independently extracted using tar.exe, 1/1 match. ISO SHA256 `7cb4c0b62e98d60ff889a3bca524b70dde5954dbdb4da8eaab5b2904ed6544fe`, 21,168,128 bytes. No new desktop tools, no guest changes during acquisition, no provider execution. Expected additional one small optical transfer due to compatibility correction; total engineering time not instrumented. Next: owner verifies signed archive pin on read-only guest media, extracts only pinned members into separate private directory, checks loader dependencies and runs timed non-root build-info. No real credentials, production session or public routes.


## Candidate gateway HTTPS authorization adapter (not deployed)

From a disposable Linux checkout with Node 24, existing OpenSSL, and **no provider or other process listening on 127.0.0.1:9091**, run:

```sh
cd gateway
node --test test/authelia-lab-policy.test.ts labs/offline-identity/authelia-lab-grant.test.ts
```

This opt-in test generates disposable CA and leaf keys in a temporary directory and deletes them on completion. It uses only loopback and fictional data. Do not run it against the real lab issuer or on a host running services on that port. The existing default SDK test command does not run the fixed-port OpenSSL test. The new shared-contract `AutheliaLabGrant` only connects to 127.0.0.1:9091, the exact Authelia introspection route, with the pinned synthetic hostname and locally supplied lab CA. It requires a separately enrolled synthetic subject and separately generated 48-character confidential introspection credential. Do not use real credentials or caller-supplied CA/subject; the trusted lab runner must verify those inputs independently. The adapter uses TLS hostname/certificate validation, no redirects, no positive caching, one-second total deadline, at most four pending requests, 4 KiB response bound and rejection of duplicate response headers/root JSON member names. It grants only synthetic health when the dedicated policy accepts freshly retrieved claims. It has no executable service entry point and is not yet wired to an actual Authelia issuer or SDK integration test. The live provider's response, token family and dedicated scope remain acceptance gates. No production or remote exposure is authorized.
