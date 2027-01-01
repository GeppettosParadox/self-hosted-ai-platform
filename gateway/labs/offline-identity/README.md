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


## Consolidated disposable gateway / actual Authelia acceptance media (2027-01-01 Pacific)

The Windows acquisition staging directory contains a final ISO, **xyla-gateway-integration-20270101.iso** (36,036,608 bytes), SHA-256 `7d42e207f6c8477624b947b9958ff6127d0bb393bcbd4aa51c4b3d32da3d28fc`. It is the five-file read-only image verified by independent roundtrip extraction (5/5). Do not upload any superseded image. This contains the pinned Node 24.24.0 Linux x64 glibc archive, original signed release checksum, verified plaintext checksum, vendor keyring, and offline gateway runtime tar. Signed checksum verified with the independently listed primary Node release key `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356` ([pinned release](https://github.com/nodejs/node/blob/v24.24.0/README.md#release-keys)). The downloaded archive matches signed SHA-256; extracted Node member ELF machine 62, interpreter /lib64/ld-linux-x86-64.so.2, SHA-256 `33a44002e9325102d5c6b62ded489d780fa5de598991538bc3c83187718ce48f`, size 126,954,960. Guest ABI and runtime checks still required. No global installation or npm access in guest. Runtime closure installed from local npm cache with --offline --omit=dev --ignore-scripts, 98 packages, no native .node files or reparse points. SDK dependencies and typecheck/default tests were separately verified in staging. The archive includes runtime-only deps and no secrets.

Precondition: owner has the post-IdP snapshot, VM 101 is running as xyla-admin, no NIC, no routes, port 9091 unoccupied, current optical media unmounted. Only change the CD/DVD image on VM 101. Upload from Downloads to existing ISO storage, not another guest. Attach this one ISO. Use xterm.js guest console, not pve root shell. Mount read-only with nosuid,nodev,noexec. Independently check the media files and extract into a private disposable home directory; never run from the optical device. The following is the single acceptance block **after attaching** the ISO:

```bash
(
set -euo pipefail
[[ $(hostname) == xyla-identity-lab && $(id -u) != 0 ]]
[[ $(ip -br link | awk '{print $1}') == lo ]]
[[ -z $(ip route) && -z $(ip -6 route) ]]
sudo mkdir -p /mnt/xyla-gateway
sudo mount -o ro,nosuid,nodev,noexec /dev/sr0 /mnt/xyla-gateway
cd /mnt/xyla-gateway
sha256sum -c <<'HASHES'
2af08e946cb755be3337b0db6723ce2d27126809902124b7aad5b882ea10e0e4  gateway.tar.gz
e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17  node-v24.24.0-linux-x64.tar.xz
1a27df3b391ebb75841536d27cc649c2baca2b8ad6588eb035b42e492c7bfab7  nodejs-keyring.kbx
c72c1756262c6a8e044c73da5773727c8a693a5d30122216afd2e13ffee52e18  SHASUMS256.txt.asc
b32739fdcdf461db1b6a446350f9fbc8fe147e65bc38976015c6553181de21cb  SHASUMS256.verified.txt
HASHES
umask 077
work=$(mktemp -d "$HOME/xyla-gateway-check.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
tar -xzf gateway.tar.gz -C "$work" --no-same-owner --no-same-permissions
if command -v xz >/dev/null; then
  tar -xJf node-v24.24.0-linux-x64.tar.xz -C "$work" --strip-components=2 --no-same-owner --no-same-permissions node-v24.24.0-linux-x64/bin/node
else
  python3 - "$work/node" <<'PY'
import tarfile, shutil, sys
with tarfile.open("node-v24.24.0-linux-x64.tar.xz","r:xz") as t:
    m=t.getmember("node-v24.24.0-linux-x64/bin/node")
    assert m.isfile() and m.size==126954960
    with t.extractfile(m) as src, open(sys.argv[1],"xb") as dst:
        shutil.copyfileobj(src,dst)
PY
fi
printf '%s  %s\n' '33a44002e9325102d5c6b62ded489d780fa5de598991538bc3c83187718ce48f' "$work/node" | sha256sum -c -
chmod 700 "$work/node"
/lib64/ld-linux-x86-64.so.2 --list "$work/node"
timeout -k 15s 180s python3 "$work/runtime-gateway/labs/offline-identity/run-authelia-gateway-lab.py" --node "$work/node"
)
```

The runner generates a new temporary synthetic issuer configuration, users, CA/key and confidential credential; never changes the existing base fixture or enables networking. Verifies an independent signed bootstrap ID token (not the bearer under test), obtains actual scoped health and separately issued wrong-client/subject/scope and unbound tokens, revokes one, passes only ephemeral inputs through a private stdin pipe to the permission-restricted Node SDK runner, tests actual loopback MCP health and no extra tools, denies the negative set and naturally expired bearer, stops both processes and deletes temporary secrets. Reports sanitized checkpoint labels only. A direct public-client introspection observation is informational and **may expose a provider boundary gap**; even if denied, confidential-only network/proxy ingress isolation still needs independent testing. This is not an HTTPS public MCP resource or OAuth metadata trial: the transport is an ephemeral loopback HTTP SDK fixture with the exact separately bound synthetic resource checked by the verifier. Wrong issuer and adversarial claim shape currently tested with simulated responses, not a second real issuer. Current expected candidate format/config remains unverified until actual guest execution. If any stage fails, stop and report the named checkpoint; do not disable TLS, change scope or add networking. Temporary directory cleanup is best effort on timeout/normal interruption, not secure erasure. Existing provider state and previous snapshots must remain intact.

Prior validation: 54/54 default SDK tests, TypeScript typecheck, separate HTTPS suite including actual SDK with simulated HTTPS issuer 9/9 tests/subtests, and 3/3 Python runner tests (simulated flow, callback refusal, independently signed ID token/negative signature and origin). Windows Node 24.22.1 used for desktop tests only and not selected as the guest runtime. No live provider interoperability or production readiness claimed.
