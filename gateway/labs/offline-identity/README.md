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
