# Offline Ubuntu APT planning (metadata only)

This optional disposable-lab procedure requires an Ubuntu 26.04 amd64 guest with no NIC, existing stock Ubuntu archive keyring, current UTC clock, and existing read-only optical transfer. It is not a patch installer. Do not execute Authelia yet.

## Acquisition contract

1. On an existing trusted connected acquisition machine, obtain original `InRelease` from official Ubuntu archive (`resolute`, `resolute-updates`, `resolute-backports`) and security archive (`resolute-security`). Verify using the [official Ubuntu archive keyring and documented fingerprint](https://documentation.ubuntu.com/security/software-integrity/image-verification/) **F6ECB3762474EDA9D21B7022871920D1991BC93C** in an isolated GPG environment. Require successful signature verification and matching signer, preserve original signed bytes. Cross-check dates against the guest clock; base release fixed, changing pockets max age 48 hours for this trial.
2. Parse the signed SHA256 section, select exactly the four `main/restricted/universe/multiverse/binary-amd64/Packages.xz` entries per suite. This target's signed release lists had no separate binary-all Packages.xz entries; packages of architecture all are included in amd64 indexes. If archive format changes, stop and review. Fetch using official by-hash/SHA256 URLs, verify exact signed sizes/digests before placement at `repo/dists/<suite>/<component>/binary-amd64/Packages.xz`. Preserve each original `InRelease` at `repo/dists/<suite>/InRelease`. Do not re-sign or generate replacement release metadata. No loose deb installation.
3. Create read-only ISO containing the 20 metadata files and exact `plan.sh` (this directory's `plan-offline-apt.sh` copied byte-for-byte). Re-extract independently and compare count and hashes. Initial build used existing Windows IMAPI2FS and tar.exe, no extra software. ISO container hash varies between builds.
4. Unmount previous optical disk before attaching new ISO to lab's existing CD/DVD device. No NIC, passthrough, autostart or host security changes. Mount using `sudo mount -o ro,nosuid,nodev,noexec /dev/sr0 /mnt/xyla-updates` after creating mountpoint. Verify script SHA256 against independent record. Run only as non-root lab user: `bash /mnt/xyla-updates/plan.sh`. Script fails closed for missing mount flags or wrong architecture/suite, uses original guest archive keyring, fresh private APT lists/cache, explicit local sources and 48-hour maximum validity for mutable pockets, no package removals, no global config writes. It updates only its private metadata, simulates and prints package acquisition URIs; **does not install**. Syntax checked only; actual guest execution and native APT behavior pending. Check any warnings/errors and keep output private. If no URIs appear despite upgrades proposed, stop and inspect rather than assuming completion.
5. Review selected package actions/holds, sizes and URIs; collect exact package filenames from the private plan and match SHA256 and size against authenticated indexes before downloading. Reproduce same signed metadata in payload ISO; verify with native APT in guest before installation. Separate rollback and post-update guest reboot/health validation required. If metadata expires or dependency resolution is incomplete, refresh and re-plan. No security verification bypass.

## Initial checkpoint

- Original upstream signatures: 4/4.
- Index size/hash: 16/16; compressed total 22,965,824 bytes.
- ISO independent extraction: 21/21 files, 23,748,608 bytes.
- ISO SHA256: `33937d136fd218abe3c9245a3d8ce1f5d9e1213b2e9a37a8476cd8c25c768b7e`
- Planner SHA256: `a9417a3efbda52111b817161b502a139a5b9f31a33359d6ff5e2ee762ce6eebf`

Ubuntu's [archive verification guidance](https://documentation.ubuntu.com/security/software-integrity/archive-verification/) is authoritative for the trust chain. This is a disposable lab procedure, not production certification.
