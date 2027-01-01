#!/usr/bin/env bash
# Metadata-only, unprivileged APT resolution. Never install or refresh system lists.
set -euo pipefail
[ "$(id -u)" -ne 0 ] || { echo "Run as the ordinary lab user, not root." >&2; exit 1; }
[ "$(dpkg --print-architecture)" = amd64 ] || { echo "Unexpected architecture." >&2; exit 1; }
. /etc/os-release
[ "${VERSION_CODENAME:-}" = resolute ] || { echo "Unexpected Ubuntu suite." >&2; exit 1; }
media=/mnt/xyla-updates
opts=$(findmnt -n -o OPTIONS --mountpoint "$media")
for flag in ro nosuid nodev noexec; do
  case ",$opts," in *,"$flag",*) ;; *) echo "Missing mount flag: $flag" >&2; exit 1;; esac
done
[ -r "$media/repo/dists/resolute/InRelease" ]
[ -r /usr/share/keyrings/ubuntu-archive-keyring.gpg ]
umask 077
work=$(mktemp -d "$HOME/xyla-apt-plan.XXXXXXXX")
mkdir -p "$work/lists/partial" "$work/cache/archives/partial" "$work/empty"
: > "$work/empty.conf"
cat > "$work/offline.sources" <<'EOF'
Types: deb
URIs: file:/mnt/xyla-updates/repo
Suites: resolute
Components: main restricted universe multiverse
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Targets: Packages

Types: deb
URIs: file:/mnt/xyla-updates/repo
Suites: resolute-updates resolute-security resolute-backports
Components: main restricted universe multiverse
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Targets: Packages
Valid-Until-Max: 172800
EOF
cat > "$work/apt.conf" <<EOF
Dir::Etc::parts "$work/empty";
Dir::Etc::main "$work/empty.conf";
Dir::Etc::sourcelist "$work/offline.sources";
Dir::Etc::sourceparts "$work/empty";
Dir::State::status "/var/lib/dpkg/status";
Dir::State::extended_states "/var/lib/apt/extended_states";
Dir::State::lists "$work/lists";
Dir::Cache "$work/cache";
Dir::Cache::archives "$work/cache/archives";
Acquire::Languages "none";
Acquire::Check-Date "true";
Acquire::Check-Valid-Until "true";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
APT::Get::AllowUnauthenticated "false";
APT::Update::Error-Mode "any";
EOF
export APT_CONFIG="$work/apt.conf"
apt-get update 2>&1 | tee "$work/update.log"
apt-get -s --no-remove dist-upgrade > "$work/simulation.txt"
apt-get --assume-yes --no-remove --download-only --print-uris dist-upgrade > "$work/uris.txt"
echo "PLAN_ONLY: no packages installed"
echo "Private plan directory: $work"
grep -E '^[0-9]+ upgraded,' "$work/simulation.txt" || true
echo "Package acquisition entries:"
grep -c "^'" "$work/uris.txt" || true
echo "Inspect simulation.txt and uris.txt before acquisition."
