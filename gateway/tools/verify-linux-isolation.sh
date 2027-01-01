#!/usr/bin/env bash
# Disposable, non-root, synthetic stdio acceptance only. Never mount production data.
set -euo pipefail
umask 077
if [[ $(uname -s) != Linux || $(id -u) == 0 ]]; then
  echo 'Requires an unprivileged Linux development runner.' >&2; exit 1
fi
for bin in node bwrap unshare timeout prlimit mktemp readlink; do
  command -v "$bin" >/dev/null || { echo "Missing existing prerequisite: $bin" >&2; exit 1; }
done
gateway=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
node=$(readlink -f "$(command -v node)")
[[ "$("$node" --version)" == v24.* && -d "$gateway/node_modules" && -d /usr/lib64 ]] || {
  echo 'Requires Node 24, locked dependencies, and a compatible Linux library layout.' >&2; exit 1;
}
# A private synthetic file and local TCP canary are outside the sandbox.
# Only our canary process and temporary directory are cleaned up.
scratch=$(mktemp -d)
canary_pid=''
cleanup() {
  if [[ -n "$canary_pid" ]]; then
    kill "$canary_pid" 2>/dev/null || true
    wait "$canary_pid" 2>/dev/null || true
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf 'synthetic-host-canary\n' > "$scratch/private-canary"
env -i "$node" -e '
  const s=require("node:http").createServer((_q,r)=>r.end("synthetic-canary"));
  s.listen(0,"127.0.0.1",()=>console.log(s.address().port));
' > "$scratch/port" &
canary_pid=$!
for ((i=0;i<50;i++)); do
  [[ -s "$scratch/port" ]] && break
  kill -0 "$canary_pid" 2>/dev/null || { echo 'Canary startup failed.' >&2; exit 1; }
  sleep 0.1
done
port=$(cat "$scratch/port")
[[ "$port" =~ ^[0-9]+$ && "$port" -ge 1 && "$port" -le 65535 ]]
# Verify the target is actually reachable from the parent before testing denial.
env -i "$node" -e '
  fetch("http://127.0.0.1:"+process.argv[1],{signal:AbortSignal.timeout(2000)})
    .then(async r=>{if(await r.text()!=="synthetic-canary")process.exit(1);})
    .catch(()=>process.exit(1));
' "$port"
netns=$(readlink /proc/self/ns/net)
pidns=$(readlink /proc/self/ns/pid)
# Outer unshare leaves the private network disconnected (no loopback configuration).
# Bubblewrap mounts a minimal read-only code/runtime view, drops capabilities,
# prevents nested user namespaces, and clears inherited environment. No fallback.
# Resource limits cover CPU, descriptor count, core dumps and elapsed time only.
XYLA_OS_PROBE_CANARY=synthetic timeout --kill-after=5s 60s \
  prlimit --cpu=30:30 --nofile=128:128 --core=0:0 -- \
  unshare --user --map-current-user --net \
  bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts \
    --disable-userns --cap-drop ALL --die-with-parent --new-session --clearenv \
    --ro-bind /usr/lib /usr/lib --ro-bind /usr/lib64 /usr/lib64 \
    --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --ro-bind "$node" /runtime/node \
    --ro-bind "$gateway/package.json" /fixture/package.json \
    --ro-bind "$gateway/src" /fixture/src \
    --ro-bind "$gateway/test" /fixture/test \
    --ro-bind "$gateway/node_modules" /fixture/node_modules \
    --ro-bind "$gateway/tools/isolated-runtime-probe.mjs" /fixture/isolated-runtime-probe.mjs \
    --proc /proc --dev /dev --tmpfs /tmp --remount-ro / \
    --setenv PATH /runtime --setenv HOME /nonexistent --setenv TMPDIR /tmp \
    --chdir /fixture /runtime/node /fixture/isolated-runtime-probe.mjs \
    "$scratch/private-canary" "$port" "$netns" "$pidns" "$(id -u)"
