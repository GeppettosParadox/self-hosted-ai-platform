#!/usr/bin/env bash
# Disposable loopback-only Authelia fixture: no root, system trust, DNS or network changes.
set -euo pipefail
umask 077
ulimit -c 0
[[ $(id -u) != 0 ]]
cd "$HOME/xyla-idp-glibc-lab"
printf '%s  authelia\n' '630eb1abb0dfb41d645eb6e633b7052b2d90b96bb83e7f2e9e63246ac07fec8b' | sha256sum -c -
[[ $(ip -br link | awk '{print $1}') == lo ]]
[[ -z $(ip route) && -z $(ip -6 route) ]]
[[ -z $(ss -H -lnt 'sport = :9091') ]]
bin="$PWD/authelia"
mkdir -m 700 fixture
cd fixture
d="$PWD"
host=auth.xyla.example.com
issuer="https://$host:9091"

# All generated secret material stays under this private directory.
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -sha256 \
  -subj '/CN=Xyla disposable lab CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout ca.key -out ca.crt > tls-build.log 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$host" \
  -keyout tls.key -out tls.csr >> tls-build.log 2>&1
printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$host" > tls.ext
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 7 -sha256 -extfile tls.ext -out tls.crt >> tls-build.log 2>&1
openssl verify -CAfile ca.crt -verify_hostname "$host" tls.crt
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out oidc.key >> tls-build.log 2>&1

timeout -k 5s 60s env -i HOME="$d" PATH=/usr/bin:/bin "$bin" \
  crypto hash generate argon2 --random --random.length 48 --random.charset alphanumeric > fixture-credential.txt
digest=$(grep -oE '\$argon2id\$[^[:space:]]+' fixture-credential.txt)
[[ "$digest" != *$'\n'* && "$digest" == '$argon2id$'* ]]
cat > users.yml <<EOF
users:
  lab-user:
    disabled: false
    displayname: 'Synthetic Lab User'
    password: '$digest'
    email: 'lab-user@example.com'
    groups: ['lab']
EOF

cat > config.yml <<EOF
server:
  address: 'tcp://127.0.0.1:9091/'
  tls:
    key: '$d/tls.key'
    certificate: '$d/tls.crt'
log:
  level: 'info'
authentication_backend:
  password_reset:
    disable: true
  file:
    path: '$d/users.yml'
access_control:
  default_policy: 'deny'
  rules:
    - domain: 'gateway.xyla.example.com'
      policy: 'one_factor'
session:
  secret: '$(openssl rand -hex 32)'
  cookies:
    - domain: 'xyla.example.com'
      authelia_url: '$issuer'
storage:
  encryption_key: '$(openssl rand -hex 32)'
  local:
    path: '$d/db.sqlite3'
notifier:
  filesystem:
    filename: '$d/notifications.txt'
identity_providers:
  oidc:
    hmac_secret: '$(openssl rand -hex 32)'
    enforce_pkce: 'always'
    enable_pkce_plain_challenge: false
    jwks:
      - algorithm: 'RS256'
        use: 'sig'
        key: |
EOF
sed 's/^/          /' oidc.key >> config.yml
cat >> config.yml <<'EOF'
    clients:
      - client_id: 'xyla-disposable-public-fixture'
        client_name: 'Xyla disposable fixture'
        public: true
        authorization_policy: 'one_factor'
        consent_mode: 'explicit'
        require_pkce: true
        pkce_challenge_method: 'S256'
        requested_audience_mode: 'explicit'
        audience: ['https://gateway.xyla.example.com/mcp']
        redirect_uris: ['https://client.xyla.example.com:9443/callback']
        scopes: ['openid', 'profile']
        grant_types: ['authorization_code']
        response_types: ['code']
        token_endpoint_auth_method: 'none'
EOF

timeout -k 5s 30s env -i HOME="$d" PATH=/usr/bin:/bin "$bin" config validate --config config.yml > validation.log 2>&1 || { echo 'Configuration validation failed; inspect private validation.log for sanitized errors.'; exit 1; }
echo 'CONFIG VALIDATION PASS'

timeout -k 5s 120s env -i HOME="$d" PATH=/usr/bin:/bin "$bin" --config config.yml > provider.log 2>&1 &
runner=$!
trap 'kill "$runner" 2>/dev/null || true; wait "$runner" 2>/dev/null || true' EXIT
ready=0
for i in $(seq 1 20); do
  if curl --noproxy '*' --resolve "$host:9091:127.0.0.1" --cacert ca.crt --max-time 3 -fsS "$issuer/api/health" > health.json 2>/dev/null; then ready=1; break; fi
  sleep 1
done
[[ "$ready" == 1 ]] || { echo 'Startup health check failed; inspect private provider.log for sanitized errors.'; exit 1; }
[[ $(ss -H -lnt 'sport = :9091' | awk '{print $4}') == 127.0.0.1:9091 ]]
curl --noproxy '*' --resolve "$host:9091:127.0.0.1" --cacert ca.crt --max-time 5 -fsS "$issuer/.well-known/openid-configuration" > discovery.json
python3 - "$issuer" <<'PY'
import json,sys
with open("discovery.json") as f:
    data=json.load(f)
assert data["issuer"] == sys.argv[1], "Unexpected issuer"
assert "S256" in data["code_challenge_methods_supported"], "Missing S256"
for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
    assert data[key].startswith(sys.argv[1]+"/"), f"Unexpected {key}"
print("OIDC DISCOVERY PASS")
PY
if curl --noproxy '*' --resolve 'wrong.xyla.example.com:9091:127.0.0.1' --cacert ca.crt --max-time 5 -fsS https://wrong.xyla.example.com:9091/api/health >/dev/null 2>&1; then
  echo 'Wrong-hostname TLS unexpectedly succeeded'; exit 1
else
  [[ $? == 60 ]]
fi
echo 'TLS HOSTNAME NEGATIVE PASS'
kill "$runner"; wait "$runner" 2>/dev/null || true
trap - EXIT
[[ -z $(ss -H -lnt 'sport = :9091') ]]
echo 'LOOPBACK STARTUP AND STOP PASS'
