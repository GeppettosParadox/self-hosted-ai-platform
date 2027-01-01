#!/usr/bin/env python3
"""Guest-only disposable acceptance runner; never run against a live identity service."""
import argparse
import base64
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import resource
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse as url
import urllib.request as req

ISSUER = "https://auth.xyla.example.com:9091"
HOST = "auth.xyla.example.com"
CALLBACK = "https://client.xyla.example.com:9443/callback"
RESOURCE = "https://gateway.xyla.example.com/mcp"
CLIENT = "xyla-disposable-public-fixture"
OTHER_CLIENT = "xyla-other-public-fixture"
INSPECTOR = "xyla-introspection-fixture"
SCOPE = "xyla:health:read"
BIN_SHA = "630eb1abb0dfb41d645eb6e633b7052b2d90b96bb83e7f2e9e63246ac07fec8b"
REDIRECTS = (301, 302, 303, 307, 308)
stage = "preflight"


def require(condition):
    if not condition:
        raise RuntimeError("checkpoint failed")


def command(args, cwd, *, data=None, seconds=30):
    return subprocess.run(args, cwd=cwd, input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=seconds, check=True,
                          env={"HOME": str(cwd), "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}).stdout


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def preflight(binary, node):
    require(os.getuid() != 0 and sys.platform == "linux")
    require(binary.is_file() and digest(binary) == BIN_SHA)
    require(node.is_file() and digest(node) == "33a44002e9325102d5c6b62ded489d780fa5de598991538bc3c83187718ce48f")
    require(command(["ip", "-br", "link"], node.parent).splitlines()[0].split()[0] == b"lo")
    require(len(command(["ip", "-br", "link"], node.parent).splitlines()) == 1)
    for args in (["ip", "route"], ["ip", "-6", "route"], ["ss", "-H", "-lnt", "sport = :9091"]):
        require(not command(args, node.parent).strip())
    require(command([str(node), "--version"], node.parent).strip() == b"v24.24.0")


def make_config(binary, work):
    def openssl(*args):
        command(["openssl", *args], work)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-sha256",
            "-subj", "/CN=Disposable Gateway Lab CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.crt")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN="+HOST,
            "-keyout", "tls.key", "-out", "tls.csr")
    (work/"tls.ext").write_text("subjectAltName=DNS:"+HOST+"\nbasicConstraints=critical,CA:FALSE\n"
                               "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "tls.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "1", "-sha256", "-extfile", "tls.ext", "-out", "tls.crt")
    openssl("verify", "-CAfile", "ca.crt", "-verify_hostname", HOST, "tls.crt")
    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "oidc.key")
    openssl("pkey", "-in", "oidc.key", "-pubout", "-out", "oidc.pub")

    def credential(kind):
        args = [str(binary), "crypto", "hash", "generate", kind, "--random",
                "--random.length", "48", "--random.charset", "alphanumeric"]
        if kind == "pbkdf2":
            args += ["--variant", "sha512"]
        output = command(args, work, seconds=60).decode()
        password = re.findall(r"(?<![A-Za-z0-9])[A-Za-z0-9]{48}(?![A-Za-z0-9])", output)
        prefix = r"\$argon2id\$" if kind == "argon2" else r"\$pbkdf2-sha512\$"
        hashes = re.findall(prefix+r"[^\s]+", output)
        require(len(password) == len(hashes) == 1)
        return password[0], hashes[0]

    password, hashed = credential("argon2")
    other_password, other_hashed = credential("argon2")
    inspection_secret, inspection_hash = credential("pbkdf2")
    q = json.dumps
    (work/"users.yml").write_text("users:\n"+"".join(
        f"  {name}:\n    disabled: false\n    displayname: 'Disposable user'\n"
        f"    password: {q(h)}\n    email: '{name}@example.com'\n    groups: ['lab']\n"
        for name, h in [("lab-user", hashed), ("other-lab-user", other_hashed)]))
    header = f"""server:
  address: 'tcp://127.0.0.1:9091/'
  tls:
    key: {q(str(work/'tls.key'))}
    certificate: {q(str(work/'tls.crt'))}
log:
  level: 'info'
authentication_backend:
  password_reset:
    disable: true
  file:
    path: {q(str(work/'users.yml'))}
access_control:
  default_policy: 'deny'
  rules:
    - domain: 'gateway.xyla.example.com'
      policy: 'one_factor'
session:
  secret: '{secrets.token_hex(32)}'
  cookies:
    - domain: 'xyla.example.com'
      authelia_url: '{ISSUER}'
storage:
  encryption_key: '{secrets.token_hex(32)}'
  local:
    path: {q(str(work/'db.sqlite3'))}
notifier:
  filesystem:
    filename: {q(str(work/'notifications.txt'))}
identity_providers:
  oidc:
    hmac_secret: '{secrets.token_hex(32)}'
    enforce_pkce: 'always'
    enable_pkce_plain_challenge: false
    lifespans:
      access_token: '60s'
    scopes:
      'xyla:health:read':
        claims: []
    jwks:
      - algorithm: 'RS256'
        use: 'sig'
        key: |
"""
    key = "".join("          "+line+"\n" for line in (work/"oidc.key").read_text().splitlines())
    clients = "    clients:\n"
    for client in (CLIENT, OTHER_CLIENT):
        clients += f"""      - client_id: '{client}'
        client_name: 'Disposable public client'
        public: true
        authorization_policy: 'one_factor'
        consent_mode: 'explicit'
        require_pkce: true
        pkce_challenge_method: 'S256'
        requested_audience_mode: 'explicit'
        audience: ['{RESOURCE}']
        redirect_uris: ['{CALLBACK}']
        scopes: ['openid', '{SCOPE}']
        grant_types: ['authorization_code']
        response_types: ['code']
        token_endpoint_auth_method: 'none'
"""
    clients += f"""      - client_id: '{INSPECTOR}'
        client_name: 'Disposable confidential inspector'
        client_secret: {q(inspection_hash)}
        public: false
        authorization_policy: 'one_factor'
        consent_mode: 'explicit'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris: ['https://client.xyla.example.com:9443/inspect']
        scopes: ['openid']
        grant_types: ['authorization_code']
        response_types: ['code']
        token_endpoint_auth_method: 'client_secret_basic'
        introspection_endpoint_auth_method: 'client_secret_basic'
"""
    (work/"config.yml").write_text(header+key+clients)
    check = subprocess.run([str(binary), "config", "validate", "--config", "config.yml"],
                           cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=30, env={"HOME": str(work), "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    # Keep detailed config errors private in memory; never echo secrets or full YAML.
    require(check.returncode == 0)
    return {"lab-user": password, "other-lab-user": other_password}, inspection_secret


class NoRedirect(req.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def same_origin(target):
    p = url.urlsplit(target)
    return p.scheme == "https" and p.netloc == HOST+":9091" and not p.fragment and not p.username


class Browser:
    def __init__(self, ca):
        self.opener = req.build_opener(req.ProxyHandler({}), NoRedirect(),
                                      req.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca))),
                                      req.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def request(self, target, data=None, *, form=False, auth=None):
        target = url.urljoin(ISSUER+"/", target)
        require(same_origin(target))
        headers = {"Accept": "application/json"}
        body = None
        if data is not None:
            if form:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                body = url.urlencode(data).encode()
            else:
                headers["Content-Type"] = "application/json"
                body = json.dumps(data).encode()
        if auth:
            headers["Authorization"] = auth
        request = req.Request(target, data=body, headers=headers)
        try:
            response = self.opener.open(request, timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            raw = response.read(65537)
            require(len(raw) <= 65536)
            return response.status, response.headers, raw


def decode(response):
    status, _, payload = response
    require(status == 200)
    return json.loads(payload)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(data):
    require(re.fullmatch(r"[A-Za-z0-9_-]+", data) is not None)
    return base64.urlsafe_b64decode(data+"="*((-len(data))%4))


def authorize(ca, meta, passwords, client, user, scope, target):
    browser = Browser(ca)
    verifier, state, nonce = (secrets.token_urlsafe(32) for _ in range(3))
    query = {"client_id": client, "response_type": "code", "redirect_uri": CALLBACK,
             "scope": scope, "state": state, "nonce": nonce,
             "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method":"S256"}
    if target:
        query["resource"] = target
    response = browser.request(meta["authorization_endpoint"]+"?"+url.urlencode(query))
    require(response[0] in REDIRECTS)
    location = url.urljoin(ISSUER, response[1]["Location"])
    require(same_origin(location))
    query = url.parse_qs(url.urlsplit(location).query)
    flow_values = query.get("flow_id",[]) + query.get("flowID",[])
    require(query.get("flow")==["openid_connect"] and len(flow_values)==1)
    flow = flow_values[0]
    require(re.fullmatch(r"[0-9a-fA-F-]{36}",flow) is not None)
    login = decode(browser.request("/api/firstfactor",{"username":user,"password":passwords[user],
                                                        "flow":"openid_connect","flowID":flow}))
    require(login.get("status")=="OK")
    next_url=login["data"]["redirect"]
    require(same_origin(url.urljoin(ISSUER,next_url)))
    # A successful login may redirect through the authorization route before consent.
    # Follow issuer redirects only. The browser frontend itself is not needed.
    for _ in range(6):
        target_url=url.urljoin(ISSUER,next_url)
        require(same_origin(target_url))
        if url.urlsplit(target_url).path.endswith("/consent/decision"):
            break
        response=browser.request(target_url)
        if response[0]==200:
            break
        require(response[0] in REDIRECTS)
        next_url=response[1]["Location"]
    consent=decode(browser.request("/api/oidc/consent?"+url.urlencode({"flow_id":flow})))
    require(isinstance(consent,dict))
    accepted=decode(browser.request("/api/oidc/consent",{"flow_id":flow,"client_id":client,
                                                           "consent":True,"pre_configure":False}))
    require(accepted.get("status")=="OK")
    next_url=accepted["data"]["redirect_uri"]
    for _ in range(8):
        target_url=url.urljoin(ISSUER,next_url)
        p=url.urlsplit(target_url)
        if (p.scheme,p.netloc,p.path)==("https","client.xyla.example.com:9443","/callback"):
            require(not p.fragment)
            result=url.parse_qs(p.query)
            require(result.get("state")==[state] and "error" not in result and len(result.get("code",[]))==1)
            break
        require(same_origin(target_url))
        response=browser.request(target_url)
        require(response[0] in REDIRECTS)
        next_url=response[1]["Location"]
    else:
        raise RuntimeError("callback missing")
    form={"client_id":client,"grant_type":"authorization_code","redirect_uri":CALLBACK,
          "code":result["code"][0],"code_verifier":verifier}
    if target:
        form["resource"]=target
    issued=decode(browser.request(meta["token_endpoint"],form,form=True))
    require(isinstance(issued.get("access_token"),str) and issued.get("token_type","").lower()=="bearer")
    require("refresh_token" not in issued and isinstance(issued.get("id_token"),str))
    return issued, nonce


def enroll_subject(issued, nonce, work):
    # Independent bootstrap ID token, not the MCP bearer later under test.
    h, p, s = issued["id_token"].split(".")
    header, claims = json.loads(unb64(h)), json.loads(unb64(p))
    require(header.get("alg")=="RS256")
    (work/"bootstrap.sig").write_bytes(unb64(s))
    command(["openssl","dgst","-sha256","-verify","oidc.pub","-signature","bootstrap.sig"],work,
            data=(h+"."+p).encode())
    (work/"bootstrap.sig").unlink()
    now=int(time.time())
    require(claims.get("iss")==ISSUER and claims.get("aud") in (CLIENT,[CLIENT]) and claims.get("nonce")==nonce)
    require(type(claims.get("iat")) is int and type(claims.get("exp")) is int and claims["iat"]<=now<claims["exp"])
    require(re.fullmatch(r"[A-Za-z0-9_-]{1,128}",claims.get("sub","")) is not None)
    return claims["sub"]


def run_lab(binary, node, work, gateway):
    global stage
    stage="configuration"
    passwords, secret = make_config(binary, work)
    print("TEMPORARY CONFIG VALIDATION PASS",flush=True)
    provider = subprocess.Popen([str(binary),"--config","config.yml"],cwd=work,
                                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                                env={"HOME":str(work),"PATH":"/usr/sbin:/usr/bin:/sbin:/bin"})
    original=socket.getaddrinfo

    def loopback(host, port, *args, **kwargs):
        require(host==HOST and port==9091)
        return original("127.0.0.1",port,*args,**kwargs)

    socket.getaddrinfo=loopback
    try:
        stage="startup"
        ca=work/"ca.crt"
        browser=Browser(ca)
        for _ in range(25):
            require(provider.poll() is None)
            try:
                if browser.request("/api/health")[0]==200:
                    break
            except (OSError,urllib.error.URLError):
                pass
            time.sleep(.4)
        else:
            raise RuntimeError("startup")
        listeners=command(["ss","-H","-lnt","sport = :9091"],work).splitlines()
        require(len(listeners)==1 and listeners[0].split()[3]==b"127.0.0.1:9091")
        meta=decode(browser.request("/.well-known/openid-configuration"))
        require(meta["issuer"]==ISSUER and "S256" in meta["code_challenge_methods_supported"])
        for name in ("authorization_endpoint","token_endpoint","introspection_endpoint","revocation_endpoint"):
            require(same_origin(meta[name]))
        require(meta["introspection_endpoint"]==ISSUER+"/api/oidc/introspection")
        stage="enrollment"
        bootstrap,nonce=authorize(ca,meta,passwords,CLIENT,"lab-user","openid",None)
        subject=enroll_subject(bootstrap,nonce,work)
        print("INDEPENDENT SYNTHETIC SUBJECT ENROLLMENT PASS",flush=True)
        auth="Basic "+base64.b64encode((INSPECTOR+":"+secret).encode()).decode()

        def inspect(token):
            return decode(browser.request(meta["introspection_endpoint"],{"token":token,"token_type_hint":"access_token"},form=True,auth=auth))

        def issue(label, client=CLIENT,user="lab-user",scope="openid "+SCOPE,target=RESOURCE):
            global stage
            stage=label
            token,_=authorize(ca,meta,passwords,client,user,scope,target)
            info=inspect(token["access_token"])
            require(info.get("active") is True)
            return token,info

        unbound,info=issue("unbound",scope="openid",target=None)
        require(info.get("aud") not in (RESOURCE,[RESOURCE]))
        wrong_scope,info=issue("wrong_scope",scope="openid")
        require(info.get("aud")==[RESOURCE] and SCOPE not in info.get("scope","").split())
        wrong_client,info=issue("wrong_client",client=OTHER_CLIENT)
        require(info.get("client_id")==OTHER_CLIENT and info.get("aud")==[RESOURCE])
        wrong_subject,info=issue("wrong_subject",user="other-lab-user")
        require(info.get("sub")!=subject and info.get("aud")==[RESOURCE])
        revoked,info=issue("revoked")
        require(info.get("aud")==[RESOURCE])
        require(browser.request(meta["revocation_endpoint"],{"token":revoked["access_token"],"token_type_hint":"access_token","client_id":CLIENT},form=True)[0]==200)
        require(inspect(revoked["access_token"]).get("active") is False)
        health,info=issue("health")
        require(info.get("iss")==ISSUER and info.get("sub")==subject and info.get("client_id")==CLIENT and info.get("aud")==[RESOURCE])
        require(SCOPE in info.get("scope","").split() and type(info.get("exp")) is int)
        # Prove the negative tokens are still active immediately before the gateway test,
        # not merely expired. Revoked and ID/random inputs intentionally are not active.
        for token in (unbound,wrong_scope,wrong_client,wrong_subject):
            fresh=inspect(token["access_token"])
            require(fresh.get("active") is True and type(fresh.get("exp")) is int and fresh["exp"]>int(time.time())+8)
        public=browser.request(meta["introspection_endpoint"],{"token":health["access_token"],"token_type_hint":"access_token","client_id":CLIENT},form=True)
        active_public=public[0]==200 and json.loads(public[2]).get("active") is True
        print("DIRECT PUBLIC INTROSPECTION ACTIVE: "+("YES (PRIVATE ROUTE BOUNDARY REQUIRED)" if active_public else "NO"),flush=True)
        print("ACTUAL PROVIDER CLAIMS AND NEGATIVE TOKEN SET PASS",flush=True)
        # Diagnostic names only; no subject, scope values or bearer bytes.
        print("INTROSPECTION FIELD NAMES: "+",".join(sorted(
            k if re.fullmatch(r"[a-zA-Z0-9_]{1,32}",k) else "[other]" for k in info)),flush=True)
        print("EXPECTED OPAQUE ACCESS TOKEN SHAPE: "+("YES" if re.fullmatch(
            r"authelia_at_[A-Za-z0-9_-]{32,128}\.[A-Za-z0-9_-]{32,128}",health["access_token"]) else "NO"),flush=True)
        stage="gateway"
        labels=[("unbound",unbound["access_token"]),("wrong_scope",wrong_scope["access_token"]),
                ("wrong_client",wrong_client["access_token"]),("wrong_subject",wrong_subject["access_token"]),
                ("revoked",revoked["access_token"]),("id_token",health["id_token"]),
                ("random","authelia_at_"+secrets.token_urlsafe(32)+"."+secrets.token_urlsafe(32))]
        payload={"ca":ca.read_text(),"secret":secret,"subject":subject,"health":health["access_token"],
                 "exp":info["exp"],"denied":[{"label":k,"token":v} for k,v in labels]}
        result=subprocess.run([str(node),"--permission","--allow-fs-read="+str(gateway),
                               str(gateway/"labs/offline-identity/run-authelia-gateway.mjs")],
                              cwd=gateway,input=json.dumps(payload).encode(),stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,timeout=100,env={"HOME":str(work),"PATH":"/usr/sbin:/usr/bin:/sbin:/bin"})
        allowed={"SDK HEALTH ONLY AND NEGATIVE TOKENS PASS","SDK EXPIRED TOKEN REJECTED","SDK CLEAN SHUTDOWN PASS"}
        for line in result.stdout.decode(errors="replace").splitlines():
            if line in allowed:
                print(line,flush=True)
        for line in result.stderr.decode(errors="replace").splitlines():
            if line in {"GATEWAY ACCEPTANCE FAILED AT input","GATEWAY ACCEPTANCE FAILED AT sdk","GATEWAY ACCEPTANCE FAILED AT expiry"}:
                print(line,file=sys.stderr,flush=True)
        require(result.returncode==0 and set(result.stdout.decode().splitlines())==allowed)
    finally:
        socket.getaddrinfo=original
        if provider.poll() is None:
            provider.terminate()
            try:
                provider.wait(timeout=8)
            except subprocess.TimeoutExpired:
                provider.kill()
                provider.wait(timeout=5)
        require(not command(["ss","-H","-lnt","sport = :9091"],work).strip())
        print("PROVIDER CLEAN SHUTDOWN PASS",flush=True)


def interrupted(_signum, _frame):
    raise InterruptedError("lab interrupted")


def main():
    signal.signal(signal.SIGTERM,interrupted)
    signal.signal(signal.SIGINT,interrupted)
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    p=argparse.ArgumentParser()
    p.add_argument("--node",required=True,type=Path)
    args=p.parse_args()
    binary=Path.home()/"xyla-idp-glibc-lab/authelia"
    gateway=Path(__file__).resolve().parents[2]
    node=args.node.resolve()
    preflight(binary,node)
    with tempfile.TemporaryDirectory(prefix="xyla-gateway-lab-",dir=Path.home()) as temp:
        run_lab(binary,node,Path(temp),gateway)
    print("DISPOSABLE LAB ACCEPTANCE PASS",flush=True)


if __name__=="__main__":
    try:
        main()
    except Exception:
        print("ACCEPTANCE FAILED AT "+stage,file=sys.stderr,flush=True)
        sys.exit(1)
