import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

spec=importlib.util.spec_from_file_location("runner",Path(__file__).with_name("run-authelia-gateway-lab.py"))
runner=importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class FakeBrowser:
    failure=None
    requests=[]
    challenge=None
    state=None
    def __init__(self, ca):
        self.requests=[]
        FakeBrowser.requests=self.requests

    def request(self,target,data=None,**options):
        self.requests.append((target,data))
        flow="a"*8+"-aaaa-aaaa-aaaa-"+"a"*12
        if target.startswith(runner.ISSUER+"/api/oidc/authorization?"):
            query=parse_qs(urlsplit(target).query)
            self.state=query["state"][0]
            self.challenge=query["code_challenge"][0]
            return 303,{"Location":runner.ISSUER+"/?flow=openid_connect&flowID="+flow},b""
        if target=="/api/firstfactor":
            assert data["flowID"]==flow
            return 200,{},json.dumps({"status":"OK","data":{"redirect":runner.ISSUER+"/consent/decision?flow=openid_connect&flowID="+flow}}).encode()
        if target.startswith("/api/oidc/consent?"):
            return 200,{},b'{"status":"OK","data":{}}'
        if target=="/api/oidc/consent":
            assert data["consent"] is True
            state="incorrect" if self.failure=="state" else self.state
            callback=runner.CALLBACK if self.failure!="host" else "https://wrong.invalid/callback"
            return 200,{},json.dumps({"status":"OK","data":{"redirect_uri":callback+"?state="+state+"&code=synthetic"}}).encode()
        if target==runner.ISSUER+"/api/oidc/token":
            assert runner.b64(runner.hashlib.sha256(data["code_verifier"].encode()).digest())==self.challenge
            assert data["resource"]==runner.RESOURCE
            return 200,{},b'{"access_token":"synthetic-access","id_token":"synthetic-id","token_type":"Bearer"}'
        raise AssertionError("unexpected request")


class RunnerTests(unittest.TestCase):
    def test_login_consent_pkce_and_no_callback_network(self):
        meta={"authorization_endpoint":runner.ISSUER+"/api/oidc/authorization",
              "token_endpoint":runner.ISSUER+"/api/oidc/token"}
        with patch.object(runner,"Browser",FakeBrowser):
            FakeBrowser.failure=None
            issued,nonce=runner.authorize(None,meta,{"lab-user":"synthetic"},runner.CLIENT,"lab-user",
                                          "openid "+runner.SCOPE,runner.RESOURCE)
            self.assertEqual(issued["access_token"],"synthetic-access")
            self.assertTrue(nonce)
            for kind in ("state","host"):
                FakeBrowser.failure=kind
                with self.assertRaises(RuntimeError):
                    runner.authorize(None,meta,{"lab-user":"synthetic"},runner.CLIENT,"lab-user",
                                     "openid "+runner.SCOPE,runner.RESOURCE)
                self.assertFalse(any(t==meta["token_endpoint"] for t,_ in FakeBrowser.requests))
            self.assertFalse(any(t.startswith(runner.CALLBACK) for t,_ in FakeBrowser.requests))
        FakeBrowser.failure=None

    def test_independent_signed_subject_and_wrong_nonce(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d)
            runner.command(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out","oidc.key"],work)
            runner.command(["openssl","pkey","-in","oidc.key","-pubout","-out","oidc.pub"],work)
            now=int(time.time())
            head=runner.b64(b'{"alg":"RS256"}')
            payload=runner.b64(json.dumps({"iss":runner.ISSUER,"aud":runner.CLIENT,"nonce":"known",
                 "sub":"independent-subject","iat":now-1,"exp":now+60}).encode())
            message=(head+"."+payload).encode()
            sig=runner.command(["openssl","dgst","-sha256","-sign","oidc.key"],work,data=message)
            token={"id_token":message.decode()+"."+runner.b64(sig)}
            self.assertEqual(runner.enroll_subject(token,"known",work),"independent-subject")
            with self.assertRaises(RuntimeError):
                runner.enroll_subject(token,"wrong",work)
            bad={"id_token":message.decode()+"."+runner.b64(bytes(len(sig)))}
            with self.assertRaises(runner.subprocess.CalledProcessError):
                runner.enroll_subject(bad,"known",work)

    def test_origin_exact(self):
        self.assertTrue(runner.same_origin(runner.ISSUER+"/api/health"))
        for target in ("http://auth.xyla.example.com:9091/api/health","https://wrong.example.com:9091/",
                       runner.ISSUER+"/#fragment","https://auth.xyla.example.com:9091@wrong.invalid/"):
            self.assertFalse(runner.same_origin(target))


if __name__=="__main__":
    unittest.main()
