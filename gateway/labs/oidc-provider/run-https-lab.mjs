// Test-only ephemeral CA. No OS trust store changes or real credentials.
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
const here=fileURLToPath(new URL(".",import.meta.url));
const gateway=resolve(here,"../..");
process.umask(0o077);
const root=mkdtempSync(join(tmpdir(),"xyla-tls-lab-"));
const path=name=>join(root,name);
const env={};
for(const name of ["PATH","Path","SystemRoot","WINDIR","TEMP","TMP","TMPDIR","HOME","USERPROFILE"]){
  if(process.env[name])env[name]=process.env[name];
}
function openssl(args){
  const r=spawnSync("openssl",args,{env,stdio:["ignore","ignore","pipe"],timeout:15000});
  if(r.error||r.status!==0)throw new Error("OpenSSL test credential generation failed; no fallback");
}
try{
  writeFileSync(path("openssl.cnf"),"[req]\ndistinguished_name=dn\n[dn]\n",{mode:0o600});
  env.OPENSSL_CONF=path("openssl.cnf");
  if(process.platform==="win32")env.MSYS2_ARG_CONV_EXCL="*";
  openssl(["req","-x509","-newkey","rsa:2048","-nodes","-sha256","-days","1","-subj","/CN=Xyla Disposable Test CA",
    "-addext","basicConstraints=critical,CA:TRUE,pathlen:0","-addext","keyUsage=critical,keyCertSign,cRLSign",
    "-keyout",path("ca.key"),"-out",path("ca.pem")]);
  openssl(["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=127.0.0.1","-keyout",path("leaf.key"),"-out",path("leaf.csr")]);
  writeFileSync(path("leaf.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",{mode:0o600});
  openssl(["x509","-req","-in",path("leaf.csr"),"-CA",path("ca.pem"),"-CAkey",path("ca.key"),"-CAcreateserial",
    "-days","1","-sha256","-extfile",path("leaf.ext"),"-out",path("leaf.pem")]);
  // The disposable CA is trusted only by this one child. Node's normal
  // verification remains enabled, including hostname checks.
  const testEnv={...env,NODE_EXTRA_CA_CERTS:path("ca.pem"),XYLA_LAB_TLS_CERT:path("leaf.pem"),XYLA_LAB_TLS_KEY:path("leaf.key")};
  const r=spawnSync(process.execPath,["--permission","--allow-fs-read="+gateway,"--allow-fs-read="+root,
    "--test-isolation=none","--test","labs/oidc-provider/oauth-flow.test.mjs"],{cwd:gateway,env:testEnv,stdio:"inherit",timeout:45000});
  if(r.error||r.status!==0)process.exitCode=1;
}finally{rmSync(root,{recursive:true,force:true});}
