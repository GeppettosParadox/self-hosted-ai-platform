import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { AutheliaLabGrant } from "../../src/authelia-lab-grant.ts";
import { autheliaLab as id } from "../../src/authelia-lab-policy.ts";

// Opt-in Linux scratch test: needs openssl and unoccupied loopback port 9091.
// No real provider, user, credentials or network access.
const testToken = "authelia_at_" + randomBytes(32).toString("base64url") + "." + randomBytes(32).toString("base64url");
const secret = randomBytes(24).toString("hex");
const subject = "synthetic-enrolled-subject";
const expectedAuth = "Basic "+Buffer.from("xyla-introspection-fixture:"+secret).toString("base64");
function claims() {
  const now = Math.floor(Date.now()/1000);
  return {active:true,iss:id.issuer,aud:[id.audience],sub:subject,client_id:id.client,
    scope:"openid "+id.scope,iat:now-1,exp:now+60};
}

test("fixed loopback HTTPS authority (synthetic test issuer)", {timeout:20000}, async t => {
  const dir=mkdtempSync(join(tmpdir(),"xyla-authelia-grant-"));
  const run=(...args:string[])=>execFileSync("openssl",args,{cwd:dir,stdio:"ignore"});
  let server: ReturnType<typeof createServer> | undefined;
  let grant: AutheliaLabGrant | undefined;
  let count=0, mode="good";
  const replies = new Set<ServerResponse>();
  let reached: (()=>void)|undefined;
  try {
    run("req","-x509","-newkey","rsa:2048","-nodes","-keyout","ca.key","-out","ca.crt",
      "-subj","/CN=Disposable Test CA","-days","1","-addext","basicConstraints=critical,CA:TRUE");
    run("req","-x509","-newkey","rsa:2048","-nodes","-keyout","other.key","-out","other.crt",
      "-subj","/CN=Unrelated Test CA","-days","1","-addext","basicConstraints=critical,CA:TRUE");
    for (const [name,host] of [["good","auth.xyla.example.com"],["wrong","wrong.example.invalid"]]) {
      run("req","-new","-newkey","rsa:2048","-nodes","-keyout",name+".key","-out",name+".csr","-subj","/CN="+host);
      writeFileSync(join(dir,name+".ext"),"subjectAltName=DNS:"+host+"\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n");
      run("x509","-req","-in",name+".csr","-CA","ca.crt","-CAkey","ca.key","-CAcreateserial",
        "-out",name+".crt","-days","1","-extfile",name+".ext");
    }
    const ca=readFileSync(join(dir,"ca.crt"));
    const goodTLS={key:readFileSync(join(dir,"good.key")),cert:readFileSync(join(dir,"good.crt"))};
    const wrongTLS={key:readFileSync(join(dir,"wrong.key")),cert:readFileSync(join(dir,"wrong.crt"))};
    const handler=(req:IncomingMessage,res:ServerResponse)=>{
      const chunks:Buffer[]=[];
      req.on("data",(c:Buffer)=>chunks.push(c));
      req.on("end",()=>{
        count++;
        const form=new URLSearchParams(Buffer.concat(chunks).toString());
        if (req.method!=="POST"||req.url!=="/api/oidc/introspection"||
            req.headers.host!=="auth.xyla.example.com:9091"||
            req.headers.authorization!==expectedAuth||form.get("token")!==testToken||
            form.get("token_type_hint")!=="access_token") {res.writeHead(401).end();return;}
        if(mode==="hang"){replies.add(res);res.once("close",()=>replies.delete(res));reached?.();return;}
        if(mode==="redirect"){res.writeHead(302,{Location:"/trap"}).end();return;}
        if(mode==="wrong-media"){res.writeHead(200,{"Content-Type":"text/plain"}).end("{}");return;}
        if(mode==="encoded"){res.writeHead(200,{"Content-Type":"application/json","Content-Encoding":"gzip"}).end("{}");return;}
        if(mode==="duplicate"){res.writeHead(200,["Content-Type","application/json","Content-Type","application/json"]).end("{}");return;}
        if(mode==="oversize"){res.writeHead(200,{"Content-Type":"application/json"});res.write("x".repeat(3000));res.end("x".repeat(3000));return;}
        if(mode==="duplicate-claim"){res.writeHead(200,{"Content-Type":"application/json"}).end('{"active":false,'+JSON.stringify(claims()).slice(1));return;}
        if(mode==="escaped-duplicate-claim"){res.writeHead(200,{"Content-Type":"application/json"}).end('{"\\u0061ctive":false,'+JSON.stringify(claims()).slice(1));return;}
        if(mode==="malformed"){res.writeHead(200,{"Content-Type":"application/json"}).end("{");return;}
        if(mode==="utf8"){res.writeHead(200,{"Content-Type":"application/json"}).end(Buffer.from([0xff]));return;}
        res.writeHead(200,{"Content-Type":"application/json"}).end(JSON.stringify(
          mode==="inactive"?{active:false}:mode==="wrong-aud"?{...claims(),aud:["https://wrong.invalid"]}:
          mode==="expired"?{...claims(),exp:Math.floor(Date.now()/1000)}:claims()));
      });
      req.on("error",()=>{res.destroy();});
      res.on("error",()=>{});
    };
    const listen=async(options:typeof goodTLS)=>{
      const s=createServer(options,handler);
      server=s;
      await new Promise<void>((resolve,reject)=>{s.once("error",reject);s.listen(9091,"127.0.0.1",resolve);});
    };
    const stop=async()=>{
      const s=server;
      if (!s) return;
      for(const res of replies)res.destroy();
      const closed=new Promise<void>((resolve,reject)=>s.close(e=>e?reject(e):resolve()));
      s.closeAllConnections();await closed;server=undefined;
    };
    await listen(goodTLS);
    grant=new AutheliaLabGrant(ca,secret,subject);
    const g=grant;
    const check=()=>g.authorize(testToken,Date.now());
    await t.test("valid health only; no positive cache",async()=>{
      assert.deepEqual(await check(),["health"]);assert.deepEqual(await check(),["health"]);
      assert.equal(count,2);
      mode="inactive";assert.equal(await check(),undefined);
      mode="good";assert.deepEqual(await check(),["health"]);
    });
    await t.test("wrong token family and malformed claims or transport denied",async()=>{
      const before=count;
      assert.equal(await g.authorize(testToken.replace("_at_","_rt_"),Date.now()),undefined);
      assert.equal(count,before);
      for(const bad of ["wrong-aud","expired","wrong-media","encoded","duplicate","oversize","duplicate-claim","escaped-duplicate-claim","malformed","utf8","redirect"]){
        mode=bad;const requests=count;assert.equal(await check(),undefined,bad);assert.equal(count,requests+1);
      }
      mode="good";assert.deepEqual(await check(),["health"]);
    });
    await t.test("incorrect credential, unrelated CA and wrong hostname denied",async()=>{
      for(const candidate of [new AutheliaLabGrant(ca,"z".repeat(48),subject),
        new AutheliaLabGrant(readFileSync(join(dir,"other.crt")),secret,subject)]){
        try{assert.equal(await candidate.authorize(testToken,Date.now()),undefined);}finally{candidate.revoke();}
      }
      await stop();await listen(wrongTLS);
      const before=count;assert.equal(await check(),undefined);assert.equal(count,before);
      await stop();await listen(goodTLS);
      assert.deepEqual(await check(),["health"]);
    });
    if(process.env.XYLA_TEST_SDK==="1") await t.test("actual SDK health-only over new HTTPS authority",async()=>{
      const {exerciseAutheliaGateway}=await import("./authelia-gateway-fixture.mjs");
      const sdkGrant=new AutheliaLabGrant(ca,secret,subject);
      mode="good";
      try {
        assert.equal(await exerciseAutheliaGateway(sdkGrant,testToken,[
          {label:"unknown",token:"authelia_at_"+randomBytes(32).toString("base64url")+"."+randomBytes(32).toString("base64url")},
          {label:"refresh",token:testToken.replace("_at_","_rt_")}
        ],async (post:(bearer:string)=>Promise<number>)=>{
          mode="inactive";assert.equal(await post(testToken),401);
        }),true);
      } finally {sdkGrant.revoke();mode="good";}
    });
    await t.test("deadline, four in-flight ceiling and revocation abort",async()=>{
      mode="hang";
      const start=performance.now();assert.equal(await check(),undefined);
      assert.ok(performance.now()-start<2500);
      const before=count;
      let notify!:()=>void;
      const four=new Promise<void>(r=>notify=r);
      reached=()=>{if(count===before+4)notify();};
      const pending=Array.from({length:4},check);
      const deadline=AbortSignal.timeout(900);
      await Promise.race([four,new Promise<never>((_,reject)=>deadline.addEventListener("abort",()=>reject(new Error("requests not admitted")),{once:true}))]);
      assert.equal(await check(),undefined);assert.equal(count,before+4);
      g.revoke();assert.deepEqual(await Promise.all(pending),Array(4).fill(undefined));
      assert.equal(await check(),undefined);
      reached=undefined;
    });
    await t.test("issuer stopped, new grant fails closed",async()=>{
      await stop();
      const fresh=new AutheliaLabGrant(ca,secret,subject);
      try{assert.equal(await fresh.authorize(testToken,Date.now()),undefined);}finally{fresh.revoke();}
    });
  } finally {
    grant?.revoke();
    if(server){for(const res of replies)res.destroy();const s=server;const closed=new Promise<void>(r=>s.close(()=>r()));s.closeAllConnections();await closed;}
    rmSync(dir,{recursive:true,force:true});
  }
});
