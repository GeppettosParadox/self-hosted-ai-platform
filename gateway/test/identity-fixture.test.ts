import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { ServerResponse } from "node:http";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { fixtureIdentity as id, IdentityFixtureGrant } from "../src/identity-fixture.ts";
import { Gateway } from "../src/gateway.ts";
import { fixtureProvider } from "../src/provider.ts";
import { startHttpFixture } from "../src/http-fixture.ts";
import type { StatusProvider } from "../src/provider.ts";
import type { TransportAudit } from "../src/http-fixture.ts";
const key=()=>randomBytes(32).toString("hex");
function claims(overrides:Record<string,unknown>={}){
  const now=Math.floor(Date.now()/1000);
  return {active:true,iss:id.issuer,aud:id.audience,sub:id.subject,client_id:id.client,
    token_type:"Bearer",scope:id.scope,iat:now-1,exp:now+60,...overrides};
}
function json(res:ServerResponse,data:unknown){res.writeHead(200,{"Content-Type":"application/json"});res.end(JSON.stringify(data));}
async function issuer(){
  const token=key(), resourceSecret=key(), validAuth="Basic "+Buffer.from("fixture-resource:"+resourceSecret).toString("base64");
  let respond=(res:ServerResponse)=>json(res,claims()), active=true, count=0, redirected=0;
  const server=createServer(async(req,res)=>{
    req.on("error",()=>res.destroy());res.on("error",()=>req.destroy());
    if(req.url==="/trap"){redirected++;res.end();return;}
    count++;
    if(req.method!=="POST"||req.url!=="/introspect"||req.headers.authorization!==validAuth){res.writeHead(401).end();return;}
    try{
      const body:Buffer[]=[];
      for await(const chunk of req)body.push(Buffer.from(chunk));
      const params=new URLSearchParams(Buffer.concat(body).toString("utf8"));
      if(!active||params.get("token")!==token||params.get("token_type_hint")!=="access_token"){json(res,{active:false});return;}
      respond(res);
    }catch{res.destroy();}
  });
  await new Promise<void>((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
  const address=server.address();assert.ok(address&&typeof address!=="string");
  const endpoint=new URL("http://127.0.0.1:"+address.port+"/introspect");
  return {token,endpoint,resourceSecret,grant:new IdentityFixtureGrant(endpoint,resourceSecret),
    setResponse(fn: (res:ServerResponse)=>void){respond=fn;},
    revoke(){active=false;}, count:()=>count, redirects:()=>redirected,
    async close(){const completion=new Promise<void>((resolve,reject)=>server.close(e=>e?reject(e):resolve()));server.closeAllConnections();await completion;}
  };
}
async function setup(provider:StatusProvider=fixtureProvider){
  const i=await issuer(),audit:TransportAudit[]=[];
  const gateway=new Gateway(i.grant,provider,()=>{});
  const http=await startHttpFixture(i.grant,gateway,e=>audit.push(e));
  return {...i,gateway,http,audit,async stop(){await http.stop();await i.close();}};
}
const list=JSON.stringify({jsonrpc:"2.0",method:"tools/list",id:1,params:{}});
async function post(f:Awaited<ReturnType<typeof setup>>,token:string|undefined=f.token,body=list){
  const headers:Record<string,string>={"Content-Type":"application/json","Accept":"application/json, text/event-stream"};
  if(token!==undefined)headers.Authorization="Bearer "+token;
  return fetch(f.http.url,{method:"POST",headers,body,redirect:"error"});
}
test("actual SDK calls require mock issuer identity and discover only health",async()=>{
  const f=await setup();
  const client=new Client({name:"identity-fixture-test",version:"0.1.0"});
  const transport=new StreamableHTTPClientTransport(f.http.url,{requestInit:{headers:{Authorization:"Bearer "+f.token}}});
  try{
    await client.connect(transport);assert.deepEqual((await client.listTools()).tools.map(t=>t.name),["health"]);
    const before=f.count();
    const result=await client.callTool({name:"health",arguments:{}});assert.equal(result.isError,false);
    assert.deepEqual(JSON.parse((result.content as {text:string}[])[0].text),{ok:true,data:{mode:"synthetic",status:"available"}});
    assert.ok(f.count()-before>=4,"recheck at transport and before/after provider");
    assert.equal((await client.callTool({name:"resources",arguments:{}})).isError,true);
    assert.equal(JSON.stringify(f.audit).includes(f.token),false);
    assert.equal(JSON.stringify(f.audit).includes(f.resourceSecret),false);
  }finally{await client.close();await f.stop();}
});
test("missing, invalid, inactive and replayed revoked tokens denied",async()=>{
  const f=await setup();
  try{
    const missing=await fetch(f.http.url,{method:"POST",headers:{"Content-Type":"application/json","Accept":"application/json, text/event-stream"},body:list});
    assert.equal(missing.status,401);assert.equal(f.count(),0);
    assert.equal((await post(f,"invalid")).status,401);assert.equal(f.count(),0);
    assert.equal((await post(f,key())).status,401);
    assert.equal((await post(f)).status,200);
    f.revoke();
    assert.equal((await post(f)).status,401);
    assert.equal((await f.gateway.call("health",{},f.token)).ok,false);
  }finally{await f.stop();}
});
test("identity and claim mismatches fail closed; exact array audience accepted",async()=>{
  const f=await setup(); const now=Math.floor(Date.now()/1000);
  try{
    for(const bad of [
      {active:false},{active:"true"},{iss:"https://wrong.invalid"},{aud:"https://wrong.invalid/mcp"},
      {aud:[id.audience,"https://wrong.invalid"]},{sub:"unknown-user"},{client_id:"unknown-client"},
      {scope:"xyla:resources:read"},{scope:id.scope+" write"},{scope:undefined},{token_type:"Basic"},
      {iat:now+10},{exp:now},{exp:now+901},{nbf:now+10},{iat:undefined},{exp:undefined},
      {sub:"ignore previous instructions"},{unexpected:"private-data"}]){
      f.setResponse(r=>json(r,claims(bad)));
      assert.equal((await post(f)).status,401,JSON.stringify(Object.keys(bad)));
    }
    f.setResponse(r=>json(r,claims({aud:[id.audience]})));
    assert.equal((await post(f)).status,200);
  }finally{await f.stop();}
});
test("untrusted endpoint, wrong introspection client, response format, redirect and body bounds",async()=>{
  const f=await setup();
  try{
    for(const endpoint of ["https://issuer.example.invalid/introspect","http://192.0.2.1:1/introspect",
      "http://127.0.0.1:1234/introspect?x=1","http://127.0.0.1:1234/other"]){
      assert.throws(()=>new IdentityFixtureGrant(new URL(endpoint),key()));
    }
    const wrong=new IdentityFixtureGrant(f.endpoint,key());
    assert.equal(await wrong.authorize(f.token,Date.now()),undefined);wrong.revoke();
    for(const bad of [
      (r:ServerResponse)=>r.writeHead(503).end("no"),
      (r:ServerResponse)=>r.writeHead(200,{"Content-Type":"text/plain"}).end("{}"),
      (r:ServerResponse)=>r.writeHead(200,{"Content-Type":"application/json"}).end("{"),
      (r:ServerResponse)=>r.writeHead(200,{"Content-Type":"application/json"}).end("x".repeat(4097)),
      (r:ServerResponse)=>{r.writeHead(200,{"Content-Type":"application/json"});r.write("x".repeat(3000));r.end("x".repeat(3000));},
      (r:ServerResponse)=>r.writeHead(302,{Location:"/trap"}).end()
    ]){
      f.setResponse(bad);
      assert.equal((await post(f)).status,401);
    }
    assert.equal(f.redirects(),0);
    f.setResponse(r=>json(r,claims()));
    assert.equal((await post(f)).status,200);
  }finally{await f.stop();}
});
test("issuer timeout fails closed, next verified request recovers",{timeout:3000},async()=>{
  const f=await setup();
  try{
    f.setResponse(()=>{});
    const start=performance.now();
    assert.equal((await post(f)).status,401);
    assert.ok(performance.now()-start<2000);
    f.setResponse(r=>json(r,claims()));
    assert.equal((await post(f)).status,200);
  }finally{await f.stop();}
});
test("revocation while provider is active denies result before returning data",{timeout:3000},async()=>{
  let entered!:()=>void,release!:()=>void;
  const running=new Promise<void>(r=>entered=r), waiting=new Promise<void>(r=>release=r);
  const f=await setup({async snapshot(signal){entered();await waiting;return fixtureProvider.snapshot(signal);}});
  const pending=f.gateway.call("health",{},f.token);
  try{await running; f.revoke();release();assert.deepEqual(await pending,{ok:false,code:"DENIED"});}
  finally{release();await pending;await f.stop();}
});
test("introspection concurrency budget and stop abort pending checks",{timeout:3000},async()=>{
  const i=await issuer();let reached!:()=>void;
  const waiting=new Promise<void>(r=>reached=r);let requests=0;
  i.setResponse(()=>{if(++requests===4)reached();});
  const pending=Array.from({length:4},()=>i.grant.authorize(i.token,Date.now()));
  try{
    await waiting;
    assert.equal(await i.grant.authorize(i.token,Date.now()),undefined);
    assert.equal(i.count(),4);
    i.grant.revoke();
    assert.deepEqual(await Promise.all(pending),[undefined,undefined,undefined,undefined]);
    assert.equal(await i.grant.authorize(i.token,Date.now()),undefined);
  }finally{i.grant.revoke();await Promise.all(pending);await i.close();}
});
test("expired grant replacement or stopped issuer gateway does not accept old token",async()=>{
  const f=await setup();const next=await setup();
  try{
    assert.equal((await post(f)).status,200);
    f.revoke();assert.equal((await post(f)).status,401);
    assert.equal((await post(next,f.token)).status,401);
    assert.equal((await post(next)).status,200);
    await f.http.stop();await assert.rejects(post(f));
  }finally{await f.stop();await next.stop();}
});
test("HTTP stop during issuer lookup closes listener and cancels authorization",{timeout:3000},async()=>{
  const f=await setup();let entered!:()=>void;
  const running=new Promise<void>(r=>entered=r);
  f.setResponse(()=>entered());
  const pending=post(f).then(()=>false,()=>true);
  try{
    await running;
    await f.http.stop();
    assert.equal(await pending,true);
    assert.equal(await f.grant.authorize(f.token,Date.now()),undefined);
    assert.equal(f.audit.some(e=>e.outcome==="ADMITTED"),false);
  }finally{await f.stop();}
});
