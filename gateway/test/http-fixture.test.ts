import { test } from "node:test";
import { strict as assert } from "node:assert";
import { randomBytes } from "node:crypto";
import { request } from "node:http";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { LocalGrant } from "../src/auth.ts";
import { Gateway } from "../src/gateway.ts";
import { fixtureProvider } from "../src/provider.ts";
import type { StatusProvider } from "../src/provider.ts";
import type { Tool } from "../src/contracts.ts";
import { startHttpFixture } from "../src/http-fixture.ts";
import type { TransportAudit } from "../src/http-fixture.ts";
const all:Tool[]=["health","resources","service_status","project_status"];
const message=JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list",params:{}});
async function setup(opts:{scopes?:Tool[];expiresAt?:number;rate?:number;concurrent?:number;bodyTimeoutMs?:number;provider?:StatusProvider}={}){
  const token=randomBytes(32).toString("hex");
  const grant=new LocalGrant(token,{issuer:"local-fixture-controller",audience:"xyla-mcp-fixture",expiresAt:opts.expiresAt??Date.now()+60000,scopes:opts.scopes??all});
  const audit:TransportAudit[]=[];
  const g=new Gateway(grant,opts.provider??fixtureProvider,()=>{});
  const fixture=await startHttpFixture(grant,g,e=>audit.push(e),{rate:opts.rate??60,windowMs:60000,concurrent:opts.concurrent??4,bodyTimeoutMs:opts.bodyTimeoutMs??1000});
  return {fixture,grant,token,audit};
}
type F=Awaited<ReturnType<typeof setup>>;
async function post(f:F,options:{token?:string|null;body?:string;headers?:Record<string,string>;path?:string;method?:string}={}){
  const url=new URL(options.path??"/mcp",f.fixture.url);
  const headers:Record<string,string>={"content-type":"application/json",accept:"application/json, text/event-stream",...options.headers};
  if(options.token!==null)headers.authorization="Bearer "+(options.token??f.token);
  return fetch(url,{method:options.method??"POST",headers,body:options.method==="GET"?undefined:options.body??message,redirect:"error"});
}
function client(f:F){
  const c=new Client({name:"http-fixture-test",version:"0.1.0"});
  const t=new StreamableHTTPClientTransport(f.fixture.url,{requestInit:{headers:{Authorization:"Bearer "+f.token}},reconnectionOptions:{maxReconnectionDelay:1,initialReconnectionDelay:1,reconnectionDelayGrowFactor:1,maxRetries:0}});
  return {c,t};
}
test("official HTTP SDK client initializes, discovers and calls four synthetic tools",async()=>{
  const f=await setup();const {c,t}=client(f);
  try{
    await c.connect(t);assert.deepEqual((await c.listTools()).tools.map(t=>t.name).sort(),all.slice().sort());
    for(const [name,args] of [["health",{}],["resources",{}],["service_status",{service:"model"}],["project_status",{project:"example-project"}]] as const){
      const r=await c.callTool({name,arguments:args});assert.equal(r.isError,false);
      const content=r.content as {text:string}[];assert.equal(JSON.parse(content[0].text).data.mode,"synthetic");
    }
    const invalid=await c.callTool({name:"service_status",arguments:{service:"http://synthetic.invalid"}});
    assert.equal(invalid.isError,true);
  }finally{await c.close();await f.fixture.stop();}
});
test("missing, wrong, malformed, expired and revoked bearer denied",async()=>{
  const f=await setup();
  try{
    for(const token of [null,"wrong",randomBytes(32).toString("hex")])assert.equal((await post(f,{token})).status,401);
    f.grant.revoke();assert.equal((await post(f)).status,401);
    assert.equal(JSON.stringify(f.audit).includes(f.token),false);
  }finally{await f.fixture.stop();}
  const e=await setup({expiresAt:Date.now()-1});
  try{assert.equal((await post(e)).status,401);}finally{await e.fixture.stop();}
});
test("discovery and calls limited to credential scope",async()=>{
  const f=await setup({scopes:["health"]});const {c,t}=client(f);
  try{
    await c.connect(t);assert.deepEqual((await c.listTools()).tools.map(t=>t.name),["health"]);
    assert.equal((await c.callTool({name:"health",arguments:{}})).isError,false);
    const r=await c.callTool({name:"resources",arguments:{}});assert.equal(r.isError,true);
  }finally{await c.close();await f.fixture.stop();}
});
test("route, method, origin and host fail closed",async()=>{
  const f=await setup();
  try{
    assert.equal((await post(f,{path:"/other"})).status,404);
    assert.equal((await post(f,{path:"/.well-known/oauth-protected-resource/mcp",method:"GET"})).status,404);
    assert.equal((await post(f,{path:"/mcp?probe=1"})).status,404);
    assert.equal((await post(f,{method:"GET"})).status,405);
    assert.equal((await post(f,{headers:{origin:"http://synthetic.invalid"}})).status,403);
    const res=await new Promise<number>((resolve,reject)=>{
      const r=request(f.fixture.url,{method:"POST",headers:{host:"synthetic.invalid",authorization:"Bearer "+f.token}},r=>{r.resume();resolve(r.statusCode??0);});
      r.on("error",reject);r.end(message);
    });assert.equal(res,403);
    assert.equal((await post(f,{headers:{origin:f.fixture.url.origin}})).status,200);
  }finally{await f.fixture.stop();}
});
test("malformed JSON, arrays, invalid content type, encodings and oversized bodies refused",async()=>{
  const f=await setup();
  try{
    for(const body of ["{","[]","null","123"])assert.equal((await post(f,{body})).status,400);
    assert.equal((await post(f,{headers:{"content-type":"text/plain"}})).status,415);
    assert.equal((await post(f,{headers:{"content-encoding":"gzip"}})).status,415);
    assert.equal((await post(f,{body:"x".repeat(17000)})).status,413);
  }finally{await f.fixture.stop();}
});
test("chunked over-limit body is refused before MCP dispatch",async()=>{
  const f=await setup();
  try{
    const status=await new Promise<number>((resolve,reject)=>{
      const r=request(f.fixture.url,{method:"POST",headers:{"content-type":"application/json",authorization:"Bearer "+f.token}},r=>{r.resume();resolve(r.statusCode??0);});
      r.on("error",reject);r.write("x".repeat(9000));r.write("x".repeat(9000));r.end();
    });assert.equal(status,413);assert.equal(f.audit.some(a=>a.outcome==="ADMITTED"),false);
  }finally{await f.fixture.stop();}
});
test("slow body times out without dispatch and fixture still works",async()=>{
  const f=await setup({bodyTimeoutMs:35});
  try{
    const status=await new Promise<number>((resolve,reject)=>{
      const r=request(f.fixture.url,{method:"POST",headers:{"content-type":"application/json",authorization:"Bearer "+f.token}},r=>{r.resume();resolve(r.statusCode??0);});
      r.on("error",reject);r.write("{");
      // Response is returned before client finishes sending body.
    });
    assert.equal(status,408);assert.equal(f.audit.some(a=>a.outcome==="ADMITTED"),false);
    assert.equal((await post(f)).status,200);
  }finally{await f.fixture.stop();}
});
test("global request cap includes unauthorized and malformed traffic",async()=>{
  const f=await setup({rate:2});
  try{
    assert.equal((await post(f,{token:null})).status,401);
    assert.equal((await post(f,{body:"{"})).status,400);
    assert.equal((await post(f)).status,429);
  }finally{await f.fixture.stop();}
});
test("real HTTP concurrency cap while an authenticated provider is running",{timeout:3000},async()=>{
  let entered!:()=>void, release!:()=>void;
  const running=new Promise<void>(r=>{entered=r;});
  const waiting=new Promise<void>(r=>{release=r;});
  const f=await setup({concurrent:1,provider:{async snapshot(signal){entered();await waiting;return fixtureProvider.snapshot(signal);}}});
  const first=post(f,{body:JSON.stringify({jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"health",arguments:{}}})});
  let timer:ReturnType<typeof setTimeout>|undefined;
  try{
    await Promise.race([running,new Promise<never>((_,reject)=>{timer=setTimeout(()=>reject(new Error("first provider never entered")),500);})]);
    assert.equal((await post(f)).status,503);
    release();assert.equal((await first).status,200);
    assert.equal((await post(f)).status,200);
  }finally{if(timer)clearTimeout(timer);release();await first.catch(()=>{});await f.fixture.stop();}
});
test("revocation after headers and before body completion is rechecked",async()=>{
  const f=await setup();
  try{
    const status=await new Promise<number>((resolve,reject)=>{
      const r=request(f.fixture.url,{method:"POST",headers:{"content-type":"application/json",authorization:"Bearer "+f.token,expect:"100-continue","content-length":Buffer.byteLength(message)}},r=>{r.resume();resolve(r.statusCode??0);});
      r.on("error",reject);
      r.once("continue",()=>{f.grant.revoke();r.end(message);});
      r.flushHeaders();
    });
    assert.equal(status,401);assert.equal(f.audit.some(a=>a.outcome==="ADMITTED"),false);
  }finally{await f.fixture.stop();}
});
test("stop closes actual listener; new fixture grant cannot reuse old token",async()=>{
  const first=await setup();assert.equal((await post(first)).status,200);await first.fixture.stop();
  await assert.rejects(post(first));
  const fresh=await setup();
  try{assert.equal((await post(fresh,{token:first.token})).status,401);assert.equal((await post(fresh)).status,200);}
  finally{await fresh.fixture.stop();}
});
test("duplicate bearer header rejected rather than selecting one credential",async()=>{
  const f=await setup();
  try{
    const code=await new Promise<number>((resolve,reject)=>{
      const headers=["Host",f.fixture.url.host,"Content-Type","application/json","Accept","application/json, text/event-stream",
        "Authorization","Bearer "+f.token,"Authorization","Bearer "+randomBytes(32).toString("hex")];
      const r=request(f.fixture.url,{method:"POST",headers},res=>{res.resume();resolve(res.statusCode??0);});
      r.on("error",reject);r.end(message);
    });
    assert.equal(code,401);assert.equal(f.audit.some(a=>a.outcome==="ADMITTED"),false);
  }finally{await f.fixture.stop();}
});
test("stop during active HTTP call aborts provider and closes socket",{timeout:3000},async()=>{
  let entered!:()=>void, aborted!:()=>void;
  const running=new Promise<void>(r=>{entered=r;});
  const observedAbort=new Promise<void>(r=>{aborted=r;});
  const f=await setup({provider:{async snapshot(signal){
    entered();return new Promise((_,reject)=>signal.addEventListener("abort",()=>{aborted();reject(new Error("cancelled"));},{once:true}));
  }}});
  const pending=post(f,{body:JSON.stringify({jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"health",arguments:{}}})});
  // Attach a rejection observer immediately, before stop closes the socket.
  const outcome=pending.then(()=>false,()=>true);
  try{await running;await f.fixture.stop();await observedAbort;assert.equal(await outcome,true);assert.equal(f.grant.authenticates(f.token,Date.now()),false);}
  finally{await f.fixture.stop();}
});

test("bounded RFC bearer transport does not enlarge local grant authority",async()=>{
  const f=await setup();
  try{
    for(const token of ["A".repeat(43),"a".repeat(1025),"x y","invalid!bearer","a".repeat(64)+"==="]){
      assert.equal((await post(f,{token})).status,401);
    }
    assert.equal(f.audit.some(a=>a.outcome==="ADMITTED"),false);
    assert.equal((await post(f)).status,200);
  }finally{await f.fixture.stop();}
});

test("TLS and HTTPS metadata require an explicit matching loopback lab configuration",async()=>{
  const grant=new LocalGrant(randomBytes(32).toString("hex"),{issuer:"local-fixture-controller",audience:"xyla-mcp-fixture",expiresAt:Date.now()+60000,scopes:["health"]});
  const g=new Gateway(grant,fixtureProvider,()=>{});
  const bogus={cert:Buffer.alloc(1),key:Buffer.alloc(1)};
  await assert.rejects(startHttpFixture(grant,g,()=>{},undefined,new URL("https://127.0.0.1:1234")));
  await assert.rejects(startHttpFixture(grant,g,()=>{},undefined,new URL("http://127.0.0.1:1234"),bogus));
  await assert.rejects(startHttpFixture(grant,g,()=>{},undefined,new URL("https://example.invalid:1234"),bogus));
  await assert.rejects(startHttpFixture(grant,g,()=>{},undefined,undefined,bogus));
});
