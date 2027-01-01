// Disposable library evaluation only. Never run as a deployed identity service.
// The provider's development interactions simulate a fictional user. No real login.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createServer as createHttpsServer, get as httpsGet } from "node:https";
import { readFileSync } from "node:fs";
import { randomBytes, createHash, generateKeyPairSync } from "node:crypto";
import { Provider, errors } from "oidc-provider";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Gateway } from "../../src/gateway.ts";
import { fixtureProvider } from "../../src/provider.ts";
import { startHttpFixture } from "../../src/http-fixture.ts";
const key=()=>randomBytes(32).toString("base64url");
const hash=x=>createHash("sha256").update(x).digest("base64url");
const SUBJECT="fixture-operator", CLIENT="fixture-oauth-client", RESOURCE_CLIENT="fixture-resource", SCOPE="xyla:health:read";
const tls=process.env.XYLA_LAB_TLS_CERT?{cert:readFileSync(process.env.XYLA_LAB_TLS_CERT),key:readFileSync(process.env.XYLA_LAB_TLS_KEY)}:undefined;
const ca=tls?readFileSync(process.env.NODE_EXTRA_CA_CERTS):undefined;
async function rejectedTLS(url,options){
  return new Promise((resolve,reject)=>{
    const req=httpsGet(url,options,res=>{res.resume();reject(new Error("untrusted TLS unexpectedly accepted"));});
    req.once("error",e=>resolve(e.code));
    req.setTimeout(2000,()=>{req.destroy();reject(new Error("TLS probe timed out"));});
  });
}

async function lab(){
  let provider,issuer,resource,endpoint,http;
  let stopped=false;
  const resourceSecret=key();
  const basic="Basic "+Buffer.from(RESOURCE_CLIENT+":"+resourceSecret).toString("base64");
  const pending=new Set();
  // Test-specific authority for the real provider response shape; no deployed verifier.
  const authority={
    revoke(){stopped=true;for(const c of pending)c.abort();},
    async authorize(token){
      if(stopped||typeof token!=="string"||!(/^[A-Za-z0-9._~-]{32,256}$/).test(token)||pending.size>=4||!endpoint)return;
      const c=new AbortController();pending.add(c);
      const timer=setTimeout(()=>c.abort(),500);
      try{
        const response=await fetch(endpoint,{method:"POST",headers:{Authorization:basic,"Content-Type":"application/x-www-form-urlencoded","Accept":"application/json"},
          body:new URLSearchParams({token,token_type_hint:"access_token"}),redirect:"error",signal:c.signal});
        if(response.status!==200||!/^application\/json(?:;\s*charset=utf-8)?$/i.test(response.headers.get("content-type")??"")||response.headers.has("content-encoding")||!response.body)return;
        const chunks=[];let size=0;const reader=response.body.getReader();
        try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>4096)return;chunks.push(value);}}
        finally{reader.releaseLock();}
        const d=JSON.parse(Buffer.concat(chunks).toString("utf8")),now=Math.floor(Date.now()/1000);
        if(!stopped&&!c.signal.aborted&&d.active===true&&d.iss===issuer&&
           (d.aud===resource||(Array.isArray(d.aud)&&d.aud.length===1&&d.aud[0]===resource))&&
           d.sub===SUBJECT&&d.client_id===CLIENT&&d.scope===SCOPE&&d.token_type==="Bearer"&&
           Number.isSafeInteger(d.iat)&&Number.isSafeInteger(d.exp)&&d.iat<=now&&d.exp>now&&d.exp-d.iat<=120&&
           (d.nbf===undefined||(Number.isSafeInteger(d.nbf)&&d.nbf<=now)))return ["health"];
      }catch{}finally{clearTimeout(timer);c.abort();pending.delete(c);}
    }
  };
  const gateway=new Gateway(authority,fixtureProvider,()=>{});
  // Reserve an ephemeral loopback port first; no route unless provider is configured.
  const handler=(req,res)=>{if(provider)provider.callback()(req,res);else res.writeHead(503).end();};
  const server=tls?createHttpsServer({...tls,minVersion:"TLSv1.2",handshakeTimeout:3000},handler):createServer(handler);
  const stop=async()=>{if(http)await http.stop();const closed=new Promise((resolve,reject)=>server.close(e=>e?reject(e):resolve()));server.closeAllConnections();await closed;};
  try{
    await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
    const adr=server.address();assert.ok(adr&&typeof adr!=="string");
    issuer=(tls?"https":"http")+"://127.0.0.1:"+adr.port;
    http=await startHttpFixture(authority,gateway,()=>{},undefined,new URL(issuer),tls);
    resource=http.url.href;
    const redirect=issuer+"/callback";
    const {privateKey}=generateKeyPairSync("rsa",{modulusLength:2048});
    const jwk={...privateKey.export({format:"jwk"}),use:"sig",alg:"RS256",kid:key()};
    provider=new Provider(issuer,{
      jwks:{keys:[jwk]},
      clients:[
        {client_id:CLIENT,application_type:tls?"web":"native",redirect_uris:[redirect],grant_types:["authorization_code"],response_types:["code"],token_endpoint_auth_method:"none"},
        {client_id:RESOURCE_CLIENT,client_secret:resourceSecret,grant_types:[],response_types:[],redirect_uris:[],token_endpoint_auth_method:"client_secret_basic"}
      ],
      cookies:{keys:[key()],short:{secure:!!tls},long:{secure:!!tls}},
      pkce:{required:()=>true},
      scopes:["openid",SCOPE],
      ttl:{AccessToken:60,AuthorizationCode:60,Interaction:60,Session:120,Grant:120,IdToken:60},
      features:{
        devInteractions:{enabled:true},
        registration:{enabled:false},
        introspection:{enabled:true,allowedPolicy:(_ctx,client,token)=>client.clientId===RESOURCE_CLIENT&&token.clientId===CLIENT&&token.accountId===SUBJECT&&token.aud===resource},
        revocation:{enabled:true,allowedPolicy:(_ctx,client,token)=>client.clientId===CLIENT&&token.clientId===CLIENT},
        resourceIndicators:{enabled:true,getResourceServerInfo:(_ctx,indicator)=>{
          if(indicator!==resource)throw new errors.InvalidTarget();
          return {scope:SCOPE,audience:resource,accessTokenTTL:60,accessTokenFormat:"opaque"};
        }},
        pushedAuthorizationRequests:{enabled:false}
      },
      findAccount:async(_ctx,sub)=>sub===SUBJECT?{accountId:sub,claims:async()=>({sub})}:undefined
    });
    const metadata=await fetch(issuer+"/.well-known/openid-configuration",{redirect:"error"}).then(r=>r.json());
    assert.equal(metadata.issuer,issuer);
    assert.ok(metadata.code_challenge_methods_supported.includes("S256"));
    assert.equal(metadata.registration_endpoint,undefined);
    for(const name of ["authorization_endpoint","token_endpoint","introspection_endpoint","revocation_endpoint"])assert.equal(new URL(metadata[name]).origin,issuer);
    endpoint=metadata.introspection_endpoint;
    return {issuer,resource,redirect,metadata,basic,authority,http,gateway,stop};
  }catch(e){await stop();throw e;}
}
// Local development-only HTML interaction runner. Never loads external resources.
function browser(origin){
  const jar=new Map();
  return async (url,body)=>{
    const target=new URL(url,origin);assert.equal(target.origin,origin);
    const headers={Cookie:[...jar].map(([k,v])=>k+"="+v).join("; ")};
    if(body)headers["Content-Type"]="application/x-www-form-urlencoded";
    const r=await fetch(target,{method:body?"POST":"GET",body,headers,redirect:"manual",signal:AbortSignal.timeout(3000)});
    for(const value of r.headers.getSetCookie()){const [pair]=value.split(";");const at=pair.indexOf("=");if(at>0){const name=pair.slice(0,at),val=pair.slice(at+1);if(val)jar.set(name,val);else jar.delete(name);}}
    return r;
  };
}
function requestUrl(f,options={}){
  const verifier=key(),state=key();
  const params=new URLSearchParams({client_id:CLIENT,response_type:"code",redirect_uri:f.redirect,scope:"openid "+SCOPE,
    resource:options.resource??f.resource,state});
  if(options.pkce!==false){params.set("code_challenge",hash(verifier));params.set("code_challenge_method","S256");}
  const url=new URL(f.metadata.authorization_endpoint);url.search=params.toString();
  return {url,verifier,state};
}
async function authorize(f,opts={}){
  const {url,verifier,state}=requestUrl(f,opts);const request=browser(f.issuer);
  let r=await request(url);
  for(let i=0;i<12;i++){
    if([301,302,303,307,308].includes(r.status)){
      const location=new URL(r.headers.get("location"),f.issuer);
      await r.body?.cancel();
      if(location.href.startsWith(f.redirect+"?")){
        assert.equal(location.searchParams.get("state"),state);
        return {code:location.searchParams.get("code"),error:location.searchParams.get("error"),verifier};
      }
      r=await request(location);
    }else{
      const page=await r.text();
      assert.equal(r.status,200,"expected local interaction page");
      const action=page.match(/<form autocomplete="off" action="([^"]+)" method="post">/)?.[1];
      const prompt=page.match(/name="prompt" value="(login|consent)"/)?.[1];
      assert.ok(action&&prompt,"expected provider's development-only simulation");
      r=await request(action,new URLSearchParams({prompt,...(prompt==="login"?{login:SUBJECT,password:"fictional-test-only"}:{})}));
    }
  }
  throw new Error("interaction loop exceeded");
}
async function token(f,code,verifier,resource=f.resource){
  return fetch(f.metadata.token_endpoint,{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},
    body:new URLSearchParams({client_id:CLIENT,grant_type:"authorization_code",code,redirect_uri:f.redirect,code_verifier:verifier,resource}),redirect:"error"});
}
async function introspect(f,value,auth=f.basic){
  return fetch(f.metadata.introspection_endpoint,{method:"POST",headers:{Authorization:auth,"Content-Type":"application/x-www-form-urlencoded"},
    body:new URLSearchParams({token:value,token_type_hint:"access_token"}),redirect:"error"});
}
test("real library OAuth code + PKCE, exact resource, MCP health and token revocation",{timeout:15000},async()=>{
  const f=await lab();let client;
  try{
    if(tls){
      for(const url of [f.issuer+"/.well-known/openid-configuration",f.resource]){
        assert.ok(["UNABLE_TO_VERIFY_LEAF_SIGNATURE","SELF_SIGNED_CERT_IN_CHAIN","UNABLE_TO_GET_ISSUER_CERT_LOCALLY"].includes(await rejectedTLS(url,{ca:[]})));
        assert.equal(await rejectedTLS(url,{ca,servername:"wrong.example.invalid"}),"ERR_TLS_CERT_ALTNAME_INVALID");
      }
      console.log("PASS: both HTTPS services reject untrusted CA and wrong certificate hostname");
    }
    const noToken=await fetch(f.http.url,{method:"POST",headers:{"Content-Type":"application/json","Accept":"application/json, text/event-stream"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})});
    assert.equal(noToken.status,401);
    const advertised=noToken.headers.get("www-authenticate").match(/resource_metadata="([^"]+)"/)?.[1];
    assert.equal(advertised,new URL("/.well-known/oauth-protected-resource/mcp",f.resource).href);
    const metadataResponse=await fetch(advertised,{redirect:"error"});assert.equal(metadataResponse.status,200);
    assert.deepEqual(await metadataResponse.json(),{resource:f.resource,authorization_servers:[f.issuer],scopes_supported:[SCOPE],bearer_methods_supported:["header"]});
    assert.equal((await fetch(advertised,{headers:{Origin:"http://wrong.invalid"}})).status,403);
    assert.equal((await fetch(advertised+"?x")).status,404);
    const wrongMethod=await fetch(advertised,{method:"POST"});assert.equal(wrongMethod.status,405);assert.equal(wrongMethod.headers.get("allow"),"GET");
    const missing=await authorize(f,{pkce:false});assert.ok(missing.error);assert.equal(missing.code,null);
    const wrongResource=await authorize(f,{resource:"https://wrong.example.invalid/mcp"});assert.ok(wrongResource.error);assert.equal(wrongResource.code,null);
    const wrongTarget=await authorize(f);assert.ok(wrongTarget.code);
    assert.ok((await token(f,wrongTarget.code,wrongTarget.verifier,"https://wrong.example.invalid/mcp")).status>=400);
    const wrong=await authorize(f);assert.ok(wrong.code);
    assert.ok((await token(f,wrong.code,key())).status>=400);
    const good=await authorize(f);assert.ok(good.code);
    const exchange=await token(f,good.code,good.verifier);assert.equal(exchange.status,200);
    const issued=await exchange.json();assert.ok(issued.access_token);assert.equal(issued.refresh_token,undefined);
    const active=await introspect(f,issued.access_token);assert.equal(active.status,200);
    const info=await active.json();assert.equal(info.active,true);assert.equal(info.iss,f.issuer);assert.equal(info.sub,SUBJECT);
    assert.equal(info.client_id,CLIENT);assert.equal(info.scope,SCOPE);assert.equal(info.aud,f.resource);
    const wrongIntrospection=await introspect(f,issued.access_token,"Basic "+Buffer.from(RESOURCE_CLIENT+":"+key()).toString("base64"));
    assert.ok(wrongIntrospection.status>=400);
    // Real provider-issued access token, not an invented grant.
    assert.deepEqual(await f.authority.authorize(issued.access_token),["health"]);
    client=new Client({name:"synthetic-oauth-lab",version:"0.0.1"});
    const transport=new StreamableHTTPClientTransport(f.http.url,{requestInit:{headers:{Authorization:"Bearer "+issued.access_token}}});
    await client.connect(transport);
    assert.deepEqual((await client.listTools()).tools.map(t=>t.name),["health"]);
    const health=await client.callTool({name:"health",arguments:{}});
    assert.deepEqual(JSON.parse(health.content[0].text),{ok:true,data:{mode:"synthetic",status:"available"}});
    assert.equal((await client.callTool({name:"resources",arguments:{}})).isError,true);
    const revocation=await fetch(f.metadata.revocation_endpoint,{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},
      body:new URLSearchParams({client_id:CLIENT,token:issued.access_token,token_type_hint:"access_token"}),redirect:"error"});
    assert.equal(revocation.status,200);
    const inactive=await introspect(f,issued.access_token);assert.equal((await inactive.json()).active,false);
    assert.equal(await f.authority.authorize(issued.access_token),undefined);
    const denied=await fetch(f.http.url,{method:"POST",headers:{Authorization:"Bearer "+issued.access_token,"Content-Type":"application/json",Accept:"application/json, text/event-stream"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})});
    assert.equal(denied.status,401);
    // Code replay is a separate real grant, because the provider may invalidate its issued token.
    const replay=await authorize(f);assert.ok(replay.code);
    const redeemed=await token(f,replay.code,replay.verifier);assert.equal(redeemed.status,200);
    const replayToken=(await redeemed.json()).access_token;
    assert.equal((await (await introspect(f,replayToken)).json()).active,true);
    assert.equal((await token(f,replay.code,replay.verifier)).status,400);
    assert.equal((await (await introspect(f,replayToken)).json()).active,false);
    console.log("PASS: issuer-generated token authorized one synthetic MCP tool; real token revocation and authorization-code replay denied");
  }finally{if(client)await client.close().catch(()=>{});await f.stop();}
});
