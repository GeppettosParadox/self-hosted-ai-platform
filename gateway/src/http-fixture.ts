import { createServer } from "node:http";
import type { IncomingMessage, RequestListener } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { definitions } from "./contracts.ts";
import type { Tool } from "./contracts.ts";
import type { GrantAuthority } from "./auth.ts";
import type { Gateway } from "./gateway.ts";
import { makeMcpServer } from "./mcp-server.ts";

// Synthetic integration test adapter only. No configurable address, port, upstream,
// deployment CLI, OAuth, live data or persistent session state.
const MAX_BODY=16384;
type Admission = "ADMITTED"|"STOPPED"|"HOST"|"ORIGIN"|"ROUTE"|"METHOD"|"DENIED"|"RATE"|"BUSY"|"MEDIA"|"BODY"|"TIMEOUT"|"ERROR";
export type TransportAudit=Readonly<{ outcome:Admission }>;
type Body = {ok:true;data:unknown}|{ok:false;status:400|408|413};
function readBody(req:IncomingMessage,ms:number):Promise<Body>{
  return new Promise(resolve=>{
    const parts:Buffer[]=[];let size=0;let done=false;
    const finish=(body:Body)=>{
      if(done)return;done=true;clearTimeout(timer);
      req.off("data",data);req.off("end",end);req.off("error",error);req.off("aborted",error);
      resolve(body);
    };
    const data=(chunk:Buffer)=>{
      size+=chunk.length;
      if(size>MAX_BODY){req.pause();finish({ok:false,status:413});return;}
      parts.push(chunk);
    };
    const end=()=>{
      try{
        const value:unknown=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(parts)));
        if(!value||typeof value!=="object"||Array.isArray(value)){finish({ok:false,status:400});return;}
        finish({ok:true,data:value});
      }catch{finish({ok:false,status:400});}
    };
    const error=()=>finish({ok:false,status:400});
    const timer=setTimeout(()=>{req.pause();finish({ok:false,status:408});},ms);
    req.on("data",data);req.once("end",end);req.once("error",error);req.once("aborted",error);
    req.resume();
  });
}
function occurrences(req:IncomingMessage,name:string) {
  let n=0;for(let i=0;i<req.rawHeaders.length;i+=2)if(req.rawHeaders[i].toLowerCase()===name)n++;
  return n;
}
export async function startHttpFixture(grant:GrantAuthority,gateway:Gateway,audit:(event:TransportAudit)=>void,
  limits={rate:60,windowMs:60000,concurrent:4,bodyTimeoutMs:1000},
  labIssuer?:URL, labTls?:Readonly<{cert:Buffer;key:Buffer}>) {
  // An explicit local lab only. Existing fixture/pilot exposes no OAuth metadata.
  if(labIssuer&&(labIssuer.protocol!==(labTls?"https:":"http:")||labIssuer.hostname!=="127.0.0.1"||!labIssuer.port||
      labIssuer.pathname!=="/"||labIssuer.search||labIssuer.hash||labIssuer.username||labIssuer.password))
    throw new Error("invalid loopback OAuth lab issuer");
  if(labTls&&(!labIssuer||!Buffer.isBuffer(labTls.cert)||!Buffer.isBuffer(labTls.key)||
      labTls.cert.length>65536||labTls.key.length>65536))throw new Error("TLS is restricted to explicit loopback lab");
  const issuer=labIssuer?.origin;
  const metadataPath="/.well-known/oauth-protected-resource/mcp";
  let stopped=false, active=0, calls=0, windowStart=performance.now(), origin="";
  const options={maxHeaderSize:8192,headersTimeout:3000,requestTimeout:4000,keepAliveTimeout:1000};
  const handler:RequestListener=(req,res)=>{
    // A client disconnect must not become an unhandled stream error.
    req.on("error",()=>{if(!res.writableEnded)res.destroy();});
    res.on("error",()=>{req.destroy();});
    const fail=(status:number,outcome:Admission)=>{
      try{audit({outcome});}catch{status=503;}
      if(!res.headersSent) {
        res.setHeader("Connection","close");res.setHeader("Cache-Control","no-store");
        res.setHeader("Content-Type","application/json");
        if(status===401)res.setHeader("WWW-Authenticate",issuer?
          `Bearer resource_metadata="${origin}${metadataPath}", scope="xyla:health:read"`:"Bearer");
        if(status===405)res.setHeader("Allow",issuer&&req.url===metadataPath?"GET":"POST");
        res.writeHead(status);
      }
      // Refused/oversized/slow bodies are never forwarded; close the socket with response.
      if(!res.writableEnded){res.once("finish",()=>req.destroy());res.end(JSON.stringify({error:"request refused"}));}
    };
    const run=async()=>{
      // Single global admission budget includes unauthenticated and malformed requests.
      const now=performance.now();
      if(now-windowStart>=limits.windowMs){windowStart=now;calls=0;}
      if(++calls>limits.rate)return fail(429,"RATE");
      if(stopped)return fail(503,"STOPPED");
      const expectedHost=new URL(origin).host;
      if(occurrences(req,"host")!==1||req.headers.host!==expectedHost)return fail(403,"HOST");
      if(occurrences(req,"origin")>1||(req.headers.origin!==undefined&&req.headers.origin!==origin))return fail(403,"ORIGIN");
      if(issuer&&req.url===metadataPath){
        if(req.method!=="GET")return fail(405,"METHOD");
        res.writeHead(200,{"Content-Type":"application/json","Cache-Control":"no-store","Connection":"close"});
        res.end(JSON.stringify({resource:origin+"/mcp",authorization_servers:[issuer],scopes_supported:["xyla:health:read"],bearer_methods_supported:["header"]}));
        return;
      }
      if(req.url!=="/mcp")return fail(404,"ROUTE");
      if(req.method!=="POST")return fail(405,"METHOD");
      const auth=req.headers.authorization;
      const match=typeof auth==="string"&&occurrences(req,"authorization")===1? /^Bearer ([A-Za-z0-9._~+\/-]{1,1024}={0,2})$/.exec(auth):null;
      const credential=match?.[1];
      if(!credential)return fail(401,"DENIED");
      if(active>=limits.concurrent)return fail(503,"BUSY");
      active++;
      let mcp:ReturnType<typeof makeMcpServer>|undefined;
      try {
        if(!await grant.authorize(credential,Date.now()))return fail(401,"DENIED");
        if(stopped)return fail(503,"STOPPED");
        if(req.headers["content-encoding"]!==undefined||
           !/^application\/json(?:;\s*charset=utf-8)?$/i.test(req.headers["content-type"]??"")) return fail(415,"MEDIA");
        const length=req.headers["content-length"];
        if(length!==undefined&&(!/^\d+$/.test(length)||Number(length)>MAX_BODY))return fail(413,"BODY");
        const body=await readBody(req,limits.bodyTimeoutMs);
        if(!body.ok)return fail(body.status,body.status===408?"TIMEOUT":"BODY");
        if(stopped)return fail(503,"STOPPED");
        const scopes=await grant.authorize(credential,Date.now());
        if(stopped)return fail(503,"STOPPED");
        if(!scopes)return fail(401,"DENIED");
        // Scope discovery as well as execution. The Gateway independently rechecks each action.
        const allowed=(Object.keys(definitions) as Tool[]).filter(tool=>scopes.includes(tool));
        audit({outcome:"ADMITTED"});
        mcp=makeMcpServer(gateway,credential,allowed);
        const transport=new StreamableHTTPServerTransport({sessionIdGenerator:undefined,enableJsonResponse:true});
        res.setHeader("Cache-Control","no-store");
        await mcp.connect(transport);
        await transport.handleRequest(req,res,body.data);
      }catch{fail(503,"ERROR");}finally{
        if(mcp)await mcp.close().catch(()=>{});
        active--;
      }
    };
    void run().catch(()=>{fail(503,"ERROR");});
  };
  const server=labTls?createHttpsServer({...options,cert:labTls.cert,key:labTls.key,minVersion:"TLSv1.2",handshakeTimeout:3000},handler):createServer(options,handler);
  server.maxConnections=16;
  server.maxRequestsPerSocket=64;
  await new Promise<void>((resolve,reject)=>{
    server.once("error",reject);
    server.listen(0,"127.0.0.1",()=>{server.off("error",reject);resolve();});
  });
  const addr=server.address();
  if(!addr||typeof addr==="string"||addr.address!=="127.0.0.1"){server.close();throw new Error("fixture bind refused");}
  origin=(labTls?"https":"http")+"://127.0.0.1:"+addr.port;
  return {url:new URL(origin+"/mcp"),async stop(){
    if(stopped)return;stopped=true;gateway.stop();
    const closed=new Promise<void>((resolve,reject)=>server.close(err=>err?reject(err):resolve()));
    server.closeAllConnections();
    await closed;
  }};
}
