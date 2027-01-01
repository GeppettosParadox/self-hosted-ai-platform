// Disposable SDK acceptance helper. Caller owns issuer, credentials, and CA.
// HTTP transport is local loopback-only and NOT the remote resource route.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Gateway } from "../../src/gateway.ts";
import { fixtureProvider } from "../../src/provider.ts";
import { startHttpFixture } from "../../src/http-fixture.ts";

function requirePass(condition, label) {
  if (!condition) throw new Error(label);
}

export async function exerciseAutheliaGateway(grant, credential, denied = [], afterPositive) {
  const gateway=new Gateway(grant,fixtureProvider,()=>{});
  let fixture,client;
  try {
    fixture=await startHttpFixture(grant,gateway,()=>{});
    requirePass(fixture.url.hostname==="127.0.0.1"&&fixture.url.pathname==="/mcp","loopback fixture binding");
    const post=async bearer=>{
      const headers={"Content-Type":"application/json",Accept:"application/json, text/event-stream"};
      if(bearer!==undefined) headers.Authorization="Bearer "+bearer;
      const r=await fetch(fixture.url,{method:"POST",headers,body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"}),redirect:"error",signal:AbortSignal.timeout(5000)});
      await r.body?.cancel();
      return r.status;
    };
    requirePass(await post(undefined)===401,"missing bearer");
    client=new Client({name:"offline-authelia-gateway-acceptance",version:"0.0.1"});
    const transport=new StreamableHTTPClientTransport(fixture.url,{requestInit:{headers:{Authorization:"Bearer "+credential}}});
    await client.connect(transport);
    const listed=await client.listTools();
    requirePass(listed.tools.length===1&&listed.tools[0].name==="health","health-only discovery");
    const result=await client.callTool({name:"health",arguments:{}});
    requirePass(result.isError!==true&&result.content?.length===1&&result.content[0].type==="text","health call response");
    const value=JSON.parse(result.content[0].text);
    requirePass(value.ok===true&&value.data?.mode==="synthetic"&&value.data?.status==="available"&&
      Object.keys(value).length===2&&Object.keys(value.data).length===2,"bounded fictional health projection");
    requirePass((await client.callTool({name:"resources",arguments:{}})).isError===true,"SDK unauthorized tool");
    const deniedCore=await gateway.call("resources",{},credential);
    requirePass(deniedCore.ok===false&&deniedCore.code==="DENIED","core unauthorized tool");
    for(const item of denied) {
      requirePass(await post(item.token)===401,"negative bearer "+item.label);
    }
    if(afterPositive) await afterPositive(post);
    return true;
  } finally {
    if(client) await client.close().catch(()=>{});
    if(fixture) await fixture.stop(); else gateway.stop();
  }
}
