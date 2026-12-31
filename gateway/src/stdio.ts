import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { Transform } from "node:stream";
import { definitions } from "./contracts.ts";
import type { Tool } from "./contracts.ts";
import { LocalGrant } from "./auth.ts";
import { Gateway } from "./gateway.ts";
import { fixtureProvider } from "./provider.ts";
import { fixtureProjection } from "./projection.ts";

// Local fixture launcher only: no remote listener. Credential is not a tool argument.
if (!process.permission || process.permission.has("fs.write") || process.permission.has("child") || process.permission.has("worker")) {
  process.stderr.write("restricted process permission mode required\n");
  process.exit(1);
}
const secret = process.env.XYLA_FIXTURE_CREDENTIAL;
const expires = Number(process.env.XYLA_FIXTURE_EXPIRES_AT);
delete process.env.XYLA_FIXTURE_CREDENTIAL;
delete process.env.XYLA_FIXTURE_EXPIRES_AT;
if (!secret || !Number.isSafeInteger(expires) || expires <= Date.now() || expires > Date.now()+3600000) {
  process.stderr.write("fixture launcher authorization required\n");
  process.exit(1);
}
const grant = new LocalGrant(secret, { issuer:"local-fixture-controller", audience:"xyla-mcp-fixture",
  expiresAt:expires, scopes:Object.keys(definitions) as Tool[] });
const gateway = new Gateway(grant,fixtureProjection(async signal=>({schemaVersion:1,snapshot:await fixtureProvider.snapshot(signal)})),event=>process.stderr.write(JSON.stringify(event)+"\n"));
const server = new McpServer({name:"xyla-management-fixture",version:"0.1.0"});
for (const tool of Object.keys(definitions) as Tool[]) {
  server.registerTool(tool,{
    description:definitions[tool].description,
    inputSchema:definitions[tool].input,
    annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
  },async (args: unknown)=>{
    const result=await gateway.call(tool,args,secret);
    return {content:[{type:"text" as const,text:JSON.stringify(result)}],isError:!result.ok};
  });
}
// Cap complete newline-delimited frames before SDK parsing; terminate on oversized input.
let count=0;
const bounded = new Transform({transform(chunk:Buffer,_encoding,cb){
  for (const byte of chunk) {
    if (byte===10) count=0;
    else if (++count>16384) {cb(new Error("frame limit"));return;}
  }
  cb(null,chunk);
}});
bounded.on("error",()=>{gateway.stop();process.stderr.write("frame rejected\n");process.exit(1);});
process.stdin.pipe(bounded);
const transport=new StdioServerTransport(bounded,process.stdout);
process.once("SIGTERM",()=>{gateway.stop();void server.close().finally(()=>process.exit(0));});
process.once("SIGINT",()=>{gateway.stop();void server.close().finally(()=>process.exit(0));});
await server.connect(transport);
