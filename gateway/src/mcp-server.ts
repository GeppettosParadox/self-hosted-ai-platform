import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { definitions } from "./contracts.ts";
import type { Tool } from "./contracts.ts";
import type { Gateway } from "./gateway.ts";

/** Both transports use the same schema, metadata and per-action authorization. */
export function makeMcpServer(gateway:Gateway, credential:string, allowed:readonly Tool[]) {
  const server = new McpServer({name:"xyla-management-fixture",version:"0.1.0"});
  for(const tool of allowed) {
    server.registerTool(tool,{
      description:definitions[tool].description,
      inputSchema:definitions[tool].input,
      annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
    },async (args:unknown)=>{
      const result=await gateway.call(tool,args,credential);
      return {content:[{type:"text" as const,text:JSON.stringify(result)}],isError:!result.ok};
    });
  }
  return server;
}
