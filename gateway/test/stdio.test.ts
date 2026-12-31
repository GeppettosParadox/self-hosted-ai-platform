import { test } from "node:test";
import { strict as assert } from "node:assert";
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
const auth=()=>({XYLA_FIXTURE_CREDENTIAL:randomBytes(32).toString("hex"),XYLA_FIXTURE_EXPIRES_AT:String(Date.now()+60000)});
test("official SDK client negotiates and invokes all four stdio tools",async()=>{
  const transport=new StdioClientTransport({command:process.execPath,args:["--permission","--allow-fs-read=.","src/stdio.ts"],env:auth(),stderr:"pipe"});
  const client=new Client({name:"fixture-test",version:"0.1.0"});
  try {
    await client.connect(transport);
    const list=await client.listTools();
    assert.deepEqual(list.tools.map(t=>t.name).sort(),["health","project_status","resources","service_status"]);
    for(const [name,args] of [["health",{}],["resources",{}],["service_status",{service:"model"}],["project_status",{project:"example-project"}]] as const){
      const result=await client.callTool({name,arguments:args});
      assert.equal(result.isError,false);
      const content=result.content as Array<{type:string,text:string}>;
      assert.equal(JSON.parse(content[0].text).data.mode,"synthetic");
    }
    const invalid=await client.callTool({name:"service_status",arguments:{service:"../../private"}});
    assert.equal(invalid.isError,true);
  } finally {await client.close();}
});
test("no local launcher credential fails closed",async()=>{
  const p=spawn(process.execPath,["--permission","--allow-fs-read=.","src/stdio.ts"],{env:{PATH:process.env.PATH??""},stdio:["ignore","pipe","pipe"]});
  const [code]=await once(p,"exit");assert.equal(code,1);
});
test("oversized wire frame closes process",async()=>{
  const p=spawn(process.execPath,["--permission","--allow-fs-read=.","src/stdio.ts"],{env:{PATH:process.env.PATH??"",...auth()},stdio:["pipe","pipe","pipe"]});
  p.stdin.on("error",()=>{});
  p.stdin.end("x".repeat(17000)+"\n");
  const [code]=await once(p,"exit");assert.equal(code,1);
});
test("expired launcher credential cannot initialize",async()=>{
  const p=spawn(process.execPath,["--permission","--allow-fs-read=.","src/stdio.ts"],{env:{PATH:process.env.PATH??"",...auth(),XYLA_FIXTURE_EXPIRES_AT:"1"},stdio:["ignore","pipe","pipe"]});
  const [code]=await once(p,"exit");assert.equal(code,1);
});
test("fresh SDK process can reconnect after normal close",async()=>{
  const endpoint=()=>new StdioClientTransport({command:process.execPath,args:["--permission","--allow-fs-read=.","src/stdio.ts"],env:auth(),stderr:"pipe"});
  for(let i=0;i<2;i++){
    const c=new Client({name:"restart-test",version:"0.1.0"});
    try{await c.connect(endpoint());const r=await c.callTool({name:"health",arguments:{}});assert.equal(r.isError,false);}
    finally{await c.close();}
  }
});
test("Node permission defense-in-depth denies synthetic external file read, file write, child process",async()=>{
  const {mkdtempSync,writeFileSync,rmSync}=await import("node:fs");
  const {tmpdir}=await import("node:os");
  const {join}=await import("node:path");
  const root=mkdtempSync(join(tmpdir(),"xyla-permission-fixture-"));
  try{
    const file=join(root,"fixture.txt");writeFileSync(file,"synthetic");
    const probe=[
      "const fs=require('node:fs'),cp=require('node:child_process');",
      "let failures=0;",
      "for(const f of [()=>fs.readFileSync(process.argv[1]),()=>fs.writeFileSync(process.argv[1],'changed'),()=>cp.spawnSync(process.execPath,['--version'])]){try{f();}catch(e){if(e.code==='ERR_ACCESS_DENIED')failures++;}}",
      "console.log(failures);process.exit(failures===3?0:1);"
    ].join("");
    const p=spawn(process.execPath,["--permission","--allow-fs-read=.","-e",probe,file],{stdio:["ignore","pipe","pipe"]});
    let out="";p.stdout.on("data",d=>out+=String(d));
    const [code]=await once(p,"close");assert.equal(code,0);assert.equal(out.trim(),"3");
  }finally{rmSync(root,{recursive:true,force:true});}
});

test("an unrestricted launcher is rejected even with a valid synthetic credential",async()=>{
  const p=spawn(process.execPath,["src/stdio.ts"],{env:{PATH:process.env.PATH??"",...auth()},stdio:["ignore","pipe","pipe"]});
  const [code]=await once(p,"exit");assert.equal(code,1);
});
