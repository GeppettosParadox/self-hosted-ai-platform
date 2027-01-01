// Guest-only one-shot runner, no service entry point. Receives temporary tokens
// through stdin, never argv, environment, stdout, or persistent files.
import { AutheliaLabGrant } from "../../src/authelia-lab-grant.ts";
import { exerciseAutheliaGateway } from "./authelia-gateway-fixture.mjs";
import { setTimeout as sleep } from "node:timers/promises";
import { networkInterfaces } from "node:os";

const MAX_INPUT=32768;
let stage="input";
try{
  if(process.platform!=="linux"||!process.getuid||process.getuid()===0||
     Object.keys(networkInterfaces()).some(name=>name!=="lo"))throw new Error("not disconnected non-root guest");
  const chunks=[];let size=0;
  for await(const part of process.stdin){size+=part.length;if(size>MAX_INPUT)throw new Error("input bound");chunks.push(part);}
  const data=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks)));
  const labels=["unbound","wrong_scope","wrong_client","wrong_subject","revoked","id_token","random"];
  if(typeof data.ca!=="string"||typeof data.secret!=="string"||typeof data.subject!=="string"||
     typeof data.health!=="string"||!Number.isSafeInteger(data.exp)||
     !Array.isArray(data.denied)||data.denied.length!==labels.length||
     data.denied.some((item,i)=>item.label!==labels[i]||typeof item.token!=="string"))
    throw new Error("invalid input");
  const grant=new AutheliaLabGrant(Buffer.from(data.ca,"utf8"),data.secret,data.subject);
  stage="sdk";
  await exerciseAutheliaGateway(grant,data.health,data.denied,async post=>{
    console.log("SDK HEALTH ONLY AND NEGATIVE TOKENS PASS");
    stage="expiry";
    const remaining=data.exp*1000-Date.now()+2000;
    if(remaining<0||remaining>95000)throw new Error("unexpected expiry");
    await sleep(remaining);
    if(await post(data.health)!==401)throw new Error("expired bearer");
    console.log("SDK EXPIRED TOKEN REJECTED");
  });
  console.log("SDK CLEAN SHUTDOWN PASS");
}catch{
  console.error("GATEWAY ACCEPTANCE FAILED AT "+stage);
  process.exitCode=1;
}
