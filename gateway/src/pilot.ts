import { LocalGrant } from "./auth.ts";
import { Gateway } from "./gateway.ts";
import { fixtureProvider } from "./provider.ts";
import { startHttpFixture } from "./http-fixture.ts";

// Explicitly temporary synthetic transport pilot. No host data or external endpoint.
if (!process.permission || process.permission.has("fs.write") || process.permission.has("child") || process.permission.has("worker")) {
  process.stderr.write("restricted process permission mode required\n");process.exit(1);
}
const secret=process.env.XYLA_PILOT_CREDENTIAL;
delete process.env.XYLA_PILOT_CREDENTIAL;
if(!secret||!(/^[a-f0-9]{64}$/).test(secret)){process.stderr.write("temporary pilot grant required\n");process.exit(1);}
const expiry=Date.now()+15*60*1000;
const grant=new LocalGrant(secret,{issuer:"local-fixture-controller",audience:"xyla-mcp-fixture",expiresAt:expiry,scopes:["health"]});
const gateway=new Gateway(grant,fixtureProvider,event=>process.stderr.write(JSON.stringify(event)+"\n"));
const pilot=await startHttpFixture(grant,gateway,event=>process.stderr.write(JSON.stringify(event)+"\n"));
const timer=setTimeout(()=>void stop(),15*60*1000);
let stopping=false;
async function stop(){
  if(stopping)return;stopping=true;clearTimeout(timer);
  try{await pilot.stop();}finally{process.exit(0);}
}
process.once("SIGINT",()=>void stop());process.once("SIGTERM",()=>void stop());
process.stdout.write("READY "+pilot.url.href+"\n");
