import { z } from "zod";
import type { GrantAuthority } from "./auth.ts";
import type { Tool } from "./contracts.ts";

// Fictional identifiers only. No deployment endpoint, user enrollment or OAuth server.
// A future approved issuer must supply equivalent claims over an authenticated HTTPS channel.
export const fixtureIdentity = Object.freeze({
  issuer:"https://issuer.example.invalid",
  audience:"https://xyla.example.invalid/mcp",
  subject:"fixture-operator",
  client:"fixture-mcp-client",
  scope:"xyla:health:read"
});
const claims = z.strictObject({
  active:z.literal(true),
  iss:z.literal(fixtureIdentity.issuer),
  aud:z.union([z.literal(fixtureIdentity.audience),z.tuple([z.literal(fixtureIdentity.audience)])]),
  sub:z.literal(fixtureIdentity.subject),
  client_id:z.literal(fixtureIdentity.client),
  token_type:z.literal("Bearer"),
  scope:z.literal(fixtureIdentity.scope),
  iat:z.number().int().nonnegative(),
  exp:z.number().int().positive(),
  nbf:z.number().int().nonnegative().optional()
});
const scopes:readonly Tool[]=Object.freeze(["health"] as const);
const MAX_RESPONSE=4096;
const hex=/^[a-f0-9]{64}$/;

/** RFC 7662-shaped loopback-only acceptance adapter. Not an OAuth deployment client. */
export class IdentityFixtureGrant implements GrantAuthority {
  #endpoint:string;
  #clientAuth:string;
  #stopped=false;
  #pending=new Set<AbortController>();
  constructor(endpoint:URL, resourceSecret:string) {
    // No dynamic issuer discovery, redirects, caller-supplied endpoints or plaintext external URLs.
    if(endpoint.protocol!=="http:"||endpoint.hostname!=="127.0.0.1"||!endpoint.port||
       endpoint.pathname!=="/introspect"||endpoint.search||endpoint.hash||endpoint.username||endpoint.password||
       !hex.test(resourceSecret))throw new Error("invalid synthetic introspection configuration");
    this.#endpoint=endpoint.href;
    this.#clientAuth="Basic "+Buffer.from("fixture-resource:"+resourceSecret).toString("base64");
  }
  revoke() {
    this.#stopped=true;
    for(const controller of this.#pending)controller.abort();
  }
  async authorize(secret:string|undefined,_now:number):Promise<readonly Tool[]|undefined>{
    if(this.#stopped||typeof secret!=="string"||!hex.test(secret)||this.#pending.size>=4)return;
    const controller=new AbortController();
    this.#pending.add(controller);
    const timer=setTimeout(()=>controller.abort(),500);
    try{
      const response=await fetch(this.#endpoint,{
        method:"POST",redirect:"error",signal:controller.signal,
        headers:{"Authorization":this.#clientAuth,"Content-Type":"application/x-www-form-urlencoded","Accept":"application/json"},
        body:new URLSearchParams({token:secret,token_type_hint:"access_token"})
      });
      if(response.status!==200||!/^application\/json(?:;\s*charset=utf-8)?$/i.test(response.headers.get("content-type")??"")||
        response.headers.has("content-encoding")||!response.body)return;
      const declared=response.headers.get("content-length");
      if(declared!==null&&(!/^\d+$/.test(declared)||Number(declared)>MAX_RESPONSE))return;
      const reader=response.body.getReader();
      let size=0;
      const chunks:Uint8Array[]=[];
      try{
        while(true){
          const {done,value}=await reader.read();
          if(done)break;
          size+=value.byteLength;
          if(size>MAX_RESPONSE)return;
          chunks.push(value);
        }
      }finally{reader.releaseLock();}
      const data=claims.safeParse(JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks))));
      const now=Math.floor(Date.now()/1000);
      if(this.#stopped||controller.signal.aborted||!data.success)return;
      const c=data.data;
      if(c.exp<=now||c.iat>now||c.exp<=c.iat||c.exp-c.iat>900||(c.nbf!==undefined&&c.nbf>now))return;
      return scopes;
    }catch{return undefined;}
    finally{clearTimeout(timer);controller.abort();this.#pending.delete(controller);}
  }
}
