import { test } from "node:test";
import assert from "node:assert/strict";
import { autheliaLab as id, allowsAutheliaLabHealth as allows } from "../src/authelia-lab-policy.ts";
const token = "authelia_at_" + "a".repeat(43) + "." + "b".repeat(43);
const subject = "synthetic-pinned-subject";
const now = 1700000000;
const good = {active:true, iss:id.issuer, aud:[id.audience], client_id:id.client,
  sub:subject, scope:"openid "+id.scope, iat:now-1, exp:now+60};
const permit = (info:unknown, value:unknown=token, expected=subject) => allows(value,info,expected,now);

test("pinned audience, subject, client, times and health scope required", () => {
  assert.equal(permit(good),true);
  assert.equal(permit({...good,aud:id.audience,scope:id.scope,token_type:"Bearer"}),true);
  assert.equal(permit({...good,scope:id.scope+" openid",username:"lab-user",nbf:now}),true);
  for (const bad of [
    {active:false},{active:"true"},{iss:"https://wrong.invalid"},{aud:[]},
    {aud:[id.audience,id.audience]},{aud:[id.audience,"https://wrong.invalid"]},
    {aud:id.audience+"/other"},{sub:"wrong"},{client_id:"wrong"},
    {scope:"openid profile"},{scope:id.scope+" write"},{scope:id.scope+" "+id.scope},
    {scope:" "+id.scope},{scope:undefined},{iat:now+1},{iat:-1},{iat:undefined},
    {exp:now},{exp:now+901},{exp:undefined},{exp:now+1.5},{nbf:now+1},
    {nbf:null},{token_type:"refresh_token"},{token_type:null},{username:"other"},
    {cnf:{}},{unexpected:true}
  ]) assert.equal(permit({...good,...bad}),false);
  assert.equal(permit(good,token,"other-subject"),false);
  assert.equal(permit(good,token,""),false);
});

test("reject wrong token family, malformed or oversized token, non-object claims", () => {
  for (const value of [token.replace("_at_","_rt_"),token.replace("_at_","_ac_"),
    "eyJhbGciOiJIUzI1NiJ9.fake.fake","authelia_at_"+ "a".repeat(300),
    token+"\n", token.replace("."," "), null, {}]) assert.equal(permit(good,value),false);
  for (const info of [null,[],true,"{}",Object.create(good)]) assert.equal(permit(info),false);
  assert.equal(allows(token,good,subject,NaN),false);
});
