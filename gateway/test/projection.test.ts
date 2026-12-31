import { test } from "node:test";
import { strict as assert } from "node:assert";
import { fixtureProjection } from "../src/projection.ts";
import { fixtureProvider } from "../src/provider.ts";
test("versioned synthetic snapshot crosses adapter unchanged",async()=>{
  const signal=new AbortController().signal;
  const snapshot=await fixtureProvider.snapshot(signal);
  const provider=fixtureProjection(async()=>({schemaVersion:1,snapshot}));
  assert.deepEqual(await provider.snapshot(signal),snapshot);
});
test("version mismatch, extra metadata and live mode are refused",async()=>{
  const signal=new AbortController().signal;
  const snapshot=await fixtureProvider.snapshot(signal) as object;
  for(const value of [{schemaVersion:2,snapshot},{schemaVersion:1,snapshot,internal:"synthetic secret"},{schemaVersion:1,snapshot:{...snapshot,mode:"live"}},null]){
    await assert.rejects(fixtureProjection(async()=>value).snapshot(signal),{message:"projection unavailable"});
  }
});
test("aborted projection does not call reader and cannot return after cancellation",async()=>{
  const first=new AbortController();first.abort();
  let called=false;
  await assert.rejects(fixtureProjection(async()=>{called=true;return null;}).snapshot(first.signal));
  assert.equal(called,false);
  const second=new AbortController();
  await assert.rejects(fixtureProjection(async()=>{second.abort();return null;}).snapshot(second.signal));
});
