import { z } from "zod";
import { snapshotSchema } from "./contracts.ts";
import type { StatusProvider } from "./provider.ts";
/** Versioned handoff from a trusted local projection producer. Fixture only.
 * No transport, path, URL, host reader or automatic fallback is introduced. */
const envelope = z.strictObject({ schemaVersion: z.literal(1), snapshot: snapshotSchema });
export function fixtureProjection(read: (signal:AbortSignal)=>Promise<unknown>): StatusProvider {
  return { async snapshot(signal) {
    signal.throwIfAborted();
    const value=await read(signal);
    signal.throwIfAborted();
    const result=envelope.safeParse(value);
    if(!result.success) throw new Error("projection unavailable");
    return result.data.snapshot;
  }};
}
