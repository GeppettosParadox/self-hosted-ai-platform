import { definitions, isTool, snapshotSchema } from "./contracts.ts";
import type { ErrorCode, Result, Tool } from "./contracts.ts";
import type { GrantAuthority } from "./auth.ts";
import type { StatusProvider } from "./provider.ts";
export type Audit = Readonly<{ tool: Tool | "unknown"; outcome: "OK" | ErrorCode; durationMs: number }>;
export class Gateway {
  #active = 0;
  #windowStart = 0;
  #calls = 0;
  #stopped = false;
  #controllers = new Set<AbortController>();
  private grant: GrantAuthority;
  private provider: StatusProvider;
  private audit: (event: Audit) => void;
  private limits: {rate:number; windowMs:number; concurrent:number; timeoutMs:number; maxAgeMs:number};
  constructor(grant: GrantAuthority, provider: StatusProvider, audit: (event: Audit) => void,
    limits = { rate: 20, windowMs: 60000, concurrent: 2, timeoutMs: 1000, maxAgeMs: 10000 }) {
    this.grant=grant; this.provider=provider; this.audit=audit; this.limits=limits;
  }
  stop() {
    this.#stopped = true;
    this.grant.revoke();
    for (const c of this.#controllers) c.abort();
  }
  async call(tool: string, input: unknown, credential: string | undefined): Promise<Result> {
    const start = performance.now();
    const known = isTool(tool) ? tool : "unknown";
    const finish = (result: Result): Result => {
      try { this.audit({ tool: known, outcome: result.ok ? "OK" : result.code, durationMs: Math.round(performance.now()-start) }); }
      catch { /* audit sink failure must not expose data */ return { ok:false, code:"UNAVAILABLE" }; }
      return result;
    };
    const fail = (code: ErrorCode): Result => finish({ok:false,code});
    if (this.#stopped) return fail("STOPPED");
    if (!isTool(tool)) return fail("UNKNOWN_TOOL");
    const authorized = async () => {
      try { return (await this.grant.authorize(credential, Date.now()))?.includes(tool) === true; }
      catch { return false; }
    };
    const admitted = await authorized();
    if (this.#stopped) return fail("STOPPED");
    if (!admitted) return fail("DENIED");
    // Rate-budget authenticated calls, including invalid input.
    const now = performance.now();
    if (now - this.#windowStart >= this.limits.windowMs) { this.#windowStart=now; this.#calls=0; }
    if (this.#calls >= this.limits.rate) return fail("RATE_LIMIT");
    this.#calls++;
    const parsed = definitions[tool].input.safeParse(input);
    if (!parsed.success) return fail("INVALID_INPUT");
    if (this.#active >= this.limits.concurrent) return fail("BUSY");
    this.#active++;
    const controller = new AbortController();
    this.#controllers.add(controller);
    // The slot remains occupied until the provider actually settles, even after timeout.
    const task = Promise.resolve().then(() => this.provider.snapshot(controller.signal))
      .finally(() => { this.#active--; this.#controllers.delete(controller); });
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<never>((_, reject) => {
      timer=setTimeout(() => { reject(new Error("timeout")); controller.abort(); }, this.limits.timeoutMs);
    });
    try {
      const raw = await Promise.race([task, deadline]);
      if (this.#stopped) return fail("STOPPED");
      const stillAuthorized = await authorized();
      if (this.#stopped) return fail("STOPPED");
      if (!stillAuthorized) return fail("DENIED");
      const validated = snapshotSchema.safeParse(raw);
      if (!validated.success) return fail("UNAVAILABLE");
      const s = validated.data;
      const age = Date.now()-s.observedAt;
      if (age < 0 || age > this.limits.maxAgeMs) return fail("UNAVAILABLE");
      const data: Record<string,unknown> = { mode: s.mode };
      switch(tool) {
        case "health": data.status=s.health; break;
        case "resources": Object.assign(data,s.resources); break;
        case "service_status": {
          const id=definitions.service_status.input.parse(input).service;
          data.service=id; data.status=s.services[id]; break;
        }
        case "project_status": {
          const id=definitions.project_status.input.parse(input).project;
          data.project=id; data.status=s.projects[id]; break;
        }
      }
      if (JSON.stringify(data).length > 1024) return fail("UNAVAILABLE");
      return finish({ok:true,data});
    } catch {
      return fail(this.#stopped ? "STOPPED" : controller.signal.aborted ? "TIMEOUT" : "UNAVAILABLE");
    } finally { if (timer) clearTimeout(timer); }
  }
}
