import type { Snapshot } from "./contracts.ts";
/** Trusted adapter boundary. No arbitrary host path, URL, shell or credentials. */
export interface StatusProvider {
  snapshot(signal: AbortSignal): Promise<unknown>;
}
export const fixtureProvider: StatusProvider = {
  async snapshot(signal): Promise<Snapshot> {
    signal.throwIfAborted();
    return {
      mode: "synthetic", observedAt: Date.now(), health: "available",
      resources: { cpuPercent: 12, ramMiB: 1024, gpuAdmitted: false },
      services: { model: "available", research: "degraded", "task-manager": "available" },
      projects: { "example-project": "fixture", "example-design": "blocked" },
    };
  },
};
