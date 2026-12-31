import { z } from "zod";
export const serviceId = z.enum(["model", "research", "task-manager"]);
export const projectId = z.enum(["example-project", "example-design"]);
const empty = z.strictObject({});
export const definitions = {
  health: { description: "Synthetic gateway health. No host access.", input: empty },
  resources: { description: "Synthetic resource summary, no telemetry from a real host.", input: empty },
  service_status: { description: "Synthetic status of an allowlisted service.", input: z.strictObject({ service: serviceId }) },
  project_status: { description: "Synthetic status of an allowlisted project.", input: z.strictObject({ project: projectId }) },
} as const;
export type Tool = keyof typeof definitions;
export function isTool(value: string): value is Tool {
  return Object.hasOwn(definitions, value);
}
const status = z.enum(["available", "unavailable", "degraded"]);
const count = z.number().int().min(0).max(1048576);
export const snapshotSchema = z.strictObject({
  mode: z.literal("synthetic"),
  observedAt: z.number().int().nonnegative(),
  health: status,
  resources: z.strictObject({ cpuPercent: z.number().min(0).max(100), ramMiB: count, gpuAdmitted: z.literal(false) }),
  services: z.strictObject({ model: status, research: status, "task-manager": status }),
  projects: z.strictObject({ "example-project": z.enum(["fixture", "blocked"]), "example-design": z.enum(["fixture", "blocked"]) }),
});
export type Snapshot = z.infer<typeof snapshotSchema>;
export const errors = ["DENIED","INVALID_INPUT","UNKNOWN_TOOL","RATE_LIMIT","BUSY","TIMEOUT","UNAVAILABLE","STOPPED"] as const;
export type ErrorCode = typeof errors[number];
export type Result = { ok: true; data: Record<string, unknown> } | { ok: false; code: ErrorCode };
