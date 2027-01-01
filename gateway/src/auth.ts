import { createHash, timingSafeEqual } from "node:crypto";
import type { Tool } from "./contracts.ts";
const hash = (value: string) => createHash("sha256").update(value).digest();
export interface GrantAuthority {
  authorize(secret: string | undefined, now: number): readonly Tool[] | undefined | Promise<readonly Tool[] | undefined>;
  revoke(): void;
}
export type Grant = Readonly<{ issuer: "local-fixture-controller"; audience: "xyla-mcp-fixture"; expiresAt: number; scopes: readonly Tool[] }>;
/** In-memory opaque credential for synthetic local launcher only; not OAuth. */
export class LocalGrant implements GrantAuthority {
  #digest: Buffer;
  #grant: Grant;
  #revoked = false;
  constructor(secret: string, grant: Grant) {
    if (!/^[a-f0-9]{64}$/.test(secret) || grant.issuer !== "local-fixture-controller" ||
        grant.audience !== "xyla-mcp-fixture" || !Number.isSafeInteger(grant.expiresAt)) throw new Error("invalid local grant");
    this.#digest = hash(secret);
    this.#grant = Object.freeze({ ...grant, scopes: Object.freeze([...grant.scopes]) });
  }
  authenticates(secret: string | undefined, now: number): boolean {
    return !this.#revoked && typeof secret === "string" && /^[a-f0-9]{64}$/.test(secret) &&
      timingSafeEqual(this.#digest, hash(secret)) && Number.isFinite(now) && now < this.#grant.expiresAt;
  }
  authorize(secret: string | undefined, now: number): readonly Tool[] | undefined {
    return this.authenticates(secret, now) ? this.#grant.scopes : undefined;
  }
  permits(secret: string | undefined, tool: Tool, now: number): boolean {
    return this.authenticates(secret, now) && this.#grant.scopes.includes(tool);
  }
  revoke() { this.#revoked = true; }
}
