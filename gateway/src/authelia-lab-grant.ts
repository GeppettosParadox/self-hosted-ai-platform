import { request } from "node:https";
import { checkServerIdentity } from "node:tls";
import type { GrantAuthority } from "./auth.ts";
import type { Tool } from "./contracts.ts";
import { allowsAutheliaLabHealth, isAutheliaLabAccessToken } from "./authelia-lab-policy.ts";

// Fixed synthetic guest only. No dynamic issuer, DNS, proxy, redirects, external socket,
// public listener, real credentials or deployment entry point.
const HOSTNAME = "auth.xyla.example.com";
const PORT = 9091;
const PATH = "/api/oidc/introspection";
const CLIENT = "xyla-introspection-fixture";
const MAX_BODY = 4096;
const MAX_PENDING = 4;
const DEADLINE_MS = 1000;
const HEALTH: readonly Tool[] = Object.freeze(["health"] as const);

// Parse complete bounded JSON first; then reject duplicate decoded root member names.
// Nested objects are not a permitted claim shape in the separate closed policy.
function parseClaims(raw: Buffer): unknown {
  const source = new TextDecoder("utf-8", {fatal:true}).decode(raw);
  const parsed: unknown = JSON.parse(source);
  const names = new Set<string>();
  let depth = 0;
  for (const match of source.matchAll(/"(?:[^"\\]|\\.)*"|[{}\[\]]/gs)) {
    const part = match[0];
    if (part === "{" || part === "[") depth++;
    else if (part === "}" || part === "]") depth--;
    else if (depth === 1 && /^\s*:/.test(source.slice(match.index + part.length))) {
      const name: string = JSON.parse(part);
      if (names.has(name)) throw new Error("duplicate introspection claim");
      names.add(name);
    }
  }
  return parsed;
}

/** Only the disposable, independently verified lab CA and separately enrolled subject
 * may be supplied by a trusted local runner. This is not a production grant authority.
 */
export class AutheliaLabGrant implements GrantAuthority {
  #ca: Buffer;
  #authorization: string;
  #subject: string;
  #stopped = false;
  #pending = new Set<AbortController>();

  constructor(ca: Buffer, introspectionSecret: string, expectedSubject: string) {
    if (!Buffer.isBuffer(ca) || ca.length < 1 || ca.length > 65536 ||
        typeof introspectionSecret !== "string" || !/^[A-Za-z0-9]{48}$/.test(introspectionSecret) ||
        typeof expectedSubject !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(expectedSubject))
      throw new Error("invalid disposable introspection configuration");
    this.#ca = Buffer.from(ca);
    this.#authorization = "Basic " + Buffer.from(CLIENT + ":" + introspectionSecret).toString("base64");
    this.#subject = expectedSubject;
  }

  revoke(): void {
    this.#stopped = true;
    this.#authorization = "";
    for (const c of this.#pending) c.abort();
  }

  async authorize(token: string | undefined, _now: number): Promise<readonly Tool[] | undefined> {
    if (this.#stopped || !isAutheliaLabAccessToken(token) || this.#pending.size >= MAX_PENDING) return;
    const controller = new AbortController();
    this.#pending.add(controller);
    const timer = setTimeout(() => controller.abort(), DEADLINE_MS);
    try {
      const form = new URLSearchParams({token, token_type_hint:"access_token"}).toString();
      const raw = await new Promise<Buffer | undefined>(resolve => {
        const req = request({
          hostname:"127.0.0.1", family:4, port:PORT, path:PATH, method:"POST",
          servername:HOSTNAME, ca:this.#ca, rejectUnauthorized:true,
          checkServerIdentity:(_host, cert) => checkServerIdentity(HOSTNAME, cert),
          minVersion:"TLSv1.2", agent:false, maxHeaderSize:8192, signal:controller.signal,
          headers:{
            Host:HOSTNAME + ":" + PORT, Authorization:this.#authorization,
            "Content-Type":"application/x-www-form-urlencoded", Accept:"application/json",
            "Content-Length":Buffer.byteLength(form), Connection:"close"
          }
        }, res => {
          // Never follow Location, decode compressed bodies, or accept ambiguous headers.
          const occurrences = (name:string) => {
            let count = 0;
            for (let i=0;i<res.rawHeaders.length;i+=2)
              if (res.rawHeaders[i].toLowerCase() === name) count++;
            return count;
          };
          const deny = () => { resolve(undefined); res.destroy(); };
          res.once("error", () => resolve(undefined));
          res.once("aborted", () => resolve(undefined));
          res.once("close", () => { if (!res.complete) resolve(undefined); });
          if (res.statusCode !== 200 || occurrences("content-type") !== 1 ||
              !/^application\/json(?:;\s*charset=utf-8)?$/i.test(res.headers["content-type"] ?? "") ||
              occurrences("content-encoding") !== 0 || occurrences("content-length") > 1) {
            deny(); return;
          }
          const length = res.headers["content-length"];
          if (length !== undefined && (!/^\d+$/.test(length) || Number(length) > MAX_BODY)) {
            deny(); return;
          }
          let size = 0;
          const chunks: Buffer[] = [];
          res.on("data", (chunk:Buffer) => {
            size += chunk.length;
            if (size > MAX_BODY) { deny(); return; }
            chunks.push(chunk);
          });
          res.once("end", () => resolve(res.complete ? Buffer.concat(chunks) : undefined));
        });
        req.once("error", () => resolve(undefined));
        req.once("close", () => { if (controller.signal.aborted) resolve(undefined); });
        req.end(form);
      });
      if (!raw || this.#stopped || controller.signal.aborted) return;
      const claims = parseClaims(raw);
      if (allowsAutheliaLabHealth(token, claims, this.#subject, Math.floor(Date.now()/1000))) return HEALTH;
    } catch { /* Network, TLS, parser and issuer errors are denials; never log a token. */ }
    finally {
      clearTimeout(timer);
      controller.abort();
      this.#pending.delete(controller);
    }
  }
}
