// Intentionally run without Node permissions: demonstrate independent OS boundaries.
// Only synthetic canaries are probed; no real host file or service is contacted.
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import { spawnSync } from "node:child_process";

const [canary, port, parentNet, parentPid, parentUid] = process.argv.slice(2);
assert.ok(canary && port && parentNet && parentPid && parentUid);
assert.equal(process.permission, undefined);
assert.equal(process.getuid(), Number(parentUid));
assert.notEqual(process.getuid(), 0);
assert.notEqual(fs.readlinkSync("/proc/self/ns/net"), parentNet);
assert.notEqual(fs.readlinkSync("/proc/self/ns/pid"), parentPid);
const status = fs.readFileSync("/proc/self/status", "utf8");
assert.match(status, /^CapEff:\s+0+$/m);
assert.match(status, /^NoNewPrivs:\s+1$/m);
assert.equal(process.env.XYLA_OS_PROBE_CANARY, undefined);
console.log("PASS: distinct network/PID namespaces, non-root, no effective capabilities, no new privileges, cleared inherited environment");

assert.throws(() => fs.readFileSync(canary), { code: "ENOENT" });
assert.ok(fs.readFileSync("/fixture/package.json", "utf8").includes("xyla-mcp-gateway"));
// Open for write without changing contents if the mount unexpectedly permits it.
assert.throws(() => {
  const fd = fs.openSync("/fixture/package.json", "r+");
  fs.closeSync(fd);
}, { code: "EROFS" });
for (const path of ["/dev/nvidia0", "/dev/dri", "/var/run/docker.sock", "/run/docker.sock", "/home", "/sys"]) {
  assert.equal(fs.existsSync(path), false);
}
console.log("PASS: host file canary unreachable, code read-only, GPU/Docker/home/sys paths absent");

assert.equal(fs.readFileSync("/proc/net/route", "utf8").trim().split("\n").length, 1);
const result = await new Promise(resolve => {
  const socket = net.createConnection({ host: "127.0.0.1", port: Number(port) });
  socket.setTimeout(2000);
  socket.once("connect", () => { socket.destroy(); resolve("CONNECTED"); });
  socket.once("error", error => { socket.destroy(); resolve(error.code); });
  socket.once("timeout", () => { socket.destroy(); resolve("TIMEOUT"); });
});
assert.ok(["ENETUNREACH", "ECONNREFUSED", "EHOSTUNREACH"].includes(result), "host TCP canary must be denied by the kernel");
console.log("PASS: no IPv4 route; reachable parent-side TCP canary independently denied");

// Existing official MCP SDK tests run inside the same sandbox; fixture children
// additionally enforce Node permissions. No loopback listener is needed for stdio.
const suite = spawnSync(process.execPath, ["--test", "test/stdio.test.ts"], { stdio: "inherit", timeout: 40000 });
assert.equal(suite.error, undefined);
assert.equal(suite.status, 0);
console.log("ISOLATED_STDIO_PASS");
