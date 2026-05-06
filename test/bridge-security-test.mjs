#!/usr/bin/env node
/**
 * Security guard tests — spawns the real bridge and exercises the
 * request-level defenses. No extension is required: all guards fire
 * before the forward-to-extension step.
 *
 * Uses the low-level http module (not fetch) so Host headers can be
 * set explicitly.
 */

import { spawn } from "child_process";
import { request } from "http";
import { fileURLToPath } from "url";
import { dirname, resolve } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const BRIDGE = resolve(__dirname, "../bridge/bridge.js");
const PORT = 19800;
const WS_PORT = 19801;

let passed = 0, failed = 0;

async function startBridge(env = {}) {
  const proc = spawn(
    "node",
    [BRIDGE, "--port", String(PORT), "--ws-port", String(WS_PORT)],
    {
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    }
  );
  await new Promise((resolvePromise, rejectPromise) => {
    const timer = setTimeout(
      () => rejectPromise(new Error("bridge startup timeout")),
      5000
    );
    proc.stdout.on("data", (d) => {
      if (d.toString().includes("HTTP server on")) {
        clearTimeout(timer);
        resolvePromise();
      }
    });
    proc.on("error", rejectPromise);
  });
  return proc;
}

async function stopBridge(proc) {
  proc.kill();
  await new Promise((r) => proc.on("exit", r));
}

function raw(method, path, { headers = {}, body } = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = request(
      {
        hostname: "127.0.0.1",
        port: PORT,
        method,
        path,
        headers: { ...headers },
      },
      (res) => {
        let text = "";
        res.on("data", (c) => (text += c));
        res.on("end", () =>
          resolvePromise({ status: res.statusCode, text })
        );
      }
    );
    req.on("error", rejectPromise);
    if (body) req.write(body);
    req.end();
  });
}

function test(name, ok, detail = "") {
  if (ok) {
    passed++;
    console.log(`  \x1b[32m✓\x1b[0m ${name}`);
  } else {
    failed++;
    console.log(`  \x1b[31m✗\x1b[0m ${name}`);
    if (detail) console.log(`    ${detail}`);
  }
}

console.log("\n\x1b[1m=== Bridge security guards ===\x1b[0m\n");

const bridge = await startBridge();

console.log("\x1b[1mOrigin rejection\x1b[0m");
{
  const r = await raw("GET", "/bridge/status", {
    headers: { Origin: "https://evil.example.com" },
  });
  test("GET with Origin → 403", r.status === 403, JSON.stringify(r));
}
{
  const r = await raw("POST", "/messages/search", {
    headers: {
      Origin: "http://attacker",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({}),
  });
  test("POST with Origin → 403", r.status === 403, JSON.stringify(r));
}

console.log("\n\x1b[1mHost header allowlist\x1b[0m");
{
  const r = await raw("GET", "/bridge/status", {
    headers: { Host: "evil.com" },
  });
  test("Host: evil.com → 403", r.status === 403, JSON.stringify(r));
}
{
  const r = await raw("GET", "/bridge/status", {
    headers: { Host: `127.0.0.1:${PORT}` },
  });
  test(
    "Host: 127.0.0.1:PORT → 200",
    r.status === 200,
    JSON.stringify(r)
  );
}
{
  const r = await raw("GET", "/bridge/status", {
    headers: { Host: `localhost:${PORT}` },
  });
  test(
    "Host: localhost:PORT → 200",
    r.status === 200,
    JSON.stringify(r)
  );
}

console.log("\n\x1b[1mHappy path\x1b[0m");
{
  const r = await raw("GET", "/bridge/status");
  test(
    "No Origin, default Host → 200",
    r.status === 200,
    JSON.stringify(r)
  );
}

console.log("\n\x1b[1mTimeout clamping\x1b[0m");
{
  // Extension is not connected; an in-range X-TB-Timeout should yield
  // 503 "not connected" (guards passed, body read, forwarding tried).
  const r = await raw("POST", "/messages/search", {
    headers: {
      "Content-Type": "application/json",
      "X-TB-Timeout": "99999999",
    },
    body: JSON.stringify({}),
  });
  test(
    "Huge X-TB-Timeout accepted (clamped) → 503",
    r.status === 503,
    JSON.stringify(r)
  );
}

await stopBridge(bridge);

console.log("\n\x1b[1mBody size cap\x1b[0m");
const smallBridge = await startBridge({ TB_BRIDGE_MAX_BODY: "100" });
{
  const r = await raw("POST", "/messages/search", {
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pad: "x".repeat(500) }),
  });
  test(
    "Body > 100 bytes → 413",
    r.status === 413,
    JSON.stringify(r)
  );
}
{
  const r = await raw("POST", "/messages/search", {
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ q: "ok" }),
  });
  // Small body should get past the cap and 503 on forward (no ext).
  test(
    "Small body passes cap → 503 (no extension)",
    r.status === 503,
    JSON.stringify(r)
  );
}

await stopBridge(smallBridge);

console.log(`\n\x1b[1m${"─".repeat(40)}\x1b[0m`);
console.log(`\x1b[1m${passed} passed, ${failed} failed\x1b[0m\n`);
process.exit(failed > 0 ? 1 : 0);
