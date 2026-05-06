#!/usr/bin/env node

/**
 * Thunderbird AI Bridge Server
 *
 * HTTP server (port 7700) for CLI requests.
 * WebSocket server (port 7701) for Thunderbird extension.
 * Forwards: CLI HTTP → WebSocket → Extension → response.
 *
 * Usage: node bridge.js [--port 7700] [--ws-port 7701]
 *
 * Environment variables:
 *   TB_BRIDGE_TIMEOUT   default per-request timeout ms (default: 120000)
 *   TB_BRIDGE_MAX_BODY  max request body size in bytes  (default: 10485760)
 *
 * Per-request override: HTTP clients can pass `X-TB-Timeout: <ms>` header
 * (clamped to [1000, 600000] ms).
 */

import { createServer } from "http";
import { WebSocketServer } from "ws";
import { randomUUID } from "crypto";

const HTTP_PORT = parseInt(process.argv.find((_, i, a) => a[i - 1] === "--port") || "7700");
const WS_PORT = parseInt(process.argv.find((_, i, a) => a[i - 1] === "--ws-port") || "7701");
const DEFAULT_TIMEOUT = parseInt(process.env.TB_BRIDGE_TIMEOUT || "120000");
const MAX_BODY = parseInt(
  process.env.TB_BRIDGE_MAX_BODY || String(10 * 1024 * 1024)
);
const MIN_TIMEOUT = 1000;
const MAX_TIMEOUT = 600000;

let extensionSocket = null;
const pending = new Map(); // id → { resolve, reject, timer }

// ─── WebSocket Server (for extension) ───────────────────────────────

const wss = new WebSocketServer({ host: "127.0.0.1", port: WS_PORT });

wss.on("connection", (ws) => {
  console.log("[bridge] Extension connected");
  extensionSocket = ws;

  ws.on("message", (data) => {
    try {
      const msg = JSON.parse(data.toString());
      const p = pending.get(msg.id);
      if (p) {
        pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error) {
          p.reject(msg.error);
        } else {
          p.resolve(msg.result);
        }
      }
    } catch (e) {
      console.error("[bridge] Bad message from extension:", e.message);
    }
  });

  ws.on("close", () => {
    console.log("[bridge] Extension disconnected");
    if (extensionSocket === ws) extensionSocket = null;
  });
});

// ─── Forward request to extension ───────────────────────────────────

function forwardToExtension(method, path, body, timeoutMs = DEFAULT_TIMEOUT) {
  return new Promise((resolve, reject) => {
    if (!extensionSocket || extensionSocket.readyState !== 1) {
      reject({ message: "Thunderbird extension not connected. Is Thunderbird running?" });
      return;
    }
    const id = randomUUID();
    const timer = setTimeout(() => {
      pending.delete(id);
      reject({ message: `Request timed out (${Math.round(timeoutMs / 1000)}s)` });
    }, timeoutMs);
    pending.set(id, { resolve, reject, timer });
    extensionSocket.send(JSON.stringify({ id, method, path, body }));
  });
}

// ─── Security guards ────────────────────────────────────────────────

// The bridge is a loopback-only daemon for the CLI and MCP server.
// Browsers always send Origin on cross-origin fetches; CLIs do not.
// Rejecting any request that carries Origin blocks webpages from
// driving the bridge, including via DNS rebinding.
function guardRequest(req) {
  if (req.headers.origin) {
    return { code: 403, error: "cross-origin requests not permitted" };
  }
  const host = (req.headers.host || "").toLowerCase();
  const allowed = new Set([
    `127.0.0.1:${HTTP_PORT}`,
    `localhost:${HTTP_PORT}`,
    `[::1]:${HTTP_PORT}`,
  ]);
  if (!allowed.has(host)) {
    return { code: 403, error: "invalid host header" };
  }
  const remote = req.socket.remoteAddress;
  if (
    remote !== "127.0.0.1" &&
    remote !== "::1" &&
    remote !== "::ffff:127.0.0.1"
  ) {
    return { code: 403, error: "non-loopback remote address" };
  }
  return null;
}

async function readBody(req, limit) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) {
      const err = new Error("request body exceeds max size");
      err.code = 413;
      throw err;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString();
}

// ─── HTTP Server (for CLI) ──────────────────────────────────────────

const httpServer = createServer(async (req, res) => {
  res.setHeader("Content-Type", "application/json");

  const deny = guardRequest(req);
  if (deny) {
    res.writeHead(deny.code);
    res.end(JSON.stringify({ error: deny.error }));
    return;
  }

  // Bridge status endpoint (doesn't need extension)
  if (req.url === "/bridge/status") {
    const status = {
      bridge: "running",
      extension: extensionSocket ? "connected" : "disconnected",
      httpPort: HTTP_PORT,
      wsPort: WS_PORT,
      defaultTimeoutMs: DEFAULT_TIMEOUT,
      maxBodyBytes: MAX_BODY,
    };
    res.writeHead(200);
    res.end(JSON.stringify(status));
    return;
  }

  // Read body (size-capped)
  let body;
  try {
    body = await readBody(req, MAX_BODY);
  } catch (err) {
    const code = err.code === 413 ? 413 : 400;
    res.writeHead(code);
    res.end(JSON.stringify({ error: err.message || "failed to read body" }));
    return;
  }

  let parsedBody = null;
  if (body.trim()) {
    try {
      parsedBody = JSON.parse(body);
    } catch (e) {
      res.writeHead(400);
      res.end(JSON.stringify({ error: "Invalid JSON body" }));
      return;
    }
  }

  // Per-request timeout override via X-TB-Timeout header (clamped).
  let timeoutMs = DEFAULT_TIMEOUT;
  const headerTimeout = req.headers["x-tb-timeout"];
  if (headerTimeout) {
    const parsed = parseInt(headerTimeout);
    if (parsed > 0) {
      timeoutMs = Math.min(Math.max(parsed, MIN_TIMEOUT), MAX_TIMEOUT);
    }
  }

  // Forward to extension
  try {
    const result = await forwardToExtension(req.method, req.url, parsedBody, timeoutMs);
    res.writeHead(200);
    res.end(JSON.stringify(result));
  } catch (err) {
    const status = err.message?.includes("not connected") ? 503 : 500;
    res.writeHead(status);
    res.end(JSON.stringify({ error: err.message || "Unknown error" }));
  }
});

httpServer.listen(HTTP_PORT, "127.0.0.1", () => {
  console.log(`[bridge] HTTP server on http://127.0.0.1:${HTTP_PORT}`);
  console.log(`[bridge] WebSocket server on ws://127.0.0.1:${WS_PORT}`);
  console.log(`[bridge] Default timeout: ${DEFAULT_TIMEOUT}ms (override via TB_BRIDGE_TIMEOUT env or X-TB-Timeout header)`);
  console.log(`[bridge] Max body size: ${MAX_BODY} bytes (override via TB_BRIDGE_MAX_BODY env)`);
  console.log(`[bridge] Waiting for Thunderbird extension to connect...`);
});
