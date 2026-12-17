const http = require("http");
const zlib = require("zlib");
const crypto = require("crypto");
const { URL } = require("url");

const SERVER_ID = process.env.SERVER_ID || "demo-backend";
const PORT = Number(process.env.PORT || 8000);
let itemVersion = 1;

const server = http.createServer(async (req, res) => {
  const parsed = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const path = parsed.pathname;

  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const body = Buffer.concat(chunks).toString("utf8");

  if (path === "/health") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, server: SERVER_ID }));
    return;
  }

  if (path === "/compressed") {
    const gz = zlib.gzipSync(
      JSON.stringify({
        server: SERVER_ID,
        precompressed: true,
        message: "Already compressed by origin backend",
      })
    );
    res.writeHead(200, {
      "Content-Type": "application/json",
      "Content-Encoding": "gzip",
      "Cache-Control": "no-store",
      "Content-Length": gz.length,
    });
    res.end(gz);
    return;
  }

  if (path === "/items" || path.startsWith("/products")) {
    itemVersion++;
    const payload = JSON.stringify({
      server: SERVER_ID,
      version: itemVersion,
      generated_at: new Date().toISOString(),
      items: ["xenon-proxy", "xenon-waf", "xenon-cache"],
      details: "xenon-compression-payload-".repeat(20),
    });
    res.writeHead(200, {
      "Content-Type": "application/json",
      "Cache-Control": "public, max-age=5, stale-while-revalidate=30",
      "Surrogate-Key": "items catalog",
      "Cache-Tag": "items,catalog",
      ETag: `"v${itemVersion}"`,
    });
    res.end(payload);
    return;
  }

  if (path === "/slow") {
    const ms = Math.min(Number(parsed.searchParams.get("ms") || 600), 5000);
    await new Promise((r) => setTimeout(r, ms));
    res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(JSON.stringify({ server: SERVER_ID, delayed_ms: ms }));
    return;
  }

  if (path === "/error") {
    res.writeHead(500, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(JSON.stringify({ server: SERVER_ID, error: "Simulated upstream 500" }));
    return;
  }

  res.writeHead(200, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
  });
  res.end(
    JSON.stringify({
      server: SERVER_ID,
      method: req.method,
      path,
      query: Object.fromEntries(parsed.searchParams.entries()),
      headers: req.headers,
      body,
    })
  );
});

server.on("upgrade", (req, socket) => {
  if ((req.url || "").startsWith("/ws")) {
    const key = req.headers["sec-websocket-key"] || "";
    const accept = crypto
      .createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        `X-Backend: ${SERVER_ID}`,
        "",
        "",
      ].join("\r\n")
    );
    socket.end();
  } else {
    socket.destroy();
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`${SERVER_ID} listening on :${PORT}`);
});
