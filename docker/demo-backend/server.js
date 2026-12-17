const http = require("http");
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

  if (path === "/items" || path.startsWith("/products")) {
    itemVersion++;
    const payload = JSON.stringify({
      server: SERVER_ID,
      version: itemVersion,
      generated_at: new Date().toISOString(),
      items: ["xenon-proxy", "xenon-waf", "xenon-cache"],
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

server.listen(PORT, "0.0.0.0", () => {
  console.log(`${SERVER_ID} listening on :${PORT}`);
});
