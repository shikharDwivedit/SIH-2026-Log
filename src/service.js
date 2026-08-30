import Fastify from "fastify";
import Database from "better-sqlite3";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { createCse } from "./cse.js";
import { fingerprint } from "./fingerprint.js";
import { defaultRegistry } from "./parsers.js";
import { EventStore } from "./store.js";
import StaticPlugin from "@fastify/static";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));
 

function sourceMeta(request) {
  const body = request.body && typeof request.body === "object" ? request.body : {};
  return {
    source_name: String(body.source_name ?? request.headers["x-source-name"] ?? "unknown"),
    source_ip: typeof body.source_ip === "string" ? body.source_ip : undefined,
    collector_id: typeof body.collector_id === "string" ? body.collector_id : undefined
  };
}

function rawBody(body) {
  if (typeof body === "string") return body;
  if (Buffer.isBuffer(body)) return body.toString("utf8");
  if (body && typeof body === "object" && "raw" in body) return String(body.raw);
  return body == null ? "" : JSON.stringify(body);
}

export function buildApp(options = {}) {
  const databasePath = "data/ulpf.sqlite";
  mkdirSync(dirname(databasePath), { recursive: true });
  const database = options.db ?? new Database(databasePath);
  const store = new EventStore(database);
  const registry = options.registry ?? defaultRegistry();
  const app = Fastify({ logger: false });
  app.removeContentTypeParser("application/json");
  app.addContentTypeParser("application/json", { parseAs: "string" }, (_request, body, done) => done(null, body));

  // Serve static dashboard (only if public directory exists)
  try {
    const publicPath = resolve(__dirname, "../public");
    app.register(StaticPlugin, { 
      root: publicPath,
      prefix: "/"
    });
  } catch (e) {
    console.log("Dashboard not available (public directory not found)");
  }

  app.get("/health", async () => ({ status: "ok" }));
  app.get("/ready", async () => ({ status: "ready", storage: "sqlite", parsers: registry.list().length }));
  app.get("/v1/parsers", async () => registry.list().map(parser => ({ id: parser.id, version: parser.version, formats: parser.formats })));

  app.get("/v1/events", async (request, reply) => {
    const limit = Math.min(Number(request.query.limit ?? 100), 1000);
    const offset = Number(request.query.offset ?? 0);
    const events = store.list(limit, offset);
    const total = store.count();
    return { events, total, limit, offset };
  });

  app.post("/v1/events", async (request, reply) => {
    const raw = rawBody(request.body);
    const meta = sourceMeta(request);
    const contentType = String(request.headers["content-type"] ?? "").split(";", 1)[0];
    const detected = fingerprint(raw, contentType === "application/json" ? "json" : undefined);
    const parsed = registry.parse(raw, meta, detected.format);
    const event = createCse(raw, meta, detected.format, parsed);
    const saved = store.save(event);
    return reply.code(saved.inserted ? 201 : 200).send({ event: saved.event, duplicate: !saved.inserted, fingerprint: detected });
  });

  app.post("/v1/events/batch", async (request, reply) => {
    let body;
    try {
      body = JSON.parse(String(request.body));
    } catch {
      return reply.code(400).send({ error: "request body must be valid JSON" });
    }
    if (!body || !Array.isArray(body.events) || body.events.length > 10000) return reply.code(400).send({ error: "events must contain at most 10,000 items" });
    const results = body.events.map(item => {
      const raw = rawBody(item);
      const meta = sourceMeta({ headers: request.headers, body: item });
      const detected = fingerprint(raw);
      const event = createCse(raw, meta, detected.format, registry.parse(raw, meta, detected.format));
      const saved = store.save(event);
      return { event: saved.event, duplicate: !saved.inserted };
    });
    return reply.code(201).send({ count: results.length, results });
  });

  app.get("/v1/events/:event_id", async (request, reply) => {
    const event = store.get(request.params.event_id);
    return event ? reply.send(event) : reply.code(404).send({ error: "event not found" });
  });

  app.get("/v1/events/:event_id/raw", async (request, reply) => {
    const event = store.get(request.params.event_id);
    return event ? reply.type("text/plain").send(event.raw) : reply.code(404).send({ error: "event not found" });
  });
  return app;
}

if (process.argv[1]?.endsWith("service.js")) {
  const port = Number(process.env.PORT ?? 8080);
  buildApp().listen({ port, host: "0.0.0.0" }).catch(error => { console.error(error); process.exit(1); });
}