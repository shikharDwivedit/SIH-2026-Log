import Database from "better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";
import { buildApp } from "../src/service.js";

describe("ULPF HTTP service", () => {
  const apps = [];
  afterEach(async () => { await Promise.all(apps.map(app => app.close())); apps.length = 0; });

  it("ingests JSON, deduplicates it, and returns the immutable raw payload", async () => {
    const app = buildApp({ db: new Database(":memory:") });
    apps.push(app);
    const raw = JSON.stringify({ timestamp: "2024-01-15T12:00:00Z", event_type: "login", source_field: "retained" });
    const first = await app.inject({ method: "POST", url: "/v1/events", headers: { "content-type": "application/json", "x-source-name": "auth" }, payload: raw });
    expect(first.statusCode).toBe(201);
    const event = first.json().event;
    const second = await app.inject({ method: "POST", url: "/v1/events", headers: { "content-type": "application/json", "x-source-name": "auth" }, payload: raw });
    expect(second.statusCode).toBe(200);
    expect(second.json().duplicate).toBe(true);
    const rawResponse = await app.inject({ method: "GET", url: `/v1/events/${event.event_id}/raw` });
    expect(rawResponse.statusCode).toBe(200);
    expect(rawResponse.body).toBe(raw);
  });

  it("rejects oversized batches", async () => {
    const app = buildApp({ db: new Database(":memory:") });
    apps.push(app);
    const response = await app.inject({ method: "POST", url: "/v1/events/batch", payload: { events: Array.from({ length: 10001 }, () => "x") } });
    expect(response.statusCode).toBe(400);
  });

  it("registers dynamic custom parsers at runtime via POST /v1/parsers", async () => {
    const app = buildApp({ db: new Database(":memory:") });
    apps.push(app);

    const registerRes = await app.inject({
      method: "POST",
      url: "/v1/parsers",
      payload: {
        id: "custom.router",
        format: "router_log",
        regex: "^ROUTER-(?<device_id>\\w+) user=(?<actor_user>\\w+) msg=(?<message>.*)$",
        fieldMap: { device_id: "source_name" }
      }
    });
    expect(registerRes.statusCode).toBe(201);
    expect(registerRes.json().parser.id).toBe("custom.router");

    const listRes = await app.inject({ method: "GET", url: "/v1/parsers" });
    expect(listRes.statusCode).toBe(200);
    expect(listRes.json().some(p => p.id === "custom.router")).toBe(true);

    const ingestRes = await app.inject({
      method: "POST",
      url: "/v1/events",
      headers: { "content-type": "text/plain", "x-source-name": "edge-router" },
      payload: "ROUTER-R100 user=admin msg=Configuration updated"
    });
    expect(ingestRes.statusCode).toBe(201);
    expect(ingestRes.json().event.actor_user).toBe("admin");
  });
});