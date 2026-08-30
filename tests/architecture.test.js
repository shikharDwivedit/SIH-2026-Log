import { describe, it, expect } from "vitest";
import Database from "better-sqlite3";
import { buildApp } from "../src/app.js";
import { EventRepository } from "../src/models/eventRepository.js";
import { defaultRegistry } from "../src/parsers/parserRegistry.js";
import { IngestionService } from "../src/services/ingestionService.js";
import { EventService } from "../src/services/eventService.js";
import { MlServiceClient } from "../src/services/mlServiceClient.js";

describe("Modular Architecture & Universal Parsing", () => {
  it("should initialize EventRepository in memory cleanly", () => {
    const db = new Database(":memory:");
    const repo = new EventRepository(db);
    expect(repo.count()).toBe(0);
  });

  it("should process log ingestion with automatic ML scoring", async () => {
    const db = new Database(":memory:");
    const repo = new EventRepository(db);
    const registry = defaultRegistry();
    const service = new IngestionService(repo, registry);

    const result = await service.ingestSingle(
      '<34>1 2024-01-15T12:30:00Z fw01 kernel - - Failed login attempt',
      { source_name: 'test-firewall' }
    );

    expect(result.duplicate).toBe(false);
    expect(result.event.source_name).toBe('test-firewall');
    expect(result.event.raw_format).toBe('syslog');
    expect(result.event.behavior_cluster).toBeDefined();
    expect(result.event.attributes.ml_analysis).toBeDefined();
    expect(repo.count()).toBe(1);
  });

  it("should parse XML, CSV, KeyValue, and Unstructured text logs seamlessly", async () => {
    const db = new Database(":memory:");
    const repo = new EventRepository(db);
    const registry = defaultRegistry();
    const service = new IngestionService(repo, registry);

    // 1. XML
    const xmlRes = await service.ingestSingle('<Event><TargetUserName>admin</TargetUserName></Event>', { source_name: 'xml-src' });
    expect(xmlRes.event.raw_format).toBe('xml');
    expect(xmlRes.event.actor_user).toBe('admin');

    // 2. CSV
    const csvRes = await service.ingestSingle('2024-01-15,192.168.1.1,denied,SSH', { source_name: 'csv-src' });
    expect(csvRes.event.raw_format).toBe('csv');
    expect(csvRes.event.attributes.col_2).toBe('192.168.1.1');

    // 3. KeyValue
    const kvRes = await service.ingestSingle('user=bob src_ip=10.0.0.5 action=login status=failed', { source_name: 'kv-src' });
    expect(kvRes.event.actor_user).toBe('bob');
    expect(kvRes.event.src_ip).toBe('10.0.0.5');

    // 4. Unstructured text with regex extraction
    const textRes = await service.ingestSingle('ERROR Failed authentication attempt for user root from 192.168.1.100', { source_name: 'text-src' });
    expect(textRes.event.severity).toBe('High');
    expect(textRes.event.src_ip).toBe('192.168.1.100');
  });

  it("should query events via EventService", async () => {
    const db = new Database(":memory:");
    const repo = new EventRepository(db);
    const registry = defaultRegistry();
    const ingestion = new IngestionService(repo, registry);
    const eventService = new EventService(repo);

    await ingestion.ingestSingle('{"event":"login"}', { source_name: 'auth' });
    const list = eventService.listEvents(10, 0);

    expect(list.total).toBe(1);
    expect(list.events[0].source_name).toBe('auth');
  });

  it("should handle ML client requests and fallback smoothly", async () => {
    const mlClient = new MlServiceClient();
    const status = await mlClient.getStatus();
    expect(status).toHaveProperty("provider");
    expect(status).toHaveProperty("model_trained");
  });

  it("should build Fastify application with modular components", async () => {
    const app = buildApp({ db: new Database(":memory:") });
    const res = await app.inject({ method: "GET", url: "/health" });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ status: "ok" });
  });
});
